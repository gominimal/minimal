//! Judging a task's `attachments.dir` and `attachments.file` entries against the user's
//! `[patches]` policy.
//!
//! A task's `attachments.dir` and `attachments.file` entries come from the project's
//! `minimal.toml`, which is untrusted input. They are judged against the user's `[patches]`
//! policy in `user_policy.toml`, with the precedence `min` uses, before anything is mounted. The
//! judge lives here so that its two callers share it:
//!
//! - `mip`'s `UserPolicyGate` runs [`judge_task_attachments`] for every task `mip` runs by
//!   name, before the sandbox is built.
//! - `min task run` and `min box run` run [`judge_task_attachment_entries`] on the entries that
//!   are not under `~/`, before they create the box.
//!
//! Each entry is decided as one path, since it is bound whole. The declared path and,
//! when a symlink resolves it elsewhere, the resolved path must both pass, and the stricter
//! decision wins. For a directory, a bounded probe of what it holds denies the entry when a `deny`
//! matches a contained path. The probe runs only when some `deny` pattern can reach inside the
//! directory and the entry would be mounted, and a tree it cannot read whole is refused.
//!
//! The judge reads the entries as they are on disk when it runs, and they are bound afterwards
//! from the declared path. For `mip`, `Context::make_env` binds them when it builds the sandbox.
//! For `min task run` and `min box run`, the daemon binds them when the box launches its
//! command, from the decisions the box's record holds, and again at every later launch of that
//! box. Nothing is checked again in between: a symlink swapped in for an entry, or a path created
//! inside a directory entry, after the check goes unseen. Only someone who can write the entry or
//! its parent directory can do that, which includes a sandbox given a read-write mount of it.
//! Binding the resolved path would close the symlink half, but no check before the mount closes
//! the other, because a bind mount shows the directory live.
//!
//! A denied entry refuses the run. An ignored entry is left out, and the caller says so. An entry
//! no rule decides refuses a `mip` run with the `[patches] allow` snippet that would approve it,
//! since `mip` has no prompt. [`judge_task_attachment_entries`] returns such an entry, so that
//! `min task run` can ask about it on a terminal, and refuse it with the same snippet where it
//! cannot ask.
//!
//! Package-declared mappings (`env_dir_mappings` / `env_file_mappings`) are not judged here. They
//! join the task's attachments inside `Env::build`.

use std::path::Path;

use anyhow::{Context as _, anyhow};
use boxtypes::core::compose::ComposeError;
use boxtypes::core::decision::{CheckOutcome, Decision};
use boxtypes::core::expansion::VarLookup;
use boxtypes::core::policy::{AttachmentsPolicy, ExpandedAttachmentsPolicy, UserPolicy};
use boxtypes::core::source::{Provenanced, Source};
use camino::{Utf8Path, Utf8PathBuf};

/// The most entries a directory's deny probe walks before it refuses the entry.
pub(crate) const DIR_PROBE_LIMIT: usize = 10_000;

/// What the policy says about one path. Ordered by strictness, so the combined decision over
/// several paths is their [`Ord::max`], the precedence `min`'s attachment gate combines a link and its
/// target with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Verdict {
    Allowed,
    NeedsApproval,
    Ignored,
    Denied,
}

/// Every entry gated here is the project's, so the allow step applies to all of them.
struct Entry<'a> {
    source: &'a Source,
}

impl Provenanced for Entry<'_> {
    fn source(&self) -> &Source {
        self.source
    }
}

/// The invoking user's environment, for `$NAME` references in the policy's
/// patterns. Neither caller has a session or a loadout when it judges a
/// task's entries, so the variables a pattern can name are the process's own.
pub struct ProcessEnv(Vec<(String, String)>);

impl ProcessEnv {
    /// This process's environment. A variable whose name or value is not UTF-8 is left out, so a
    /// pattern naming it fails to expand and the run is refused.
    #[must_use]
    pub fn current() -> Self {
        Self(
            std::env::vars_os()
                .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
                .collect(),
        )
    }

    #[cfg(test)]
    fn from_pairs(pairs: &[(&str, &str)]) -> Self {
        Self(
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        )
    }
}

impl VarLookup for ProcessEnv {
    fn lookup(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// What [`judge_task_attachment_entries`] decided about a task's entries.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TaskAttachmentJudgement {
    /// The entries the sandbox may mount: every allowed one, as declared.
    pub kept: crate::EnvAttachments,
    /// The declared form of each entry an `ignore` rule dropped.
    pub ignored: Vec<String>,
    /// The paths an `allow` rule must name for the undecided entries to pass, each once, in the
    /// order the entries were met: an entry's path with `~/` expanded, and its resolved path when
    /// that differs and is undecided too. Empty when every entry is decided.
    pub undecided: Vec<String>,
}

/// Judges `attachments`, the entries task `task_name` declares, against `policy`, read from
/// `policy_path`. Returns the entries the sandbox may mount and the declared form of each entry an
/// `ignore` rule dropped. `home` is what `~/` expands to. The first denial is returned, before any
/// undecided entry is reported.
///
/// # Errors
///
/// - `policy denied ...` when a `deny` rule matches an entry, its resolved path, or a path a
///   directory entry holds.
/// - A refusal carrying the `[patches] allow` snippet when an entry is undecided: there is no
///   prompt.
/// - A directory entry whose contents cannot be checked whole, a path that cannot be resolved, or
///   a policy pattern that does not expand.
pub fn judge_task_attachments(
    task_name: &str,
    attachments: &crate::EnvAttachments,
    policy: &UserPolicy,
    policy_path: &Path,
    project_root: &Path,
    home: Option<&Path>,
    vars: &ProcessEnv,
) -> anyhow::Result<(crate::EnvAttachments, Vec<String>)> {
    let judged = judge_task_attachment_entries(
        task_name,
        attachments,
        policy,
        policy_path,
        project_root,
        home,
        vars,
    )?;
    if judged.undecided.is_empty() {
        return Ok((judged.kept, judged.ignored));
    }
    let count = judged.undecided.len();
    let snippet = allow_snippet(judged.undecided)?;
    Err(anyhow!(
        "{count} attachment path{s} declared by task `{task_name}` would require approval, \
         but there is no prompt to ask for it.\n\n\
         Add the following to {path}:\n\n{snippet}\n\
         If {path} already has a `[patches]` table, add the path{s} to its `allow` list \
         instead: a second `[patches]` table does not parse.\n\n\
         Then re-run this command.",
        path = policy_path.display(),
        s = if count == 1 { "" } else { "s" },
    ))
}

/// Judges `attachments` as [`judge_task_attachments`] does, and returns the entries no rule
/// decides in [`TaskAttachmentJudgement::undecided`] rather than refuse them, for a caller that
/// can ask the person about them.
///
/// # Errors
///
/// As [`judge_task_attachments`], except for an undecided entry.
pub fn judge_task_attachment_entries(
    task_name: &str,
    attachments: &crate::EnvAttachments,
    policy: &UserPolicy,
    policy_path: &Path,
    project_root: &Path,
    home: Option<&Path>,
    vars: &ProcessEnv,
) -> anyhow::Result<TaskAttachmentJudgement> {
    if attachments.dir.is_empty() && attachments.file.is_empty() {
        return Ok(TaskAttachmentJudgement {
            kept: attachments.clone(),
            ..TaskAttachmentJudgement::default()
        });
    }
    let home_str = home.and_then(Path::to_str);
    let expanded = policy
        .attachments()
        .expand_with(vars, home_str)
        .map_err(|e| anyhow!("`[patches]` in {}: {e}", policy_path.display()))?;
    let root = Utf8PathBuf::from_path_buf(project_root.to_path_buf())
        .map_err(|p| anyhow!("project directory `{}` is not UTF-8", p.display()))?;
    let source = Source::Project {
        path: paths::HostPath::try_new(root).context("invalid project directory")?,
    };

    let mut kept = crate::EnvAttachments::default();
    let mut ignored: Vec<String> = Vec::new();
    let mut undecided: Vec<String> = Vec::new();
    for (is_file, entries) in [(false, &attachments.dir), (true, &attachments.file)] {
        for (declared, setting) in entries {
            let kind = if is_file {
                "attachments.file"
            } else {
                "attachments.dir"
            };
            let at = crate::EnvAttachments::expand_home(declared, home)
                .map_err(|e| anyhow!("task `{task_name}`: {e}"))?;
            let at = Utf8PathBuf::from(at);
            let decided = decide_entry(&expanded, &source, &at, is_file).map_err(|e| {
                // The policy file is named only for a probe refusal, where a `deny` rule is
                // something the person can change. A path that cannot be judged is the entry's
                // own.
                let rules = if e.downcast_ref::<ProbeRefusal>().is_some() {
                    format!(" The `[patches]` rules are in {}.", policy_path.display())
                } else {
                    String::new()
                };
                anyhow!(
                    "task `{task_name}`: the run was refused because of \
                     {kind}.\"{declared}\". {e}{rules}"
                )
            })?;
            match decided.verdict {
                Verdict::Allowed => {
                    let table = if is_file {
                        &mut kept.file
                    } else {
                        &mut kept.dir
                    };
                    table.insert(declared.clone(), setting.clone());
                }
                Verdict::Ignored => ignored.push(declared.clone()),
                Verdict::Denied => {
                    let denied = ComposeError::Denied {
                        what: decided.denied_path.unwrap_or_else(|| declared.clone()),
                        from: source.clone(),
                    };
                    return Err(anyhow!(
                        "task `{task_name}` declares {kind}.\"{declared}\": {denied}. \
                         The rule is in `[patches]` of {}. Remove the entry from the task in \
                         the project's minimal.toml, or remove the rule that denies it.",
                        policy_path.display()
                    ));
                }
                Verdict::NeedsApproval => {
                    for form in decided.undecided_forms {
                        if !undecided.contains(&form) {
                            undecided.push(form);
                        }
                    }
                }
            }
        }
    }
    Ok(TaskAttachmentJudgement {
        kept,
        ignored,
        undecided,
    })
}

/// Refuses `kept`, the entries of task `task_name` that the policy allowed, when one of them lies
/// inside a read-write directory entry among them, or at its path. `home` is what `~/` expands to.
///
/// What the inner entry's path names can change between the judgement and the mount, and the
/// mount goes by the path. Each path is compared component by component, as declared and as
/// resolved, so `/work/cache2` is not inside `/work/cache`. An outer read-only entry is allowed:
/// the holder of a read-only mount cannot change what a path inside it names. An entry the
/// policy ignored is not in `kept` and is not mounted, so it counts for nothing here.
///
/// # Errors
///
/// The refusal naming both entries, or a path that cannot be resolved.
pub fn refuse_entries_inside_read_write(
    task_name: &str,
    kept: &crate::EnvAttachments,
    home: Option<&Path>,
) -> anyhow::Result<()> {
    let forms = |declared: &str| -> anyhow::Result<Vec<Utf8PathBuf>> {
        let at = crate::EnvAttachments::expand_home(declared, home)
            .map_err(|e| anyhow!("task `{task_name}`: {e}"))?;
        let at = Utf8PathBuf::from(at);
        let mut forms = vec![at.clone()];
        if let Some(resolved) = resolve(&at)?
            && resolved != at
        {
            forms.push(resolved);
        }
        Ok(forms)
    };
    let mut entries = Vec::new();
    for (is_file, table) in [(false, &kept.dir), (true, &kept.file)] {
        for (declared, setting) in table {
            entries.push((declared, is_file, setting, forms(declared)?));
        }
    }
    let kind = |is_file: bool| {
        if is_file {
            "attachments.file"
        } else {
            "attachments.dir"
        }
    };
    for (outer, outer_file, outer_setting, outer_forms) in &entries {
        if *outer_file || !matches!(outer_setting, crate::AttachmentSetting::ReadWrite) {
            continue;
        }
        for (inner, inner_file, _, inner_forms) in &entries {
            if inner == outer && inner_file == outer_file {
                continue;
            }
            let inside = inner_forms
                .iter()
                .any(|i| outer_forms.iter().any(|o| i.starts_with(o)));
            if inside {
                return Err(anyhow!(
                    "task `{task_name}` declares {inner_kind}.\"{inner}\" inside the read-write \
                     attachments.dir.\"{outer}\". What a path inside a read-write attachment names \
                     can change between the check and the mount, so such a pair is not mounted. \
                     Keep one tree: drop the inner entry and reach its path through the outer one \
                     in the box, or make the outer entry read-only.",
                    inner_kind = kind(*inner_file),
                ));
            }
        }
    }
    Ok(())
}

/// The `[patches] allow` snippet approving `paths`, through the policy's own
/// serializer so a path that needs TOML escaping still yields a snippet that
/// parses. Each path is written as a literal pattern, so a `$` or a glob character in it
/// (`report$`, `a[1]`) names that path alone rather than a variable or a glob.
///
/// # Errors
///
/// When the snippet cannot be formatted.
pub fn allow_snippet(paths: Vec<String>) -> anyhow::Result<String> {
    let literal: Vec<String> = paths
        .into_iter()
        .map(|path| boxtypes::core::expansion::literal_policy_pattern(&path))
        .collect();
    let policy =
        UserPolicy::empty().with_attachments(AttachmentsPolicy::empty().with_allow(literal));
    toml::to_string(&policy).context("formatting the `[patches] allow` snippet")
}

struct Decided {
    verdict: Verdict,
    /// For a denial, the path the `deny` rule matched, when it is not the
    /// declared entry itself (a resolved target, or a path inside it).
    denied_path: Option<String>,
    /// For an undecided entry, the forms an `allow` rule must name: the
    /// declared path, and the resolved one when that differs and is itself
    /// undecided.
    undecided_forms: Vec<String>,
}

/// Decide one entry at `at`, its declared path with `~/` expanded.
fn decide_entry(
    expanded: &ExpandedAttachmentsPolicy,
    source: &Source,
    at: &Utf8Path,
    is_file: bool,
) -> anyhow::Result<Decided> {
    let dotted = at.as_str().split('/').any(|s| s == "." || s == "..");
    if dotted {
        return Err(anyhow!(
            "The path holds a `.` or `..` segment. Write the entry without one."
        ));
    }
    // A repeated or a trailing `/` is no part of what a path names, and a rule's pattern is
    // matched against the text, so the entry is judged as its components spell it.
    let spelled: Utf8PathBuf = at.components().collect();
    let at = spelled.as_path();
    let own = decide(expanded, source, at);
    let resolved = resolve(at)?.filter(|r| r.as_path() != at);
    let target = resolved.as_ref().map(|r| decide(expanded, source, r));
    let mut verdict = own.max(target.unwrap_or(Verdict::Allowed));
    let mut denied_path = match (&resolved, target) {
        (Some(r), Some(Verdict::Denied)) if own != Verdict::Denied => Some(r.to_string()),
        _ => None,
    };
    // A file entry is bound as one file and nothing looks inside it, so it cannot name a
    // directory: the bind would show what the directory holds, unprobed.
    if is_file
        && matches!(verdict, Verdict::Allowed | Verdict::NeedsApproval)
        && resolved.as_deref().unwrap_or(at).as_std_path().is_dir()
    {
        return Err(anyhow!(
            "The path is a directory, and the entry declares a file. Declare it under \
             `attachments.dir`, so that what it holds is checked."
        ));
    }
    // An ignored entry is dropped from the sandbox and exposes nothing, so only an entry that
    // would be mounted is probed.
    if matches!(verdict, Verdict::Allowed | Verdict::NeedsApproval)
        && !is_file
        && !expanded.deny().is_empty()
    {
        let probe_root = resolved.as_deref().unwrap_or(at);
        if let Some(hit) = probe_dir_for_deny(expanded, source, at, probe_root)? {
            verdict = Verdict::Denied;
            denied_path = Some(hit);
        }
    }
    let mut undecided_forms = Vec::new();
    if verdict == Verdict::NeedsApproval {
        if own == Verdict::NeedsApproval {
            undecided_forms.push(at.to_string());
        }
        if let (Some(r), Some(Verdict::NeedsApproval)) = (&resolved, target) {
            undecided_forms.push(r.to_string());
        }
    }
    Ok(Decided {
        verdict,
        denied_path,
        undecided_forms,
    })
}

fn decide(expanded: &ExpandedAttachmentsPolicy, source: &Source, path: &Utf8Path) -> Verdict {
    if under_a_plain_deny(expanded, path) {
        return Verdict::Denied;
    }
    match expanded.check(None, path, Entry { source }) {
        CheckOutcome::Decided(Decision::Allowed(_)) => Verdict::Allowed,
        CheckOutcome::Decided(Decision::Ignored) => Verdict::Ignored,
        CheckOutcome::Decided(Decision::Denied(_)) => Verdict::Denied,
        CheckOutcome::NeedsApproval(_) => Verdict::NeedsApproval,
    }
}

/// Whether a `deny` rule with no glob character covers `path`. Such a rule names one path, and
/// it covers that path and everything under it, compared by component, so a trailing `/` on the
/// rule changes nothing. Read as a glob it would match its own text alone: a rule that ends in
/// `/` would match no path, and a rule naming a directory would not decide a file inside it.
///
/// A rule whose text came from a variable that holds a glob character is escaped with brackets
/// and is not read as plain.
fn under_a_plain_deny(expanded: &ExpandedAttachmentsPolicy, path: &Utf8Path) -> bool {
    expanded.deny().iter().any(|fs| {
        let rule = fs.pattern();
        let plain = !rule.is_empty() && !rule.contains(['*', '?', '[', '{', '\\']);
        plain && path.starts_with(Utf8Path::new(rule))
    })
}

/// Where `path` leads on this machine: its deepest existing ancestor canonicalized, with the
/// missing tail joined back on. `None` when no ancestor exists.
///
/// It is an error when the answer cannot be trusted: a symlink on the way that does not resolve
/// (a read-write mapping would create its target, wherever that is), an error other than "not
/// found", or a result that is not UTF-8.
fn resolve(path: &Utf8Path) -> anyhow::Result<Option<Utf8PathBuf>> {
    let mut tail: Vec<&str> = Vec::new();
    let mut cur = path;
    loop {
        match std::fs::canonicalize(cur) {
            Ok(real) => {
                let mut real = Utf8PathBuf::from_path_buf(real).map_err(|p| {
                    anyhow!(
                        "`{}` resolves to a path that is not UTF-8. Point the entry at \
                             a path that is.",
                        p.display()
                    )
                })?;
                for seg in tail.iter().rev().copied() {
                    real.push(seg);
                }
                return Ok(Some(real));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if std::fs::symlink_metadata(cur).is_ok_and(|m| m.file_type().is_symlink()) {
                    return Err(anyhow!(
                        "`{cur}` is a symbolic link that does not resolve. Fix the link, or \
                         point the entry at a path that exists."
                    ));
                }
            }
            Err(e) => {
                return Err(anyhow!(
                    "`{cur}` cannot be resolved: {e}. Point the entry at a path you can read."
                ));
            }
        }
        let (Some(parent), Some(name)) = (cur.parent(), cur.file_name()) else {
            return Ok(None);
        };
        tail.push(name);
        cur = parent;
    }
}

/// A directory entry the deny probe could not check whole. The refusal names the policy file,
/// since narrowing the `deny` pattern that reaches inside the directory is one way to fix it.
#[derive(Debug)]
struct ProbeRefusal(String);

impl std::fmt::Display for ProbeRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProbeRefusal {}

/// Looks inside the directory entry for a path a `deny` rule matches, and returns the first. The
/// directory is walked at `on_disk` (its resolved form), and every path in it is checked there and
/// under `declared`, the path the mount exposes. Nothing is walked when no `deny` pattern can
/// reach inside the directory. A missing directory holds nothing yet, because a read-write
/// mapping creates it.
///
/// A symlink inside the directory is judged by its own name, and where it leads decides whether
/// the probe looks further:
///
/// - A link that resolves to a directory inside `on_disk` is followed, and every path under its
///   target is judged under the link's name too. The bind mount mirrors the directory, so the
///   sandbox exposes the target under the link's name: with `attachments.dir."~"` and
///   `~/.ssh -> dotfiles/ssh`, it reads `~/.ssh/id_ed25519`, and `deny = ["**/.ssh/**"]` must see
///   that name. This holds whether the walk covers the whole directory or starts at a deny's own
///   root.
/// - A link that leads out of `on_disk` is not followed. The sandbox resolves it in its own mount
///   namespace, where a host target is reachable only if some entry mounts it, and that entry is
///   gated on its own.
/// - A link whose target holds the link, or a link already followed on the way to it, is not
///   followed again, so a cycle ends. A deny that matches a path only under such a looped name
///   is not seen.
///
/// # Errors
///
/// When the walk cannot check the tree whole: more than [`DIR_PROBE_LIMIT`] entries, counting
/// those under followed links, or a part it cannot read.
fn probe_dir_for_deny(
    expanded: &ExpandedAttachmentsPolicy,
    source: &Source,
    declared: &Utf8Path,
    on_disk: &Utf8Path,
) -> Result<Option<String>, ProbeRefusal> {
    let Some(starts) = probe_starts(expanded, declared, on_disk) else {
        return Ok(None);
    };
    if !on_disk.as_std_path().is_dir() {
        return Ok(None);
    }
    let mut probe = Probe {
        expanded,
        source,
        declared,
        on_disk,
        seen: 0,
    };
    // each walk carries the contained links followed to reach it
    let mut work: std::collections::VecDeque<(ProbeStart, Vec<Utf8PathBuf>)> =
        starts.into_iter().map(|s| (s, Vec::new())).collect();
    while let Some((start, chain)) = work.pop_front() {
        if let Some(hit) = probe.walk(&start, &chain, &mut work)? {
            return Ok(Some(hit));
        }
    }
    Ok(None)
}

/// Where one walk of the deny probe starts: `real`, a directory on disk
/// inside `on_disk`, seen in the sandbox as `seen_as`. The two differ under
/// a contained symlink the probe followed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct ProbeStart {
    real: Utf8PathBuf,
    seen_as: Utf8PathBuf,
}

impl ProbeStart {
    fn at(path: &Utf8Path) -> Self {
        Self {
            real: path.to_path_buf(),
            seen_as: path.to_path_buf(),
        }
    }
}

/// The state of one directory's deny probe. `seen` is shared by every walk, so the probe stays
/// within [`DIR_PROBE_LIMIT`] however many links it follows.
struct Probe<'a> {
    expanded: &'a ExpandedAttachmentsPolicy,
    source: &'a Source,
    declared: &'a Utf8Path,
    on_disk: &'a Utf8Path,
    seen: usize,
}

impl Probe<'_> {
    /// Walk the tree at `start`, judging each path; queue a walk for each
    /// contained link the probe follows, with `chain` (the links followed to
    /// reach `start`) plus that link.
    fn walk(
        &mut self,
        start: &ProbeStart,
        chain: &[Utf8PathBuf],
        work: &mut std::collections::VecDeque<(ProbeStart, Vec<Utf8PathBuf>)>,
    ) -> Result<Option<String>, ProbeRefusal> {
        // a root under the directory that holds nothing has nothing to match;
        // a root that cannot be looked at is a part of the tree left unchecked
        match std::fs::symlink_metadata(start.real.as_std_path()) {
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(None);
            }
            Err(e) => {
                return Err(ProbeRefusal(format!(
                    "A part of it cannot be read to check it against `[patches] deny`: \
                     `{}`: {e}. Narrow the entry in the project's minimal.toml to the part \
                     you can read.",
                    start.real
                )));
            }
        }
        // the directory itself was decided already; a deny's own root is a path to judge
        let min_depth = usize::from(start.real == self.on_disk);
        for item in common::walk::new(start.real.as_std_path())
            .follow_links(false)
            .min_depth(min_depth)
        {
            let item = match item {
                Ok(item) => item,
                Err(e) => {
                    let what = match (e.path(), e.io_error()) {
                        (Some(path), Some(io)) => format!("`{}`: {io}", path.display()),
                        _ => common::walk::error_text(&e),
                    };
                    return Err(ProbeRefusal(format!(
                        "A part of it cannot be read to check it against `[patches] deny`: {what}. \
                         Narrow the entry in the project's minimal.toml to the part you can read."
                    )));
                }
            };
            self.seen += 1;
            if self.seen > DIR_PROBE_LIMIT {
                return Err(ProbeRefusal(format!(
                    "It holds more than {DIR_PROBE_LIMIT} entries, too many to check against \
                     `[patches] deny`. Narrow the entry in the project's minimal.toml, or narrow \
                     the `deny` pattern so it does not reach inside this directory."
                )));
            }
            let real = Utf8PathBuf::from(item.path().to_string_lossy().into_owned());
            let seen_as = match real.strip_prefix(&start.real) {
                Ok(rel) if !rel.as_str().is_empty() => start.seen_as.join(rel),
                _ => start.seen_as.clone(),
            };
            if let Some(hit) = self.denied_name(&real, &seen_as) {
                return Ok(Some(hit));
            }
            if item.file_type().is_symlink()
                && let Some(target) = contained_target(self.on_disk, &real, chain)
            {
                let mut followed = chain.to_vec();
                followed.push(real);
                work.push_back((
                    ProbeStart {
                        real: target,
                        seen_as,
                    },
                    followed,
                ));
            }
        }
        Ok(None)
    }

    /// The first name a `deny` matches among those `real` is seen by: its
    /// own, `seen_as` (its name through the links followed to it), and each
    /// of those under `declared`, the path the mount exposes.
    fn denied_name(&self, real: &Utf8Path, seen_as: &Utf8Path) -> Option<String> {
        let mut names: Vec<Utf8PathBuf> = Vec::with_capacity(4);
        for name in [real, seen_as] {
            let exposed = match name.strip_prefix(self.on_disk) {
                Ok(rel) if !rel.as_str().is_empty() => self.declared.join(rel),
                Ok(_) => self.declared.to_path_buf(),
                Err(_) => name.to_path_buf(),
            };
            for n in [name.to_path_buf(), exposed] {
                if !names.contains(&n) {
                    names.push(n);
                }
            }
        }
        names
            .into_iter()
            .find(|n| decide(self.expanded, self.source, n) == Verdict::Denied)
            .map(|n| n.to_string())
    }
}

/// Where the contained symlink at `link` leads, when the deny probe follows
/// it (see [`probe_dir_for_deny`]): a directory inside `on_disk`. `None` for
/// a link out of `on_disk`, a link to a file (judged by the link's own name
/// already), a link that does not resolve or cannot be resolved (the sandbox,
/// running as the same user, cannot follow it either), and a link that would
/// close a cycle: its target holds the link, or `chain`, the links followed
/// on the way here, holds it already.
fn contained_target(
    on_disk: &Utf8Path,
    link: &Utf8Path,
    chain: &[Utf8PathBuf],
) -> Option<Utf8PathBuf> {
    let target = std::fs::canonicalize(link.as_std_path()).ok()?;
    let target = Utf8PathBuf::from(target.to_string_lossy().into_owned());
    let followed = target.starts_with(on_disk)
        && !link.starts_with(&target)
        && !chain.iter().any(|c| c.as_path() == link)
        && target.as_std_path().is_dir();
    followed.then_some(target)
}

/// Where the probe of a directory walks: `None` when no `deny` can reach
/// inside it, else the roots to walk, each mapped into `on_disk`. A deny
/// whose literal prefix lies under the directory can match only under that
/// prefix, so only that part is walked: `~/.ssh/**` against `attachments.dir."~"`
/// counts the entries of `~/.ssh`, not of the home. A deny with no prefix,
/// or one whose prefix is the directory or above it, walks the directory
/// whole, and one such deny makes the whole walk the only one.
fn probe_starts(
    expanded: &ExpandedAttachmentsPolicy,
    declared: &Utf8Path,
    on_disk: &Utf8Path,
) -> Option<Vec<ProbeStart>> {
    let mut starts: Vec<ProbeStart> = Vec::new();
    let mut whole = false;
    let mut any = false;
    for fs in expanded.deny() {
        for base in [declared, on_disk] {
            if !deny_reaches_inside(fs, base.as_str()) {
                continue;
            }
            any = true;
            let inside = format!("{}/", base.as_str().trim_end_matches('/'));
            match fs.walk_root() {
                Some(root) if root.as_str().starts_with(&inside) => {
                    let rel = root.as_str()[inside.len()..].trim_end_matches('/');
                    let start = narrowed_root(on_disk, rel);
                    if !starts.contains(&start) {
                        starts.push(start);
                    }
                }
                _ => whole = true,
            }
        }
    }
    if !any {
        return None;
    }
    Some(if whole {
        vec![ProbeStart::at(on_disk)]
    } else {
        starts
    })
}

/// Where a probe narrowed to `rel` under `on_disk` may start: `on_disk`
/// joined with the longest leading part of `rel` the probe can follow.
///
/// A path lookup follows every symlink on the way, whatever the walk's
/// `follow_links`, so a walk rooted at `<dir>/link/sub` would read the
/// target of a link the directory holds. A link the probe follows (one that
/// resolves to a directory inside `on_disk`, see [`contained_target`]) is
/// narrowed through: the walk starts at its target, seen under the link's
/// name. At any other link the root stops at the link's parent, where the
/// walk meets the link as an entry and does not descend into it. A part
/// that does not exist, or cannot be looked at, is joined as is: the probe
/// skips a root that is not there and refuses one it cannot read.
fn narrowed_root(on_disk: &Utf8Path, rel: &str) -> ProbeStart {
    let mut start = ProbeStart::at(on_disk);
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        let next = start.real.join(seg);
        let is_link =
            std::fs::symlink_metadata(next.as_std_path()).is_ok_and(|m| m.file_type().is_symlink());
        start.real = if is_link {
            match contained_target(on_disk, &next, &[]) {
                Some(target) => target,
                None => break,
            }
        } else {
            next
        };
        start.seen_as.push(seg);
    }
    start
}

/// Whether the expanded `deny` pattern can match a path strictly inside the
/// directory `dir`. Errs towards `true`, which costs a walk; a false `false`
/// would skip a deny.
///
/// The pattern's own walk root decides ([`FileSet::walk_root`], the one
/// reading of a glob's literal prefix): a pattern with no metacharacter is
/// its own root and names one path, so it must lie under `dir`; one with no
/// literal prefix at all can reach anywhere; otherwise a `*` can cross `/`,
/// so the root only has to agree with `dir/` as far as the shorter of the
/// two reaches.
fn deny_reaches_inside(fs: &boxtypes::core::primitives::FileSet, dir: &str) -> bool {
    let inside = format!("{}/", dir.trim_end_matches('/'));
    match fs.walk_root() {
        None => true,
        Some(root) if root.as_str() == fs.pattern() => fs.pattern().starts_with(&inside),
        Some(root) => {
            let root = format!("{}/", root.as_str().trim_end_matches('/'));
            root.starts_with(&inside) || inside.starts_with(&root)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AttachmentSetting, EnvAttachments};

    /// A scratch tree under a canonical root, so no symlinked prefix (macOS's
    /// `/var` → `/private/var`) gives the entries a second, resolved form.
    struct Tree {
        _tmp: tempfile::TempDir,
        root: Utf8PathBuf,
    }

    impl Tree {
        fn new() -> Self {
            let tmp = tempfile::tempdir().unwrap();
            let real = std::fs::canonicalize(tmp.path()).unwrap();
            let root = Utf8PathBuf::from_path_buf(real).unwrap();
            Self { _tmp: tmp, root }
        }

        fn dir(&self, rel: &str) -> Utf8PathBuf {
            let p = self.root.join(rel);
            std::fs::create_dir_all(&p).unwrap();
            p
        }

        fn file(&self, rel: &str) -> Utf8PathBuf {
            let p = self.root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "secret").unwrap();
            p
        }
    }

    fn policy(text: &str) -> UserPolicy {
        toml::from_str(text).unwrap()
    }

    /// An entry inside, or at, a read-write directory entry is refused, compared by
    /// component and on the resolved path too. A read-only or file outer entry, a lone
    /// entry and a sibling whose name only starts with the other's are not refused.
    #[test]
    fn an_entry_inside_a_read_write_directory_entry_is_refused() {
        use AttachmentSetting::{ReadOnly as Ro, ReadWrite as Rw};
        let t = Tree::new();
        let work = t.dir("work");
        let cache = t.dir("work/cache");
        let token = t.file("work/token");
        let close = t.dir("cache");
        let cache2 = t.dir("cache2");
        let link = t.root.join("link");
        std::os::unix::fs::symlink(&work, &link).unwrap();
        let via_link = link.join("cache");
        let entries = |dirs: &[(&Utf8PathBuf, AttachmentSetting)],
                       files: &[(&Utf8PathBuf, AttachmentSetting)]| {
            let mut e = EnvAttachments::default();
            for (path, setting) in dirs {
                e.dir.insert(path.to_string(), setting.clone());
            }
            for (path, setting) in files {
                e.file.insert(path.to_string(), setting.clone());
            }
            e
        };
        let refused = |e: EnvAttachments, inner: &Utf8PathBuf| {
            let error = refuse_entries_inside_read_write("t", &e, None)
                .expect_err(inner.as_str())
                .to_string();
            assert!(
                error.contains(&format!("\"{inner}\" inside the read-write"))
                    && error.contains(&format!("attachments.dir.\"{work}\"")),
                "{error}"
            );
        };
        let allowed = |e: EnvAttachments| {
            refuse_entries_inside_read_write("t", &e, None).unwrap();
        };

        refused(entries(&[(&work, Rw), (&cache, Ro)], &[]), &cache);
        refused(entries(&[(&work, Rw)], &[(&token, Ro)]), &token);
        // Declared elsewhere, the entry resolves inside the outer one.
        refused(entries(&[(&work, Rw), (&via_link, Ro)], &[]), &via_link);
        // The same path as a directory and as a file.
        refused(entries(&[(&work, Rw)], &[(&work, Ro)]), &work);

        allowed(entries(&[(&work, Ro), (&cache, Rw)], &[]));
        allowed(entries(&[(&work, Rw)], &[]));
        allowed(entries(&[(&close, Rw), (&cache2, Rw)], &[]));
        // A file entry is never the outer one, read-write or not.
        allowed(entries(&[(&work, Ro)], &[(&work, Rw)]));
    }

    fn dir_attachment(path: &Utf8Path) -> EnvAttachments {
        let mut p = EnvAttachments::default();
        p.dir.insert(path.to_string(), AttachmentSetting::ReadOnly);
        p
    }

    fn file_attachment(path: &Utf8Path) -> EnvAttachments {
        let mut p = EnvAttachments::default();
        p.file
            .insert(path.to_string(), AttachmentSetting::ReadWrite);
        p
    }

    fn judge(
        t: &Tree,
        attachments: &EnvAttachments,
        policy: &UserPolicy,
    ) -> anyhow::Result<(EnvAttachments, Vec<String>)> {
        judge_task_attachments(
            "peek",
            attachments,
            policy,
            Path::new("/cfg/minimal/user_policy.toml"),
            t.root.join("proj").as_std_path(),
            Some(t.root.join("home").as_std_path()),
            &ProcessEnv::from_pairs(&[]),
        )
    }

    fn gate(
        t: &Tree,
        attachments: &EnvAttachments,
        policy: &UserPolicy,
    ) -> anyhow::Result<EnvAttachments> {
        judge(t, attachments, policy).map(|(kept, _)| kept)
    }

    #[test]
    fn mip_run_refuses_an_attachment_the_policy_denies() {
        let t = Tree::new();
        let sec = t.dir("s812sec");
        t.file("s812sec/key.txt");
        let pol = policy(&format!("[patches]\ndeny = [\"{sec}\", \"{sec}/**\"]\n"));
        let err = gate(&t, &dir_attachment(&sec), &pol)
            .unwrap_err()
            .to_string();
        assert!(err.contains("policy denied"), "{err}");
        assert!(err.contains(&format!("attachments.dir.\"{sec}\"")), "{err}");
        assert!(err.contains("/cfg/minimal/user_policy.toml"), "{err}");
    }

    #[test]
    fn mip_run_allows_an_attachment_the_policy_permits() {
        let t = Tree::new();
        let ok = t.dir("cache");
        let pol = policy(&format!("[patches]\nallow = [\"{ok}\"]\n"));
        let kept = gate(&t, &dir_attachment(&ok), &pol).unwrap();
        assert_eq!(kept, dir_attachment(&ok));

        let f = t.file("conf/tool.toml");
        let pol = policy(&format!(
            "[patches]\nallow = [\"{}/**\"]\n",
            t.root.join("conf")
        ));
        assert_eq!(
            gate(&t, &file_attachment(&f), &pol).unwrap(),
            file_attachment(&f)
        );
    }

    #[test]
    fn a_task_without_attachments_passes_untouched() {
        let t = Tree::new();
        let pol = policy("[patches]\ndeny = [\"$UNSET_IN_THIS_TEST/**\"]\n");
        assert_eq!(
            gate(&t, &EnvAttachments::default(), &pol).unwrap(),
            EnvAttachments::default()
        );
    }

    #[test]
    fn an_undecided_attachment_is_refused_with_the_allow_snippet() {
        let t = Tree::new();
        let d = t.dir("data");
        let err = gate(&t, &dir_attachment(&d), &UserPolicy::empty())
            .unwrap_err()
            .to_string();
        assert!(err.contains("no prompt"), "{err}");
        let snippet = err
            .split("Add the following to /cfg/minimal/user_policy.toml:\n\n")
            .nth(1)
            .and_then(|s| s.split("\nIf /cfg/minimal/user_policy.toml").next())
            .unwrap();
        assert!(snippet.contains("[patches]"), "{snippet}");
        // A file with a `[patches]` table of its own is told to extend it,
        // since the snippet's table beside it would not parse.
        assert!(
            err.contains(
                "If /cfg/minimal/user_policy.toml already has a `[patches]` table, add the \
                 path to its `allow` list instead"
            ),
            "{err}"
        );
        let approved: UserPolicy = toml::from_str(snippet).unwrap();
        assert_eq!(
            gate(&t, &dir_attachment(&d), &approved).unwrap(),
            dir_attachment(&d)
        );
    }

    /// The snippet names each path literally: a path with a `$` or a glob
    /// character is approved by the printed rule, and a plain path prints as
    /// it is.
    #[test]
    fn the_allow_snippet_approves_a_path_with_a_dollar_or_a_glob_character() {
        let t = Tree::new();
        for name in ["plain", "report$", "a[1]"] {
            let d = t.dir(name);
            let err = gate(&t, &dir_attachment(&d), &UserPolicy::empty())
                .unwrap_err()
                .to_string();
            let snippet = err
                .split("Add the following to /cfg/minimal/user_policy.toml:\n\n")
                .nth(1)
                .and_then(|s| s.split("\nIf /cfg/minimal/user_policy.toml").next())
                .unwrap();
            if name == "plain" {
                assert!(snippet.contains(d.as_str()), "{snippet}");
            }
            let approved: UserPolicy = toml::from_str(snippet).unwrap();
            assert_eq!(
                gate(&t, &dir_attachment(&d), &approved).unwrap(),
                dir_attachment(&d),
                "{name}: {snippet}"
            );
        }
    }

    /// A caller that can ask gets the undecided entries back, each path once,
    /// rather than a refusal; nothing undecided is kept.
    #[test]
    fn undecided_entries_are_returned_to_a_caller_that_can_ask() {
        let t = Tree::new();
        let d = t.dir("data");
        let f = t.file("cfg/tool.toml");
        let mut attachments = dir_attachment(&d);
        attachments
            .file
            .insert(f.to_string(), AttachmentSetting::ReadWrite);
        let judged = judge_task_attachment_entries(
            "peek",
            &attachments,
            &UserPolicy::empty(),
            Path::new("/cfg/minimal/user_policy.toml"),
            t.root.join("proj").as_std_path(),
            Some(t.root.join("home").as_std_path()),
            &ProcessEnv::from_pairs(&[]),
        )
        .unwrap();
        assert_eq!(judged.undecided, vec![d.to_string(), f.to_string()]);
        assert_eq!(judged.kept, EnvAttachments::default());
        assert!(judged.ignored.is_empty());
    }

    #[test]
    fn an_ignored_attachment_is_dropped_and_reported() {
        let t = Tree::new();
        let keep = t.dir("keep");
        let drop = t.dir("drop");
        let mut attachments = dir_attachment(&keep);
        attachments
            .dir
            .insert(drop.to_string(), AttachmentSetting::ReadOnly);
        let rules = format!("[patches]\nallow = [\"{keep}\"]\nignore = [\"{drop}\"]\n");
        let pol = policy(&rules);
        let (kept, ignored) = judge(&t, &attachments, &pol).unwrap();
        assert_eq!(kept, dir_attachment(&keep));
        assert_eq!(ignored, vec![drop.to_string()]);
    }

    #[test]
    fn an_ignored_directory_is_not_probed() {
        let t = Tree::new();
        let keep = t.dir("keep");
        let drop = t.dir("drop");
        t.file("drop/nested/id.pem");
        let mut attachments = dir_attachment(&keep);
        attachments
            .dir
            .insert(drop.to_string(), AttachmentSetting::ReadOnly);
        let rules = format!(
            "[patches]\nallow = [\"{keep}\"]\nignore = [\"{drop}\"]\ndeny = [\"**/*.pem\"]\n"
        );
        let (kept, ignored) = judge(&t, &attachments, &policy(&rules)).unwrap();
        assert_eq!(kept, dir_attachment(&keep));
        assert_eq!(ignored, vec![drop.to_string()]);
        let allowed =
            format!("[patches]\nallow = [\"{keep}\", \"{drop}\"]\ndeny = [\"**/*.pem\"]\n");
        let err = judge(&t, &attachments, &policy(&allowed))
            .unwrap_err()
            .to_string();
        assert!(err.contains("policy denied"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_refusal_names_the_entry_and_the_policy_file_only_for_a_probe() {
        let t = Tree::new();
        let d = t.dir("cfg");
        let dangling = t.root.join("cfg/gone");
        std::os::unix::fs::symlink("/nowhere/at/all", &dangling).unwrap();
        let pol = policy(&format!("[patches]\nallow = [\"{d}\"]\n"));
        let err = gate(&t, &dir_attachment(&dangling), &pol)
            .unwrap_err()
            .to_string();
        let head =
            format!("task `peek`: the run was refused because of attachments.dir.\"{dangling}\". ");
        assert!(err.starts_with(&head), "{err}");
        assert!(err.contains("does not resolve"), "{err}");
        assert!(!err.contains("rules are in"), "{err}");
        assert!(!err.contains("not mounted"), "{err}");
    }

    #[test]
    fn the_probe_walks_from_each_denys_root_not_the_whole_directory() {
        let t = Tree::new();
        let home = t.dir("home");
        let bulk = t.dir("home/bulk");
        for i in 0..=DIR_PROBE_LIMIT {
            std::fs::write(bulk.join(format!("f{i}")), "").unwrap();
        }
        let rules = format!("[patches]\nallow = [\"{home}\"]\ndeny = [\"{home}/.ssh/**\"]\n");
        assert_eq!(
            gate(&t, &dir_attachment(&home), &policy(&rules)).unwrap(),
            dir_attachment(&home)
        );
        t.file("home/.ssh/id_ed25519");
        let err = gate(&t, &dir_attachment(&home), &policy(&rules))
            .unwrap_err()
            .to_string();
        assert!(err.contains("policy denied"), "{err}");
        assert!(err.contains("id_ed25519"), "{err}");
        let whole = format!("[patches]\nallow = [\"{home}\"]\ndeny = [\"**/*.pem\"]\n");
        let err = gate(&t, &dir_attachment(&home), &policy(&whole))
            .unwrap_err()
            .to_string();
        assert!(err.contains("too many to check"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_contained_symlink_is_judged_as_the_link() {
        let t = Tree::new();
        let sec = t.dir("secret");
        t.file("secret/key.txt");
        let d = t.dir("proj-cfg");
        std::os::unix::fs::symlink(&sec, d.join("to-secret")).unwrap();
        let rules = format!("[patches]\nallow = [\"{d}\"]\ndeny = [\"{sec}\", \"{sec}/**\"]\n");
        assert_eq!(
            gate(&t, &dir_attachment(&d), &policy(&rules)).unwrap(),
            dir_attachment(&d)
        );
        let rules = format!(
            "[patches]\nallow = [\"{d}\"]\ndeny = [\"{sec}\", \"{sec}/**\", \"{d}/*.pem\"]\n"
        );
        assert_eq!(
            gate(&t, &dir_attachment(&d), &policy(&rules)).unwrap(),
            dir_attachment(&d)
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_probe_does_not_narrow_through_a_contained_symlink() {
        let t = Tree::new();
        let vault = t.dir("vault");
        t.file("vault/sub/id.pem");
        let home = t.dir("home");
        std::os::unix::fs::symlink(&vault, home.join("link")).unwrap();
        assert_eq!(narrowed_root(&home, "link/sub"), ProbeStart::at(&home));
        let rules =
            format!("[patches]\nallow = [\"{home}\"]\ndeny = [\"{home}/link/sub/*.pem\"]\n");
        assert_eq!(
            gate(&t, &dir_attachment(&home), &policy(&rules)).unwrap(),
            dir_attachment(&home)
        );

        let key = t.file("home/real/sub/id.pem");
        assert_eq!(
            narrowed_root(&home, "real/sub"),
            ProbeStart::at(&home.join("real/sub"))
        );
        let rules =
            format!("[patches]\nallow = [\"{home}\"]\ndeny = [\"{home}/real/sub/*.pem\"]\n");
        let err = gate(&t, &dir_attachment(&home), &policy(&rules))
            .unwrap_err()
            .to_string();
        assert!(err.contains("policy denied"), "{err}");
        assert!(err.contains(key.as_str()), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_inside_the_directory_is_judged_under_its_name() {
        let t = Tree::new();
        let home = t.dir("home");
        t.file("home/dotfiles/ssh/id_ed25519");
        std::os::unix::fs::symlink("dotfiles/ssh", home.join(".ssh")).unwrap();
        assert_eq!(
            narrowed_root(&home, ".ssh"),
            ProbeStart {
                real: home.join("dotfiles/ssh"),
                seen_as: home.join(".ssh"),
            }
        );
        for deny in ["**/.ssh/**".to_owned(), format!("{home}/.ssh/**")] {
            let rules = format!("[patches]\nallow = [\"{home}\"]\ndeny = [\"{deny}\"]\n");
            let err = gate(&t, &dir_attachment(&home), &policy(&rules))
                .unwrap_err()
                .to_string();
            assert!(err.contains("policy denied"), "{deny}: {err}");
            let exposed = home.join(".ssh/id_ed25519");
            assert!(err.contains(exposed.as_str()), "{deny}: {err}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_out_of_the_directory_is_not_followed() {
        let t = Tree::new();
        let home = t.dir("home");
        let outside = t.dir("elsewhere/ssh");
        t.file("elsewhere/ssh/id_ed25519");
        std::os::unix::fs::symlink(&outside, home.join(".ssh")).unwrap();
        assert_eq!(narrowed_root(&home, ".ssh"), ProbeStart::at(&home));
        for deny in ["**/.ssh/**".to_owned(), format!("{home}/.ssh/**")] {
            let rules = format!("[patches]\nallow = [\"{home}\"]\ndeny = [\"{deny}\"]\n");
            assert_eq!(
                gate(&t, &dir_attachment(&home), &policy(&rules)).unwrap(),
                dir_attachment(&home),
                "{deny}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_link_cycle_inside_the_directory_ends() {
        let t = Tree::new();
        let home = t.dir("home");
        let a = t.dir("home/a");
        let b = t.dir("home/b");
        std::os::unix::fs::symlink(&home, a.join("up")).unwrap();
        std::os::unix::fs::symlink(&b, a.join("to-b")).unwrap();
        std::os::unix::fs::symlink(&a, b.join("to-a")).unwrap();
        std::os::unix::fs::symlink("self", home.join("self")).unwrap();
        let rules = format!("[patches]\nallow = [\"{home}\"]\ndeny = [\"**/*.pem\"]\n");
        assert_eq!(
            gate(&t, &dir_attachment(&home), &policy(&rules)).unwrap(),
            dir_attachment(&home)
        );
        let key = t.file("home/b/id.pem");
        let err = gate(&t, &dir_attachment(&home), &policy(&rules))
            .unwrap_err()
            .to_string();
        assert!(err.contains("policy denied"), "{err}");
        assert!(err.contains(key.as_str()), "{err}");
    }

    #[test]
    fn a_probe_root_that_cannot_be_looked_at_refuses_the_entry() {
        let t = Tree::new();
        let home = t.dir("home");
        let rules = format!("[patches]\nallow = [\"{home}\"]\ndeny = [\"{home}/.ssh/**\"]\n");
        assert_eq!(
            gate(&t, &dir_attachment(&home), &policy(&rules)).unwrap(),
            dir_attachment(&home)
        );

        let long = "n".repeat(300);
        let rules = format!("[patches]\nallow = [\"{home}\"]\ndeny = [\"{home}/{long}/**\"]\n");
        let err = gate(&t, &dir_attachment(&home), &policy(&rules))
            .unwrap_err()
            .to_string();
        assert!(err.contains("cannot be read to check it"), "{err}");
        assert!(err.contains("rules are in"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_probe_root_under_an_unsearchable_directory_refuses_the_entry() {
        use std::os::unix::fs::PermissionsExt as _;
        let t = Tree::new();
        let home = t.dir("home");
        let locked = t.dir("home/locked");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let privileged = std::fs::read_dir(&locked).is_ok();
        let rules =
            format!("[patches]\nallow = [\"{home}\"]\ndeny = [\"{home}/locked/.ssh/**\"]\n");
        let judged = gate(&t, &dir_attachment(&home), &policy(&rules));
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        if privileged {
            return;
        }
        let err = judged.unwrap_err().to_string();
        assert!(err.contains("cannot be read to check it"), "{err}");
        assert!(err.contains("locked/.ssh"), "{err}");
    }

    /// A directory inside a `deny` root that the probe cannot read refuses
    /// the entry, and the refusal names that directory and why. Skipped when
    /// the process reads it anyway (it runs as root).
    #[cfg(unix)]
    #[test]
    fn an_unreadable_directory_inside_the_probe_names_it_and_why() {
        use std::os::unix::fs::PermissionsExt as _;
        let t = Tree::new();
        let home = t.dir("home");
        let locked = t.dir("home/locked");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let privileged = std::fs::read_dir(&locked).is_ok();
        let rules = format!("[patches]\nallow = [\"{home}\"]\ndeny = [\"{home}/**/*.pem\"]\n");
        let judged = gate(&t, &dir_attachment(&home), &policy(&rules));
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        if privileged {
            return;
        }
        let err = judged.unwrap_err().to_string();
        assert!(err.contains("cannot be read to check it"), "{err}");
        assert!(err.contains(&format!("`{locked}`: ")), "{err}");
        assert!(err.contains("ermission denied"), "{err}");
    }

    #[test]
    fn a_directory_holding_a_denied_file_is_refused() {
        let t = Tree::new();
        let d = t.dir("proj-cfg");
        let key = t.file("proj-cfg/nested/id.pem");
        let pol = policy(&format!(
            "[patches]\nallow = [\"{d}\"]\ndeny = [\"**/*.pem\"]\n"
        ));
        let err = gate(&t, &dir_attachment(&d), &pol).unwrap_err().to_string();
        assert!(err.contains("policy denied"), "{err}");
        assert!(err.contains(key.as_str()), "{err}");
    }

    #[test]
    fn a_deny_elsewhere_does_not_walk_the_directory() {
        let reaches = |pattern: &str, dir: &str| {
            deny_reaches_inside(
                &boxtypes::core::primitives::FileSet::try_new(pattern).unwrap(),
                dir,
            )
        };
        assert!(!reaches("/home/u/.ssh/**", "/home/u/cache"));
        assert!(!reaches("/home/u/.ssh", "/home/u/cache"));
        assert!(!reaches("/home/u/.ssh", "/home/u/.ssh"));
        assert!(reaches("/home/u/.ssh", "/home/u"));
        assert!(reaches("/home/u/.ssh/**", "/home/u"));
        assert!(reaches("/home/u/**", "/home/u/cache"));
        assert!(reaches("**/*.pem", "/home/u/cache"));
        assert!(!reaches("/home/u/**", "/home/user/cache"));
    }

    /// An entry written with a repeated or a trailing `/` is judged as the path it names, and a
    /// `deny` that names a directory covers it and everything under it, with or without a
    /// trailing `/` or a `/**`. Each rule refuses the directory under every spelling, a file
    /// and a directory inside it, and the directory above it; an entry beside it is kept under
    /// the name the task declares.
    #[test]
    fn a_deny_of_a_directory_refuses_every_spelling_of_it_and_what_it_holds() {
        let t = Tree::new();
        let home = t.dir("home");
        t.file("home/.ssh/id_ed25519");
        t.dir("home/.ssh/keys");
        t.dir("home/.sshx");
        t.dir("home/cache");
        let dir = |path: String| {
            let mut e = EnvAttachments::default();
            e.dir.insert(path, AttachmentSetting::ReadOnly);
            e
        };
        let file = |path: String| {
            let mut e = EnvAttachments::default();
            e.file.insert(path, AttachmentSetting::ReadOnly);
            e
        };
        // The last form is the plain rule written with a repeated slash, which a rule's
        // expansion removes.
        let doubled = format!("{home}//.ssh");
        for deny in ["~/.ssh/**", "~/.ssh", "~/.ssh/", doubled.as_str()] {
            let pol = policy(&format!(
                "[patches]\nallow = [\"~/**\"]\ndeny = [\"{deny}\"]\n"
            ));
            for entry in [
                dir(format!("{home}/.ssh")),
                dir(format!("{home}//.ssh")),
                dir(format!("{home}/.ssh/")),
                dir(format!("{home}//.ssh//")),
                dir(format!("/{home}/.ssh")),
                dir(format!("{home}/.ssh/keys")),
                dir(format!("{home}/.ssh//keys/")),
                file(format!("{home}/.ssh/id_ed25519")),
                file(format!("{home}/.ssh//id_ed25519")),
                file(format!("{home}//.ssh/id_ed25519")),
                dir(home.to_string()),
                dir(format!("{home}/")),
            ] {
                let err = gate(&t, &entry, &pol)
                    .expect_err(&format!("{deny}: {entry:?}"))
                    .to_string();
                assert!(err.contains("policy denied"), "{deny}: {entry:?}: {err}");
            }
            for entry in [
                dir(format!("{home}//cache")),
                dir(format!("{home}/cache/")),
                dir(format!("{home}/.sshx")),
            ] {
                assert_eq!(gate(&t, &entry, &pol).unwrap(), entry, "{deny}");
            }
        }
    }

    /// A directory declared as a file entry is refused when the policy would mount it: a file
    /// entry is bound as it is and not looked inside, so a `deny` that reaches into the
    /// directory would never be asked. A file is kept, and an ignored directory is dropped.
    #[test]
    fn a_directory_declared_as_a_file_entry_is_refused() {
        let t = Tree::new();
        let home = t.dir("home");
        let key = t.file("home/.ssh/id_ed25519");
        let conf = t.file("home/conf.toml");
        let file_at = |path: &Utf8Path| {
            let mut e = EnvAttachments::default();
            e.file.insert(path.to_string(), AttachmentSetting::ReadOnly);
            e
        };
        let rules = format!(
            "[patches]\nallow = [\"{home}\", \"{home}/**\"]\ndeny = [\"{home}/.ssh/**\"]\n"
        );
        let pol = policy(&rules);
        for dir in [home.clone(), home.join(".ssh")] {
            let err = gate(&t, &file_at(&dir), &pol).unwrap_err().to_string();
            assert!(
                err.contains("is a directory, and the entry declares a file")
                    || err.contains("policy denied"),
                "{dir}: {err}"
            );
        }
        let err = gate(&t, &file_at(&home), &pol).unwrap_err().to_string();
        assert!(
            err.contains("is a directory, and the entry declares a file"),
            "{err}"
        );
        assert!(
            gate(&t, &file_at(&key), &pol)
                .unwrap_err()
                .to_string()
                .contains("policy denied")
        );
        assert_eq!(gate(&t, &file_at(&conf), &pol).unwrap(), file_at(&conf));

        let ignoring = policy(&format!("[patches]\nignore = [\"{home}\"]\n"));
        let (kept, ignored) = judge(&t, &file_at(&home), &ignoring).unwrap();
        assert_eq!(kept, EnvAttachments::default());
        assert_eq!(ignored, [home.to_string()]);
    }

    #[test]
    fn a_home_relative_entry_meets_a_home_relative_deny() {
        let t = Tree::new();
        t.file("home/.ssh/id_ed25519");
        let mut attachments = EnvAttachments::default();
        attachments
            .dir
            .insert("~/.ssh".to_owned(), AttachmentSetting::ReadOnly);
        let pol = policy("[patches]\ndeny = [\"~/.ssh/**\"]\n");
        let err = gate(&t, &attachments, &pol).unwrap_err().to_string();
        assert!(err.contains("policy denied"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_to_a_denied_directory_is_refused() {
        let t = Tree::new();
        let sec = t.dir("secret");
        t.file("secret/key.txt");
        let link = t.dir("ok").join("link");
        std::os::unix::fs::symlink(&sec, &link).unwrap();
        let ok = t.root.join("ok");
        let rules = format!("[patches]\nallow = [\"{ok}/**\"]\ndeny = [\"{sec}\", \"{sec}/**\"]\n");
        let pol = policy(&rules);
        let err = gate(&t, &dir_attachment(&link), &pol)
            .unwrap_err()
            .to_string();
        assert!(err.contains("policy denied"), "{err}");
    }

    #[test]
    fn a_parent_dir_segment_is_refused() {
        let t = Tree::new();
        let p = t.root.join("missing/../elsewhere");
        let pol = policy(&format!("[patches]\nallow = [\"{}/**\"]\n", t.root));
        let err = gate(&t, &dir_attachment(&p), &pol).unwrap_err().to_string();
        assert!(err.contains("`..` segment"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_symlink_is_refused() {
        let t = Tree::new();
        let link = t.dir("ok").join("dangling");
        std::os::unix::fs::symlink(t.root.join("nowhere/at/all"), &link).unwrap();
        let pol = policy(&format!(
            "[patches]\nallow = [\"{}/**\"]\n",
            t.root.join("ok")
        ));
        let err = gate(&t, &file_attachment(&link), &pol)
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not resolve"), "{err}");
    }

    #[test]
    fn policy_variables_expand_against_the_process_environment() {
        let t = Tree::new();
        let sec = t.dir("vault");
        let env = ProcessEnv::from_pairs(&[("VAULT", sec.as_str())]);
        let err = judge_task_attachments(
            "peek",
            &dir_attachment(&sec),
            &policy("[patches]\ndeny = [\"$VAULT\"]\n"),
            Path::new("/cfg/minimal/user_policy.toml"),
            t.root.as_std_path(),
            None,
            &env,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("policy denied"), "{err}");
    }
}
