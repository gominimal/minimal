//! Policy prompts for `min session activate`.
//!
//! [`InteractivePrompt`] asks the user about each unapproved item. [`NoPromptHook`] never asks and
//! records every unapproved item so the caller can print a `user_policy.toml` snippet.

use std::cell::RefCell;
#[cfg(test)]
use std::collections::VecDeque;
use std::io;
use std::path::Path;

use boxes::core::decision::ItemDecision;
use boxes::core::hooks::{HookResult, PolicyHooks, Unapproved};
use boxes::core::policy::{AttachmentsPolicy, HooksPolicy, VarNameGlobs, VarsPolicy};
use boxes::core::source::Source;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UserChoice {
    AllowOnce,
    AllowPermanent,
    IgnoreOnce,
    IgnorePermanent,
    Abort,
    DenyPermanent,
}

impl UserChoice {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::AllowOnce => "Allow once",
            Self::AllowPermanent => "Allow permanent (add to user_policy.toml)",
            Self::IgnoreOnce => "Ignore once",
            Self::IgnorePermanent => "Ignore permanent (add to user_policy.toml)",
            Self::Abort => "Abort activation",
            Self::DenyPermanent => "Deny permanent (add to user_policy.toml)",
        }
    }

    pub(crate) fn all() -> &'static [Self] {
        &[
            Self::AllowOnce,
            Self::AllowPermanent,
            Self::IgnoreOnce,
            Self::IgnorePermanent,
            Self::Abort,
            Self::DenyPermanent,
        ]
    }

    pub(crate) fn readonly_only() -> &'static [Self] {
        &[Self::AllowOnce, Self::IgnoreOnce, Self::Abort]
    }
}

impl std::fmt::Display for UserChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

pub(crate) trait Prompter {
    fn ask(&self, message: &str, options: &[UserChoice]) -> io::Result<UserChoice>;
}

pub(crate) struct InquirePrompter;

impl Prompter for InquirePrompter {
    fn ask(&self, message: &str, options: &[UserChoice]) -> io::Result<UserChoice> {
        // Esc and Ctrl-C come back as errors, so a dismissed prompt fails the activation.
        inquire::Select::new(message, options.to_vec())
            .without_filtering()
            .prompt()
            .map_err(io::Error::other)
    }
}

#[cfg(test)]
pub(crate) struct ScriptedPrompter {
    answers: RefCell<VecDeque<UserChoice>>,
}

#[cfg(test)]
impl ScriptedPrompter {
    pub(crate) fn new(answers: impl IntoIterator<Item = UserChoice>) -> Self {
        Self {
            answers: RefCell::new(answers.into_iter().collect()),
        }
    }
}

#[cfg(test)]
impl Prompter for ScriptedPrompter {
    fn ask(&self, _message: &str, _options: &[UserChoice]) -> io::Result<UserChoice> {
        self.answers
            .borrow_mut()
            .pop_front()
            .ok_or_else(|| io::Error::other("ScriptedPrompter ran out of answers"))
    }
}

/// The permanent choices mutate the interior `RefCell` policies instead of the policy the composer
/// receives back, because `DenyPermanent` returns [`HookResult::Abort`], which carries no updated
/// policy. [`Self::into_final_policy`] reads them after either outcome.
pub struct InteractivePrompt {
    prompter: Box<dyn Prompter>,
    /// False when `user_policy.toml` cannot be replaced, so the permanent choices are not offered.
    can_persist: bool,
    vars_policy: RefCell<VarsPolicy>,
    attachments_policy: RefCell<AttachmentsPolicy>,
    hooks_policy: RefCell<HooksPolicy>,
}

impl InteractivePrompt {
    #[must_use]
    pub fn new(policy_path: &Path, initial: boxes::core::policy::UserPolicy) -> Self {
        let (vars, attachments, hooks) = initial.into_parts();
        Self {
            prompter: Box::new(InquirePrompter),
            can_persist: crate::client_file::can_replace(policy_path).is_ok(),
            vars_policy: RefCell::new(vars),
            attachments_policy: RefCell::new(attachments),
            hooks_policy: RefCell::new(hooks),
        }
    }

    #[must_use]
    pub fn into_final_policy(self) -> boxes::core::policy::UserPolicy {
        boxes::core::policy::UserPolicy::empty()
            .with_vars(self.vars_policy.into_inner())
            .with_attachments(self.attachments_policy.into_inner())
            .with_hooks(self.hooks_policy.into_inner())
    }

    #[cfg(test)]
    fn with_prompter(prompter: Box<dyn Prompter>, can_persist: bool) -> Self {
        Self {
            prompter,
            can_persist,
            vars_policy: RefCell::new(VarsPolicy::empty()),
            attachments_policy: RefCell::new(AttachmentsPolicy::empty()),
            hooks_policy: RefCell::new(HooksPolicy::empty()),
        }
    }

    fn choices(&self) -> &'static [UserChoice] {
        if self.can_persist {
            UserChoice::all()
        } else {
            UserChoice::readonly_only()
        }
    }

    /// Asks about each of a task's attachment entries outside `~/` that no rule decides, as
    /// [`PolicyHooks::on_attachment_unapproved`] asks about an attachment, with a question
    /// ([`host_entry_question`]) that names the access the entry's setting gives and says that
    /// the task's box mounts the path on this machine.
    pub(crate) fn on_host_entry_unapproved(
        &self,
        source: &Source,
        entries: &[(&camino::Utf8Path, mfile::AttachmentSetting)],
    ) -> HookResult<AttachmentsPolicy> {
        self.ask_attachments(
            entries
                .iter()
                .map(|(path, setting)| (*path, host_entry_question(source, path, setting))),
        )
    }

    /// Asks `question` about each attachment `path` and records the permanent choices.
    fn ask_attachments<'p>(
        &self,
        asked: impl IntoIterator<Item = (&'p camino::Utf8Path, String)>,
    ) -> HookResult<AttachmentsPolicy> {
        let choices = self.choices();
        let mut decisions = Vec::new();
        let mut policy_touched = false;
        let mut policy = self.attachments_policy.borrow_mut();
        for (path, question) in asked {
            let choice = match self.prompter.ask(&question, choices) {
                Ok(c) => c,
                Err(_) => return HookResult::Abort,
            };
            match apply_attachment_choice(&mut policy, path.as_str(), choice, &mut policy_touched) {
                AttachmentStep::Decision(d) => decisions.push(d),
                AttachmentStep::Abort => return HookResult::Abort,
            }
        }
        if policy_touched {
            HookResult::decided_with_policy(decisions, policy.clone())
        } else {
            HookResult::decided(decisions)
        }
    }
}

/// The question about an attachment `path` from `source`, which a box gets a copy of.
fn attachment_question(source: &Source, path: &camino::Utf8Path) -> String {
    format!(
        "{} wants to attach `{}`",
        source_label(source),
        path.as_str()
    )
}

/// The question about a task's attachment entry `path` outside `~/`, from `source`, with the
/// entry's `setting`: the task's box mounts the path on this machine, not a copy of it.
fn host_entry_question(
    source: &Source,
    path: &camino::Utf8Path,
    setting: &mfile::AttachmentSetting,
) -> String {
    let source = source_label(source);
    match setting {
        mfile::AttachmentSetting::ReadOnly => format!(
            "{source} wants to read `{path}` on this machine. The task's box mounts it \
             live, read-only."
        ),
        mfile::AttachmentSetting::ReadWrite => format!(
            "{source} wants read and write access to `{path}` on this machine. The task's \
             box mounts it live, so the task can change or delete what is there."
        ),
    }
}

fn source_label(source: &Source) -> String {
    match source {
        Source::Project { path } => format!("Project at {}", path.as_utf8_path().as_str()),
        Source::Package { name } => format!("Package `{name}`"),
        Source::UserLoadout { name } => format!("Loadout `{name}`"),
        _ => "Unknown source".to_string(),
    }
}

impl PolicyHooks for InteractivePrompt {
    fn on_var_unapproved(
        &self,
        _policy: VarsPolicy,
        items: &[Unapproved<'_, str>],
    ) -> HookResult<VarsPolicy> {
        let choices = self.choices();
        let mut decisions = Vec::with_capacity(items.len());
        let mut policy_touched = false;
        let mut policy = self.vars_policy.borrow_mut();
        for item in items {
            let name = item.item();
            let msg = format!(
                "{} wants to read `{name}` from your environment and pass it into the session",
                source_label(item.source())
            );
            let choice = match self.prompter.ask(&msg, choices) {
                Ok(c) => c,
                Err(_) => return HookResult::Abort,
            };
            match apply_var_choice(&mut policy, name, choice, &mut policy_touched) {
                VarStep::Decision(d) => decisions.push(d),
                VarStep::Abort => return HookResult::Abort,
            }
        }
        if policy_touched {
            HookResult::decided_with_policy(decisions, policy.clone())
        } else {
            HookResult::decided(decisions)
        }
    }

    fn on_attachment_unapproved(
        &self,
        _policy: AttachmentsPolicy,
        items: &[Unapproved<'_, camino::Utf8Path>],
    ) -> HookResult<AttachmentsPolicy> {
        self.ask_attachments(
            items
                .iter()
                .map(|item| (item.item(), attachment_question(item.source(), item.item()))),
        )
    }

    fn on_hook_unapproved(
        &self,
        _policy: HooksPolicy,
        items: &[Unapproved<'_, camino::Utf8Path>],
    ) -> HookResult<HooksPolicy> {
        let choices = self.choices();
        let mut decisions = Vec::with_capacity(items.len());
        let mut policy_touched = false;
        let mut policy = self.hooks_policy.borrow_mut();
        for item in items {
            let root = item.item();
            // The wording says approval runs code, which the other two domains do not.
            let msg = format!(
                "The project at `{}` wants to run its own scripts inside the session \
                 (lifecycle hooks). This executes arbitrary code from that project.",
                root.as_str()
            );
            let choice = match self.prompter.ask(&msg, choices) {
                Ok(c) => c,
                Err(_) => return HookResult::Abort,
            };
            match apply_hook_choice(&mut policy, root.as_str(), choice, &mut policy_touched) {
                HookStep::Decision(d) => decisions.push(d),
                HookStep::Abort => return HookResult::Abort,
            }
        }
        if policy_touched {
            HookResult::decided_with_policy(decisions, policy.clone())
        } else {
            HookResult::decided(decisions)
        }
    }
}

enum VarStep {
    Decision(ItemDecision),
    Abort,
}

enum AttachmentStep {
    Decision(ItemDecision),
    Abort,
}

fn apply_var_choice(
    policy: &mut VarsPolicy,
    name: &str,
    choice: UserChoice,
    touched: &mut bool,
) -> VarStep {
    // A name that does not parse as a glob cannot be stored as a rule. `UseRule` for it would leave
    // the composer with `use_rule_undecided`, so the permanent arms fall back to the `Once`
    // decision.
    let downgrade_once = |name: &str, bucket: &'static str| {
        eprintln!(
            "warning: could not persist {bucket} rule for `{name}` — \
             the name isn't a valid glob pattern; applying to this \
             activation only. Add the rule to `user_policy.toml` by \
             hand if you want it to stick."
        );
    };
    match choice {
        UserChoice::AllowOnce => VarStep::Decision(ItemDecision::AllowOnce),
        UserChoice::IgnoreOnce => VarStep::Decision(ItemDecision::IgnoreOnce),
        UserChoice::AllowPermanent => {
            if append_var_pattern(policy, VarBucket::Allow, name) {
                *touched = true;
                VarStep::Decision(ItemDecision::UseRule)
            } else {
                downgrade_once(name, "allow");
                VarStep::Decision(ItemDecision::AllowOnce)
            }
        }
        UserChoice::IgnorePermanent => {
            if append_var_pattern(policy, VarBucket::Ignore, name) {
                *touched = true;
                VarStep::Decision(ItemDecision::UseRule)
            } else {
                downgrade_once(name, "ignore");
                VarStep::Decision(ItemDecision::IgnoreOnce)
            }
        }
        UserChoice::Abort => VarStep::Abort,
        UserChoice::DenyPermanent => {
            // Deny aborts whether or not the rule was saved, so the failure warning says the rule
            // did not stick, not that the choice applied to this activation only.
            if append_var_pattern(policy, VarBucket::Deny, name) {
                *touched = true;
            } else {
                eprintln!(
                    "warning: could not persist deny rule for `{name}` — \
                     the name isn't a valid glob pattern; aborting this \
                     activation anyway. Add the rule to `user_policy.toml` \
                     by hand if you want it to stick for future activations."
                );
            }
            VarStep::Abort
        }
    }
}

fn apply_attachment_choice(
    policy: &mut AttachmentsPolicy,
    path: &str,
    choice: UserChoice,
    touched: &mut bool,
) -> AttachmentStep {
    match choice {
        UserChoice::AllowOnce => AttachmentStep::Decision(ItemDecision::AllowOnce),
        UserChoice::IgnoreOnce => AttachmentStep::Decision(ItemDecision::IgnoreOnce),
        UserChoice::AllowPermanent => {
            *policy = append_attachment_pattern(policy.clone(), AttachmentBucket::Allow, path);
            *touched = true;
            AttachmentStep::Decision(ItemDecision::UseRule)
        }
        UserChoice::IgnorePermanent => {
            *policy = append_attachment_pattern(policy.clone(), AttachmentBucket::Ignore, path);
            *touched = true;
            AttachmentStep::Decision(ItemDecision::UseRule)
        }
        UserChoice::Abort => AttachmentStep::Abort,
        UserChoice::DenyPermanent => {
            *policy = append_attachment_pattern(policy.clone(), AttachmentBucket::Deny, path);
            *touched = true;
            AttachmentStep::Abort
        }
    }
}

enum HookStep {
    Decision(ItemDecision),
    Abort,
}

/// A permanent choice records the project root, which covers every hook the project declares, now
/// or later.
fn apply_hook_choice(
    policy: &mut HooksPolicy,
    root: &str,
    choice: UserChoice,
    touched: &mut bool,
) -> HookStep {
    match choice {
        UserChoice::AllowOnce => HookStep::Decision(ItemDecision::AllowOnce),
        UserChoice::IgnoreOnce => HookStep::Decision(ItemDecision::IgnoreOnce),
        UserChoice::AllowPermanent => {
            *policy = append_hook_pattern(policy.clone(), HookBucket::Allow, root);
            *touched = true;
            HookStep::Decision(ItemDecision::UseRule)
        }
        UserChoice::IgnorePermanent => {
            *policy = append_hook_pattern(policy.clone(), HookBucket::Ignore, root);
            *touched = true;
            HookStep::Decision(ItemDecision::UseRule)
        }
        UserChoice::Abort => HookStep::Abort,
        UserChoice::DenyPermanent => {
            *policy = append_hook_pattern(policy.clone(), HookBucket::Deny, root);
            *touched = true;
            HookStep::Abort
        }
    }
}

enum HookBucket {
    Allow,
    Deny,
    Ignore,
}

fn append_hook_pattern(policy: HooksPolicy, bucket: HookBucket, root: &str) -> HooksPolicy {
    // Stored as a literal. A raw path with glob metacharacters would match sibling projects, which
    // approves code nobody was asked about, or match nothing. See `literal_policy_pattern`.
    let root = boxes::core::expansion::literal_policy_pattern(root);
    let extend = |existing: &[String]| -> Vec<String> {
        existing
            .iter()
            .cloned()
            .chain(std::iter::once(root.clone()))
            .collect()
    };
    match bucket {
        HookBucket::Allow => {
            let p = extend(policy.allow());
            policy.with_allow(p)
        }
        HookBucket::Deny => {
            let p = extend(policy.deny());
            policy.with_deny(p)
        }
        HookBucket::Ignore => {
            let p = extend(policy.ignore());
            policy.with_ignore(p)
        }
    }
}

enum VarBucket {
    Allow,
    Deny,
    Ignore,
}

enum AttachmentBucket {
    Allow,
    Deny,
    Ignore,
}

/// Returns false when `name` is not a valid glob, and the rule is not recorded.
fn append_var_pattern(policy: &mut VarsPolicy, bucket: VarBucket, name: &str) -> bool {
    let (current, take_bucket): (&VarNameGlobs, fn(&mut VarsPolicy, VarNameGlobs)) = match bucket {
        VarBucket::Allow => (policy.allow(), |p, g| {
            let old = std::mem::take(p);
            *p = old.with_allow(g);
        }),
        VarBucket::Deny => (policy.deny(), |p, g| {
            let old = std::mem::take(p);
            *p = old.with_deny(g);
        }),
        VarBucket::Ignore => (policy.ignore(), |p, g| {
            let old = std::mem::take(p);
            *p = old.with_ignore(g);
        }),
    };
    match current.clone().with_pattern(name) {
        Ok(updated) => {
            take_bucket(policy, updated);
            true
        }
        Err(_) => false,
    }
}

fn append_attachment_pattern(
    policy: AttachmentsPolicy,
    bucket: AttachmentBucket,
    path: &str,
) -> AttachmentsPolicy {
    // Literal pattern, as in `append_hook_pattern`.
    let path = &boxes::core::expansion::literal_policy_pattern(path);
    match bucket {
        AttachmentBucket::Allow => {
            let patterns: Vec<String> = policy
                .allow()
                .iter()
                .cloned()
                .chain(std::iter::once(path.to_owned()))
                .collect();
            policy.with_allow(patterns)
        }
        AttachmentBucket::Deny => {
            let patterns: Vec<String> = policy
                .deny()
                .iter()
                .cloned()
                .chain(std::iter::once(path.to_owned()))
                .collect();
            policy.with_deny(patterns)
        }
        AttachmentBucket::Ignore => {
            let patterns: Vec<String> = policy
                .ignore()
                .iter()
                .cloned()
                .chain(std::iter::once(path.to_owned()))
                .collect();
            policy.with_ignore(patterns)
        }
    }
}

pub struct NoPromptHook {
    /// `RefCell` because [`PolicyHooks`] methods take `&self`.
    seen: RefCell<UnapprovedSummary>,
}

#[derive(Default)]
pub struct UnapprovedSummary {
    vars: Vec<String>,
    attachments: Vec<String>,
    hooks: Vec<String>,
}

impl UnapprovedSummary {
    /// Values go through `toml_edit` so characters that need TOML escaping stay valid. Attachment paths
    /// can hold any of them on Unix.
    #[must_use]
    pub fn as_toml_snippet(&self) -> String {
        let mut doc = toml_edit::DocumentMut::new();
        if !self.vars.is_empty() {
            let mut vars = toml_edit::Table::new();
            let mut allow = toml_edit::Array::new();
            for name in &self.vars {
                allow.push(name.as_str());
            }
            vars.insert("allow", toml_edit::value(allow));
            doc.insert("vars", toml_edit::Item::Table(vars));
        }
        if !self.attachments.is_empty() {
            let mut attachments = toml_edit::Table::new();
            let mut allow = toml_edit::Array::new();
            for path in &self.attachments {
                allow.push(path.as_str());
            }
            attachments.insert("allow", toml_edit::value(allow));
            doc.insert("patches", toml_edit::Item::Table(attachments));
        }
        if !self.hooks.is_empty() {
            let mut hooks = toml_edit::Table::new();
            let mut allow = toml_edit::Array::new();
            for root in &self.hooks {
                allow.push(root.as_str());
            }
            hooks.insert("allow", toml_edit::value(allow));
            doc.insert("hooks", toml_edit::Item::Table(hooks));
        }
        doc.to_string()
    }

    #[must_use]
    pub fn count(&self) -> usize {
        self.vars.len() + self.attachments.len() + self.hooks.len()
    }
}

impl NoPromptHook {
    #[must_use]
    pub fn new() -> Self {
        Self {
            seen: RefCell::new(UnapprovedSummary::default()),
        }
    }

    #[must_use]
    pub fn into_summary(self) -> UnapprovedSummary {
        self.seen.into_inner()
    }
}

impl Default for NoPromptHook {
    fn default() -> Self {
        Self::new()
    }
}

/// Skips duplicates, so two packages wanting one var do not produce `allow = ["X", "X"]`.
fn insert_unique(seen: &mut Vec<String>, item: String) {
    if !seen.iter().any(|existing| existing == &item) {
        seen.push(item);
    }
}

impl PolicyHooks for NoPromptHook {
    fn on_var_unapproved(
        &self,
        _policy: VarsPolicy,
        items: &[Unapproved<'_, str>],
    ) -> HookResult<VarsPolicy> {
        // Approves every item so the composer goes on to the other hooks and the snippet lists all
        // of them. The caller checks `into_summary().count()` before it submits a verdict, so this
        // approval never reaches the daemon.
        let mut seen = self.seen.borrow_mut();
        for item in items {
            insert_unique(&mut seen.vars, item.item().to_owned());
        }
        HookResult::decided(vec![ItemDecision::AllowOnce; items.len()])
    }

    fn on_attachment_unapproved(
        &self,
        _policy: AttachmentsPolicy,
        items: &[Unapproved<'_, camino::Utf8Path>],
    ) -> HookResult<AttachmentsPolicy> {
        let mut seen = self.seen.borrow_mut();
        for item in items {
            insert_unique(&mut seen.attachments, item.item().as_str().to_owned());
        }
        HookResult::decided(vec![ItemDecision::AllowOnce; items.len()])
    }

    fn on_hook_unapproved(
        &self,
        _policy: HooksPolicy,
        items: &[Unapproved<'_, camino::Utf8Path>],
    ) -> HookResult<HooksPolicy> {
        let mut seen = self.seen.borrow_mut();
        for item in items {
            insert_unique(&mut seen.hooks, item.item().as_str().to_owned());
        }
        HookResult::decided(vec![ItemDecision::AllowOnce; items.len()])
    }
}

/// Writes `policy` to `policy_path`, keeping the comments and formatting of an existing file. The
/// previous file is copied to `policy_path.bak` first.
pub fn save_user_policy(
    policy_path: &Path,
    policy: &boxes::core::policy::UserPolicy,
) -> Result<(), anyhow::Error> {
    use crate::client_file::{self, WriteError};
    let failed = |cause: String| {
        anyhow::Error::new(WriteError::Failed {
            path: policy_path.to_path_buf(),
            cause,
        })
    };
    let existing = match std::fs::read_to_string(policy_path) {
        Ok(s) => s,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(failed(format!("it cannot be read: {e}"))),
    };
    let mut doc: toml_edit::DocumentMut = existing
        .parse()
        .map_err(|e| failed(format!("it does not parse: {e}")))?;

    merge_policy_into_document(&mut doc, policy);

    let serialized = doc.to_string();

    // A file that cannot be replaced is left as it is, with no backup beside it.
    client_file::can_replace(policy_path).map_err(anyhow::Error::new)?;

    // A failed backup does not stop the save. `replace` keeps the old file if it fails.
    if let Err(why) = client_file::write_backup(policy_path) {
        tracing::warn!(file = %policy_path.display(), %why, "user policy backup not written");
    }

    client_file::replace(policy_path, serialized.as_bytes()).map_err(anyhow::Error::new)
}

/// The text shown when [`save_user_policy`] failed. Its lines are the rule arrays of `policy`,
/// which hold patterns and never a secret value.
#[must_use]
pub fn policy_save_report(
    policy_path: &Path,
    policy: &boxes::core::policy::UserPolicy,
    error: &anyhow::Error,
) -> crate::client_file::Report {
    use crate::client_file::{Report, WriteError};
    let write_error = error
        .downcast_ref::<WriteError>()
        .cloned()
        .unwrap_or_else(|| WriteError::Failed {
            path: policy_path.to_path_buf(),
            cause: format!("{error:#}"),
        });
    let mut doc = toml_edit::DocumentMut::new();
    merge_policy_into_document(&mut doc, policy);
    let lines = doc.to_string().lines().map(str::to_string).collect();
    let mut report = Report::add(write_error, lines);
    if policy_path.exists() {
        report = report.replacing(
            "rule arrays under [vars], [patches] or [hooks]. Each array here holds the whole              list, not only the new entries, so it replaces the array of the same name",
        );
    }
    report
}

/// Upserts the nine rule arrays in place, keeping comments and unrelated keys. Empty arrays are
/// removed.
fn merge_policy_into_document(
    doc: &mut toml_edit::DocumentMut,
    policy: &boxes::core::policy::UserPolicy,
) {
    let vars = policy.vars();
    upsert_string_array(doc, "vars", "allow", vars.allow().raw_patterns());
    upsert_string_array(doc, "vars", "deny", vars.deny().raw_patterns());
    upsert_string_array(doc, "vars", "ignore", vars.ignore().raw_patterns());

    let attachments = policy.attachments();
    upsert_string_array(doc, "patches", "allow", attachments.allow());
    upsert_string_array(doc, "patches", "deny", attachments.deny());
    upsert_string_array(doc, "patches", "ignore", attachments.ignore());

    let hooks = policy.hooks();
    upsert_string_array(doc, "hooks", "allow", hooks.allow());
    upsert_string_array(doc, "hooks", "deny", hooks.deny());
    upsert_string_array(doc, "hooks", "ignore", hooks.ignore());

    remove_empty_section(doc, "vars");
    remove_empty_section(doc, "patches");
    remove_empty_section(doc, "hooks");
}

fn upsert_string_array(
    doc: &mut toml_edit::DocumentMut,
    section: &str,
    key: &str,
    values: &[String],
) {
    if values.is_empty() {
        if let Some(table) = doc.get_mut(section).and_then(|item| item.as_table_mut()) {
            table.remove(key);
        }
        return;
    }
    if doc.get(section).is_none() {
        doc.insert(section, toml_edit::Item::Table(toml_edit::Table::new()));
    }
    let Some(table) = doc.get_mut(section).and_then(|item| item.as_table_mut()) else {
        // `section` is not a table. Leave the user's edit alone.
        return;
    };
    // Mutating an existing array keeps its comments and spacing.
    if let Some(existing) = table.get_mut(key).and_then(toml_edit::Item::as_array_mut) {
        existing.clear();
        for v in values {
            existing.push(v.as_str());
        }
        return;
    }
    let mut arr = toml_edit::Array::new();
    for v in values {
        arr.push(v.as_str());
    }
    table.insert(key, toml_edit::value(arr));
}

fn remove_empty_section(doc: &mut toml_edit::DocumentMut, section: &str) {
    let Some(table) = doc.get(section).and_then(|item| item.as_table()) else {
        return;
    };
    if table.is_empty() {
        doc.remove(section);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boxes::core::policy::UserPolicy;
    use tempfile::TempDir;

    fn project_source() -> Source {
        Source::Project {
            path: paths::HostPath::try_new("/proj").unwrap(),
        }
    }

    fn package_source(name: &str) -> Source {
        Source::Package {
            name: name.to_string(),
        }
    }

    fn scripted(answers: Vec<UserChoice>, can_persist: bool) -> InteractivePrompt {
        InteractivePrompt::with_prompter(Box::new(ScriptedPrompter::new(answers)), can_persist)
    }

    #[test]
    fn allowing_a_project_with_glob_chars_stores_a_literal_not_a_pattern() {
        let policy = append_hook_pattern(HooksPolicy::empty(), HookBucket::Allow, "/tmp/build*");
        let stored = policy.allow();
        assert_eq!(stored.len(), 1);
        assert_ne!(
            stored[0], "/tmp/build*",
            "the raw path would be read back as a wildcard",
        );

        let vars: [boxes::core::primitives::ResolvedVar; 0] = [];
        let fs = boxes::core::expansion::expand_policy_pattern(&stored[0], vars.as_slice(), None)
            .expect("the stored entry should expand");
        assert!(
            fs.is_match("/tmp/build*"),
            "should match the project itself"
        );
        assert!(
            !fs.is_match("/tmp/build-someone-elses-project"),
            "should not reach another project",
        );
    }

    #[test]
    fn choices_full_set_when_writable() {
        let hook = scripted(vec![], true);
        assert_eq!(hook.choices().len(), 6);
    }

    #[test]
    fn choices_restricted_when_readonly() {
        let hook = scripted(vec![], false);
        assert_eq!(hook.choices(), UserChoice::readonly_only());
    }

    #[test]
    fn var_allow_once_leaves_policy_untouched() {
        let hook = scripted(vec![UserChoice::AllowOnce], true);
        let source = project_source();
        let items = [Unapproved::new("DIAGRAM", &source)];
        let out = hook.on_var_unapproved(VarsPolicy::empty(), &items);
        match out {
            HookResult::Decided {
                decisions,
                updated_policy,
            } => {
                assert_eq!(decisions, vec![ItemDecision::AllowOnce]);
                assert!(updated_policy.is_none(), "policy shouldn't be updated");
            }
            HookResult::Abort => panic!("expected Decided"),
        }
    }

    #[test]
    fn var_allow_permanent_appends_to_allow() {
        let hook = scripted(vec![UserChoice::AllowPermanent], true);
        let source = project_source();
        let items = [Unapproved::new("DIAGRAM", &source)];
        let out = hook.on_var_unapproved(VarsPolicy::empty(), &items);
        match out {
            HookResult::Decided {
                decisions,
                updated_policy,
            } => {
                assert_eq!(decisions, vec![ItemDecision::UseRule]);
                let updated = updated_policy.expect("policy should be updated");
                assert_eq!(updated.allow().raw_patterns(), &["DIAGRAM"]);
            }
            HookResult::Abort => panic!("expected Decided"),
        }
    }

    #[test]
    fn var_ignore_permanent_appends_to_ignore() {
        let hook = scripted(vec![UserChoice::IgnorePermanent], true);
        let source = package_source("go");
        let items = [Unapproved::new("GOCACHE", &source)];
        let out = hook.on_var_unapproved(VarsPolicy::empty(), &items);
        match out {
            HookResult::Decided {
                decisions,
                updated_policy,
            } => {
                assert_eq!(decisions, vec![ItemDecision::UseRule]);
                let updated = updated_policy.expect("policy should be updated");
                assert_eq!(updated.ignore().raw_patterns(), &["GOCACHE"]);
            }
            HookResult::Abort => panic!("expected Decided"),
        }
    }

    #[test]
    fn var_abort_returns_hook_abort() {
        let hook = scripted(vec![UserChoice::Abort], true);
        let source = project_source();
        let items = [Unapproved::new("SECRET_KEY", &source)];
        let out = hook.on_var_unapproved(VarsPolicy::empty(), &items);
        assert!(matches!(out, HookResult::Abort), "expected Abort");
    }

    #[test]
    fn var_deny_permanent_aborts_but_records_rule() {
        // Abort discards the policy, so the helper is called directly.
        let mut policy = VarsPolicy::empty();
        let mut touched = false;
        let step = apply_var_choice(
            &mut policy,
            "SECRET",
            UserChoice::DenyPermanent,
            &mut touched,
        );
        assert!(matches!(step, VarStep::Abort));
        assert!(touched, "deny-permanent must set touched");
        assert_eq!(policy.deny().raw_patterns(), &["SECRET"]);
    }

    #[test]
    fn var_batch_aborts_on_first_abort() {
        let hook = scripted(
            vec![
                UserChoice::AllowOnce,
                UserChoice::Abort,
                UserChoice::AllowOnce,
            ],
            true,
        );
        let source = project_source();
        let items = [
            Unapproved::new("A", &source),
            Unapproved::new("B", &source),
            Unapproved::new("C", &source),
        ];
        let out = hook.on_var_unapproved(VarsPolicy::empty(), &items);
        assert!(matches!(out, HookResult::Abort));
    }

    /// Records each question it is asked and answers `AllowOnce`.
    struct RecordingPrompter(std::rc::Rc<RefCell<Vec<String>>>);

    impl Prompter for RecordingPrompter {
        fn ask(&self, message: &str, _options: &[UserChoice]) -> io::Result<UserChoice> {
            self.0.borrow_mut().push(message.to_owned());
            Ok(UserChoice::AllowOnce)
        }
    }

    /// The question about a task's entry outside `~/` names the access its setting gives and
    /// says the box mounts the path on this machine. The question about an attachment, which a
    /// box gets a copy of, keeps its words.
    #[test]
    fn a_task_host_entry_question_names_its_access_and_the_live_mount() {
        let source = project_source();
        let path = camino::Utf8Path::new("/work/x");
        assert_eq!(
            host_entry_question(&source, path, &mfile::AttachmentSetting::ReadWrite),
            "Project at /proj wants read and write access to `/work/x` on this machine. The \
             task's box mounts it live, so the task can change or delete what is there."
        );
        assert_eq!(
            host_entry_question(&source, path, &mfile::AttachmentSetting::ReadOnly),
            "Project at /proj wants to read `/work/x` on this machine. The task's box mounts \
             it live, read-only."
        );
        assert_eq!(
            attachment_question(&source, path),
            "Project at /proj wants to attach `/work/x`"
        );

        let asked = std::rc::Rc::new(RefCell::new(Vec::new()));
        let hook = InteractivePrompt::with_prompter(
            Box::new(RecordingPrompter(std::rc::Rc::clone(&asked))),
            true,
        );
        let other = camino::Utf8Path::new("/work/y");
        let HookResult::Decided { decisions, .. } = hook.on_host_entry_unapproved(
            &source,
            &[
                (path, mfile::AttachmentSetting::ReadWrite),
                (other, mfile::AttachmentSetting::ReadOnly),
            ],
        ) else {
            panic!("an answer for each entry");
        };
        assert_eq!(
            decisions,
            vec![ItemDecision::AllowOnce, ItemDecision::AllowOnce]
        );
        let _ = hook.on_attachment_unapproved(
            AttachmentsPolicy::empty(),
            &[Unapproved::new(path, &source)],
        );
        assert_eq!(
            *asked.borrow(),
            vec![
                host_entry_question(&source, path, &mfile::AttachmentSetting::ReadWrite),
                host_entry_question(&source, other, &mfile::AttachmentSetting::ReadOnly),
                attachment_question(&source, path),
            ]
        );
    }

    #[test]
    fn attachment_allow_permanent_appends_absolute_path() {
        let hook = scripted(vec![UserChoice::AllowPermanent], true);
        let source = package_source("go");
        let path = camino::Utf8Path::new("/home/u/.config/go/env");
        let items = [Unapproved::new(path, &source)];
        let out = hook.on_attachment_unapproved(AttachmentsPolicy::empty(), &items);
        match out {
            HookResult::Decided {
                decisions,
                updated_policy,
            } => {
                assert_eq!(decisions, vec![ItemDecision::UseRule]);
                let updated = updated_policy.expect("policy should be updated");
                assert_eq!(updated.allow(), &["/home/u/.config/go/env"]);
            }
            HookResult::Abort => panic!("expected Decided"),
        }
    }

    #[test]
    fn no_prompt_hook_fake_approves_and_records_var() {
        let hook = NoPromptHook::new();
        let source = project_source();
        let items = [
            Unapproved::new("DIAGRAM", &source),
            Unapproved::new("GOCACHE", &source),
        ];
        let out = hook.on_var_unapproved(VarsPolicy::empty(), &items);
        match out {
            HookResult::Decided { decisions, .. } => {
                assert_eq!(decisions.len(), 2);
                assert!(decisions.iter().all(|d| *d == ItemDecision::AllowOnce));
            }
            HookResult::Abort => panic!("expected fake-approve Decided, got Abort"),
        }
        let summary = hook.into_summary();
        assert_eq!(summary.count(), 2);
        assert_eq!(summary.vars, vec!["DIAGRAM", "GOCACHE"]);
    }

    #[test]
    fn no_prompt_hook_collects_across_var_and_attachment_hooks_and_dedupes() {
        let hook = NoPromptHook::new();
        let source = project_source();

        let vars_a = [
            Unapproved::new("DIAGRAM", &source),
            Unapproved::new("GOCACHE", &source),
        ];
        let _ = hook.on_var_unapproved(VarsPolicy::empty(), &vars_a);

        let vars_b = [
            Unapproved::new("DIAGRAM", &source),
            Unapproved::new("LOG_LEVEL", &source),
        ];
        let _ = hook.on_var_unapproved(VarsPolicy::empty(), &vars_b);

        let path = camino::Utf8Path::new("/etc/foo");
        let attachment_items = [Unapproved::new(path, &source)];
        let _ = hook.on_attachment_unapproved(
            boxes::core::policy::AttachmentsPolicy::empty(),
            &attachment_items,
        );

        let summary = hook.into_summary();
        assert_eq!(summary.vars, vec!["DIAGRAM", "GOCACHE", "LOG_LEVEL"]);
        assert_eq!(summary.attachments, vec!["/etc/foo"]);
    }

    #[test]
    fn no_prompt_hook_collects_projects_and_renders_hooks_section() {
        let hook = NoPromptHook::new();
        let source = project_source();
        let root = camino::Utf8Path::new("/repo");

        let items = [Unapproved::new(root, &source)];
        let _ = hook.on_hook_unapproved(HooksPolicy::empty(), &items);
        let _ = hook.on_hook_unapproved(HooksPolicy::empty(), &items);

        let summary = hook.into_summary();
        assert_eq!(summary.hooks, vec!["/repo"]);
        assert_eq!(summary.count(), 1);

        let snippet = summary.as_toml_snippet();
        assert!(snippet.contains("[hooks]"), "got: {snippet}");
        assert!(snippet.contains("\"/repo\""), "got: {snippet}");
        let parsed: boxes::core::policy::UserPolicy =
            toml::from_str(&snippet).expect("snippet must be valid user_policy.toml");
        assert_eq!(parsed.hooks().allow(), &["/repo".to_string()]);
    }

    #[test]
    fn allow_permanent_appends_project_to_hooks_allow() {
        let mut policy = HooksPolicy::empty();
        let mut touched = false;
        let step = apply_hook_choice(
            &mut policy,
            "/repo",
            UserChoice::AllowPermanent,
            &mut touched,
        );
        assert!(matches!(step, HookStep::Decision(ItemDecision::UseRule)));
        assert!(touched);
        assert_eq!(policy.allow(), &["/repo".to_string()]);
        assert!(policy.deny().is_empty());
    }

    #[test]
    fn deny_permanent_records_rule_and_aborts() {
        let mut policy = HooksPolicy::empty();
        let mut touched = false;
        let step = apply_hook_choice(
            &mut policy,
            "/repo",
            UserChoice::DenyPermanent,
            &mut touched,
        );
        assert!(matches!(step, HookStep::Abort));
        assert!(touched);
        assert_eq!(policy.deny(), &["/repo".to_string()]);
    }

    #[test]
    fn no_prompt_summary_toml_snippet_groups_and_quotes() {
        let mut summary = UnapprovedSummary::default();
        summary.vars.push("DIAGRAM".into());
        summary.vars.push("GOCACHE".into());
        summary.attachments.push("/etc/foo".into());
        let s = summary.as_toml_snippet();
        let expected = "\
[vars]
allow = [\"DIAGRAM\", \"GOCACHE\"]

[patches]
allow = [\"/etc/foo\"]
";
        assert_eq!(s, expected);
    }

    #[test]
    fn no_prompt_summary_empty_yields_empty_snippet() {
        let summary = UnapprovedSummary::default();
        assert_eq!(summary.as_toml_snippet(), "");
    }

    #[test]
    fn save_user_policy_round_trips() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("user_policy.toml");
        let policy = UserPolicy::empty().with_vars(
            VarsPolicy::empty()
                .try_with_allow(["DIAGRAM", "GOCACHE"])
                .unwrap(),
        );
        save_user_policy(&path, &policy).unwrap();
        let round =
            boxes::core::policy::read_user_policy_file(&path).expect("re-read must succeed");
        assert_eq!(round, policy);
    }

    #[test]
    fn save_user_policy_backs_up_existing_file() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("user_policy.toml");
        std::fs::write(&path, "# old contents\n").unwrap();
        let policy = UserPolicy::empty();
        save_user_policy(&path, &policy).unwrap();
        let bak = tmp.path().join("user_policy.toml.bak");
        assert!(bak.exists(), ".bak must be created");
        let bak_contents = std::fs::read_to_string(&bak).unwrap();
        assert_eq!(bak_contents, "# old contents\n");
    }

    #[test]
    fn save_user_policy_preserves_comments_and_formatting() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("user_policy.toml");
        let original = "\
# User policy for minimal
# Edit by hand or via `min session activate`.

[vars]
# Approved env vars from projects.
allow = [\"DIAGRAM\"]
";
        std::fs::write(&path, original).unwrap();

        let policy = UserPolicy::empty().with_vars(
            VarsPolicy::empty()
                .try_with_allow(["DIAGRAM", "GOCACHE"])
                .unwrap(),
        );
        save_user_policy(&path, &policy).unwrap();

        let after = std::fs::read_to_string(&path).unwrap();
        assert!(
            after.contains("# User policy for minimal"),
            "top-of-file comment must survive, got: {after}"
        );
        assert!(
            after.contains("# Approved env vars from projects."),
            "in-section comment must survive, got: {after}"
        );
        assert!(
            after.contains("GOCACHE"),
            "new rule must be persisted, got: {after}"
        );
        assert!(
            after.contains("DIAGRAM"),
            "existing rule must be preserved, got: {after}"
        );
    }

    #[test]
    fn save_user_policy_omits_empty_arrays() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("user_policy.toml");
        let policy =
            UserPolicy::empty().with_vars(VarsPolicy::empty().try_with_allow(["FOO"]).unwrap());
        save_user_policy(&path, &policy).unwrap();
        let after = std::fs::read_to_string(&path).unwrap();
        assert!(after.contains("allow"), "expected allow, got: {after}");
        assert!(!after.contains("deny"), "expected no deny, got: {after}");
        assert!(
            !after.contains("ignore"),
            "expected no ignore, got: {after}"
        );
        assert!(
            !after.contains("[patches]"),
            "empty [patches] section should be omitted, got: {after}",
        );
    }

    #[test]
    fn unwritable_policy_file_is_left_unchanged_and_not_backed_up() {
        if nix::unistd::Uid::effective().is_root() {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("user_policy.toml");
        std::fs::write(&path, "# old\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).unwrap();
        let policy =
            UserPolicy::empty().with_vars(VarsPolicy::empty().try_with_allow(["FOO"]).unwrap());
        let err = save_user_policy(&path, &policy).expect_err("read-only");
        let write_error = err
            .downcast_ref::<crate::client_file::WriteError>()
            .unwrap();
        assert!(write_error.is_unwritable(), "{err:#}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "# old\n");
        assert!(!tmp.path().join("user_policy.toml.bak").exists());
        let report = policy_save_report(&path, &policy, &err).render();
        assert!(report.contains("user_policy.toml"), "{report}");
        assert!(report.contains("FOO"), "{report}");
    }

    #[test]
    fn save_user_policy_keeps_a_symlink() {
        let tmp = TempDir::new().unwrap();
        let real = tmp.path().join("real.toml");
        std::fs::write(&real, "# old\n").unwrap();
        let link = tmp.path().join("user_policy.toml");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let policy =
            UserPolicy::empty().with_vars(VarsPolicy::empty().try_with_allow(["FOO"]).unwrap());
        save_user_policy(&link, &policy).unwrap();
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(std::fs::read_to_string(&real).unwrap().contains("FOO"));
    }

    #[test]
    fn failed_backup_write_does_not_stop_client_file_save() {
        let tmp = TempDir::new().unwrap();
        let path = tmp.path().join("user_policy.toml");
        std::fs::write(&path, "# old\n").unwrap();
        // A folder where the backup goes makes the backup rename fail.
        std::fs::create_dir(tmp.path().join("user_policy.toml.bak")).unwrap();
        let policy =
            UserPolicy::empty().with_vars(VarsPolicy::empty().try_with_allow(["FOO"]).unwrap());
        save_user_policy(&path, &policy).unwrap();
        assert!(std::fs::read_to_string(&path).unwrap().contains("FOO"));
    }
}
