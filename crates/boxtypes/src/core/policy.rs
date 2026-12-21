//! Policy types: per-domain `VarsPolicy`, `AttachmentsPolicy` and `HooksPolicy`, bundled in
//! `UserPolicy`. Loadout-origin vars and attachments auto-pass `allow` but are still subject to
//! `deny` and `ignore`.

use crate::core::decision::{CheckOutcome, Decision};
use crate::core::primitives::{FileSet, VarError};
use crate::core::source::{Provenanced, Source};

/// A set of glob patterns matching variable names.
#[derive(Clone, Debug)]
pub struct VarNameGlobs {
    patterns: Vec<String>,
    compiled: Vec<globset::Glob>,
    set: globset::GlobSet,
}

impl Default for VarNameGlobs {
    fn default() -> Self {
        Self {
            patterns: Vec::new(),
            compiled: Vec::new(),
            set: globset::GlobSet::empty(),
        }
    }
}

impl VarNameGlobs {
    /// Construct an empty set.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Construct from raw patterns.
    ///
    /// # Errors
    ///
    /// Returns [`VarError::InvalidGlob`] if any pattern fails to parse.
    pub fn try_new<I, S>(patterns: I) -> Result<Self, VarError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let raw: Vec<String> = patterns.into_iter().map(Into::into).collect();
        let compiled = raw
            .iter()
            .map(|p| {
                globset::Glob::new(p).map_err(|source| VarError::InvalidGlob {
                    pattern: p.clone(),
                    source,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let set = build_set(&compiled)?;
        Ok(Self {
            patterns: raw,
            compiled,
            set,
        })
    }

    /// Append a single pattern.
    ///
    /// # Errors
    ///
    /// Returns [`VarError::InvalidGlob`] if the pattern fails to parse.
    pub fn with_pattern(self, pattern: impl Into<String>) -> Result<Self, VarError> {
        let pattern = pattern.into();
        let glob = globset::Glob::new(&pattern).map_err(|source| VarError::InvalidGlob {
            pattern: pattern.clone(),
            source,
        })?;
        let mut new = self;
        new.patterns.push(pattern);
        new.compiled.push(glob);
        new.set = build_set(&new.compiled)?;
        Ok(new)
    }

    /// The original pattern strings.
    #[must_use]
    pub fn raw_patterns(&self) -> &[String] {
        &self.patterns
    }

    /// The compiled glob patterns.
    #[must_use]
    pub fn globs(&self) -> &[globset::Glob] {
        &self.compiled
    }

    /// Returns `true` if there are no patterns.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// `true` iff any pattern in this set matches `name`.
    #[must_use]
    pub fn is_match(&self, name: &str) -> bool {
        self.set.is_match(name)
    }
}

fn build_set(globs: &[globset::Glob]) -> Result<globset::GlobSet, VarError> {
    let mut b = globset::GlobSetBuilder::new();
    for g in globs {
        b.add(g.clone());
    }
    // Individual `Glob::new` validation does not bound the *combined*
    // regex, which can hit `regex` crate size/complexity limits.
    b.build()
        .map_err(|source| VarError::InvalidGlobSet { source })
}

impl PartialEq for VarNameGlobs {
    fn eq(&self, other: &Self) -> bool {
        self.patterns == other.patterns
    }
}
impl Eq for VarNameGlobs {}

impl std::hash::Hash for VarNameGlobs {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.patterns.hash(state);
    }
}

impl serde::Serialize for VarNameGlobs {
    fn serialize<S: serde::Serializer>(&self, ser: S) -> Result<S::Ok, S::Error> {
        self.patterns.serialize(ser)
    }
}

impl<'de> serde::Deserialize<'de> for VarNameGlobs {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Many(Vec<String>),
            One(String),
        }
        let patterns = match Repr::deserialize(deserializer)? {
            Repr::Many(v) => v,
            Repr::One(s) => vec![s],
        };
        Self::try_new(patterns).map_err(serde::de::Error::custom)
    }
}

/// Policy gating which variable declarations are honored.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct VarsPolicy {
    #[serde(default, skip_serializing_if = "VarNameGlobs::is_empty")]
    allow: VarNameGlobs,
    #[serde(default, skip_serializing_if = "VarNameGlobs::is_empty")]
    deny: VarNameGlobs,
    #[serde(default, skip_serializing_if = "VarNameGlobs::is_empty")]
    ignore: VarNameGlobs,
}

impl VarsPolicy {
    /// Construct an empty policy. Build it up with [`Self::with_allow`],
    /// [`Self::with_deny`], and [`Self::with_ignore`]:
    ///
    /// ```
    /// use boxtypes::core::policy::{VarNameGlobs, VarsPolicy};
    /// let p = VarsPolicy::empty()
    ///     .with_allow(VarNameGlobs::try_new(["MY_APP_*", "RUST_*"]).unwrap())
    ///     .with_deny(VarNameGlobs::try_new(["AWS_*"]).unwrap());
    /// assert_eq!(p.allow().raw_patterns().len(), 2);
    /// assert!(p.ignore().is_empty());
    /// ```
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Replace the `allow` set.
    #[must_use]
    pub fn with_allow(self, allow: VarNameGlobs) -> Self {
        Self { allow, ..self }
    }

    /// Replace the `deny` set.
    #[must_use]
    pub fn with_deny(self, deny: VarNameGlobs) -> Self {
        Self { deny, ..self }
    }

    /// Replace the `ignore` set.
    #[must_use]
    pub fn with_ignore(self, ignore: VarNameGlobs) -> Self {
        Self { ignore, ..self }
    }

    /// Replace the `allow` set, constructing it from raw patterns.
    ///
    /// # Errors
    ///
    /// Returns [`VarError::InvalidGlob`] if any pattern fails to parse.
    pub fn try_with_allow<I, S>(self, patterns: I) -> Result<Self, VarError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Ok(self.with_allow(VarNameGlobs::try_new(patterns)?))
    }

    /// Replace the `deny` set, constructing it from raw patterns.
    ///
    /// # Errors
    ///
    /// Returns [`VarError::InvalidGlob`] if any pattern fails to parse.
    pub fn try_with_deny<I, S>(self, patterns: I) -> Result<Self, VarError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Ok(self.with_deny(VarNameGlobs::try_new(patterns)?))
    }

    /// Replace the `ignore` set, constructing it from raw patterns.
    ///
    /// # Errors
    ///
    /// Returns [`VarError::InvalidGlob`] if any pattern fails to parse.
    pub fn try_with_ignore<I, S>(self, patterns: I) -> Result<Self, VarError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Ok(self.with_ignore(VarNameGlobs::try_new(patterns)?))
    }

    /// Names non-user declarations may set.
    #[must_use]
    pub fn allow(&self) -> &VarNameGlobs {
        &self.allow
    }

    /// Names no declaration may set, regardless of origin.
    #[must_use]
    pub fn deny(&self) -> &VarNameGlobs {
        &self.deny
    }

    /// Names to silently drop without prompting, regardless of origin.
    #[must_use]
    pub fn ignore(&self) -> &VarNameGlobs {
        &self.ignore
    }

    /// Categorize a single variable against this policy.
    ///
    /// `deny` wins over `ignore`, so an ignore glob cannot hide a denied item, and `ignore` wins
    /// over the allow step. User-origin items auto-pass the allow step. Any other source needs an
    /// `allow` match, otherwise the result is `NeedsApproval`.
    #[must_use]
    pub fn check<T: Provenanced>(&self, name: &str, item: T) -> CheckOutcome<T> {
        if self.deny.is_match(name) {
            return CheckOutcome::Decided(Decision::Denied(item));
        }
        if self.ignore.is_match(name) {
            return CheckOutcome::Decided(Decision::Ignored);
        }
        if matches!(item.source(), Source::UserLoadout { .. }) {
            return CheckOutcome::Decided(Decision::Allowed(item));
        }
        if self.allow.is_match(name) {
            CheckOutcome::Decided(Decision::Allowed(item))
        } else {
            CheckOutcome::NeedsApproval(item)
        }
    }
}

/// Policy gating which attachments are honored, checked per source file
/// after the attachment's [`FileSet`] is walked. The attachment's `dest` is
/// not matched; only the enumerated source paths are.
///
/// Patterns may contain `~/` or `$VAR`. They are stored raw and are validated only at expansion,
/// after var substitution.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AttachmentsPolicy {
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_one_or_many"
    )]
    allow: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_one_or_many"
    )]
    deny: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_one_or_many"
    )]
    ignore: Vec<String>,
}

fn deserialize_one_or_many<'de, D>(d: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Repr {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Repr::deserialize(d)? {
        Repr::One(s) => vec![s],
        Repr::Many(v) => v,
    })
}

impl AttachmentsPolicy {
    /// Construct an empty policy.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Replace the `allow` set with raw pattern strings. Patterns are
    /// not validated until expansion happens at gate time.
    #[must_use]
    pub fn with_allow<I, S>(self, patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allow: patterns.into_iter().map(Into::into).collect(),
            ..self
        }
    }

    /// Replace the `deny` set with raw pattern strings.
    #[must_use]
    pub fn with_deny<I, S>(self, patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            deny: patterns.into_iter().map(Into::into).collect(),
            ..self
        }
    }

    /// Replace the `ignore` set with raw pattern strings.
    #[must_use]
    pub fn with_ignore<I, S>(self, patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            ignore: patterns.into_iter().map(Into::into).collect(),
            ..self
        }
    }

    /// Raw patterns non-user attachments may target.
    #[must_use]
    pub fn allow(&self) -> &[String] {
        &self.allow
    }

    /// Raw patterns no attachment may target, regardless of origin.
    #[must_use]
    pub fn deny(&self) -> &[String] {
        &self.deny
    }

    /// Raw patterns silently dropped without prompting, regardless
    /// of origin.
    #[must_use]
    pub fn ignore(&self) -> &[String] {
        &self.ignore
    }

    /// Expand the raw patterns against `resolved_vars` and produce an
    /// [`ExpandedAttachmentsPolicy`] suitable for matching.
    ///
    /// # Errors
    ///
    /// Returns the first [`crate::core::expansion::ExpandError`] produced
    /// by any pattern.
    pub fn expand_with(
        &self,
        resolved_vars: &(impl crate::core::expansion::VarLookup + ?Sized),
        home_fallback: Option<&str>,
    ) -> Result<ExpandedAttachmentsPolicy, crate::core::expansion::ExpandError> {
        let expand_one =
            |raws: &[String]| -> Result<Vec<FileSet>, crate::core::expansion::ExpandError> {
                // Policy patterns are matchers, so a bare glob like `**/*.pem` is valid.
                // `expand_source` would reject it as not absolute.
                raws.iter()
                    .map(|r| {
                        crate::core::expansion::expand_policy_pattern(
                            r,
                            resolved_vars,
                            home_fallback,
                        )
                    })
                    .collect()
            };
        let allow = expand_one(&self.allow)?;
        let deny = expand_one(&self.deny)?;
        let ignore = expand_one(&self.ignore)?;
        Ok(ExpandedAttachmentsPolicy::from_expanded(
            allow, deny, ignore,
        ))
    }
}

/// The user's policy for which projects may run lifecycle hooks, matched by project root path.
///
/// Only project-declared hooks are gated. Loadout hooks pass without a rule and package hooks
/// are refused outright.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HooksPolicy {
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_one_or_many"
    )]
    allow: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_one_or_many"
    )]
    deny: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_one_or_many"
    )]
    ignore: Vec<String>,
}

impl HooksPolicy {
    /// Construct an empty policy — no project may run hooks without
    /// being prompted for.
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Replace the `allow` set with raw project-root patterns.
    #[must_use]
    pub fn with_allow<I, S>(self, patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            allow: patterns.into_iter().map(Into::into).collect(),
            ..self
        }
    }

    /// Replace the `deny` set with raw project-root patterns.
    #[must_use]
    pub fn with_deny<I, S>(self, patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            deny: patterns.into_iter().map(Into::into).collect(),
            ..self
        }
    }

    /// Replace the `ignore` set with raw project-root patterns.
    #[must_use]
    pub fn with_ignore<I, S>(self, patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            ignore: patterns.into_iter().map(Into::into).collect(),
            ..self
        }
    }

    /// Raw project-root patterns whose hooks may run.
    #[must_use]
    pub fn allow(&self) -> &[String] {
        &self.allow
    }

    /// Raw project-root patterns whose hooks are refused outright.
    #[must_use]
    pub fn deny(&self) -> &[String] {
        &self.deny
    }

    /// Raw project-root patterns whose hooks are dropped silently,
    /// without a prompt.
    #[must_use]
    pub fn ignore(&self) -> &[String] {
        &self.ignore
    }

    /// Expand the raw patterns against `resolved_vars` into a matcher.
    ///
    /// # Errors
    ///
    /// Returns the first [`crate::core::expansion::ExpandError`]
    /// produced by any pattern.
    pub fn expand_with(
        &self,
        resolved_vars: &(impl crate::core::expansion::VarLookup + ?Sized),
        home_fallback: Option<&str>,
    ) -> Result<ExpandedHooksPolicy, crate::core::expansion::ExpandError> {
        let expand_one =
            |raws: &[String]| -> Result<Vec<FileSet>, crate::core::expansion::ExpandError> {
                raws.iter()
                    .map(|r| {
                        crate::core::expansion::expand_policy_pattern(
                            r,
                            resolved_vars,
                            home_fallback,
                        )
                    })
                    .collect()
            };
        Ok(ExpandedHooksPolicy {
            allow: expand_one(&self.allow)?,
            deny: expand_one(&self.deny)?,
            ignore: expand_one(&self.ignore)?,
        })
    }
}

/// A [`HooksPolicy`] with its patterns expanded into concrete globs.
#[derive(Clone, Debug)]
pub struct ExpandedHooksPolicy {
    allow: Vec<FileSet>,
    deny: Vec<FileSet>,
    ignore: Vec<FileSet>,
}

impl ExpandedHooksPolicy {
    /// Categorize one hook by the source that declared it.
    ///
    /// Loadout hooks are allowed. Package hooks are denied, because packages cannot declare
    /// hooks. Project hooks are matched by project root: `deny`, then `ignore`, then `allow`,
    /// else a prompt.
    #[must_use]
    pub fn check<T: Provenanced>(&self, item: T) -> CheckOutcome<T> {
        let path = match item.source() {
            Source::UserLoadout { .. } => return CheckOutcome::Decided(Decision::Allowed(item)),
            Source::Package { .. } => return CheckOutcome::Decided(Decision::Denied(item)),
            Source::Project { path } => path.as_utf8_path().to_owned(),
        };
        if filesets_match(&self.deny, &path) {
            return CheckOutcome::Decided(Decision::Denied(item));
        }
        if filesets_match(&self.ignore, &path) {
            return CheckOutcome::Decided(Decision::Ignored);
        }
        if filesets_match(&self.allow, &path) {
            return CheckOutcome::Decided(Decision::Allowed(item));
        }
        CheckOutcome::NeedsApproval(item)
    }
}

/// The user's policy for what projects and packages may contribute to a
/// session.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct UserPolicy {
    #[serde(default, skip_serializing_if = "vars_policy_is_default")]
    vars: VarsPolicy,
    #[serde(
        default,
        rename = "patches",
        skip_serializing_if = "attachments_policy_is_default"
    )]
    attachments: AttachmentsPolicy,
    #[serde(default, skip_serializing_if = "hooks_policy_is_default")]
    hooks: HooksPolicy,
}

impl UserPolicy {
    /// Construct an empty policy — equivalent to [`Default::default`].
    /// Build it up via [`Self::with_vars`] and [`Self::with_attachments`]:
    ///
    /// ```
    /// use boxtypes::core::policy::{UserPolicy, VarNameGlobs, VarsPolicy};
    ///
    /// let p = UserPolicy::empty().with_vars(
    ///     VarsPolicy::empty()
    ///         .with_allow(VarNameGlobs::try_new(["MY_APP_*"]).unwrap()),
    /// );
    /// assert_eq!(p.vars().allow().raw_patterns(), &["MY_APP_*"]);
    /// ```
    #[must_use]
    pub fn empty() -> Self {
        Self::default()
    }

    /// Replace the variables policy.
    #[must_use]
    pub fn with_vars(self, vars: VarsPolicy) -> Self {
        Self { vars, ..self }
    }

    /// Replace the attachments policy.
    #[must_use]
    pub fn with_attachments(self, attachments: AttachmentsPolicy) -> Self {
        Self {
            attachments,
            ..self
        }
    }

    /// The variables policy in effect.
    #[must_use]
    pub fn vars(&self) -> &VarsPolicy {
        &self.vars
    }

    /// The attachments policy in effect.
    #[must_use]
    pub fn attachments(&self) -> &AttachmentsPolicy {
        &self.attachments
    }

    /// Replace the lifecycle-hooks policy.
    #[must_use]
    pub fn with_hooks(self, hooks: HooksPolicy) -> Self {
        Self { hooks, ..self }
    }

    /// The lifecycle-hooks policy in effect.
    #[must_use]
    pub fn hooks(&self) -> &HooksPolicy {
        &self.hooks
    }

    /// Consume the policy and return the underlying narrow policies.
    #[must_use]
    pub fn into_parts(self) -> (VarsPolicy, AttachmentsPolicy, HooksPolicy) {
        (self.vars, self.attachments, self.hooks)
    }
}

fn vars_policy_is_default(p: &VarsPolicy) -> bool {
    p == &VarsPolicy::default()
}

fn attachments_policy_is_default(p: &AttachmentsPolicy) -> bool {
    p == &AttachmentsPolicy::default()
}

fn hooks_policy_is_default(p: &HooksPolicy) -> bool {
    p == &HooksPolicy::default()
}

/// A [`AttachmentsPolicy`] with all `~/` and `$VAR` references expanded into
/// concrete glob patterns against a set of resolved session vars.
#[derive(Clone, Debug)]
pub struct ExpandedAttachmentsPolicy {
    allow: Vec<FileSet>,
    deny: Vec<FileSet>,
    ignore: Vec<FileSet>,
}

impl ExpandedAttachmentsPolicy {
    /// Construct an `ExpandedAttachmentsPolicy` from already-expanded lists. It is `pub(crate)` so
    /// callers outside the crate cannot skip [`AttachmentsPolicy::expand_with`].
    pub(crate) fn from_expanded(
        allow: Vec<FileSet>,
        deny: Vec<FileSet>,
        ignore: Vec<FileSet>,
    ) -> Self {
        Self {
            allow,
            deny,
            ignore,
        }
    }

    /// Expanded `allow` patterns.
    #[must_use]
    pub fn allow(&self) -> &[FileSet] {
        &self.allow
    }

    /// Expanded `deny` patterns.
    #[must_use]
    pub fn deny(&self) -> &[FileSet] {
        &self.deny
    }

    /// Expanded `ignore` patterns.
    #[must_use]
    pub fn ignore(&self) -> &[FileSet] {
        &self.ignore
    }

    /// Categorize a file against this expanded policy.
    ///
    /// `target` is the canonical host path. `link` is `Some` only when the walker traversed a
    /// symlink, and both paths are checked independently. Per path, `deny` wins over `ignore`,
    /// and `ignore` over the allow step, which user-origin items auto-pass. The two outcomes
    /// combine as `Denied` > `Ignored` > `NeedsApproval` > `Allowed`.
    #[must_use]
    pub fn check<T: Provenanced>(
        &self,
        link: Option<&camino::Utf8Path>,
        target: &camino::Utf8Path,
        item: T,
    ) -> CheckOutcome<T> {
        let source = item.source();
        let target_decision = self.decide(target, source);
        let combined = match link {
            Some(l) => self.decide(l, source).combine(target_decision),
            None => target_decision,
        };
        attach_decision(combined, item)
    }

    fn decide(&self, path: &camino::Utf8Path, source: &Source) -> PathDecision {
        if filesets_match(&self.deny, path) {
            return PathDecision::Denied;
        }
        if filesets_match(&self.ignore, path) {
            return PathDecision::Ignored;
        }
        if matches!(source, Source::UserLoadout { .. }) {
            return PathDecision::Allowed;
        }
        if filesets_match(&self.allow, path) {
            PathDecision::Allowed
        } else {
            PathDecision::NeedsApproval
        }
    }
}

/// Path-level decision used internally by
/// [`ExpandedAttachmentsPolicy::decide`]. The public-facing outcome
/// ([`CheckOutcome`]) carries the item; this type doesn't, so it can
/// be computed for the same item against multiple paths and combined.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub(crate) enum PathDecision {
    Allowed,
    Ignored,
    Denied,
    NeedsApproval,
}

impl PathDecision {
    /// Combine two per-path decisions into one. Precedence (most
    /// restrictive first):
    /// `Denied` > `Ignored` > `NeedsApproval` > `Allowed`.
    pub(crate) fn combine(self, other: Self) -> Self {
        use PathDecision::{Allowed, Denied, Ignored, NeedsApproval};
        if self == Denied || other == Denied {
            return Denied;
        }
        if self == Ignored || other == Ignored {
            return Ignored;
        }
        if self == NeedsApproval || other == NeedsApproval {
            return NeedsApproval;
        }
        Allowed
    }
}

fn attach_decision<T>(decision: PathDecision, item: T) -> CheckOutcome<T> {
    match decision {
        PathDecision::Allowed => CheckOutcome::Decided(Decision::Allowed(item)),
        PathDecision::Ignored => CheckOutcome::Decided(Decision::Ignored),
        PathDecision::Denied => CheckOutcome::Decided(Decision::Denied(item)),
        PathDecision::NeedsApproval => CheckOutcome::NeedsApproval(item),
    }
}

fn filesets_match(sets: &[FileSet], path: &camino::Utf8Path) -> bool {
    sets.iter().any(|fs| fs.is_match(path))
}

/// Failure loading `user_policy.toml`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UserPolicyError {
    /// The file couldn't be read.
    #[error("read `{path}`: {source}")]
    Io {
        path: std::path::PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// The file wasn't valid TOML or didn't match the [`UserPolicy`]
    /// schema.
    #[error("parse `{path}`: {source}")]
    Parse {
        path: std::path::PathBuf,
        #[source]
        source: toml::de::Error,
    },
}

/// Parse the user policy at `path`.
///
/// # Errors
///
/// See [`UserPolicyError`]. A missing file returns
/// [`UserPolicyError::Io`] — use [`read_user_policy_or_default`] if
/// you want an empty policy in that case.
pub fn read_user_policy_file(path: &std::path::Path) -> Result<UserPolicy, UserPolicyError> {
    let contents = std::fs::read_to_string(path).map_err(|source| UserPolicyError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    toml::from_str(&contents).map_err(|source| UserPolicyError::Parse {
        path: path.to_path_buf(),
        source,
    })
}

/// Parse the user policy at `path`, or return [`UserPolicy::empty`]
/// when the file doesn't exist.
///
/// # Errors
///
/// See [`UserPolicyError`].
pub fn read_user_policy_or_default(path: &std::path::Path) -> Result<UserPolicy, UserPolicyError> {
    match read_user_policy_file(path) {
        Ok(p) => Ok(p),
        Err(UserPolicyError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::NotFound =>
        {
            Ok(UserPolicy::empty())
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patterns(sets: &[String]) -> Vec<&str> {
        sets.iter().map(String::as_str).collect()
    }

    #[test]
    fn vars_policy_full_example() {
        let src = r#"
            allow  = ["MY_APP_*", "RUST_*"]
            deny   = ["AWS_*", "*_TOKEN"]
            ignore = ["_*"]
        "#;
        let policy: VarsPolicy = toml::from_str(src).unwrap();
        assert_eq!(policy.allow().raw_patterns().len(), 2);
        assert_eq!(policy.deny().raw_patterns().len(), 2);
        assert_eq!(policy.ignore().raw_patterns().len(), 1);
    }

    #[test]
    fn vars_policy_defaults_when_omitted() {
        let policy: VarsPolicy = toml::from_str("").unwrap();
        assert!(policy.allow().is_empty());
        assert!(policy.deny().is_empty());
        assert!(policy.ignore().is_empty());
    }

    #[test]
    fn vars_policy_accepts_bare_string_for_each_field() {
        let policy: VarsPolicy = toml::from_str(r#"deny = "AWS_*""#).unwrap();
        assert_eq!(policy.deny().raw_patterns(), &["AWS_*"]);
    }

    #[test]
    fn vars_policy_rejects_invalid_glob() {
        let err = toml::from_str::<VarsPolicy>(r#"allow = "[bad""#).unwrap_err();
        assert!(err.to_string().contains("invalid glob"), "got: {err}");
    }

    #[test]
    fn var_name_globs_with_pattern_chains() {
        let g = VarNameGlobs::empty()
            .with_pattern("MY_APP_*")
            .unwrap()
            .with_pattern("RUST_*")
            .unwrap();
        assert_eq!(g.raw_patterns(), &["MY_APP_*", "RUST_*"]);
        assert_eq!(g.globs().len(), 2);
    }

    #[test]
    fn var_name_globs_with_pattern_reports_invalid() {
        let err = VarNameGlobs::empty().with_pattern("[bad").unwrap_err();
        assert!(matches!(err, VarError::InvalidGlob { .. }), "got: {err:?}");
    }

    #[test]
    fn vars_policy_builder_assembles_independent_fields() {
        let p = VarsPolicy::empty()
            .with_allow(VarNameGlobs::try_new(["MY_APP_*"]).unwrap())
            .with_deny(VarNameGlobs::try_new(["AWS_*"]).unwrap())
            .with_ignore(VarNameGlobs::try_new(["_*"]).unwrap());
        assert_eq!(p.allow().raw_patterns(), &["MY_APP_*"]);
        assert_eq!(p.deny().raw_patterns(), &["AWS_*"]);
        assert_eq!(p.ignore().raw_patterns(), &["_*"]);
    }

    #[test]
    fn vars_policy_with_methods_replace_rather_than_merge() {
        let p = VarsPolicy::empty()
            .with_allow(VarNameGlobs::try_new(["A"]).unwrap())
            .with_allow(VarNameGlobs::try_new(["B"]).unwrap());
        assert_eq!(p.allow().raw_patterns(), &["B"]);
    }

    #[test]
    fn vars_policy_skips_default_fields_on_serialize() {
        let p = VarsPolicy::empty().try_with_allow(["A"]).unwrap();
        let s = toml::to_string(&p).unwrap();
        assert!(s.contains("allow"), "expected allow, got: {s}");
        assert!(!s.contains("deny"), "expected no deny, got: {s}");
        assert!(!s.contains("ignore"), "expected no ignore, got: {s}");
    }

    #[test]
    fn vars_policy_try_with_methods_accept_pattern_iterators() {
        let p = VarsPolicy::empty()
            .try_with_allow(["MY_APP_*", "RUST_*"])
            .unwrap()
            .try_with_deny(["AWS_*"])
            .unwrap()
            .try_with_ignore(["_*"])
            .unwrap();
        assert_eq!(p.allow().raw_patterns(), &["MY_APP_*", "RUST_*"]);
        assert_eq!(p.deny().raw_patterns(), &["AWS_*"]);
        assert_eq!(p.ignore().raw_patterns(), &["_*"]);
    }

    #[test]
    fn vars_policy_try_with_allow_propagates_invalid_glob() {
        let err = VarsPolicy::empty().try_with_allow(["[bad"]).unwrap_err();
        assert!(matches!(err, VarError::InvalidGlob { .. }), "got: {err:?}");
    }

    #[test]
    fn vars_policy_check_deny_wins_over_ignore_on_overlap() {
        struct Item {
            source: Source,
        }
        impl Provenanced for Item {
            fn source(&self) -> &Source {
                &self.source
            }
        }
        let policy = VarsPolicy::empty()
            .try_with_deny(["DIAGRAM"])
            .unwrap()
            .try_with_ignore(["DIAGRAM"])
            .unwrap();
        let item = Item {
            source: Source::UserLoadout {
                name: "test".to_string(),
            },
        };
        let outcome = policy.check("DIAGRAM", item);
        assert!(
            matches!(outcome, CheckOutcome::Decided(Decision::Denied(_))),
            "overlapping deny+ignore must resolve as denied",
        );
    }

    #[test]
    fn attachment_policy_full_example() {
        let src = r#"
            allow = ["~/.config/**", "/etc/xdg/**"]
            deny = ["~/.ssh/**", "**/*.pem"]
            ignore = ["**/.DS_Store"]
        "#;
        let policy: AttachmentsPolicy = toml::from_str(src).unwrap();
        assert_eq!(patterns(policy.allow()), ["~/.config/**", "/etc/xdg/**"]);
        assert_eq!(patterns(policy.deny()), ["~/.ssh/**", "**/*.pem"]);
        assert_eq!(patterns(policy.ignore()), ["**/.DS_Store"]);
    }

    #[test]
    fn attachment_policy_defaults_when_omitted() {
        let policy: AttachmentsPolicy = toml::from_str("").unwrap();
        assert!(
            policy.allow().is_empty(),
            "expected empty, got {:?}",
            policy.allow()
        );
        assert!(
            policy.deny().is_empty(),
            "expected empty, got {:?}",
            policy.deny()
        );
        assert!(
            policy.ignore().is_empty(),
            "expected empty, got {:?}",
            policy.ignore()
        );
    }

    #[test]
    fn attachment_policy_accepts_bare_string_for_each_field() {
        let policy: AttachmentsPolicy = toml::from_str(r#"deny = "~/.ssh/**""#).unwrap();
        assert_eq!(patterns(policy.deny()), ["~/.ssh/**"]);
    }

    #[test]
    fn attachment_policy_builder_methods() {
        let p = AttachmentsPolicy::empty()
            .with_allow(["~/.config/**"])
            .with_deny(["~/.ssh/**", "**/*.pem"])
            .with_ignore(["**/.DS_Store"]);
        assert_eq!(patterns(p.allow()), ["~/.config/**"]);
        assert_eq!(patterns(p.deny()), ["~/.ssh/**", "**/*.pem"]);
        assert_eq!(patterns(p.ignore()), ["**/.DS_Store"]);
    }

    #[test]
    fn attachment_policy_stores_invalid_pattern_without_validating() {
        let p = AttachmentsPolicy::empty().with_allow(["[bad"]);
        assert_eq!(patterns(p.allow()), ["[bad"]);
    }

    #[test]
    fn attachment_policy_skips_empty_fields_on_serialize() {
        let p = AttachmentsPolicy::empty().with_allow(["A"]);
        let s = toml::to_string(&p).unwrap();
        assert!(s.contains("allow"), "expected allow, got: {s}");
        assert!(!s.contains("deny"), "expected no deny, got: {s}");
        assert!(!s.contains("ignore"), "expected no ignore, got: {s}");
    }

    fn sv(name: &str, value: &str) -> crate::core::primitives::ResolvedVar {
        crate::core::primitives::ResolvedVar::resolve_with(
            name.into(),
            crate::core::primitives::VarValue::specified(value),
            |_| Err(std::env::VarError::NotPresent),
        )
        .unwrap()
    }

    #[test]
    fn expand_with_substitutes_all_three_lists() {
        let policy = AttachmentsPolicy::empty()
            .with_allow(["~/cfg/**"])
            .with_deny(["$HOME/.ssh/**"])
            .with_ignore(["~/.DS_Store"]);
        let vars = [sv("HOME", "/h")];
        let expanded = policy.expand_with(vars.as_slice(), None).unwrap();
        let pats = |sets: &[FileSet]| -> Vec<String> {
            sets.iter().map(|f| f.pattern().to_owned()).collect()
        };
        assert_eq!(pats(expanded.allow()), ["/h/cfg/**"]);
        assert_eq!(pats(expanded.deny()), ["/h/.ssh/**"]);
        assert_eq!(pats(expanded.ignore()), ["/h/.DS_Store"]);
    }

    #[test]
    fn expand_with_propagates_first_undefined_var() {
        let policy = AttachmentsPolicy::empty()
            .with_allow(["/etc/**"])
            .with_deny(["$NOPE/*"]);
        let vars: [crate::core::primitives::ResolvedVar; 0] = [];
        let err = policy.expand_with(vars.as_slice(), None).unwrap_err();
        assert!(
            matches!(
                err,
                crate::core::expansion::ExpandError::UndefinedVar { ref name }
                    if name == "NOPE"
            ),
            "got: {err:?}",
        );
    }

    #[test]
    fn expand_with_empty_vars_works_when_no_expansion_needed() {
        let policy = AttachmentsPolicy::empty()
            .with_allow(["/etc/xdg/**"])
            .with_deny(["/**/*.pem"])
            .with_ignore(["/**/.DS_Store"]);
        let vars: [crate::core::primitives::ResolvedVar; 0] = [];
        let expanded = policy.expand_with(vars.as_slice(), None).unwrap();
        assert_eq!(expanded.allow().len(), 1);
        assert_eq!(expanded.deny().len(), 1);
        assert_eq!(expanded.ignore().len(), 1);
    }

    #[test]
    fn attachment_policy_check_deny_wins_over_ignore_on_overlap() {
        struct Item {
            source: Source,
        }
        impl Provenanced for Item {
            fn source(&self) -> &Source {
                &self.source
            }
        }
        let policy = AttachmentsPolicy::empty()
            .with_deny(["/etc/secret/**"])
            .with_ignore(["/etc/secret/**"]);
        let vars: [crate::core::primitives::ResolvedVar; 0] = [];
        let expanded = policy.expand_with(vars.as_slice(), None).unwrap();
        let target = camino::Utf8Path::new("/etc/secret/token");
        let item = Item {
            source: Source::UserLoadout {
                name: "test".to_string(),
            },
        };
        let outcome = expanded.check(None, target, item);
        assert!(
            matches!(outcome, CheckOutcome::Decided(Decision::Denied(_))),
            "overlapping deny+ignore must resolve as denied",
        );
    }

    #[test]
    fn attachment_policy_expand_accepts_non_absolute_glob_and_matches() {
        struct Item {
            source: Source,
        }
        impl Provenanced for Item {
            fn source(&self) -> &Source {
                &self.source
            }
        }
        let policy = AttachmentsPolicy::empty().with_deny(["**/*.pem"]);
        let vars: [crate::core::primitives::ResolvedVar; 0] = [];
        let expanded = policy
            .expand_with(vars.as_slice(), None)
            .expect("non-absolute policy pattern must expand");
        let item = Item {
            source: Source::UserLoadout {
                name: "dev".to_string(),
            },
        };
        let outcome = expanded.check(None, camino::Utf8Path::new("/etc/ssl/private.pem"), item);
        assert!(
            matches!(outcome, CheckOutcome::Decided(Decision::Denied(_))),
            "non-absolute deny pattern must still match at check time",
        );
    }

    #[test]
    fn empty_round_trips_through_toml() {
        let p = UserPolicy::empty();
        let s = toml::to_string(&p).unwrap();
        let parsed: UserPolicy = toml::from_str(&s).unwrap();
        assert_eq!(parsed, p);
    }

    #[test]
    fn deserializes_with_both_sections() {
        let src = r#"
            [vars]
            allow = ["MY_APP_*"]
            deny  = ["AWS_*"]

            [patches]
            allow = ["~/.config/**"]
            deny  = ["~/.ssh/**"]
        "#;
        let p: UserPolicy = toml::from_str(src).unwrap();
        assert_eq!(p.vars().allow().raw_patterns(), &["MY_APP_*"]);
        assert_eq!(p.vars().deny().raw_patterns(), &["AWS_*"]);
        assert_eq!(p.attachments().allow(), ["~/.config/**"]);
        assert_eq!(p.attachments().deny(), ["~/.ssh/**"]);
    }

    #[test]
    fn deserializes_with_only_one_section() {
        let src = r#"
            [vars]
            allow = ["X"]
        "#;
        let p: UserPolicy = toml::from_str(src).unwrap();
        assert_eq!(p.vars().allow().raw_patterns(), &["X"]);
        assert_eq!(p.attachments(), &AttachmentsPolicy::default());
    }

    #[test]
    fn skips_default_sections_on_serialize() {
        let p = UserPolicy::empty()
            .with_vars(VarsPolicy::empty().with_allow(VarNameGlobs::try_new(["X"]).unwrap()));
        let s = toml::to_string(&p).unwrap();
        assert!(s.contains("[vars"), "expected vars section, got: {s}");
        assert!(
            !s.contains("[patches"),
            "expected no patches section, got: {s}"
        );
    }

    mod path_decision_combinator {
        use super::*;
        use PathDecision::{Allowed, Denied, Ignored, NeedsApproval};

        #[test]
        fn deny_beats_everything() {
            assert_eq!(Denied.combine(Allowed), Denied);
            assert_eq!(Allowed.combine(Denied), Denied);
            assert_eq!(Denied.combine(Ignored), Denied);
            assert_eq!(Ignored.combine(Denied), Denied);
            assert_eq!(Denied.combine(NeedsApproval), Denied);
            assert_eq!(NeedsApproval.combine(Denied), Denied);
            assert_eq!(Denied.combine(Denied), Denied);
        }

        #[test]
        fn ignore_beats_approval_and_allow_but_not_deny() {
            assert_eq!(Ignored.combine(Allowed), Ignored);
            assert_eq!(Allowed.combine(Ignored), Ignored);
            assert_eq!(Ignored.combine(NeedsApproval), Ignored);
            assert_eq!(NeedsApproval.combine(Ignored), Ignored);
            assert_eq!(Ignored.combine(Ignored), Ignored);
        }

        #[test]
        fn approval_beats_allow() {
            assert_eq!(NeedsApproval.combine(Allowed), NeedsApproval);
            assert_eq!(Allowed.combine(NeedsApproval), NeedsApproval);
            assert_eq!(NeedsApproval.combine(NeedsApproval), NeedsApproval);
        }

        #[test]
        fn both_allowed_is_allowed() {
            assert_eq!(Allowed.combine(Allowed), Allowed);
        }
    }

    mod user_policy_toml {
        use super::*;
        use std::io::Write;
        use std::path::{Path, PathBuf};
        use tempfile::TempDir;

        fn write_file(dir: &Path, name: &str, contents: &str) -> PathBuf {
            let path = dir.join(name);
            let mut f = std::fs::File::create(&path).unwrap();
            f.write_all(contents.as_bytes()).unwrap();
            path
        }

        #[test]
        fn read_user_policy_file_ok() {
            let dir = TempDir::new().unwrap();
            let path = write_file(
                dir.path(),
                "user_policy.toml",
                indoc::indoc! {r#"
                    [vars]
                    allow = ["MY_APP_*"]
                "#},
            );
            let policy = read_user_policy_file(&path).unwrap();
            assert_eq!(policy.vars().allow().raw_patterns(), &["MY_APP_*"]);
        }

        #[test]
        fn read_user_policy_file_empty_is_empty_policy() {
            let dir = TempDir::new().unwrap();
            let path = write_file(dir.path(), "user_policy.toml", "");
            let policy = read_user_policy_file(&path).unwrap();
            assert_eq!(policy, UserPolicy::empty());
        }

        #[test]
        fn read_user_policy_or_default_missing_returns_empty() {
            let dir = TempDir::new().unwrap();
            let missing = dir.path().join("does-not-exist.toml");
            let policy = read_user_policy_or_default(&missing).unwrap();
            assert_eq!(policy, UserPolicy::empty());
        }

        #[test]
        fn read_user_policy_or_default_malformed_still_errors() {
            let dir = TempDir::new().unwrap();
            let path = write_file(dir.path(), "user_policy.toml", "= not = toml =");
            let err = read_user_policy_or_default(&path).unwrap_err();
            assert!(matches!(err, UserPolicyError::Parse { .. }));
        }

        #[test]
        fn read_user_policy_file_both_sections() {
            let dir = TempDir::new().unwrap();
            let path = write_file(
                dir.path(),
                "user_policy.toml",
                indoc::indoc! {r#"
                    [vars]
                    allow = ["MY_APP_*"]
                    deny  = ["SECRET_*"]

                    [patches]
                    allow = ["~/dotfiles/**"]
                "#},
            );
            let policy = read_user_policy_file(&path).unwrap();
            let expected_vars = VarsPolicy::empty()
                .with_allow(VarNameGlobs::try_new(["MY_APP_*"]).unwrap())
                .with_deny(VarNameGlobs::try_new(["SECRET_*"]).unwrap());
            assert_eq!(policy.vars(), &expected_vars);
        }
    }
}

/// Kani proof harnesses for the [`PathDecision`] combination lattice
/// (harness set 4).
///
/// The domain is a 4-variant `Copy` enum, so every proof here is
/// **exhaustive** — Kani enumerates all 16 (or 64) input states with no
/// unwind bound and no `kani::assume`. Together the laws prove the
/// combine ALGEBRA: no permutation or regrouping of per-path decisions
/// can downgrade a deny, and a decision folded in twice cannot change
/// the outcome. They deliberately do NOT prove the WIRING that feeds
/// the algebra — that a caller actually combines both paths' decisions
/// — which is live-fire unit-test territory (see
/// `symlink_link_denied_wins_over_allowed_target` and its mirror in
/// `compose.rs`). Versus the existing truth-table tests, the proofs'
/// marginal value is robustness to change: add a fifth variant and
/// `kani::any()` covers it automatically, where a hand-written table
/// silently under-covers.
///
/// `severity` below restates the doc's precedence — `Denied` >
/// `Ignored` > `NeedsApproval` > `Allowed` — as an explicit rank so the
/// single lemma `combine == max-by-severity` can be checked. It is
/// deliberately NOT the enum's discriminant order: declaration order
/// (`NeedsApproval` last, so numerically greatest) disagrees with
/// precedence, which is exactly why [`PathDecision`] derives no `Ord`
/// and why these proofs exist.
///
/// Run: `cargo kani -p boxtypes` (or `just kani`). Kani pinned at
/// 0.68.0 in CI.
#[cfg(kani)]
mod kani_proofs {
    use super::PathDecision::{self, Allowed, Denied, Ignored, NeedsApproval};

    /// The documented precedence, as an explicit rank (higher = more
    /// restrictive). Must match the doc comment on [`PathDecision::combine`].
    fn severity(d: PathDecision) -> u8 {
        match d {
            Allowed => 0,
            NeedsApproval => 1,
            Ignored => 2,
            Denied => 3,
        }
    }

    /// The one lemma that entails the whole lattice: `combine` is
    /// exactly max-by-severity. Everything below follows from this,
    /// but the named laws are kept as separate harnesses so a future
    /// regression names the law it broke.
    #[kani::proof]
    fn combine_is_max_by_severity() {
        let a: PathDecision = kani::any();
        let b: PathDecision = kani::any();
        let c = a.combine(b);
        let expected = if severity(a) >= severity(b) { a } else { b };
        assert_eq!(c, expected);
    }

    /// "Any deny on either path wins (security first)."
    #[kani::proof]
    fn denied_is_absorbing() {
        let d: PathDecision = kani::any();
        assert_eq!(d.combine(Denied), Denied);
        assert_eq!(Denied.combine(d), Denied);
    }

    /// "Both must independently `Allowed` for the file to pass
    /// cleanly": `Allowed` is the identity, so it can never mask a
    /// stricter decision from the other path.
    #[kani::proof]
    fn allowed_is_identity() {
        let d: PathDecision = kani::any();
        assert_eq!(d.combine(Allowed), d);
        assert_eq!(Allowed.combine(d), d);
    }

    /// Order of the two paths never matters.
    #[kani::proof]
    fn combine_is_commutative() {
        let a: PathDecision = kani::any();
        let b: PathDecision = kani::any();
        assert_eq!(a.combine(b), b.combine(a));
    }

    /// Grouping never matters — folding a decision list in any tree
    /// shape yields the same outcome.
    #[kani::proof]
    fn combine_is_associative() {
        let a: PathDecision = kani::any();
        let b: PathDecision = kani::any();
        let c: PathDecision = kani::any();
        assert_eq!(a.combine(b).combine(c), a.combine(b.combine(c)));
    }

    /// Seeing the same decision twice cannot change the outcome.
    #[kani::proof]
    fn combine_is_idempotent() {
        let d: PathDecision = kani::any();
        assert_eq!(d.combine(d), d);
    }
}
