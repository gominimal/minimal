//! Lifecycle hooks: scripts run at a session's state transitions.
//!
//! A [`LifecycleHook`] holds up to four scripts and at least one is present. Each script's timeout
//! is capped at [`MAX_HOOK_TIMEOUT`], because a hook is arbitrary code from a project and an
//! unbounded timeout would let one hold a session open or block its teardown.

use std::time::Duration;

use camino::Utf8PathBuf;
use paths::ConfigRelPath;

/// Timeout applied to a hook script that doesn't declare one.
pub const DEFAULT_HOOK_TIMEOUT: Duration = Duration::from_mins(1);

/// Ceiling on a hook script's declared timeout. A larger declaration is rejected at
/// deserialization, not clamped.
pub const MAX_HOOK_TIMEOUT: Duration = Duration::from_mins(5);

/// Errors produced when constructing a [`LifecycleHook`] or a
/// [`HookScript`].
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// No hook script was provided.
    #[error(
        "at least one of on_activate, on_destroy, on_attach, or on_detach \
         must be specified"
    )]
    EmptyLifecycleHook,

    /// The removed `on_failure` transition was declared.
    #[error("`on_failure` is no longer a lifecycle transition; use `on_destroy` instead")]
    OnFailureRemoved,

    /// A script declared a timeout above [`MAX_HOOK_TIMEOUT`].
    #[error(
        "hook timeout of {got}s exceeds the maximum of {}s",
        MAX_HOOK_TIMEOUT.as_secs()
    )]
    TimeoutTooLarge { got: u64 },

    /// A script declared a zero timeout, which would kill it before it
    /// could run.
    #[error("hook timeout must be greater than zero")]
    TimeoutZero,

    /// An external script's path failed [`ConfigRelPath`]'s validation —
    /// it was absolute, or contained a `..` component.
    #[error("external hook script path: {0}")]
    Path(#[from] paths::Error),
}

/// Which flavor of script a [`HookScript`] carries. The `type` field of
/// the wire form.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HookScriptType {
    Inline,
    /// Path to a script file on disk, relative to the config directory.
    External,
}

/// The body of a lifecycle hook script: either the script itself or a path to it.
///
/// External scripts are [`ConfigRelPath`]s, so absolute paths and `..` components are rejected at
/// deserialization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookScriptBody {
    Inline(String),
    /// Path to a script file on disk, relative to its anchor.
    External(ConfigRelPath),
}

/// A script executed at one lifecycle transition, plus the timeout it runs
/// under.
///
/// Serialized as a table with `type`, `value`, and an optional `timeout` in
/// whole seconds:
///
/// ```toml
/// on_activate = { type = "inline",   value = "echo hi"  }
/// on_destroy  = { type = "external", value = "./run.sh", timeout = 120 }
/// ```
///
/// This is a struct with a `type` field, not an adjacently-tagged enum, because serde's adjacent
/// tagging silently skips any key beside the tag and content, so `timeout` would parse and do
/// nothing.
///
/// # Example
///
/// ```
/// use boxtypes::core::lifecyclehook::{HookScript, HookScriptBody, DEFAULT_HOOK_TIMEOUT};
///
/// let s: HookScript = toml::from_str("type = \"inline\"\nvalue = \"echo hi\"\n").unwrap();
/// assert!(matches!(s.body(), HookScriptBody::Inline(b) if b == "echo hi"));
/// assert_eq!(s.timeout(), DEFAULT_HOOK_TIMEOUT);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "HookScriptRepr", into = "HookScriptRepr")]
pub struct HookScript {
    body: HookScriptBody,
    timeout: Duration,
}

impl HookScript {
    /// Construct an inline script with the default timeout.
    #[must_use]
    pub fn inline(s: impl Into<String>) -> Self {
        Self {
            body: HookScriptBody::Inline(s.into()),
            timeout: DEFAULT_HOOK_TIMEOUT,
        }
    }

    /// Construct an external script with the default timeout.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Path`] if `p` is absolute or contains a `..`
    /// component; external script paths are anchored to a config directory.
    pub fn try_external(p: impl Into<Utf8PathBuf>) -> Result<Self, Error> {
        Ok(Self {
            body: HookScriptBody::External(ConfigRelPath::try_new(p)?),
            timeout: DEFAULT_HOOK_TIMEOUT,
        })
    }

    /// Override the timeout.
    ///
    /// # Errors
    ///
    /// Returns [`Error::TimeoutZero`] for a zero timeout, or
    /// [`Error::TimeoutTooLarge`] above [`MAX_HOOK_TIMEOUT`].
    pub fn with_timeout(self, timeout: Duration) -> Result<Self, Error> {
        validate_timeout(timeout)?;
        Ok(Self { timeout, ..self })
    }

    /// The script body.
    #[must_use]
    pub fn body(&self) -> &HookScriptBody {
        &self.body
    }

    /// How long the script may run before it is killed.
    #[must_use]
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Consume the script and return `(body, timeout)`.
    #[must_use]
    pub fn into_parts(self) -> (HookScriptBody, Duration) {
        (self.body, self.timeout)
    }
}

/// Reject a timeout outside `(0, MAX_HOOK_TIMEOUT]`.
fn validate_timeout(timeout: Duration) -> Result<(), Error> {
    if timeout.is_zero() {
        return Err(Error::TimeoutZero);
    }
    if timeout > MAX_HOOK_TIMEOUT {
        return Err(Error::TimeoutTooLarge {
            got: timeout.as_secs(),
        });
    }
    Ok(())
}

/// The on-the-wire (and on-disk) shape of a [`HookScript`].
///
/// A typo like `timout = 120` is an error, not a script that quietly runs with the default
/// timeout.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookScriptRepr {
    #[serde(rename = "type")]
    pub script_type: HookScriptType,
    pub value: String,
    /// Timeout in whole seconds. Absent means [`DEFAULT_HOOK_TIMEOUT`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
}

impl TryFrom<HookScriptRepr> for HookScript {
    type Error = Error;

    fn try_from(repr: HookScriptRepr) -> Result<Self, Self::Error> {
        let timeout = repr
            .timeout
            .map_or(DEFAULT_HOOK_TIMEOUT, Duration::from_secs);
        validate_timeout(timeout)?;
        let body = match repr.script_type {
            HookScriptType::Inline => HookScriptBody::Inline(repr.value),
            HookScriptType::External => {
                HookScriptBody::External(ConfigRelPath::try_new(repr.value)?)
            }
        };
        Ok(Self { body, timeout })
    }
}

impl From<HookScript> for HookScriptRepr {
    fn from(s: HookScript) -> Self {
        let (script_type, value) = match s.body {
            HookScriptBody::Inline(body) => (HookScriptType::Inline, body),
            HookScriptBody::External(path) => (HookScriptType::External, path.as_str().to_owned()),
        };
        // Only emit `timeout` when it differs from the default, so a
        // round-trip of an undeclared timeout stays undeclared.
        let timeout = (s.timeout != DEFAULT_HOOK_TIMEOUT).then_some(s.timeout.as_secs());
        Self {
            script_type,
            value,
            timeout,
        }
    }
}

/// Scripts run at a session's lifecycle transition points.
///
/// At least one of `on_activate`, `on_destroy`, `on_attach`, or `on_detach` must be set.
///
/// # Example
///
/// ```
/// use boxtypes::core::lifecyclehook::{HookScriptBody, LifecycleHook};
///
/// let src = r#"
/// on_activate = { type = "inline", value = "echo hello" }
/// on_detach   = { type = "external", value = "./cleanup.sh", timeout = 120 }
/// "#;
/// let hook: LifecycleHook = toml::from_str(src).unwrap();
/// assert!(matches!(
///     hook.on_activate().map(|s| s.body()),
///     Some(HookScriptBody::Inline(_)),
/// ));
/// assert_eq!(hook.on_detach().unwrap().timeout().as_secs(), 120);
/// assert!(toml::from_str::<LifecycleHook>("").is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(try_from = "LifecycleHookBuilder", into = "LifecycleHookBuilder")]
pub struct LifecycleHook {
    description: Option<String>,
    on_activate: Option<HookScript>,
    on_destroy: Option<HookScript>,
    on_attach: Option<HookScript>,
    on_detach: Option<HookScript>,
}

impl LifecycleHook {
    /// Returns a fresh [`LifecycleHookBuilder`].
    #[must_use]
    pub fn builder() -> LifecycleHookBuilder {
        LifecycleHookBuilder::default()
    }

    /// The hook's free-form description, if any.
    #[must_use]
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// The script to run on session activation, if any.
    #[must_use]
    pub fn on_activate(&self) -> Option<&HookScript> {
        self.on_activate.as_ref()
    }

    /// The script to run on session destruction, if any.
    #[must_use]
    pub fn on_destroy(&self) -> Option<&HookScript> {
        self.on_destroy.as_ref()
    }

    /// The script to run when a client attaches, if any.
    #[must_use]
    pub fn on_attach(&self) -> Option<&HookScript> {
        self.on_attach.as_ref()
    }

    /// The script to run when a client detaches, if any.
    #[must_use]
    pub fn on_detach(&self) -> Option<&HookScript> {
        self.on_detach.as_ref()
    }

    /// Consume the [`LifecycleHook`] and return
    /// `(description, on_activate, on_destroy, on_attach, on_detach)`.
    #[must_use]
    #[allow(clippy::type_complexity)]
    pub fn into_parts(
        self,
    ) -> (
        Option<String>,
        Option<HookScript>,
        Option<HookScript>,
        Option<HookScript>,
        Option<HookScript>,
    ) {
        (
            self.description,
            self.on_activate,
            self.on_destroy,
            self.on_attach,
            self.on_detach,
        )
    }
}

impl TryFrom<LifecycleHookBuilder> for LifecycleHook {
    type Error = Error;
    fn try_from(builder: LifecycleHookBuilder) -> Result<Self, Self::Error> {
        builder.build()
    }
}

/// Builder for [`LifecycleHook`], also its deserialization shape. Validation runs at
/// [`build`](Self::build).
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleHookBuilder {
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    on_activate: Option<HookScript>,
    #[serde(skip_serializing_if = "Option::is_none")]
    on_destroy: Option<HookScript>,
    #[serde(skip_serializing_if = "Option::is_none")]
    on_attach: Option<HookScript>,
    #[serde(skip_serializing_if = "Option::is_none")]
    on_detach: Option<HookScript>,
    /// Accepted only so [`build`](Self::build) can reject the removed `on_failure` key by name,
    /// not with a generic unknown-field error. Never serialized.
    #[serde(default, skip_serializing)]
    on_failure: Option<HookScript>,
}

impl LifecycleHookBuilder {
    /// Sets the free-form description.
    #[must_use]
    pub fn with_description(self, description: impl Into<String>) -> Self {
        Self {
            description: Some(description.into()),
            ..self
        }
    }

    /// Sets the script to run on activation.
    #[must_use]
    pub fn with_on_activate(self, on_activate: HookScript) -> Self {
        Self {
            on_activate: Some(on_activate),
            ..self
        }
    }

    /// Sets the script to run on destruction.
    #[must_use]
    pub fn with_on_destroy(self, on_destroy: HookScript) -> Self {
        Self {
            on_destroy: Some(on_destroy),
            ..self
        }
    }

    /// Sets the script to run on attach.
    #[must_use]
    pub fn with_on_attach(self, on_attach: HookScript) -> Self {
        Self {
            on_attach: Some(on_attach),
            ..self
        }
    }

    /// Sets the script to run on detach.
    #[must_use]
    pub fn with_on_detach(self, on_detach: HookScript) -> Self {
        Self {
            on_detach: Some(on_detach),
            ..self
        }
    }

    /// Consumes the builder and produces a [`LifecycleHook`].
    ///
    /// # Errors
    ///
    /// - [`Error::OnFailureRemoved`] if the removed `on_failure` key was set.
    /// - [`Error::EmptyLifecycleHook`] if none of the four transitions has
    ///   been set.
    pub fn build(self) -> Result<LifecycleHook, Error> {
        // Checked before the emptiness test: a hook whose only script is an
        // `on_failure` should say that `on_failure` is gone, not that it is
        // empty.
        if self.on_failure.is_some() {
            return Err(Error::OnFailureRemoved);
        }
        if self.on_activate.is_none()
            && self.on_destroy.is_none()
            && self.on_attach.is_none()
            && self.on_detach.is_none()
        {
            return Err(Error::EmptyLifecycleHook);
        }
        Ok(LifecycleHook {
            description: self.description,
            on_activate: self.on_activate,
            on_destroy: self.on_destroy,
            on_attach: self.on_attach,
            on_detach: self.on_detach,
        })
    }
}

impl From<LifecycleHook> for LifecycleHookBuilder {
    fn from(value: LifecycleHook) -> Self {
        Self {
            description: value.description,
            on_activate: value.on_activate,
            on_destroy: value.on_destroy,
            on_attach: value.on_attach,
            on_detach: value.on_detach,
            on_failure: None,
        }
    }
}

/// Where an external hook script lands in the session's staged-hooks directory, relative to that
/// directory's root.
///
/// The client uploads scripts under these paths and the daemon resolves them from the same inputs,
/// so the path is derived only from `(source, script path)`:
///
/// ```text
/// loadout/dev/activate.sh     ← loadout `dev`, "activate.sh"
/// project/scripts/setup.sh    ← the project, "scripts/setup.sh"
/// ```
///
/// The loadout name is validated here because a `Source` decoded from the wire carries whatever
/// the peer sent, and the daemon reads the path this returns. A name that is not a single ordinary
/// path component could climb out of the staged-hooks directory. See [`safe_path_component`].
///
/// Returns `None` for [`Source::Package`](crate::core::source::Source::Package), which cannot
/// declare hooks, and for a loadout whose name is unusable as a path component.
#[must_use]
pub fn staged_script_path(
    source: &crate::core::source::Source,
    script: &ConfigRelPath,
) -> Option<Utf8PathBuf> {
    use crate::core::source::Source;
    let prefix = match source {
        Source::UserLoadout { name } => {
            if !safe_path_component(name) {
                return None;
            }
            Utf8PathBuf::from("loadout").join(name)
        }
        Source::Project { .. } => Utf8PathBuf::from("project"),
        Source::Package { .. } => return None,
    };
    Some(prefix.join(script.as_utf8_path()))
}

/// Whether `s` is usable as a single path component that stays put: non-empty, no separators or
/// NUL, and not a relative-directory name.
///
/// The dot forms are excluded because they contain no separator and still climb or stay in place
/// when joined. The check is applied at every join, because a name decoded from the wire has not
/// been through the [`LoadoutName`](crate::core::loadout::LoadoutName) validation built on it.
#[must_use]
pub fn safe_path_component(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains(['/', '\\', '\0'])
}

impl From<crate::wire::primitives::WireHookScript> for HookScript {
    fn from(s: crate::wire::primitives::WireHookScript) -> Self {
        use crate::wire::primitives::WireHookScript as W;
        // The timeout is clamped, not rejected, so a skewed or hostile peer cannot fault a
        // composition load or exceed the cap.
        let (body, timeout_secs) = match s {
            W::Inline {
                body,
                timeout_secs: t,
            } => (HookScriptBody::Inline(body), t),
            W::External {
                path,
                timeout_secs: t,
            } => (HookScriptBody::External(path), t),
        };
        let timeout = Duration::from_secs(t_clamped(timeout_secs));
        Self { body, timeout }
    }
}

/// Clamp a peer-supplied timeout into `[1, MAX_HOOK_TIMEOUT]` seconds.
fn t_clamped(secs: u64) -> u64 {
    secs.clamp(1, MAX_HOOK_TIMEOUT.as_secs())
}

/// Fallible because the wire form may have all four callbacks absent, which
/// the builder rejects.
impl TryFrom<crate::wire::primitives::WireLifecycleHook> for LifecycleHook {
    type Error = Error;
    fn try_from(h: crate::wire::primitives::WireLifecycleHook) -> Result<Self, Self::Error> {
        let mut builder = Self::builder();
        let discarded_on_failure = h.on_failure.is_some();
        if let Some(d) = h.description.clone() {
            builder = builder.with_description(d);
        }
        if let Some(s) = h.on_activate {
            builder = builder.with_on_activate(s.into());
        }
        if let Some(s) = h.on_destroy {
            builder = builder.with_on_destroy(s.into());
        }
        if let Some(s) = h.on_attach {
            builder = builder.with_on_attach(s.into());
        }
        if let Some(s) = h.on_detach {
            builder = builder.with_on_detach(s.into());
        }
        // A v1 snapshot can still carry `on_failure`. This warns instead of rejecting, because a
        // load path must still bring the session up.
        if discarded_on_failure {
            tracing::warn!(
                description = h.description.as_deref().unwrap_or("<none>"),
                "discarding an `on_failure` script from an older composition \
                 snapshot; it has never executed — use `on_destroy`",
            );
        }
        builder.build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_loadout_name_that_is_not_a_path_component_stages_nothing() {
        use crate::core::source::Source;
        let script = ConfigRelPath::try_new("x.sh").unwrap();
        for hostile in [
            "../../../../etc",
            "..",
            ".",
            "",
            "a/b",
            r"a\b",
            "a\0b",
            "loadout/../..",
        ] {
            let source = Source::UserLoadout {
                name: hostile.to_string(),
            };
            assert_eq!(
                staged_script_path(&source, &script),
                None,
                "loadout name {hostile:?} produced a staged path",
            );
        }
    }

    #[test]
    fn a_well_formed_loadout_stages_under_its_own_name() {
        use crate::core::source::Source;
        let script = ConfigRelPath::try_new("scripts/activate.sh").unwrap();
        let source = Source::UserLoadout {
            name: "dev".to_string(),
        };
        assert_eq!(
            staged_script_path(&source, &script),
            Some(Utf8PathBuf::from("loadout/dev/scripts/activate.sh")),
        );
    }

    #[test]
    fn builder_rejects_all_none() {
        assert!(matches!(
            LifecycleHook::builder().build(),
            Err(Error::EmptyLifecycleHook),
        ));
    }

    #[test]
    fn builder_accepts_only_on_activate() {
        let hook = LifecycleHook::builder()
            .with_on_activate(HookScript::inline("a"))
            .build()
            .unwrap();
        assert!(hook.on_activate().is_some());
        assert!(hook.on_destroy().is_none());
        assert!(hook.on_attach().is_none());
        assert!(hook.on_detach().is_none());
    }

    #[test]
    fn builder_accepts_any_single_transition() {
        let cases: [fn(LifecycleHookBuilder, HookScript) -> LifecycleHookBuilder; 4] = [
            LifecycleHookBuilder::with_on_activate,
            LifecycleHookBuilder::with_on_destroy,
            LifecycleHookBuilder::with_on_attach,
            LifecycleHookBuilder::with_on_detach,
        ];
        for set in cases {
            assert!(
                set(LifecycleHook::builder(), HookScript::inline("x"))
                    .build()
                    .is_ok()
            );
        }
    }

    #[test]
    fn toml_deserializes_all_four_transitions() {
        let src = r#"
            description = "everything"
            on_activate = { type = "inline",   value = "echo activated" }
            on_destroy  = { type = "external", value = "./teardown.sh" }
            on_attach   = { type = "inline",   value = "echo attached" }
            on_detach   = { type = "external", value = "./detach.sh" }
        "#;
        let hook: LifecycleHook = toml::from_str(src).unwrap();
        assert_eq!(hook.description(), Some("everything"));
        assert!(matches!(
            hook.on_activate().map(HookScript::body),
            Some(HookScriptBody::Inline(s)) if s == "echo activated",
        ));
        assert!(matches!(
            hook.on_destroy().map(HookScript::body),
            Some(HookScriptBody::External(p)) if p.as_str() == "./teardown.sh",
        ));
        assert!(matches!(
            hook.on_attach().map(HookScript::body),
            Some(HookScriptBody::Inline(s)) if s == "echo attached",
        ));
        assert!(matches!(
            hook.on_detach().map(HookScript::body),
            Some(HookScriptBody::External(p)) if p.as_str() == "./detach.sh",
        ));
    }

    #[test]
    fn toml_deserializes_partial_hook() {
        let src = r#"
            on_activate = { type = "inline", value = "echo hi" }
        "#;
        let hook: LifecycleHook = toml::from_str(src).unwrap();
        assert!(hook.on_activate().is_some());
        assert!(hook.on_destroy().is_none());
    }

    #[test]
    fn toml_rejects_empty_hook() {
        let err = toml::from_str::<LifecycleHook>("").unwrap_err();
        assert!(
            err.to_string().contains("on_activate"),
            "expected validation error, got: {err}",
        );
    }

    #[test]
    fn timeout_is_not_silently_dropped() {
        let src = r#"on_activate = { type = "inline", value = "x", timeout = 120 }"#;
        let hook: LifecycleHook = toml::from_str(src).unwrap();
        assert_eq!(
            hook.on_activate().unwrap().timeout(),
            Duration::from_mins(2),
        );
    }

    #[test]
    fn timeout_defaults_when_absent() {
        let src = r#"on_activate = { type = "inline", value = "x" }"#;
        let hook: LifecycleHook = toml::from_str(src).unwrap();
        assert_eq!(hook.on_activate().unwrap().timeout(), DEFAULT_HOOK_TIMEOUT);
    }

    #[test]
    fn timeout_above_cap_is_rejected() {
        let over = MAX_HOOK_TIMEOUT.as_secs() + 1;
        let src = format!(r#"on_activate = {{ type = "inline", value = "x", timeout = {over} }}"#);
        let err = toml::from_str::<LifecycleHook>(&src).unwrap_err();
        assert!(
            err.to_string().contains("maximum"),
            "expected cap error, got: {err}",
        );
    }

    #[test]
    fn timeout_at_cap_is_accepted() {
        let at = MAX_HOOK_TIMEOUT.as_secs();
        let src = format!(r#"on_activate = {{ type = "inline", value = "x", timeout = {at} }}"#);
        let hook: LifecycleHook = toml::from_str(&src).unwrap();
        assert_eq!(hook.on_activate().unwrap().timeout(), MAX_HOOK_TIMEOUT);
    }

    #[test]
    fn zero_timeout_is_rejected() {
        let src = r#"on_activate = { type = "inline", value = "x", timeout = 0 }"#;
        let err = toml::from_str::<LifecycleHook>(src).unwrap_err();
        assert!(
            err.to_string().contains("greater than zero"),
            "expected zero-timeout error, got: {err}",
        );
    }

    #[test]
    fn unknown_key_in_script_table_is_rejected() {
        let src = r#"on_activate = { type = "inline", value = "x", timout = 120 }"#;
        let err = toml::from_str::<LifecycleHook>(src).unwrap_err();
        assert!(
            err.to_string().contains("timout") || err.to_string().contains("unknown field"),
            "expected unknown-field error, got: {err}",
        );
    }

    #[test]
    fn unknown_key_in_hook_table_is_rejected() {
        let src = r#"
            on_activate = { type = "inline", value = "x" }
            on_activte  = { type = "inline", value = "typo" }
        "#;
        assert!(toml::from_str::<LifecycleHook>(src).is_err());
    }

    #[test]
    fn on_failure_is_rejected_by_name() {
        let src = r#"
            on_activate = { type = "inline", value = "x" }
            on_failure  = { type = "inline", value = "old" }
        "#;
        let err = toml::from_str::<LifecycleHook>(src).unwrap_err();
        assert!(
            err.to_string().contains("on_destroy"),
            "error should name the replacement, got: {err}",
        );
    }

    #[test]
    fn lone_on_failure_reports_removal_not_emptiness() {
        let src = r#"on_failure = { type = "inline", value = "old" }"#;
        let err = toml::from_str::<LifecycleHook>(src).unwrap_err();
        assert!(
            err.to_string().contains("on_destroy"),
            "expected removal error, got: {err}",
        );
    }

    #[test]
    fn serde_round_trip_through_toml() {
        let original = LifecycleHook::builder()
            .with_description("d")
            .with_on_activate(HookScript::inline("echo hi"))
            .with_on_detach(
                HookScript::try_external("./fail.sh")
                    .unwrap()
                    .with_timeout(Duration::from_mins(2))
                    .unwrap(),
            )
            .build()
            .unwrap();

        let serialized = toml::to_string(&original).unwrap();
        let parsed: LifecycleHook = toml::from_str(&serialized).unwrap();
        assert_eq!(parsed, original);
        assert_eq!(
            parsed.on_detach().unwrap().timeout(),
            Duration::from_mins(2),
        );
    }

    #[test]
    fn hook_script_try_external_helper() {
        let s = HookScript::try_external("./run.sh").unwrap();
        assert!(matches!(s.body(), HookScriptBody::External(p) if p.as_str() == "./run.sh"));
        assert_eq!(s.timeout(), DEFAULT_HOOK_TIMEOUT);
    }

    #[test]
    fn hook_script_try_external_rejects_absolute() {
        let err = HookScript::try_external("/abs").unwrap_err();
        assert!(
            matches!(err, Error::Path(paths::Error::IsAbsolute(_))),
            "got: {err:?}"
        );
    }

    #[test]
    fn hook_script_try_external_rejects_parent_dir() {
        let err = HookScript::try_external("../escape.sh").unwrap_err();
        assert!(
            matches!(err, Error::Path(paths::Error::ContainsParentDir(_))),
            "got: {err:?}",
        );
    }

    #[test]
    fn hook_script_external_round_trips_through_toml_in_isolation() {
        #[derive(serde::Serialize, serde::Deserialize)]
        struct Wrap {
            hook: HookScript,
        }
        let original = Wrap {
            hook: HookScript::try_external("./run.sh").unwrap(),
        };
        let s = toml::to_string(&original).unwrap();
        let parsed: Wrap = toml::from_str(&s).unwrap();
        assert!(
            matches!(parsed.hook.body(), HookScriptBody::External(p) if p.as_str() == "./run.sh"),
        );
    }

    #[test]
    fn external_rejects_absolute_path_at_deserialize() {
        let src = r#"
            on_activate = { type = "external", value = "/etc/hook.sh" }
        "#;
        let err = toml::from_str::<LifecycleHook>(src).unwrap_err();
        assert!(
            err.to_string().contains("relative"),
            "expected realm error, got: {err}",
        );
    }

    #[test]
    fn external_rejects_parent_dir_at_deserialize() {
        let src = r#"
            on_activate = { type = "external", value = "../etc/hook.sh" }
        "#;
        assert!(toml::from_str::<LifecycleHook>(src).is_err());
    }

    #[test]
    fn serde_omits_unset_fields() {
        let hook = LifecycleHook::builder()
            .with_on_activate(HookScript::inline("x"))
            .build()
            .unwrap();
        let serialized = toml::to_string(&hook).unwrap();
        assert!(serialized.contains("on_activate"));
        assert!(!serialized.contains("on_destroy"));
        assert!(!serialized.contains("on_attach"));
        assert!(!serialized.contains("on_detach"));
        assert!(!serialized.contains("on_failure"));
        assert!(!serialized.contains("timeout"));
    }

    #[test]
    fn wire_timeout_is_clamped_not_rejected() {
        use crate::wire::primitives::WireHookScript;
        let s: HookScript = WireHookScript::Inline {
            body: "x".into(),
            timeout_secs: u64::MAX,
        }
        .into();
        assert_eq!(s.timeout(), MAX_HOOK_TIMEOUT);

        let s: HookScript = WireHookScript::Inline {
            body: "x".into(),
            timeout_secs: 0,
        }
        .into();
        assert_eq!(s.timeout(), Duration::from_secs(1));
    }
}
