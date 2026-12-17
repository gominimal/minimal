//! Wire-form request and response envelopes for client/daemon RPC.

use super::errors::WireError;
use super::policy::{WireAttachmentVerdict, WireHookVerdict, WireVarVerdict};
use super::primitives::{
    WireOrientation, WirePackageRef, WirePendingAttachment, WirePendingHook, WirePendingVar,
    WireProvenancedHook, WireSessionAttachment, WireSessionVar,
};
use crate::SessionId;
use crate::core::lifecyclehook::LifecycleHook;
use crate::core::primitives::{Attachments, StrictVarName, VarValue};
use std::collections::BTreeMap;

/// Snapshot format version for [`WireComposition`]. Bumped when the on-disk shape changes in a way
/// older daemons cannot tolerate. Version 1 hooks carry `on_failure`, which is dropped on load.
pub const COMPOSITION_SNAPSHOT_VERSION: u32 = 2;

/// Version of a sidecar with no `version` field. Must not track [`COMPOSITION_SNAPSHOT_VERSION`].
const LEGACY_COMPOSITION_SNAPSHOT_VERSION: u32 = 1;

/// The client's composed contribution: var values resolved, attachment sources expanded to files,
/// every item already gated by the user policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WireContribution {
    /// Variables that passed the user policy gate, carried on the wire as `env_vars`.
    #[serde(rename = "env_vars")]
    pub vars: Vec<WireSessionVar>,
    pub attachments: Vec<WireSessionAttachment>,
    pub lifecycle_hooks: Vec<WireProvenancedHook>,
    pub requested_packages: Vec<WirePackageRef>,
    #[serde(default)]
    pub orientation: WireOrientation,
    /// The `minimal.toml` entry the box comes from, expanded by the client. When present, the
    /// daemon composes the project's part of the box from it and does not read the project's
    /// `[session]` table. When `None`, the daemon composes from `[session]` alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<Box<WireBoxEntry>>,
}

/// An expanded `minimal.toml` entry: the four lists the daemon composes. The daemon still reads
/// the project's `[stack]` itself.
///
/// An absent (`None`) list leaves the daemon's own project list of that kind as it is. A present
/// list, empty or not, is the project's whole list of that kind, except `packages`, which adds
/// to the daemon's (see
/// [`SessionComposer::compose`](crate::daemon::composer::SessionComposer::compose)).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WireBoxEntry {
    /// `default`, or the `<name>` of the entry's table.
    pub name: String,
    /// `session` or `task`.
    pub box_type: String,
    /// The project root on the client host.
    pub project: paths::HostPath,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packages: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_vars: Option<BTreeMap<StrictVarName, VarValue>>,
    #[serde(default, alias = "patches", skip_serializing_if = "Option::is_none")]
    pub attachments: Option<Attachments>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle_hooks: Option<Vec<LifecycleHook>>,
}

impl WireBoxEntry {
    /// The entry `name` of `box_type` from `project`, with no lists.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        box_type: impl Into<String>,
        project: paths::HostPath,
    ) -> Self {
        Self {
            name: name.into(),
            box_type: box_type.into(),
            project,
            packages: None,
            env_vars: None,
            attachments: None,
            lifecycle_hooks: None,
        }
    }
}

/// Persisted snapshot of a [`Composition`](crate::core::compose::Composition), written as a
/// sidecar to [`record.json`](crate::store) so a restart re-applies the approved composition.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct WireComposition {
    /// Defaults to [`LEGACY_COMPOSITION_SNAPSHOT_VERSION`], not the current version.
    #[serde(default = "default_composition_version")]
    pub version: u32,
    pub vars: Vec<WireSessionVar>,
    #[serde(alias = "patches")]
    pub attachments: Vec<WireSessionAttachment>,
    pub packages: Vec<WirePackageRef>,
    pub lifecycle_hooks: Vec<WireProvenancedHook>,
    /// Defaulted so that a sidecar written before the field existed still loads.
    #[serde(default)]
    pub orientation: WireOrientation,
}

fn default_composition_version() -> u32 {
    LEGACY_COMPOSITION_SNAPSHOT_VERSION
}

impl From<&crate::core::compose::Composition> for WireComposition {
    fn from(c: &crate::core::compose::Composition) -> Self {
        Self {
            version: COMPOSITION_SNAPSHOT_VERSION,
            vars: c.vars().iter().cloned().map(Into::into).collect(),
            attachments: c.attachments().iter().cloned().map(Into::into).collect(),
            packages: c.packages().iter().cloned().map(Into::into).collect(),
            lifecycle_hooks: c
                .lifecycle_hooks()
                .iter()
                .cloned()
                .map(Into::into)
                .collect(),
            orientation: c.orientation().clone().into(),
        }
    }
}

/// Daemon to client: package- and project-sourced items that need client-side policy and prompts.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ContributionResponse {
    pub session_id: SessionId,
    pub vars: Vec<WirePendingVar>,
    pub attachments: Vec<WirePendingAttachment>,
    /// Project-declared hooks only. A loadout's hooks never reach the daemon-side pending set.
    pub lifecycle_hooks: Vec<WirePendingHook>,
}

/// Client to daemon: per-item verdicts on the [`ContributionResponse`]'s pending items.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ContributionVerdict {
    pub session_id: SessionId,
    pub vars: Vec<WireVarVerdict>,
    pub attachments: Vec<WireAttachmentVerdict>,
    /// The daemon treats a hook with no verdict as refused, so omitting the field never approves.
    #[serde(default)]
    pub lifecycle_hooks: Vec<WireHookVerdict>,
}

/// Daemon's reply to a `SubmitVerdict`: composition finalized, or a protocol-level fault.
///
/// The session is attachable only after the client uploads its attachments and calls
/// `FinalizeSession`, which promotes the record to [`Active`](crate::BoxState::Active).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BoxStep {
    /// The record is now [`Materializing`](crate::BoxState::Materializing).
    Materialized { id: SessionId },
    /// Protocol-level failure, distinct from a transport error.
    Fault {
        /// Nested under a field so its own `kind` discriminator does not collide with this
        /// enum's tag.
        error: WireError,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::primitives::{PendingId, WireResolvedVar, WireSource, WireVarSpec};

    fn round_trip<T>(value: &T) -> T
    where
        T: serde::Serialize + serde::de::DeserializeOwned,
    {
        let json = serde_json_lenient::to_string(value).expect("serialize");
        serde_json_lenient::from_str(&json).expect("deserialize")
    }

    fn session_id() -> SessionId {
        SessionId::parse_str("00000000-0000-0000-0000-000000000001").unwrap()
    }

    #[test]
    fn empty_contribution_round_trips() {
        let c = WireContribution::default();
        assert_eq!(round_trip(&c), c);
    }

    #[test]
    fn contribution_response_round_trips() {
        let r = ContributionResponse {
            session_id: session_id(),
            vars: vec![WirePendingVar {
                id: PendingId::new(1),
                name: "RUSTC".into(),
                spec: WireVarSpec::Inherit,
                source: WireSource::Package {
                    name: "rust".into(),
                },
                carries_user_data: true,
            }],
            attachments: vec![],
            lifecycle_hooks: vec![],
        };
        assert_eq!(round_trip(&r), r);
    }

    #[test]
    fn contribution_verdict_round_trips() {
        let v = ContributionVerdict {
            session_id: session_id(),
            vars: vec![WireVarVerdict::Approved {
                id: PendingId::new(1),
                value: WireResolvedVar {
                    name: "RUSTC".into(),
                    value: "/usr/bin/rustc".into(),
                    carries_user_data: true,
                },
            }],
            attachments: vec![WireAttachmentVerdict::Denied {
                id: PendingId::new(2),
                host_path: paths::HostAbsPath::try_new("/etc/secret").unwrap(),
            }],
            lifecycle_hooks: vec![WireHookVerdict::Approved {
                id: PendingId::new(3),
            }],
        };
        assert_eq!(round_trip(&v), v);
    }

    #[test]
    fn wire_attachment_serialised_names() {
        let v = ContributionVerdict {
            session_id: session_id(),
            vars: Vec::new(),
            attachments: Vec::new(),
            lifecycle_hooks: Vec::new(),
        };
        let json = serde_json_lenient::to_string(&v).unwrap();
        assert!(json.contains("\"attachments\""), "{json}");
        assert!(!json.contains("patches"), "{json}");
    }

    #[test]
    fn contribution_verdict_without_hook_field_deserializes_empty() {
        let json = format!(
            r#"{{"session_id":"{}","vars":[],"attachments":[]}}"#,
            session_id()
        );
        let v: ContributionVerdict =
            serde_json_lenient::from_str(&json).expect("legacy verdict must load");
        assert!(
            v.lifecycle_hooks.is_empty(),
            "expected empty, got {:?}",
            v.lifecycle_hooks
        );
    }

    #[test]
    fn session_step_round_trips_all_variants() {
        let materialized = BoxStep::Materialized { id: session_id() };
        let fault = BoxStep::Fault {
            error: WireError::UnknownSessionId,
        };
        assert_eq!(round_trip(&materialized), materialized);
        assert_eq!(round_trip(&fault), fault);
    }

    #[test]
    fn session_step_uses_explicit_kind_tag() {
        let s = BoxStep::Fault {
            error: WireError::UnknownSessionId,
        };
        let json = serde_json_lenient::to_string(&s).unwrap();
        assert!(
            json.contains(r#""kind":"fault""#),
            "expected `kind` tag, got: {json}"
        );
    }

    #[test]
    fn composition_snapshot_round_trips() {
        let c = WireComposition {
            version: 1,
            vars: vec![super::WireSessionVar {
                var: WireResolvedVar {
                    name: "EDITOR".into(),
                    value: "hx".into(),
                    carries_user_data: false,
                },
                source: WireSource::UserLoadout { name: "dev".into() },
            }],
            attachments: vec![],
            packages: vec![super::WirePackageRef {
                name: "helix".into(),
                source: WireSource::UserLoadout { name: "dev".into() },
            }],
            lifecycle_hooks: vec![],
            orientation: WireOrientation {
                loadouts_display: "dev".into(),
            },
        };
        assert_eq!(round_trip(&c), c);
    }

    /// A snapshot written before the rename holds its attachments under `patches`, each as
    /// `patch`. A box that restarts reads it, and the attachments stay.
    #[test]
    fn composition_snapshot_reads_the_pre_rename_keys() {
        let json = r#"{"version":2,"vars":[],"patches":[{"patch":{"host_path":"/h/src","destination":"dst"},"source":{"kind":"user_loadout","name":"dev"}}],"packages":[],"lifecycle_hooks":[]}"#;
        let c: WireComposition = serde_json_lenient::from_str(json).unwrap();
        assert_eq!(c.attachments.len(), 1);
        let written = serde_json_lenient::to_string(&c).unwrap();
        assert!(written.contains("\"attachments\""), "{written}");
        assert!(!written.contains("patch"), "{written}");
        let empty = r#"{"version":2,"vars":[],"patches":[],"packages":[],"lifecycle_hooks":[]}"#;
        let c: WireComposition = serde_json_lenient::from_str(empty).unwrap();
        assert!(c.attachments.is_empty());
    }

    #[test]
    fn composition_snapshot_defaults_version_to_one() {
        let json = r#"{"vars":[],"patches":[],"packages":[],"lifecycle_hooks":[]}"#;
        let c: WireComposition = serde_json_lenient::from_str(json).unwrap();
        assert_eq!(c.version, LEGACY_COMPOSITION_SNAPSHOT_VERSION);
        assert_ne!(c.version, COMPOSITION_SNAPSHOT_VERSION);
    }

    #[test]
    fn v1_snapshot_with_on_failure_still_loads() {
        let json = r#"{
            "version": 1,
            "vars": [], "patches": [], "packages": [],
            "lifecycle_hooks": [{
                "hook": {
                    "on_activate": {"kind": "inline", "body": "echo hi"},
                    "on_failure":  {"kind": "inline", "body": "old"}
                },
                "source": {"kind": "user_loadout", "name": "dev"}
            }]
        }"#;
        let c: WireComposition =
            serde_json_lenient::from_str(json).expect("v1 snapshot must still load");
        assert_eq!(c.version, 1);
        let hook = &c.lifecycle_hooks[0].hook;
        assert!(hook.on_activate.is_some());
        assert!(hook.description.is_none());
    }

    #[test]
    fn written_snapshot_carries_current_version() {
        let composition =
            crate::core::compose::Composition::from_daemon_passthrough(Vec::new(), Vec::new());
        let wire = WireComposition::from(&composition);
        assert_eq!(wire.version, COMPOSITION_SNAPSHOT_VERSION);
        assert_ne!(wire.version, LEGACY_COMPOSITION_SNAPSHOT_VERSION);
    }

    #[test]
    fn orientation_field_defaults_when_absent() {
        let json =
            r#"{"env_vars":[],"attachments":[],"lifecycle_hooks":[],"requested_packages":[]}"#;
        let c: WireContribution = serde_json_lenient::from_str(json).unwrap();
        assert_eq!(c.orientation, WireOrientation::default());
        assert!(
            c.orientation.loadouts_display.is_empty(),
            "expected empty, got {:?}",
            c.orientation.loadouts_display
        );

        let json = r#"{"vars":[],"patches":[],"packages":[],"lifecycle_hooks":[]}"#;
        let c: WireComposition = serde_json_lenient::from_str(json).unwrap();
        assert_eq!(c.orientation, WireOrientation::default());
    }

    #[test]
    fn contribution_orientation_round_trips() {
        let c = WireContribution {
            vars: vec![],
            attachments: vec![],
            lifecycle_hooks: vec![],
            requested_packages: vec![],
            orientation: WireOrientation {
                loadouts_display: "default".into(),
            },
            entry: None,
        };
        assert_eq!(round_trip(&c), c);
    }

    #[test]
    fn contribution_entry_round_trips_keeping_absent_lists_apart() {
        let mut entry = WireBoxEntry::new(
            "default",
            "session",
            paths::HostAbsPath::try_new("/work/project").unwrap().into(),
        );
        entry.packages = Some(vec!["ripgrep".into()]);
        entry.lifecycle_hooks = Some(Vec::new());
        let c = WireContribution {
            entry: Some(Box::new(entry)),
            ..WireContribution::default()
        };
        let back = round_trip(&c);
        assert_eq!(back, c);
        let back = back.entry.unwrap();
        assert_eq!(back.env_vars, None);
        assert_eq!(back.lifecycle_hooks, Some(Vec::new()));

        let json =
            r#"{"env_vars":[],"attachments":[],"lifecycle_hooks":[],"requested_packages":[]}"#;
        let c: WireContribution = serde_json_lenient::from_str(json).unwrap();
        assert_eq!(c.entry, None);
    }

    #[test]
    fn wire_box_entry_carries_one_env_vars_table() {
        let mut entry = WireBoxEntry::new(
            "default",
            "session",
            paths::HostAbsPath::try_new("/work/project").unwrap().into(),
        );
        entry.env_vars = Some(BTreeMap::from([
            (
                StrictVarName::try_new("EDITOR").unwrap(),
                VarValue::specified("vi"),
            ),
            (
                StrictVarName::try_new("http_proxy").unwrap(),
                VarValue::specified("http://proxy:3128"),
            ),
        ]));
        let c = WireContribution {
            entry: Some(Box::new(entry)),
            ..WireContribution::default()
        };
        let json = serde_json_lenient::to_value(&c).unwrap();
        assert!(json.get("env_vars").is_some(), "got: {json}");
        assert!(json.get("vars").is_none(), "got: {json}");
        let wire_entry = &json["entry"];
        assert_eq!(wire_entry["env_vars"]["EDITOR"], "vi");
        assert!(wire_entry["env_vars"].get("http_proxy").is_some());
        assert!(wire_entry.get("vars").is_none(), "got: {wire_entry}");
        assert!(
            wire_entry.get("vars_lenient").is_none(),
            "got: {wire_entry}"
        );
        assert_eq!(round_trip(&c), c);
    }
}
