//! Wire-form policy verdicts, sent from the client to the daemon for its pending items. Each
//! verdict carries the [`PendingId`] of its pending item, so the daemon does not rely on order.

use super::primitives::{PendingId, WireResolvedVar};

/// The client's decision about one pending variable.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WireVarVerdict {
    /// User policy or prompt approved this var. The value is included because the daemon does not
    /// have the client's env.
    Approved {
        /// Matches the corresponding `WirePendingVar::id`.
        id: PendingId,
        value: WireResolvedVar,
    },
    /// User policy or prompt rejected this var.
    Denied {
        /// Matches the corresponding `WirePendingVar::id`.
        id: PendingId,
        name: String,
    },
    /// User policy's `ignore` rule matched.
    Ignored {
        /// Matches the corresponding `WirePendingVar::id`.
        id: PendingId,
        name: String,
    },
}

/// The client's decision about one file matched by a pending attachment's source pattern.
///
/// One [`WirePendingAttachment`](super::primitives::WirePendingAttachment) can match many files, and each is
/// decided independently.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WireAttachmentVerdict {
    /// User policy or prompt approved this file.
    Approved {
        /// Matches the corresponding `WirePendingAttachment::id`.
        id: PendingId,
        /// Absolute host path of the matched file.
        host_path: paths::HostAbsPath,
        /// Sandbox-home-relative destination to stage this file at. The pending attachment carries only
        /// the base destination, shared by every file of a directory mapping, so the daemon must
        /// use this one or the files would collide.
        destination: paths::SandboxRelPath,
    },
    /// User policy or prompt rejected this file.
    Denied {
        /// Matches the corresponding `WirePendingAttachment::id`.
        id: PendingId,
        /// Absolute host path of the rejected file.
        host_path: paths::HostAbsPath,
    },
    /// User policy's `ignore` rule matched. The daemon must not copy the file.
    Ignored {
        /// Matches the corresponding `WirePendingAttachment::id`.
        id: PendingId,
        /// Absolute host path of the dropped file. Logging only.
        host_path: paths::HostAbsPath,
    },
}

/// The client's decision about one pending lifecycle hook.
///
/// Unlike a var or attachment verdict this carries no value back: the daemon already holds the hook.
/// `Denied` aborts the activation, so a refused project hook cannot leave a session that silently
/// differs from what the project asked for.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WireHookVerdict {
    /// User policy or prompt approved this hook.
    Approved {
        /// Matches the corresponding `WirePendingHook::id`.
        id: PendingId,
    },
    /// User policy or prompt refused this hook.
    Denied {
        /// Matches the corresponding `WirePendingHook::id`.
        id: PendingId,
    },
    /// User policy's `ignore` rule matched. The hook is dropped without failing the activation.
    Ignored {
        /// Matches the corresponding `WirePendingHook::id`.
        id: PendingId,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip<T>(value: &T) -> T
    where
        T: serde::Serialize + serde::de::DeserializeOwned,
    {
        let json = serde_json_lenient::to_string(value).expect("serialize");
        serde_json_lenient::from_str(&json).expect("deserialize")
    }

    #[test]
    fn var_verdict_round_trips_all_variants() {
        let cases = [
            WireVarVerdict::Approved {
                id: PendingId::new(1),
                value: WireResolvedVar {
                    name: "EDITOR".into(),
                    value: "hx".into(),
                    carries_user_data: true,
                },
            },
            WireVarVerdict::Denied {
                id: PendingId::new(2),
                name: "AWS_KEY".into(),
            },
            WireVarVerdict::Ignored {
                id: PendingId::new(3),
                name: "_TMP".into(),
            },
        ];
        for v in cases {
            assert_eq!(round_trip(&v), v);
        }
    }

    #[test]
    fn attachment_verdict_round_trips_all_variants() {
        let cases = [
            WireAttachmentVerdict::Approved {
                id: PendingId::new(1),
                host_path: paths::HostAbsPath::try_new("/home/u/.gitconfig").unwrap(),
                destination: paths::SandboxRelPath::try_new(".gitconfig").unwrap(),
            },
            WireAttachmentVerdict::Denied {
                id: PendingId::new(2),
                host_path: paths::HostAbsPath::try_new("/home/u/secret").unwrap(),
            },
            WireAttachmentVerdict::Ignored {
                id: PendingId::new(3),
                host_path: paths::HostAbsPath::try_new("/home/u/.cache").unwrap(),
            },
        ];
        for v in cases {
            assert_eq!(round_trip(&v), v);
        }
    }

    #[test]
    fn var_verdict_uses_explicit_kind_tag() {
        let v = WireVarVerdict::Denied {
            id: PendingId::new(7),
            name: "x".into(),
        };
        let json = serde_json_lenient::to_string(&v).unwrap();
        assert!(
            json.contains(r#""kind":"denied""#),
            "expected `kind` tag, got: {json}"
        );
    }
}
