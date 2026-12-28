//! [`WireError`], the error envelope that crosses the RPC boundary with a string summary.

/// An error sent in response to a wire-form request.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, thiserror::Error)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WireError {
    /// The client's contribution failed validation.
    #[error("invalid contribution: {message}")]
    InvalidContribution { message: String },
    /// The wire protocol version the client sent is not supported.
    #[error("unsupported protocol version {got}; daemon supports {supported}")]
    UnknownProtocolVersion { got: u32, supported: u32 },
    /// A response referenced a session id the daemon does not have, typically because the session
    /// was torn down first.
    #[error("unknown session id")]
    UnknownSessionId,
    /// The session exists but its state does not permit the operation.
    #[error("wrong session state: {what}")]
    WrongState {
        /// Why the operation is not valid in the current state. Clients log it and do not parse it.
        what: String,
    },
    /// Anything else, such as a daemon-internal bug. Clients should not retry blindly.
    #[error("internal: {message}")]
    Internal { message: String },
}

impl From<crate::core::compose::ComposeError> for WireError {
    /// Keeps the `Display` summary and drops the source chain. `InvalidWireItem`, the one variant
    /// that is bad client input, maps to [`WireError::InvalidContribution`] and every other
    /// variant to [`WireError::Internal`].
    fn from(e: crate::core::compose::ComposeError) -> Self {
        let message = e.to_string();
        match e {
            crate::core::compose::ComposeError::InvalidWireItem { .. } => {
                Self::InvalidContribution { message }
            }
            _ => Self::Internal { message },
        }
    }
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
    fn round_trips_all_variants() {
        let cases = [
            WireError::InvalidContribution {
                message: "vars[3] has no name".into(),
            },
            WireError::UnknownProtocolVersion {
                got: 99,
                supported: 1,
            },
            WireError::UnknownSessionId,
            WireError::WrongState {
                what: "session is pending; cannot exec".into(),
            },
            WireError::Internal {
                message: "fs walk failed".into(),
            },
        ];
        for e in cases {
            assert_eq!(round_trip(&e), e);
        }
    }

    #[test]
    fn uses_explicit_kind_tag() {
        let e = WireError::UnknownSessionId;
        let json = serde_json_lenient::to_string(&e).unwrap();
        assert!(
            json.contains(r#""kind":"unknown_session_id""#),
            "expected `kind` tag, got: {json}"
        );
    }

    #[test]
    fn display_formats_each_variant_readably() {
        assert_eq!(
            WireError::UnknownSessionId.to_string(),
            "unknown session id",
        );
        assert_eq!(
            WireError::UnknownProtocolVersion {
                got: 99,
                supported: 1
            }
            .to_string(),
            "unsupported protocol version 99; daemon supports 1",
        );
    }

    #[test]
    fn from_compose_error_collapses_to_internal() {
        let local = crate::core::compose::ComposeError::Aborted;
        let wire: WireError = local.into();
        assert!(
            matches!(wire, WireError::Internal { .. }),
            "expected Internal, got: {wire:?}",
        );
    }

    #[test]
    fn from_compose_error_invalid_wire_item_maps_to_invalid_contribution() {
        let local = crate::core::compose::ComposeError::InvalidWireItem {
            what: "lifecycle hook with no callbacks",
            context: "empty hook".into(),
        };
        let wire: WireError = local.into();
        assert!(
            matches!(wire, WireError::InvalidContribution { .. }),
            "expected InvalidContribution, got: {wire:?}",
        );
    }
}
