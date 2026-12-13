//! The name a create request carries. Shared by the `min` CLI and `min dash`.

use minimald_rpc::HeldNameRefusal;

/// The name a create request carries: the one the person typed, or none. With none, the daemon
/// names the box from its spec, so a front-end never invents one.
pub fn request_name(typed: Option<&str>) -> Option<String> {
    typed.map(str::to_string)
}

/// The refusal of a create whose name another box has, in any state.
pub fn held_name_refusal(error: &str) -> Option<HeldNameRefusal> {
    HeldNameRefusal::from_error(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal() -> String {
        HeldNameRefusal {
            name: "default".to_string(),
            holder: Some(
                boxes::SessionId::parse_str("0192f3c4-5d6e-7f80-9a1b-2c3d4e5f6a7b").unwrap(),
            ),
            holder_name: Some("default".to_string()),
            state: Some("stopped".to_string()),
        }
        .to_string()
    }

    #[test]
    fn no_invented_directory_hex_name() {
        assert_eq!(request_name(None), None, "no typed name, no name sent");
        assert_eq!(request_name(Some("dev")).as_deref(), Some("dev"));

        let mut request = minimald_rpc::CreateSessionRequest::new(
            String::new(),
            paths::HostAbsPath::try_new("/home/u/code/foo").unwrap(),
            boxes::NetworkMode::HostNet,
            boxes::BoxPolicy::default(),
        );
        request.config.name = request_name(None);
        assert!(
            !request.fresh_instance,
            "an untyped create does not ask for a fresh instance"
        );
        let held = held_name_refusal(&refusal()).expect("the refusal names the holder");
        assert_eq!(held.holder_name.as_deref(), Some("default"));
        assert_eq!(held.state.as_deref(), Some("stopped"));
        assert!(held_name_refusal("CreateSession failed: boom").is_none());
    }
}
