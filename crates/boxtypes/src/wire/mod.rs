//! Wire-form types for client/daemon RPC. They stay separate from the [`crate::core`] types so
//! the wire schema can change independently of the TOML loadout schema. Enums carry an explicit
//! `kind` tag and rich error sources collapse at the boundary (see [`errors`]).

pub mod errors;
pub mod policy;
pub mod primitives;
pub mod request;

#[cfg(test)]
mod tests {
    use serde::Serialize;
    use serde::de::DeserializeOwned;

    use super::policy::{WireAttachmentVerdict, WireHookVerdict, WireVarVerdict};
    use super::request::{
        BoxStep, ContributionResponse, ContributionVerdict, WireComposition, WireContribution,
    };

    /// Reads `json` as a `T` and writes it back, and fails unless the bytes are unchanged.
    fn read_and_write<T: Serialize + DeserializeOwned>(json: &str) -> T {
        let value: T = serde_json_lenient::from_str(json).expect("the message reads");
        let written = serde_json_lenient::to_string(&value).expect("the message writes");
        assert_eq!(written, json);
        value
    }

    #[test]
    fn composition_messages_read_and_write_the_same_bytes() {
        let loadout = r#"{"kind":"user_loadout","name":"dev"}"#;
        let project = r#"{"kind":"project","path":"/work/app"}"#;
        let package = r#"{"kind":"package","name":"rust"}"#;
        let hook = r#"{"on_activate":{"kind":"inline","body":"make setup","timeout_secs":30}}"#;

        let contribution: WireContribution = read_and_write(&format!(
            concat!(
                r#"{{"env_vars":[{{"var":{{"name":"EDITOR","value":"hx","carries_user_data":true}},"source":{loadout}}}],"#,
                r#""attachments":[{{"attachment":{{"host_path":"/work/app/.env","destination":"app/.env"}},"source":{project}}}],"#,
                r#""lifecycle_hooks":[{{"hook":{hook},"source":{project}}}],"#,
                r#""requested_packages":[{{"name":"rust","source":{package}}}],"#,
                r#""orientation":{{"loadouts_display":"dev"}},"#,
                r#""entry":{{"name":"default","box_type":"session","project":"/work/app","packages":["rust"]}}}}"#,
            ),
            loadout = loadout,
            project = project,
            package = package,
            hook = hook,
        ));
        assert_eq!(contribution.vars.len(), 1);
        assert_eq!(contribution.requested_packages[0].name, "rust");

        read_and_write::<ContributionResponse>(&format!(
            concat!(
                r#"{{"session_id":"00000000-0000-0000-0000-000000000001","#,
                r#""vars":[{{"id":1,"name":"RUSTC","spec":{{"kind":"inherit"}},"source":{package},"carries_user_data":true}}],"#,
                r#""attachments":[{{"id":2,"source_pattern":"$HOME/.cargo/config.toml","destination":".cargo/config.toml","source":{package}}}],"#,
                r#""lifecycle_hooks":[{{"id":3,"hook":{hook},"source":{project}}}]}}"#,
            ),
            package = package,
            project = project,
            hook = hook,
        ));

        let verdict: ContributionVerdict = read_and_write(concat!(
            r#"{"session_id":"00000000-0000-0000-0000-000000000001","#,
            r#""vars":[{"kind":"approved","id":1,"value":{"name":"RUSTC","value":"/usr/bin/rustc","carries_user_data":true}}],"#,
            r#""attachments":[{"kind":"denied","id":2,"host_path":"/home/me/.cargo/config.toml"}],"#,
            r#""lifecycle_hooks":[{"kind":"approved","id":3}]}"#,
        ));
        assert!(matches!(verdict.vars[0], WireVarVerdict::Approved { .. }));
        assert!(matches!(
            verdict.attachments[0],
            WireAttachmentVerdict::Denied { .. }
        ));
        assert!(matches!(
            verdict.lifecycle_hooks[0],
            WireHookVerdict::Approved { .. }
        ));

        read_and_write::<BoxStep>(
            r#"{"kind":"materialized","id":"00000000-0000-0000-0000-000000000001"}"#,
        );
        read_and_write::<BoxStep>(
            r#"{"kind":"fault","error":{"kind":"wrong_state","what":"the box is not composing"}}"#,
        );

        let snapshot: WireComposition = read_and_write(&format!(
            concat!(
                r#"{{"version":2,"#,
                r#""vars":[{{"var":{{"name":"EDITOR","value":"hx","carries_user_data":false}},"source":{loadout}}}],"#,
                r#""attachments":[{{"attachment":{{"host_path":"/work/app/.env","destination":"app/.env"}},"source":{project}}}],"#,
                r#""packages":[{{"name":"rust","source":{package}}}],"#,
                r#""lifecycle_hooks":[{{"hook":{hook},"source":{project}}}],"#,
                r#""orientation":{{"loadouts_display":"dev"}}}}"#,
            ),
            loadout = loadout,
            project = project,
            package = package,
            hook = hook,
        ));
        assert_eq!(
            snapshot.version,
            super::request::COMPOSITION_SNAPSHOT_VERSION
        );
    }
}
