//! Registers a session as a Zed SSH remote (`min session setup-zed <session>`).
//!
//! Zed spawns `ssh` itself, so the session id cannot go in ssh's environment. It travels as
//! `-o SetEnv MINIMAL_SESSION_ID=<id>`, and the connection goes through our `proxy` subcommand as
//! a `ProxyCommand`.

use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};
use serde_json_lenient::{Value, json};

/// Mirrors `minimald::MINIMAL_SESSION_ID_ENV`.
pub const SESSION_ID_ENV: &str = "MINIMAL_SESSION_ID";

/// Mirrors minimald's `env::WORKSPACE_ROOT`, which the CLI cannot reference because `sandbox` is
/// Linux-only and `min` builds on macOS.
pub const WORKSPACE_ROOT: &str = "/workbench";

/// Zed reads `~/.config/zed/settings.json` on macOS as well as Linux, and honours
/// `$XDG_CONFIG_HOME` only on Linux.
pub fn default_settings_path() -> Result<PathBuf, anyhow::Error> {
    #[cfg(target_os = "linux")]
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg).join("zed").join("settings.json"));
    }
    let home = dirs::home_dir().context("cannot determine the home directory")?;
    Ok(home.join(".config").join("zed").join("settings.json"))
}

pub struct Connection {
    /// SSH host identity. Must be the host alias, because that is
    /// what the daemon keys its `known_hosts` entry on.
    pub host: String,
    /// Local login name. The daemon authenticates the *session* from
    /// `MINIMAL_SESSION_ID`, so this is only the local user ssh presents.
    pub username: String,
    pub session_id: String,
    pub proxy_command: String,
    pub host_key_opts: [String; 2],
}

impl Connection {
    /// The `SetEnv` argument that both selects the session and identifies this
    /// entry on a later upsert.
    fn set_env_arg(&self) -> String {
        format!("SetEnv {SESSION_ID_ENV}={}", self.session_id)
    }

    /// The host-key options ride along because Zed spawns a bare `ssh` with no access to our
    /// config. Without them ssh consults the user's `known_hosts`, does not find the host alias,
    /// and the connection dies on an interactive host-key prompt Zed cannot answer.
    pub fn entry(&self) -> Value {
        let [strict, known_hosts] = &self.host_key_opts;
        json!({
            "host": self.host,
            "username": self.username,
            "args": [
                "-o", self.set_env_arg(),
                "-o", format!("ProxyCommand={}", self.proxy_command),
                "-o", strict,
                "-o", known_hosts,
            ],
            "projects": [ { "paths": [WORKSPACE_ROOT] } ],
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Inserted,
    Updated,
    Unchanged,
}

/// Identity is the `SetEnv MINIMAL_SESSION_ID=<id>` argument, not the host, because every session
/// on a host shares that host's alias. An existing entry is replaced outright, so any extra project
/// directories Zed appended are dropped.
pub fn upsert(settings: &mut Value, conn: &Connection) -> Result<Outcome, anyhow::Error> {
    let obj = match settings {
        Value::Object(o) => o,
        Value::Null => {
            *settings = json!({});
            settings.as_object_mut().expect("just set to an object")
        }
        other => bail!(
            "expected the Zed settings file to hold a JSON object, found {}",
            kind_of(other)
        ),
    };

    let list = obj
        .entry("ssh_connections".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    if list.is_null() {
        *list = Value::Array(Vec::new());
    }
    let Some(list) = list.as_array_mut() else {
        bail!(
            "expected `ssh_connections` to be a JSON array, found {}",
            kind_of(list)
        );
    };

    let marker = conn.set_env_arg();
    let existing = list.iter().position(|e| has_arg(e, &marker));
    let entry = conn.entry();

    match existing {
        None => {
            list.push(entry);
            Ok(Outcome::Inserted)
        }
        Some(i) if list[i] == entry => Ok(Outcome::Unchanged),
        Some(i) => {
            list[i] = entry;
            Ok(Outcome::Updated)
        }
    }
}

fn has_arg(entry: &Value, arg: &str) -> bool {
    entry
        .get("args")
        .and_then(Value::as_array)
        .is_some_and(|args| args.iter().any(|a| a.as_str() == Some(arg)))
}

fn kind_of(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

/// Zed's settings are JSONC, so comments and trailing commas are accepted. An absent or empty file
/// is `{}`.
pub fn read_settings(path: &Path) -> Result<Value, anyhow::Error> {
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(json!({})),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    if raw.trim().is_empty() {
        return Ok(json!({}));
    }
    serde_json_lenient::from_str(&raw).with_context(|| format!("parsing {}", path.display()))
}

/// Round-tripping through [`Value`] drops comments and reorders object keys, so the previous
/// contents are kept in a `<name>.bak` copy.
pub fn write_settings(path: &Path, settings: &Value) -> Result<Option<PathBuf>, anyhow::Error> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating {}", parent.display()))?;
    }

    let backup = match std::fs::read(path) {
        Ok(prev) => {
            // Suffix the whole file name rather than replacing its extension:
            // `--settings` takes an arbitrary path, and `with_extension` would
            // turn a `settings.jsonc` into a `settings.json.bak` that both
            // mislabels the backup and can collide with a real one.
            let backup = match path.file_name() {
                Some(name) => {
                    let mut n = name.to_os_string();
                    n.push(".bak");
                    path.with_file_name(n)
                }
                None => bail!("cannot back up {}: path has no file name", path.display()),
            };
            std::fs::write(&backup, prev)
                .with_context(|| format!("writing {}", backup.display()))?;
            Some(backup)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };

    let mut rendered =
        serde_json_lenient::to_string_pretty(settings).context("serializing Zed settings")?;
    rendered.push('\n');
    std::fs::write(path, rendered).with_context(|| format!("writing {}", path.display()))?;

    Ok(backup)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn() -> Connection {
        Connection {
            host: "local-minimald0".to_string(),
            username: "tom".to_string(),
            session_id: "019f8ab5-27ba-7260-a03c-3914b9595a1a".to_string(),
            proxy_command: "'/home/tom/.local/bin/min' proxy --socket '/run/ssh.sock'".to_string(),
            host_key_opts: [
                "StrictHostKeyChecking=no".to_string(),
                "UserKnownHostsFile=/dev/null".to_string(),
            ],
        }
    }

    #[test]
    fn entry_carries_the_session_and_the_proxy() {
        let e = conn().entry();
        assert_eq!(e["host"], "local-minimald0");
        assert_eq!(e["username"], "tom");
        assert_eq!(e["projects"], json!([{"paths": ["/workbench"]}]));

        let args: Vec<&str> = e["args"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| a.as_str().unwrap())
            .collect();
        assert!(args.contains(&"SetEnv MINIMAL_SESSION_ID=019f8ab5-27ba-7260-a03c-3914b9595a1a"));
        assert!(
            args.iter()
                .any(|a| a.starts_with("ProxyCommand=") && a.contains("proxy --socket"))
        );
        assert_eq!(args.iter().filter(|a| **a == "-o").count(), args.len() / 2);
    }

    #[test]
    fn upsert_creates_the_array() {
        let mut settings = json!({"theme": "One Dark"});
        assert_eq!(upsert(&mut settings, &conn()).unwrap(), Outcome::Inserted);
        assert_eq!(settings["ssh_connections"].as_array().unwrap().len(), 1);
        assert_eq!(settings["theme"], "One Dark");
    }

    #[test]
    fn upsert_is_idempotent_for_the_same_session() {
        let mut settings = json!({});
        assert_eq!(upsert(&mut settings, &conn()).unwrap(), Outcome::Inserted);
        assert_eq!(upsert(&mut settings, &conn()).unwrap(), Outcome::Unchanged);
        assert_eq!(settings["ssh_connections"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn upsert_rewrites_a_stale_proxy_command() {
        let mut settings = json!({});
        upsert(&mut settings, &conn()).unwrap();

        let mut moved = conn();
        moved.proxy_command = "'/opt/min' proxy --socket '/run/new.sock'".to_string();
        assert_eq!(upsert(&mut settings, &moved).unwrap(), Outcome::Updated);

        let list = settings["ssh_connections"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert!(has_arg(
            &list[0],
            "ProxyCommand='/opt/min' proxy --socket '/run/new.sock'"
        ));
    }

    #[test]
    fn upsert_keeps_sessions_on_one_host_distinct() {
        let mut settings = json!({});
        upsert(&mut settings, &conn()).unwrap();

        let mut other = conn();
        other.session_id = "019f8ab5-0000-0000-0000-000000000000".to_string();
        assert_eq!(upsert(&mut settings, &other).unwrap(), Outcome::Inserted);

        assert_eq!(settings["ssh_connections"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn upsert_resets_projects_to_the_workspace_root() {
        let mut settings = json!({});
        upsert(&mut settings, &conn()).unwrap();
        settings["ssh_connections"][0]["projects"]
            .as_array_mut()
            .unwrap()
            .push(json!({"paths": ["/home/dev/notes"]}));

        let mut moved = conn();
        moved.proxy_command = "'/opt/min' proxy".to_string();
        assert_eq!(upsert(&mut settings, &moved).unwrap(), Outcome::Updated);

        assert_eq!(
            settings["ssh_connections"][0]["projects"],
            json!([{"paths": ["/workbench"]}])
        );
    }

    #[test]
    fn upsert_leaves_foreign_connections_alone() {
        let foreign = json!({"host": "build-box", "username": "ci", "projects": []});
        let mut settings = json!({"ssh_connections": [foreign.clone()]});
        upsert(&mut settings, &conn()).unwrap();

        let list = settings["ssh_connections"].as_array().unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0], foreign);
    }

    #[test]
    fn upsert_rejects_a_non_array_ssh_connections() {
        let mut settings = json!({"ssh_connections": "nope"});
        let err = upsert(&mut settings, &conn()).unwrap_err().to_string();
        assert!(err.contains("array"), "unhelpful error: {err}");
    }

    #[test]
    fn read_settings_accepts_the_jsonc_zed_ships() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("settings.json");
        std::fs::write(
            &path,
            r#"{
  // Zed's default settings file is commented throughout.
  "theme": "One Dark",
  "ssh_connections": [],
}"#,
        )
        .unwrap();

        let settings = read_settings(&path).unwrap();
        assert_eq!(settings["theme"], "One Dark");
    }

    #[test]
    fn read_settings_treats_missing_and_empty_as_empty_object() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("settings.json");
        assert_eq!(read_settings(&missing).unwrap(), json!({}));

        std::fs::write(&missing, "\n  \n").unwrap();
        assert_eq!(read_settings(&missing).unwrap(), json!({}));
    }

    #[test]
    fn write_settings_creates_the_dir_and_backs_up_what_was_there() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("zed").join("settings.json");

        assert_eq!(write_settings(&path, &json!({"a": 1})).unwrap(), None);
        assert!(path.is_file());

        let backup = write_settings(&path, &json!({"a": 2})).unwrap().unwrap();
        assert_eq!(backup, path.with_file_name("settings.json.bak"));
        assert!(
            std::fs::read_to_string(&backup)
                .unwrap()
                .contains("\"a\": 1"),
            "backup must hold the pre-write contents"
        );
        assert!(std::fs::read_to_string(&path).unwrap().contains("\"a\": 2"));
    }

    #[test]
    fn write_settings_backs_up_beside_a_non_json_name() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("settings.jsonc");

        write_settings(&path, &json!({"a": 1})).unwrap();
        let backup = write_settings(&path, &json!({"a": 2})).unwrap().unwrap();

        assert_eq!(backup, path.with_file_name("settings.jsonc.bak"));
        assert!(
            std::fs::read_to_string(&backup)
                .unwrap()
                .contains("\"a\": 1")
        );
    }

    #[test]
    fn round_trip_through_a_commented_file_stays_parseable() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("settings.json");
        std::fs::write(&path, "{\n  // keep me honest\n  \"vim_mode\": true,\n}").unwrap();

        let mut settings = read_settings(&path).unwrap();
        upsert(&mut settings, &conn()).unwrap();
        write_settings(&path, &settings).unwrap();

        let reparsed = read_settings(&path).unwrap();
        assert_eq!(reparsed["vim_mode"], true);
        assert_eq!(reparsed["ssh_connections"].as_array().unwrap().len(), 1);
    }
}
