//! Completes the record of a box that Minimal 0.7 created, at daemon start.
//!
//! Fills `project_root`, `project_name` and `entry` from the record's `project_path` and sets
//! `created_before_0_8`. A record with a project root is left alone, except that a completed
//! record with no entry has its entry tried again, because the project's `minimal.toml` may not
//! have been readable at the first start.
//!
//! The store's migration gives every 0.7 record the Box Type `session`, so a 0.7 task box is
//! told apart by its name: 0.7 named every box `min task run` created `task-<stem>-<hex>`.

use boxes::Record;

const TASK_BOX_NAME_PREFIX: &str = "task-";

const TASK_BOX_NAME_HEX_LEN: usize = 4;

const V07_NAME_COMPONENT_MAX: usize = 48;

const COMPLETION_BOUND: std::time::Duration = std::time::Duration::from_secs(2);

/// Fills the project root, name and entry of a record that has no project root, and answers
/// whether it changed the record. The name is the one a create derives from the root when the
/// client sends no name. The entry is `default` for a session, and for a task the task whose
/// sanitized name is the stem of the box's name. A field that cannot be filled stays absent.
pub(crate) fn complete_upgraded_record(record: &mut Record) -> bool {
    complete_upgraded_record_reading(record, read_project_file)
}

fn complete_upgraded_record_reading(
    record: &mut Record,
    read: impl Fn(&std::path::Path) -> Option<Vec<u8>>,
) -> bool {
    if let Some(root) = &record.project_root {
        if !record.created_before_0_8 || record.entry.is_some() {
            return false;
        }
        let root = root.clone();
        let entry = upgraded_entry(record, || read(root.as_utf8_path().as_std_path()));
        let filled = entry.is_some();
        record.entry = entry;
        return filled;
    }
    let root = record.project_path.clone();
    if record.project_name.is_none() {
        record.project_name = Some(boxes::box_name::request_project_name(
            None,
            Some(root.as_str()),
        ));
    }
    if record.entry.is_none() {
        record.entry = upgraded_entry(record, || read(root.as_utf8_path().as_std_path()));
    }
    record.project_root = Some(root);
    record.created_before_0_8 = true;
    true
}

/// The entry of a record that has none: the task its name maps back to for a box named
/// `task-<stem>-<hex>` or of the Box Type `task`, and `default` for any other session. The Box
/// Type `session` does not rule out a task, because the store's migration stamps it on every
/// 0.7 record.
fn upgraded_entry(
    record: &Record,
    project_file: impl FnOnce() -> Option<Vec<u8>>,
) -> Option<String> {
    let stem = record.name.as_deref().and_then(task_box_name_stem);
    match (record.box_type.as_deref(), stem) {
        (_, Some(stem)) => task_of_stem(&project_file()?, stem),
        (Some(boxes::TASK_BOX_TYPE), None) => None,
        (None | Some(boxes::SESSION_BOX_TYPE), None) => {
            Some(mfile::spec::DEFAULT_SESSION_ENTRY.to_string())
        }
        (Some(_), None) => None,
    }
}

/// The stem of a name of the form `task-<stem>-<hex>` with four lowercase hex digits.
fn task_box_name_stem(name: &str) -> Option<&str> {
    let rest = name.strip_prefix(TASK_BOX_NAME_PREFIX)?;
    let (stem, hex) = rest.rsplit_once('-')?;
    let is_hex = hex.len() == TASK_BOX_NAME_HEX_LEN
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (is_hex && !stem.is_empty()).then_some(stem)
}

/// The one task `project_file` declares whose name 0.7's sanitizer turns into `stem`. `None`
/// when the file does not parse or when no task or several tasks match.
fn task_of_stem(project_file: &[u8], stem: &str) -> Option<String> {
    let text = std::str::from_utf8(project_file).ok()?;
    let table: toml::Table = toml::from_str(text).ok()?;
    let tasks = table.get("tasks")?.as_table()?;
    let mut matches = tasks
        .keys()
        .filter(|task| v07_sanitize_name_component(task) == stem);
    let task = matches.next()?;
    matches.next().is_none().then(|| task.clone())
}

/// The project's `minimal.toml` under `root`, in either layout.
fn read_project_file(root: &std::path::Path) -> Option<Vec<u8>> {
    [
        root.join(mfile::MFILE_NAME),
        root.join(".minimal").join(mfile::MFILE_NAME),
    ]
    .into_iter()
    .find_map(|path| std::fs::read(path).ok())
}

/// 0.7's `sanitize_name_component`: ASCII letters and digits lowercased, `-`, `_` and `.` as
/// `-`, every other character dropped, at most 48 characters, no `-` at either end, and
/// `session` when nothing is left.
fn v07_sanitize_name_component(name: &str) -> String {
    let filtered: String = name
        .chars()
        .filter_map(|c| {
            if c.is_ascii_alphanumeric() {
                Some(c.to_ascii_lowercase())
            } else if matches!(c, '-' | '_' | '.') {
                Some('-')
            } else {
                None
            }
        })
        .take(V07_NAME_COMPONENT_MAX)
        .collect();
    let trimmed = filtered.trim_matches('-');
    if trimmed.is_empty() {
        "session".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Completes every record in `store` that has no project root, writes each one it changed and
/// answers how many it wrote. A record that cannot be read or written is logged and left as it
/// is, so the daemon still starts.
pub(crate) async fn complete_upgraded_records(store: &crate::store::StoreHandle) -> usize {
    let handles = match store.handles().await {
        Ok(handles) => handles,
        Err(error) => {
            tracing::warn!(
                %error,
                "upgrade: could not list the box records; none was completed",
            );
            return 0;
        }
    };
    let mut completed = 0;
    // Roots whose `minimal.toml` read ran past the bound. Their records are completed without
    // the read, so one stalled mount costs the start one bound, not one per box.
    let mut stalled: std::collections::BTreeSet<paths::HostAbsPath> =
        std::collections::BTreeSet::new();
    for handle in handles {
        let mut record = match handle.record().await {
            Ok(record) => record,
            Err(error) => {
                tracing::warn!(
                    session_id = %handle.id(),
                    %error,
                    "upgrade: could not read the record; it is left as it is",
                );
                continue;
            }
        };
        // The read of `minimal.toml` blocks and a stalled mount can hold it, so it runs off the
        // async worker, bounded. A record that runs past the bound is left for a later start.
        let root = record
            .project_root
            .clone()
            .unwrap_or_else(|| record.project_path.clone());
        if stalled.contains(&root) {
            if !complete_upgraded_record_reading(&mut record, |_| None) {
                continue;
            }
        } else {
            let completion = crate::traced::spawn_blocking(move || {
                let changed = complete_upgraded_record(&mut record);
                (changed, record)
            });
            record = match tokio::time::timeout(COMPLETION_BOUND, completion).await {
                Ok(Ok((true, record))) => record,
                Ok(Ok((false, _))) => continue,
                Ok(Err(error)) => {
                    tracing::warn!(
                        session_id = %handle.id(),
                        %error,
                        "upgrade: the completion of the record failed; it is left as it is",
                    );
                    continue;
                }
                Err(_elapsed) => {
                    tracing::warn!(
                        session_id = %handle.id(),
                        bound = ?COMPLETION_BOUND,
                        "upgrade: the completion of the record did not finish in time; it is left \
                         as it is",
                    );
                    stalled.insert(root);
                    continue;
                }
            };
        }
        let entry = record.entry.clone();
        let project_name = record.project_name.clone();
        if let Err(error) = handle.write(record).await {
            tracing::warn!(
                session_id = %handle.id(),
                %error,
                "upgrade: could not write the completed record; it is left as it is",
            );
            continue;
        }
        tracing::info!(
            session_id = %handle.id(),
            project_name = project_name.as_deref().unwrap_or("-"),
            entry = entry.as_deref().unwrap_or("-"),
            "upgrade: completed the record of a box created before Minimal 0.8",
        );
        completed += 1;
    }
    completed
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v07_record(name: &str, project_path: &str) -> Record {
        serde_json_lenient::from_value(serde_json_lenient::json!({
            "id": "01a18ed9-3a2c-73ca-956a-29a447fa438b",
            "name": name,
            "username": "dev",
            "project_path": project_path,
            "attrs": {},
        }))
        .unwrap()
    }

    #[test]
    fn task_box_name_stem_reads_only_the_v07_task_form() {
        assert_eq!(task_box_name_stem("task-check-all-9c1e"), Some("check-all"));
        assert_eq!(task_box_name_stem("task-build-0a2f"), Some("build"));
        assert_eq!(task_box_name_stem("webapp"), None);
        assert_eq!(task_box_name_stem("task-build"), None);
        assert_eq!(task_box_name_stem("task-build-9C1E"), None);
        assert_eq!(task_box_name_stem("task-build-9c1"), None);
        assert_eq!(task_box_name_stem("task--9c1e"), None);
        assert_eq!(task_box_name_stem("mytask-build-9c1e"), None);
    }

    #[test]
    fn v07_sanitizer_matches_the_v07_cases() {
        assert_eq!(v07_sanitize_name_component("--foo--"), "foo");
        assert_eq!(v07_sanitize_name_component("café"), "caf");
        assert_eq!(v07_sanitize_name_component("...."), "session");
        assert_eq!(v07_sanitize_name_component("my_app.dev"), "my-app-dev");
        assert_eq!(v07_sanitize_name_component("My Task!"), "mytask");
        assert_eq!(v07_sanitize_name_component(&"a".repeat(100)).len(), 48);
    }

    #[test]
    fn task_entry_maps_back_from_the_name_stem() {
        let one = b"[tasks.check_all]\ncommand = \"true\"\n[tasks.build]\ncommand = \"true\"\n";
        assert_eq!(task_of_stem(one, "check-all").as_deref(), Some("check_all"));
        assert_eq!(task_of_stem(one, "lint"), None);
        let two = b"[tasks.check_all]\ncommand = \"true\"\n[tasks.check-all]\ncommand = \"true\"\n";
        assert_eq!(task_of_stem(two, "check-all"), None);
        assert_eq!(task_of_stem(b"[tasks", "check-all"), None);
        assert_eq!(task_of_stem(b"[session]\n", "check-all"), None);
    }

    #[test]
    fn upgraded_entry_is_default_for_a_session_and_mapped_for_a_task() {
        let file = || Some(b"[tasks.check_all]\ncommand = \"true\"\n".to_vec());
        let session = v07_record("webapp", "/home/dev/webapp");
        assert_eq!(upgraded_entry(&session, file).as_deref(), Some("default"));

        let task = v07_record("task-check-all-9c1e", "/home/dev/webapp");
        assert_eq!(upgraded_entry(&task, file).as_deref(), Some("check_all"));

        let unmatched = v07_record("task-lint-9c1e", "/home/dev/webapp");
        assert_eq!(upgraded_entry(&unmatched, file), None);

        assert_eq!(upgraded_entry(&task, || None), None);

        let mut typed = v07_record("task-check-all-9c1e", "/home/dev/webapp");
        typed.box_type = Some(boxes::SESSION_BOX_TYPE.to_string());
        assert_eq!(upgraded_entry(&typed, file).as_deref(), Some("check_all"));
        typed.name = Some("webapp".to_string());
        assert_eq!(upgraded_entry(&typed, file).as_deref(), Some("default"));
        typed.box_type = Some(boxes::TASK_BOX_TYPE.to_string());
        assert_eq!(upgraded_entry(&typed, file), None);
        typed.box_type = Some("agent".to_string());
        assert_eq!(upgraded_entry(&typed, file), None);
    }

    #[test]
    fn complete_upgraded_record_fills_once_and_leaves_a_rooted_record() {
        let mut record = v07_record("webapp", "/home/dev/webapp");
        record.box_type = Some(boxes::SESSION_BOX_TYPE.to_string());
        assert!(complete_upgraded_record(&mut record));
        assert_eq!(record.box_type.as_deref(), Some(boxes::SESSION_BOX_TYPE));
        assert_eq!(
            record
                .project_root
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some("/home/dev/webapp")
        );
        assert_eq!(record.project_name.as_deref(), Some("webapp"));
        assert_eq!(record.entry.as_deref(), Some("default"));
        assert!(record.created_before_0_8);

        let before = record.clone();
        assert!(!complete_upgraded_record(&mut record));
        assert_eq!(record, before);

        let mut task = v07_record("task-check-all-9c1e", "/home/dev/webapp");
        task.box_type = Some(boxes::SESSION_BOX_TYPE.to_string());
        assert!(complete_upgraded_record(&mut task));
        assert_eq!(task.box_type.as_deref(), Some(boxes::SESSION_BOX_TYPE));

        let mut rooted = v07_record("other", "/home/dev/other");
        rooted.project_root = Some(paths::HostAbsPath::try_new("/home/dev/root").unwrap());
        let before = rooted.clone();
        assert!(!complete_upgraded_record(&mut rooted));
        assert_eq!(rooted, before);
        assert!(!rooted.created_before_0_8);
    }

    #[test]
    fn a_record_on_a_stalled_root_is_completed_without_the_read() {
        let mut task = v07_record("task-check-all-9c1e", "/home/dev/webapp");
        assert!(complete_upgraded_record_reading(&mut task, |_| None));
        assert_eq!(
            task.project_root
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some("/home/dev/webapp")
        );
        assert_eq!(task.project_name.as_deref(), Some("webapp"));
        assert_eq!(task.entry, None);

        let mut session = v07_record("webapp", "/home/dev/webapp");
        assert!(complete_upgraded_record_reading(&mut session, |_| {
            panic!("a session reads no minimal.toml")
        }));
        assert_eq!(session.entry.as_deref(), Some("default"));
    }

    #[test]
    fn an_entry_not_filled_at_the_first_start_is_tried_again() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap().to_string();
        let mut record = v07_record("task-check-all-9c1e", &root);

        assert!(complete_upgraded_record(&mut record));
        assert_eq!(
            record.project_root.as_ref().map(ToString::to_string),
            Some(root.clone())
        );
        assert_eq!(record.entry, None, "no minimal.toml yet");

        let before = record.clone();
        assert!(!complete_upgraded_record(&mut record));
        assert_eq!(record, before);

        std::fs::write(
            dir.path().join(mfile::MFILE_NAME),
            "[tasks.check_all]\ncommand = \"true\"\n",
        )
        .unwrap();
        assert!(complete_upgraded_record(&mut record));
        assert_eq!(record.entry.as_deref(), Some("check_all"));
        assert!(!complete_upgraded_record(&mut record), "filled once");
    }
}
