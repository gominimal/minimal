//! Dynamic shell completion of box identifiers: [`complete_box_arg`] for [`ArgValueCompleter`], and
//! the hidden `min complete-session-str [<prefix>]`, which prints the same candidates one per line.
//!
//! The caller is a Tab press, so completion never autospawns the daemon (a down daemon yields no
//! candidates, because booting a VM on macOS to complete a name is not worth it), is capped at
//! [`COMPLETION_TIMEOUT`], and degrades every failure to an empty list instead of an error printed
//! over the half-typed prompt.

use std::ffi::OsStr;
use std::time::Duration;

use clap_complete::engine::{ArgValueCompleter, CompletionCandidate};
use minimald_rpc::{ListSessions, ListSessionsEntry};

use crate::GlobalArgs;

const COMPLETION_TIMEOUT: Duration = Duration::from_millis(120);

pub const COMPLETE_SESSION_STR: &str = "complete-session-str";

/// One completion candidate. zsh and fish render the description beside it, bash discards it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCandidate {
    pub value: String,
    pub description: Option<String>,
}

pub fn box_completer() -> ArgValueCompleter {
    ArgValueCompleter::new(complete_box_arg)
}

/// The completer of `min task logs`. It offers task boxes only, since a session box there ends with
/// exit 4.
pub fn task_box_completer() -> ArgValueCompleter {
    ArgValueCompleter::new(complete_task_box_arg)
}

pub fn complete_task_box_arg(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return Vec::new();
    };
    let mut global = GlobalArgs::default();
    if crate::hosts::resolve_default_provider(&mut global).is_err() {
        return Vec::new();
    }
    crate::hosts::read_provider_alias(&mut global);
    let boxes = runtime.block_on(fetch_boxes(&global)).unwrap_or_default();
    to_completion(task_candidates_from(&boxes, prefix))
}

async fn fetch_boxes(global: &GlobalArgs) -> Option<Vec<minimald_rpc::BoxListingEntry>> {
    if !crate::autospawn::is_daemon_running(global.use_minvmd(), global.minimal_dir.as_deref())
        .unwrap_or(false)
    {
        return None;
    }
    let rpc = async {
        let mut client = crate::connect_daemon(global).await.ok()?;
        crate::cmd::list_box_records(&mut client, None).await.ok()
    };
    tokio::time::timeout(COMPLETION_TIMEOUT, rpc).await.ok()?
}

pub(crate) fn task_candidates_from(
    boxes: &[minimald_rpc::BoxListingEntry],
    prefix: &str,
) -> Vec<SessionCandidate> {
    let is_task = |entry: &minimald_rpc::BoxListingEntry| {
        entry.box_type.as_deref() == Some(boxes::TASK_BOX_TYPE)
            || entry.type_root.as_deref() == Some(boxes::TASK_BOX_TYPE)
    };
    let mut candidates = Vec::new();
    for entry in boxes.iter().filter(|entry| is_task(entry)) {
        let description = entry.project_root.as_ref().map(ToString::to_string);
        if let Some(name) = &entry.name
            && name.starts_with(prefix)
        {
            candidates.push(SessionCandidate {
                value: name.clone(),
                description: description.clone(),
            });
        }
        let id = entry.box_id.to_string();
        if (entry.name.is_none() || !prefix.is_empty()) && id.starts_with(prefix) {
            candidates.push(SessionCandidate {
                value: id,
                description,
            });
        }
    }
    candidates
}

/// Drives its own current-thread runtime, because `CompleteEnv` runs before the CLI's runtime
/// exists. A non-UTF-8 prefix yields nothing.
pub fn complete_box_arg(current: &OsStr) -> Vec<CompletionCandidate> {
    let Some(prefix) = current.to_str() else {
        return Vec::new();
    };

    #[cfg(test)]
    if let Some(sessions) = test_boxes::get() {
        return to_completion(candidates_from(&sessions, prefix));
    }

    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        return Vec::new();
    };

    // clap hands a value completer only the current word, so a `--provider` or `--minimal-dir`
    // earlier in the line cannot be honoured. Candidates come from the default provider, and a
    // default that does not resolve offers nothing.
    let mut global = GlobalArgs::default();
    if crate::hosts::resolve_default_provider(&mut global).is_err() {
        return Vec::new();
    }
    crate::hosts::read_provider_alias(&mut global);
    to_completion(runtime.block_on(session_candidates(&global, prefix)))
}

fn to_completion(candidates: Vec<SessionCandidate>) -> Vec<CompletionCandidate> {
    candidates
        .into_iter()
        .map(|c| CompletionCandidate::new(c.value).help(c.description.map(Into::into)))
        .collect()
}

/// A fixed box list that [`complete_box_arg`] reads in place of the daemon. Thread-local, so
/// parallel tests do not see each other's list.
#[cfg(test)]
pub(crate) mod test_boxes {
    use std::cell::RefCell;

    use minimald_rpc::ListSessionsEntry;

    thread_local! {
        static BOXES: RefCell<Option<Vec<ListSessionsEntry>>> = const { RefCell::new(None) };
    }

    pub(crate) struct Guard(());

    impl Drop for Guard {
        fn drop(&mut self) {
            BOXES.with(|b| *b.borrow_mut() = None);
        }
    }

    pub(crate) fn set(boxes: Vec<ListSessionsEntry>) -> Guard {
        BOXES.with(|b| *b.borrow_mut() = Some(boxes));
        Guard(())
    }

    pub(super) fn get() -> Option<Vec<ListSessionsEntry>> {
        BOXES.with(|b| b.borrow().clone())
    }
}

/// The candidates for `prefix`, or an empty list when the daemon cannot be reached in time.
pub async fn session_candidates(global: &GlobalArgs, prefix: &str) -> Vec<SessionCandidate> {
    match fetch_sessions(global).await {
        Some(sessions) => candidates_from(&sessions, prefix),
        None => Vec::new(),
    }
}

async fn fetch_sessions(global: &GlobalArgs) -> Option<Vec<ListSessionsEntry>> {
    if !crate::autospawn::is_daemon_running(global.use_minvmd(), global.minimal_dir.as_deref())
        .unwrap_or(false)
    {
        return None;
    }

    let rpc = async {
        let mut client = crate::connect_daemon(global).await.ok()?;
        let response = client.oneshot_rpc::<ListSessions>(()).await.ok()?;
        Some(response.sessions)
    };

    tokio::time::timeout(COMPLETION_TIMEOUT, rpc).await.ok()?
}

fn candidates_from(sessions: &[ListSessionsEntry], prefix: &str) -> Vec<SessionCandidate> {
    let mut candidates = Vec::new();

    for entry in sessions {
        let description = describe(entry);

        if let Some(name) = &entry.name
            && name.starts_with(prefix)
        {
            candidates.push(SessionCandidate {
                value: name.clone(),
                description: description.clone(),
            });
        }

        // An ID is offered only when it is the sole way to name the session or the user has typed
        // something that could be an ID prefix, the same line `SessionLookup::parse` draws. An
        // empty prefix means the names.
        let id = entry.id.to_string();
        if (entry.name.is_none() || !prefix.is_empty()) && id.starts_with(prefix) {
            candidates.push(SessionCandidate {
                value: id,
                description,
            });
        }
    }

    candidates
}

/// The session's terminal title if it has one, else its project directory.
fn describe(entry: &ListSessionsEntry) -> Option<String> {
    if let Some(attrs) = &entry.attrs
        && let Some(title) = &attrs.title
        && !title.value.is_empty()
    {
        return Some(title.value.clone());
    }

    entry
        .project_path
        .as_ref()
        .map(|path| path.as_str().to_string())
}

/// Prints the candidates for `prefix`, one per line as `value<TAB>description`. Always succeeds,
/// because the caller is a shell.
pub async fn cmd_complete_session_str(
    global: &GlobalArgs,
    args: crate::CompleteSessionStrArgs,
) -> Result<(), anyhow::Error> {
    let prefix = args.prefix.unwrap_or_default();
    let mut out = String::new();

    for candidate in session_candidates(global, &prefix).await {
        out.push_str(&candidate.value);
        if let Some(description) = &candidate.description {
            out.push('\t');
            out.push_str(description);
        }
        out.push('\n');
    }

    // A closed stdout is ignored: a shell that has collected enough candidates closes the pipe.
    use std::io::Write as _;
    let _ = std::io::stdout().write_all(out.as_bytes());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use boxes::SessionId;

    fn entry(id: &str, name: Option<&str>) -> ListSessionsEntry {
        ListSessionsEntry {
            id: SessionId::parse_str(id).expect("valid test uuid"),
            name: name.map(str::to_string),
            project_path: None,
            status: Default::default(),
            git: None,
            host_ip_enforcement: None,
            shared_port_collisions: Vec::new(),
            attrs: None,
        }
    }

    const ID_A: &str = "019f5d80-ff86-7322-8846-18b49b6aae89";
    const ID_B: &str = "abcdef01-0000-7000-8000-000000000000";

    #[test]
    fn empty_prefix_offers_names_but_not_their_ids() {
        let sessions = [entry(ID_A, Some("mars"))];
        let got = candidates_from(&sessions, "");

        assert_eq!(
            got.iter().map(|c| c.value.as_str()).collect::<Vec<_>>(),
            ["mars"],
            "a bare Tab should list names, not pad them with 36-char UUIDs"
        );
    }

    #[test]
    fn a_nameless_session_offers_its_id_even_with_an_empty_prefix() {
        let sessions = [entry(ID_A, None)];
        let got = candidates_from(&sessions, "");

        assert_eq!(
            got.iter().map(|c| c.value.as_str()).collect::<Vec<_>>(),
            [ID_A],
            "the ID is the only way to name an unnamed session"
        );
    }

    #[test]
    fn a_typed_prefix_matches_names_and_ids_alike() {
        let sessions = [entry(ID_A, Some("mars")), entry(ID_B, Some("moon"))];

        let by_name = candidates_from(&sessions, "ma");
        assert_eq!(
            by_name.iter().map(|c| c.value.as_str()).collect::<Vec<_>>(),
            ["mars"]
        );

        let by_id = candidates_from(&sessions, "019");
        assert_eq!(
            by_id.iter().map(|c| c.value.as_str()).collect::<Vec<_>>(),
            [ID_A],
            "an ID prefix should reach the ID once the user commits to typing one"
        );
    }

    #[test]
    fn a_prefix_matching_nothing_yields_nothing() {
        let sessions = [entry(ID_A, Some("mars"))];
        assert!(candidates_from(&sessions, "zz").is_empty());
    }

    #[test]
    fn the_project_path_describes_a_session_without_a_title() {
        let mut e = entry(ID_A, Some("mars"));
        e.project_path =
            Some(paths::HostAbsPath::try_new("/home/dev/minimal").expect("absolute test path"));

        let got = candidates_from(&[e], "");
        assert_eq!(got[0].description.as_deref(), Some("/home/dev/minimal"));
    }
}
