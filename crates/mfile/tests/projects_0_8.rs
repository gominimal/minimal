//! Project files that release 0.8.0 reads with no warning and no error, kept under
//! `tests/v0_8`. This release must read each of them the same way.

use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use mfile::File;
use mfile::entry::read_entries;

const KEPT: [&str; 3] = ["sessions.toml", "tasks.toml", "network.toml"];

/// Collects the text of every event that the subscriber writes.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("the buffer lock")
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Loads `name` as the `minimal.toml` of a fresh directory and returns each
/// problem the load reported: an error, a diagnostic line, or a logged warning.
fn problems(name: &str) -> Vec<String> {
    let kept = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/v0_8")
        .join(name);
    let bytes = std::fs::read(&kept).expect("the kept file reads");
    let dir = tempfile::tempdir().expect("a temporary directory");
    std::fs::write(dir.path().join("minimal.toml"), &bytes).expect("minimal.toml writes");

    let captured = Captured::default();
    let writer = captured.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();

    let mut found = Vec::new();
    tracing::subscriber::with_default(subscriber, || {
        match File::from_dir_quiet(dir.path()) {
            Ok(file) => found.extend(file.diagnostics().iter().cloned()),
            Err(refusal) => {
                found.extend(refusal.diagnostics().iter().cloned());
                found.push(format!("error: {}", refusal.error()));
            }
        }
        if let Err(error) = read_entries(&bytes) {
            found.push(format!("error reading the entries: {error}"));
        }
    });
    let logged = String::from_utf8(captured.0.lock().expect("the buffer lock").clone())
        .expect("the log is UTF-8");
    found.extend(logged.lines().map(|line| format!("log: {line}")));
    found
}

#[test]
fn projects_accepted_by_0_8_are_accepted() {
    let mut failures = Vec::new();
    for name in KEPT {
        let found = problems(name);
        if !found.is_empty() {
            failures.push(format!("tests/v0_8/{name}:\n  {}", found.join("\n  ")));
        }
    }
    assert!(
        failures.is_empty(),
        "these kept project files did not load cleanly:\n{}",
        failures.join("\n")
    );
}
