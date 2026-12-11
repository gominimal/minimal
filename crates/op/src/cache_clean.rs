//! Deletes stale cache entries and the execution directories left behind by exited processes.
//! The caller supplies the entries to keep and the directories to sweep, so no project context is
//! needed.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use anyhow::anyhow;
use common::SpecHash;
use futures::channel::mpsc::UnboundedSender;
use lcache::{Cache, LocalDir};

use crate::Error;

/// A kind of execution directory [`CleanCache`] sweeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleKind {
    Sandbox,
    Task,
    TempDir,
}

impl StaleKind {
    fn label(self) -> &'static str {
        match self {
            StaleKind::Sandbox => "sandbox",
            StaleKind::Task => "task",
            StaleKind::TempDir => "tempdir",
        }
    }
}

/// Progress emitted while cleaning. [`CleanCache`] never prints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CleanEvent {
    /// A cache entry was deleted. `name` is absent when its metadata could not be read.
    Deleted {
        hash: SpecHash,
        name: Option<String>,
    },
    Swept {
        kind: StaleKind,
        name: String,
    },
}

impl CleanEvent {
    /// This event as one log line.
    pub fn render(&self) -> String {
        match self {
            CleanEvent::Deleted { hash, name } => match name {
                Some(name) => format!("Deleting {} [{}]", name, hash.0),
                None => format!("Deleting Object [{}]", hash.0),
            },
            CleanEvent::Swept { kind, name } => {
                format!("Cleaning up stale {} {}", kind.label(), name)
            }
        }
    }
}

/// What a run of [`CleanCache`] removed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CleanReport {
    pub entries: usize,
    pub dirs: usize,
}

/// Deletes cache entries whose last recorded read and last write are both older than
/// `older_than`, then removes the leftover execution directories under `sweep` whose owner is
/// gone. An entry with neither time is deleted too.
///
/// Entries in `keep` and directories stamped with `daemon_id` are never touched.
pub struct CleanCache {
    pub older_than: Duration,
    pub keep: HashSet<SpecHash>,
    pub sweep: Vec<(StaleKind, PathBuf)>,
    /// The caller's own `daemon_id`. Directories stamped with it are live work, see
    /// [`owner_is_gone`].
    pub daemon_id: Option<String>,
    /// A hung-up receiver never fails the clean.
    pub events: Option<UnboundedSender<CleanEvent>>,
}

impl CleanCache {
    /// Runs the clean. Every step is blocking filesystem work, so an async
    /// caller should `spawn_blocking` this.
    #[tracing::instrument(skip_all, fields(older_than = ?self.older_than), err)]
    pub fn run(&self, cache: &Cache<LocalDir>) -> Result<CleanReport, Error> {
        let cutoff = SystemTime::now()
            .checked_sub(self.older_than)
            .ok_or_else(|| {
                anyhow!(
                    "`older_than` of {:?} reaches back past the unix epoch",
                    self.older_than
                )
            })?;

        let atimes = cache
            .atimes()
            .map_err(|e| anyhow!("reading the cache's access log: {e}"))?;

        // Collected up front: deleting an entry removes the directory `iter_entries` is walking.
        //
        // An entry is judged by the newer of its last read and its directory's mtime, which is
        // when it was written. Writing records no read, and the access log keeps a hash after its
        // entry is deleted, so a rebuilt entry can carry an old read. An entry with neither time
        // goes.
        let stale: Vec<SpecHash> = cache
            .iter_entries()
            .filter(|hash| !self.keep.contains(hash))
            .filter(|hash| {
                let last = match (atimes.last_read(hash), written_at(cache, hash)) {
                    (Some(r), Some(w)) => Some(r.max(w)),
                    (r, w) => r.or(w),
                };
                last.is_none_or(|last| last < cutoff)
            })
            .collect();

        let mut report = CleanReport::default();
        for hash in stale {
            let name = cache
                .read_meta(&hash)
                .ok()
                .map(|meta| meta.inner.to_string());
            self.emit(CleanEvent::Deleted {
                hash: hash.clone(),
                name,
            });
            cache.invalidate_dir(&hash)?;
            report.entries += 1;
        }

        // Liveness is `/proc/<pid>`, so without procfs every directory looks
        // orphaned. Skip the sweep there rather than delete live state.
        if !self.sweep.is_empty() && !Path::new("/proc/self").exists() {
            tracing::warn!("no procfs mounted; skipping the stale-directory sweep");
            return Ok(report);
        }

        for (kind, dir) in &self.sweep {
            report.dirs += self.sweep_dir(*kind, dir)?;
        }

        Ok(report)
    }

    /// Removes every subdirectory of `dir` whose trailing `-<owner>` names an
    /// owner that is gone, returning how many went.
    fn sweep_dir(&self, kind: StaleKind, dir: &Path) -> Result<usize, Error> {
        let now = SystemTime::now();
        let mut removed = 0;
        for entry in
            std::fs::read_dir(dir).map_err(|e| anyhow!("reading {}: {e}", dir.display()))?
        {
            let entry = entry.map_err(|e| anyhow!("reading an entry of {}: {e}", dir.display()))?;
            let name = entry.file_name();
            // A name that isn't utf-8 can't carry the `-<owner>` suffix either.
            let Some(name) = name.to_str() else { continue };
            // Only a build sandbox is judged by age: its build ends within
            // hours. A task directory holds a box's env, which can sit
            // untouched for days while still in use, so its age says nothing.
            // A sandbox's age is the newest time anywhere in it, not its own
            // directory's: a long build writes deep inside and leaves the top
            // level's time alone. The walk runs only for a name that could
            // otherwise go, and stops at the first recent entry.
            let path = entry.path();
            let last_touched = || match kind {
                StaleKind::Sandbox => {
                    newest_modified(&path, SystemTime::now, now.checked_sub(FOREIGN_OWNER_IDLE)?)
                }
                StaleKind::Task | StaleKind::TempDir => None,
            };
            if !owner_is_gone(name, self.daemon_id.as_deref(), last_touched, now) {
                continue;
            }

            self.emit(CleanEvent::Swept {
                kind,
                name: name.to_string(),
            });
            common::remove_dir_all(entry.path())
                .map_err(|e| anyhow!("removing {}: {e}", entry.path().display()))?;
            removed += 1;
        }

        Ok(removed)
    }

    fn emit(&self, event: CleanEvent) {
        if let Some(tx) = &self.events {
            let _ = tx.unbounded_send(event);
        }
    }
}

/// How long a directory stamped with another daemon's id must sit untouched before it is
/// reclaimed. Another live daemon's build finishes within hours, a dead daemon's stamp never
/// changes, and there is no way to ask the other daemon.
const FOREIGN_OWNER_IDLE: Duration = Duration::from_secs(3 * 24 * 60 * 60);

/// When the cache entry with `hash` was last written: its directory's modification time, which
/// `PendingDir::finalize` stamps. `None` when that cannot be read.
fn written_at(cache: &Cache<LocalDir>, hash: &SpecHash) -> Option<SystemTime> {
    std::fs::metadata(cache.entry_path(hash))
        .and_then(|m| m.modified())
        .ok()
}

/// The newest modification time of `root` or anything under it, or `None` when `root` or an entry
/// under it can't be read (one that vanished mid-walk is a sign of life). A directory the caller
/// may not list is skipped, its own time still counted. The walk stops at the first time at or
/// after `stop_at` and never follows a symlink or crosses onto another filesystem.
fn newest_modified(
    root: &Path,
    clock: impl Fn() -> SystemTime,
    stop_at: SystemTime,
) -> Option<SystemTime> {
    use std::os::unix::fs::MetadataExt as _;

    // A time past the clock is no evidence of life: a tarball keeps upstream
    // dates, some of them in the future, and a clock stepped back leaves the
    // same. Counting one would keep a dead daemon's sandbox for good. The
    // clock is read after each metadata read, not once when the sweep starts:
    // a live daemon can write a file in between, and that time is real.
    let seen = |t: SystemTime| {
        if t > clock() {
            SystemTime::UNIX_EPOCH
        } else {
            t
        }
    };
    let meta = std::fs::symlink_metadata(root).ok()?;
    let dev = meta.dev();
    let mut newest = seen(meta.modified().ok()?);
    let mut dirs = if meta.is_dir() {
        vec![root.to_path_buf()]
    } else {
        Vec::new()
    };
    while let Some(dir) = dirs.pop() {
        if newest >= stop_at {
            break;
        }
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => continue,
            Err(_) => return None,
        };
        for entry in entries {
            let entry = entry.ok()?;
            // `DirEntry::metadata` does not follow a symlink.
            let meta = entry.metadata().ok()?;
            newest = newest.max(seen(meta.modified().ok()?));
            if meta.is_dir() && meta.dev() == dev {
                dirs.push(entry.path());
            }
        }
    }
    Some(newest)
}

/// Whether `name`'s trailing `-<owner>` marks work nobody is doing any more.
///
/// The stamp is a pid, or the `daemon_id` of the daemon the work ran under
/// (`sandbox::Config::daemon_id`). So:
///
/// - our own `daemon_id`: never. The id is random alphanumeric and can be all digits, which reads
///   as a plausible dead pid, so without this check a daemon reclaims its own sandbox.
/// - a pid with no `/proc` entry: gone.
/// - another daemon's id, judged by a daemon (`daemon_id` is set), on a directory `sandbox` named
///   (`<name>-<timestamp>-<attempt>-<id>`) whose `last_touched` time is [`FOREIGN_OWNER_IDLE`] or
///   more before `now`: gone. Every daemon gets a fresh id, so a restart leaves sandboxes stamped
///   with an id nobody clears. No file says whether another daemon id is still running, so the
///   newest time anywhere in the sandbox stands in, because a live build writes inside it.
///   `last_touched` is asked only here, as it may walk the whole sandbox. It answers `None` for a
///   directory that must not be judged by age, or whose age can't be told.
/// - anything else, such as a live pid, a recent foreign id or an unstamped name: left alone.
fn owner_is_gone(
    name: &str,
    daemon_id: Option<&str>,
    last_touched: impl FnOnce() -> Option<SystemTime>,
    now: SystemTime,
) -> bool {
    let Some((_, owner)) = name.rsplit_once('-') else {
        return false;
    };
    if Some(owner) == daemon_id {
        return false;
    }
    if owner.parse::<u32>().is_err() {
        let mut stamp = name.rsplitn(4, '-').skip(1);
        let sandbox_named = stamp.next().is_some_and(|a| a.parse::<u32>().is_ok())
            && stamp.next().is_some_and(|t| t.parse::<u64>().is_ok());
        return daemon_id.is_some()
            && sandbox_named
            && last_touched()
                .and_then(|m| now.duration_since(m).ok())
                .is_some_and(|idle| idle >= FOREIGN_OWNER_IDLE);
    }

    matches!(std::fs::exists(format!("/proc/{owner}")), Ok(false))
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use lcache::{EntryMeta, FileSystem, MetaInner};
    use tempfile::TempDir;

    use super::*;

    fn hash(n: u8) -> SpecHash {
        SpecHash::from_bytes([n; 32])
    }

    fn write_entry(cache: &Cache<LocalDir>, hash: &SpecHash, name: &str) {
        let w = cache.write_dir(hash).unwrap();
        w.open_write("f").unwrap().write_all(b"x").unwrap();
        w.finalize(EntryMeta {
            inner: MetaInner::Spec(name.to_string()),
            fetched: false,
            ..Default::default()
        })
        .unwrap();
    }

    /// Records reads in the access log's record format: 32 bytes of hash followed by 8 big-endian
    /// bytes of epoch seconds.
    fn record_reads(dir: &Path, reads: &[(SpecHash, u64)]) {
        // A tracker file name no `Cache` will hold open (those are pid % 32, climbing on
        // contention).
        let mut f = std::fs::File::create(dir.join("alog").join("900.v1")).unwrap();
        for (hash, epoch_secs) in reads {
            f.write_all(hash.as_bytes()).unwrap();
            f.write_all(&epoch_secs.to_be_bytes()).unwrap();
        }
    }

    fn secs_ago(d: Duration) -> u64 {
        SystemTime::now()
            .checked_sub(d)
            .unwrap()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn backdate_entry(cache: &Cache<LocalDir>, hash: &SpecHash, ago: Duration) {
        let then = SystemTime::now().checked_sub(ago).unwrap();
        std::fs::File::open(cache.entry_path(hash))
            .unwrap()
            .set_modified(then)
            .unwrap();
    }

    #[test]
    fn deletes_only_unused_unkept_entries() {
        let tmp = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp.path()).unwrap();

        let (recent, old, never_read, kept, fresh, rebuilt) =
            (hash(1), hash(2), hash(3), hash(4), hash(5), hash(6));
        for (h, name) in [
            (&recent, "recent"),
            (&old, "old"),
            (&never_read, "never-read"),
            (&kept, "kept"),
            (&fresh, "fresh"),
            (&rebuilt, "rebuilt"),
        ] {
            write_entry(&cache, h, name);
        }
        record_reads(
            tmp.path(),
            &[
                (recent.clone(), secs_ago(Duration::from_secs(60 * 60))),
                (
                    old.clone(),
                    secs_ago(Duration::from_secs(30 * 24 * 60 * 60)),
                ),
                (
                    kept.clone(),
                    secs_ago(Duration::from_secs(30 * 24 * 60 * 60)),
                ),
                (
                    rebuilt.clone(),
                    secs_ago(Duration::from_secs(30 * 24 * 60 * 60)),
                ),
            ],
        );
        backdate_entry(&cache, &recent, Duration::from_secs(30 * 24 * 60 * 60));
        backdate_entry(&cache, &old, Duration::from_secs(30 * 24 * 60 * 60));
        backdate_entry(&cache, &kept, Duration::from_secs(30 * 24 * 60 * 60));
        backdate_entry(&cache, &never_read, Duration::from_secs(30 * 24 * 60 * 60));

        let report = CleanCache {
            older_than: Duration::from_secs(14 * 24 * 60 * 60),
            keep: HashSet::from([kept.clone()]),
            sweep: vec![],
            daemon_id: None,
            events: None,
        }
        .run(&cache)
        .unwrap();

        assert_eq!(
            report,
            CleanReport {
                entries: 2,
                dirs: 0
            }
        );
        let mut left: Vec<SpecHash> = cache.iter_entries().collect();
        left.sort();
        let mut want = vec![recent, kept, fresh, rebuilt];
        want.sort();
        assert_eq!(left, want);
    }

    #[test]
    fn clean_keeps_an_unread_entry_written_after_the_cutoff() {
        let tmp = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp.path()).unwrap();
        let (fresh, aged) = (hash(1), hash(2));
        write_entry(&cache, &fresh, "fresh");
        let w = cache.write_dir(&aged).unwrap();
        w.open_write("f").unwrap().write_all(b"x").unwrap();
        w.finalize(EntryMeta {
            inner: MetaInner::Spec("aged".to_string()),
            fetched: false,
            epoch_millis: u128::from(secs_ago(Duration::from_secs(30 * 24 * 60 * 60))) * 1000,
            ..Default::default()
        })
        .unwrap();
        backdate_entry(&cache, &aged, Duration::from_secs(30 * 24 * 60 * 60));

        let report = CleanCache {
            older_than: Duration::from_secs(14 * 24 * 60 * 60),
            keep: HashSet::new(),
            sweep: vec![],
            daemon_id: None,
            events: None,
        }
        .run(&cache)
        .unwrap();

        assert_eq!(
            report,
            CleanReport {
                entries: 1,
                dirs: 0
            }
        );
        assert_eq!(cache.iter_entries().collect::<Vec<_>>(), vec![fresh]);
    }

    #[test]
    fn clean_keeps_a_fresh_entry_whose_tree_carries_an_old_mtime() {
        let tmp = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp.path()).unwrap();
        let h = hash(1);
        let w = cache.write_dir(&h).unwrap();
        w.open_write("f").unwrap().write_all(b"x").unwrap();
        let then = SystemTime::now()
            .checked_sub(Duration::from_secs(30 * 24 * 60 * 60))
            .unwrap();
        std::fs::File::open(w.path())
            .unwrap()
            .set_modified(then)
            .unwrap();
        w.finalize(EntryMeta {
            inner: MetaInner::Spec("old-tree".to_string()),
            fetched: false,
            ..Default::default()
        })
        .unwrap();

        let report = CleanCache {
            older_than: Duration::from_secs(14 * 24 * 60 * 60),
            keep: HashSet::new(),
            sweep: vec![],
            daemon_id: None,
            events: None,
        }
        .run(&cache)
        .unwrap();

        assert_eq!(report, CleanReport::default());
        assert_eq!(cache.iter_entries().collect::<Vec<_>>(), vec![h]);
    }

    #[test]
    fn reports_deletions_as_events() {
        let tmp = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp.path()).unwrap();
        let gone = hash(7);
        write_entry(&cache, &gone, "curl");
        backdate_entry(&cache, &gone, Duration::from_secs(30 * 24 * 60 * 60));

        let (tx, mut rx) = futures::channel::mpsc::unbounded();
        CleanCache {
            older_than: Duration::from_secs(1),
            keep: HashSet::new(),
            sweep: vec![],
            daemon_id: None,
            events: Some(tx),
        }
        .run(&cache)
        .unwrap();

        let event = rx.try_recv().unwrap();
        assert_eq!(
            event,
            CleanEvent::Deleted {
                hash: gone.clone(),
                name: Some("package curl".to_string()),
            }
        );
        assert_eq!(
            event.render(),
            format!("Deleting package curl [{}]", gone.0)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sweeps_only_directories_whose_owner_exited() {
        let tmp = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp.path()).unwrap();
        let sandboxes = tmp.path().join("sandboxes");

        // A pid no process can hold: pid 0 is the scheduler, never a /proc entry.
        let dead = sandboxes.join("build-0");
        let live = sandboxes.join(format!("build-{}", std::process::id()));
        let unowned = sandboxes.join("build-scratch");
        for dir in [&dead, &live, &unowned] {
            std::fs::create_dir_all(dir).unwrap();
        }

        let (tx, mut rx) = futures::channel::mpsc::unbounded();
        let report = CleanCache {
            older_than: Duration::from_secs(1),
            keep: HashSet::new(),
            sweep: vec![(StaleKind::Sandbox, sandboxes.clone())],
            daemon_id: None,
            events: Some(tx),
        }
        .run(&cache)
        .unwrap();

        assert_eq!(
            report,
            CleanReport {
                entries: 0,
                dirs: 1
            }
        );
        assert!(!dead.exists());
        assert!(live.exists());
        assert!(unowned.exists());

        let event = rx.try_recv().unwrap();
        assert_eq!(
            event,
            CleanEvent::Swept {
                kind: StaleKind::Sandbox,
                name: "build-0".to_string(),
            }
        );
        assert_eq!(event.render(), "Cleaning up stale sandbox build-0");
    }

    /// A sandbox stamped with another daemon's id goes once it has sat
    /// untouched past `FOREIGN_OWNER_IDLE`: a dead daemon's stamp never
    /// changes again. The same sandbox fresh stays,
    /// and so does our own, however old.
    #[cfg(target_os = "linux")]
    #[test]
    fn sweeps_another_daemons_sandboxes_once_idle() {
        let tmp = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp.path()).unwrap();
        let sandboxes = tmp.path().join("sandboxes");
        let daemon_id = "zyxwv";

        let foreign_old = sandboxes.join("build-1700000000-0-abcde");
        let foreign_fresh = sandboxes.join("build-1700000001-0-abcde");
        let ours_old = sandboxes.join(format!("build-1700000000-0-{daemon_id}"));
        let four_days_ago = SystemTime::now() - Duration::from_secs(4 * 24 * 60 * 60);
        for dir in [&foreign_old, &foreign_fresh, &ours_old] {
            std::fs::create_dir_all(dir).unwrap();
            std::fs::write(dir.join("f"), b"x").unwrap();
        }
        // After the writes above, which would bump the directory's mtime. The file inside too,
        // because a sandbox's age is its newest entry's.
        for dir in [&foreign_old, &ours_old] {
            for path in [dir.join("f"), dir.to_path_buf()] {
                std::fs::File::open(path)
                    .unwrap()
                    .set_modified(four_days_ago)
                    .unwrap();
            }
        }

        let report = CleanCache {
            older_than: Duration::from_secs(1),
            keep: HashSet::new(),
            sweep: vec![(StaleKind::Sandbox, sandboxes.clone())],
            daemon_id: Some(daemon_id.to_string()),
            events: None,
        }
        .run(&cache)
        .unwrap();

        assert_eq!(
            report,
            CleanReport {
                entries: 0,
                dirs: 1
            }
        );
        assert!(!foreign_old.exists(), "a dead daemon's idle sandbox goes");
        assert!(foreign_fresh.exists(), "a fresh foreign sandbox stays");
        assert!(ours_old.exists(), "our own sandbox stays, however old");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn keeps_a_foreign_sandbox_written_deep_inside() {
        let tmp = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp.path()).unwrap();
        let sandboxes = tmp.path().join("sandboxes");

        let live = sandboxes.join("build-1700000000-0-abcde");
        let deep = live.join("work").join("target").join("debug");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("out.o"), b"x").unwrap();
        let four_days_ago = SystemTime::now() - Duration::from_secs(4 * 24 * 60 * 60);
        // Every directory is old; only the file the build just wrote is new.
        for dir in [
            deep.clone(),
            live.join("work").join("target"),
            live.join("work"),
            live.clone(),
        ] {
            std::fs::File::open(dir)
                .unwrap()
                .set_modified(four_days_ago)
                .unwrap();
        }

        let report = CleanCache {
            older_than: Duration::from_secs(1),
            keep: HashSet::new(),
            sweep: vec![(StaleKind::Sandbox, sandboxes.clone())],
            daemon_id: Some("zyxwv".to_string()),
            events: None,
        }
        .run(&cache)
        .unwrap();

        assert_eq!(
            report,
            CleanReport {
                entries: 0,
                dirs: 0
            }
        );
        assert!(live.exists(), "a sandbox written inside recently stays");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn newest_modified_looks_inside() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("sb");
        let deep = root.join("a").join("b");
        std::fs::create_dir_all(&deep).unwrap();
        std::fs::write(deep.join("f"), b"x").unwrap();
        let old = SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60);
        // Whole seconds, so a filesystem with coarse times stores it exactly.
        let day_ago = SystemTime::now() - Duration::from_secs(24 * 60 * 60);
        let newer = SystemTime::UNIX_EPOCH
            + Duration::from_secs(
                day_ago
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            );
        for path in [deep.join("f"), deep.clone(), root.join("a"), root.clone()] {
            std::fs::File::open(path)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        std::fs::File::open(deep.join("f"))
            .unwrap()
            .set_modified(newer)
            .unwrap();

        let now = SystemTime::now();
        let far_future = now + Duration::from_secs(3600);
        assert_eq!(
            newest_modified(&root, SystemTime::now, far_future),
            Some(newer)
        );
        assert_eq!(
            newest_modified(&tmp.path().join("missing"), SystemTime::now, far_future),
            None
        );

        // A file dated past `now` counts for nothing.
        std::fs::write(deep.join("future"), b"y").unwrap();
        std::fs::File::open(deep.join("future"))
            .unwrap()
            .set_modified(now + Duration::from_secs(30 * 24 * 60 * 60))
            .unwrap();
        std::fs::File::open(&deep)
            .unwrap()
            .set_modified(old)
            .unwrap();
        assert_eq!(
            newest_modified(&root, SystemTime::now, far_future),
            Some(newer)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn newest_modified_keeps_a_write_made_during_the_sweep() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("sb");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("f"), b"x").unwrap();
        // Whole seconds, so a filesystem with coarse times stores it exactly.
        let sweep_start = SystemTime::UNIX_EPOCH
            + Duration::from_secs(
                (SystemTime::now() - Duration::from_secs(10 * 24 * 60 * 60))
                    .duration_since(SystemTime::UNIX_EPOCH)
                    .unwrap()
                    .as_secs(),
            );
        let written = sweep_start + Duration::from_secs(5);
        std::fs::File::open(&root)
            .unwrap()
            .set_modified(sweep_start - Duration::from_secs(4 * 24 * 60 * 60))
            .unwrap();
        std::fs::File::open(root.join("f"))
            .unwrap()
            .set_modified(written)
            .unwrap();

        let read_at = || sweep_start + Duration::from_secs(10);
        let stop_at = sweep_start + Duration::from_secs(3600);
        assert_eq!(newest_modified(&root, read_at, stop_at), Some(written));
        assert_ne!(
            newest_modified(&root, || sweep_start, stop_at),
            Some(written)
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_daemon_does_not_sweep_its_own_directories() {
        let tmp = TempDir::new().unwrap();
        let cache = Cache::at_dir(tmp.path()).unwrap();
        let sandboxes = tmp.path().join("sandboxes");

        // An all-digit id, which `common::random_alphanumeric` can produce, reads as a pid.
        let daemon_id = "31337";
        assert!(
            !std::fs::exists(format!("/proc/{daemon_id}")).unwrap(),
            "the id must not collide with a live pid for this to prove anything",
        );

        let ours = sandboxes.join(format!("build-1700000000-0-{daemon_id}"));
        let other_daemon = sandboxes.join("build-1700000000-0-a1b2c");
        let dead_pid = sandboxes.join("build-1700000000-0-0");
        for dir in [&ours, &other_daemon, &dead_pid] {
            std::fs::create_dir_all(dir).unwrap();
        }

        let report = CleanCache {
            older_than: Duration::from_secs(1),
            keep: HashSet::new(),
            sweep: vec![(StaleKind::Sandbox, sandboxes.clone())],
            daemon_id: Some(daemon_id.to_string()),
            events: None,
        }
        .run(&cache)
        .unwrap();

        assert_eq!(
            report,
            CleanReport {
                entries: 0,
                dirs: 1
            }
        );
        assert!(ours.exists(), "our own live sandbox must survive");
        assert!(
            other_daemon.exists(),
            "another daemon's fresh sandbox is not ours to judge",
        );
        assert!(!dead_pid.exists(), "a dead pid's sandbox still goes");
    }
}
