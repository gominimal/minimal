//! Tracking of long-running operations, so that pretty progress bars
//! can be printed.

use std::fmt::Display;
use std::sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicU64, Ordering},
};

use tokio::sync::watch;

#[cfg(feature = "indicatif")]
mod indicatif_shim;
#[cfg(feature = "indicatif")]
pub use indicatif_shim::{
    IndicatifShim, StderrWriter, StdoutWriter, global_progress, render_operations_while,
    render_to_stderr,
};

#[derive(Debug, Clone)]
pub enum CheckKind {
    CheckPackages,
    CheckStacks,
    CheckProfiles,
}
impl Display for CheckKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CheckKind::CheckPackages => f.write_str("package"),
            CheckKind::CheckStacks => f.write_str("stack"),
            CheckKind::CheckProfiles => f.write_str("profile"),
        }
    }
}

/// An operation being tracked.
#[derive(Debug, Clone)]
pub enum Operation {
    PackageBuild { name: String },
    CollectOutputs { name: String, outputs: Vec<String> },
    FetchPkg { name: String },
    CompressPkg { name: String },
    ExtractPkg { name: String },
    FetchSource { url: String },
    Check { kind: CheckKind, name: String },
    StandaloneTest { name: String },
    FetchIndex,
}

/// Identifies a node in the operation tree. Ids are unique within a tree and never reused, and `0`
/// is the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct OpId(u64);

/// How far through an operation is, and the total if known.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Progress {
    pub pos: u64,
    pub len: Option<u64>,
}

type OpStartFn = Arc<dyn Fn(&Operation) + Send + Sync>;

#[derive(Default)]
struct OpStartHooks {
    next_id: u64,
    hooks: Vec<(u64, OpStartFn)>,
}

impl std::fmt::Debug for OpStartHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpStartHooks")
            .field("registered", &self.hooks.len())
            .finish()
    }
}

#[derive(Debug)]
struct RootShared {
    /// Change counter, bumped on every mutation anywhere in the tree. Each driver holds its own
    /// `watch` receiver, so any number of drivers observe the tree without missed wakeups.
    version: watch::Sender<u64>,
    next_id: AtomicU64,
    /// A finished op leaves the tree, so an observer that must see every op registers here instead
    /// of relying on snapshots.
    op_start: Mutex<OpStartHooks>,
}

impl Default for RootShared {
    fn default() -> Self {
        // The initial receiver is dropped; drivers obtain their own via
        // `Sender::subscribe`, which works even with no live receivers.
        Self {
            version: watch::channel(0).0,
            next_id: AtomicU64::new(0),
            op_start: Mutex::default(),
        }
    }
}

impl RootShared {
    fn bump(&self) {
        self.version.send_modify(|v| *v += 1);
    }

    fn alloc_id(&self) -> OpId {
        OpId(self.next_id.fetch_add(1, Ordering::Relaxed) + 1)
    }

    /// The hooks are cloned out first, so none runs under the hook list's lock: a hook may itself
    /// register or drop a hook on this tree.
    fn op_started(&self, op: &Operation) {
        let hooks: Vec<OpStartFn> = {
            let reg = self.op_start.lock().unwrap();
            reg.hooks.iter().map(|(_, f)| f.clone()).collect()
        };
        for hook in hooks {
            hook(op);
        }
    }
}

/// Dropping it removes the callback registered by [`OpTracker::on_op_start`]. It holds the tree
/// only weakly.
#[must_use = "dropping the hook unregisters the callback"]
pub struct OpStartHook {
    shared: Weak<RootShared>,
    id: u64,
}

impl Drop for OpStartHook {
    fn drop(&mut self) {
        if let Some(shared) = self.shared.upgrade() {
            shared
                .op_start
                .lock()
                .unwrap()
                .hooks
                .retain(|(id, _)| *id != self.id);
        }
    }
}

/// An immutable view of one operation, produced by [`OpTracker::snapshot`].
#[derive(Debug, Clone)]
pub struct OpSnapshot {
    pub id: OpId,
    pub depth: usize,
    pub op: Option<Operation>,
    pub progress: Option<Progress>,
}

#[derive(Debug)]
struct TrackerInner {
    id: OpId,
    depth: usize,
    // Pins the ancestor chain alive so a live node stays reachable from the root during `snapshot`,
    // which descends through `children` (held only by `Weak`). Never read.
    #[allow(dead_code)]
    parent: Option<OpTracker>,
    op: Option<Operation>,
    progress: Option<Progress>,
    children: Vec<Weak<Mutex<TrackerInner>>>,
    shared: Arc<RootShared>,
}

impl TrackerInner {
    fn set_length(&mut self, length: u64) {
        self.progress = Some(Progress {
            pos: self.progress.map_or(0, |p| p.pos),
            len: Some(length),
        });
        self.shared.bump();
    }
    fn increment(&mut self, amt: u64) {
        self.progress = Some(Progress {
            pos: self.progress.map_or(amt, |p| p.pos + amt),
            len: self.progress.and_then(|p| p.len),
        });
        self.shared.bump();
    }

    fn set_op(&mut self, op: Option<Operation>) {
        self.op = op;
        self.progress = None;
        self.shared.bump();
    }
}

impl Drop for TrackerInner {
    /// The renderer only repaints on a version bump. Without this one, a node dropped without
    /// [`set_done`](OpTracker::set_done) leaves an orphaned spinner animating until an unrelated
    /// mutation wakes the renderer.
    fn drop(&mut self) {
        self.shared.bump();
    }
}

/// A node in the operation tree, potentially describing an operation.
///
/// Nodes never outlive their parents.
#[derive(Debug, Clone)]
pub struct OpTracker {
    inner: Arc<Mutex<TrackerInner>>,
}

impl OpTracker {
    /// Creates a fresh root of a new operation tree, with its own change counter.
    pub fn new_root() -> OpTracker {
        OpTracker {
            inner: Arc::new(Mutex::new(TrackerInner {
                id: OpId(0),
                depth: 0,
                parent: None,
                op: None,
                progress: None,
                children: Vec::with_capacity(32),
                shared: Arc::new(RootShared::default()),
            })),
        }
    }

    /// Creates a new operation node as a child of the given root. `None` creates it under a
    /// throwaway tree, so progress calls on it are no-ops.
    pub fn new_with_root(root_op: &Option<OpTracker>) -> OpTracker {
        match root_op {
            None => OpTracker::new_root().new_child(),
            Some(root) => root.new_child(),
        }
    }

    /// Creates and returns a new operation which is a child of self.
    pub fn new_child(&self) -> OpTracker {
        let mut parent = self.inner.lock().unwrap();
        let shared = parent.shared.clone();

        let new = OpTracker {
            inner: Arc::new(Mutex::new(TrackerInner {
                id: shared.alloc_id(),
                depth: parent.depth + 1,
                parent: Some(self.clone()),
                op: None,
                progress: None,
                children: Vec::new(),
                shared,
            })),
        };

        parent.children.push(Arc::downgrade(&new.inner));
        new
    }

    pub fn with_op(self, op: Operation) -> Self {
        self.set_op(op);
        self
    }
    pub fn set_op(&self, op: Operation) {
        // The node lock is released before the hooks run, so a hook may read the tree without
        // deadlocking.
        let shared = {
            let mut inner = self.inner.lock().unwrap();
            inner.set_op(Some(op.clone()));
            inner.shared.clone()
        };
        shared.op_started(&op);
    }
    pub fn set_done(&self) {
        self.inner.lock().unwrap().set_op(None);
    }
    pub fn set_length(&self, length: u64) {
        self.inner.lock().unwrap().set_length(length);
    }
    pub fn increment(&self, amt: u64) {
        self.inner.lock().unwrap().increment(amt);
    }
    /// Forgets the position and length, as before the first [`set_length`](Self::set_length) or
    /// [`increment`](Self::increment). A transfer that starts over calls it, so the bytes of an
    /// attempt that failed do not count.
    pub fn reset_progress(&self) {
        let mut inner = self.inner.lock().unwrap();
        inner.progress = None;
        inner.shared.bump();
    }

    /// Registers `hook` to run on every [`set_op`](Self::set_op), and so every
    /// [`with_op`](Self::with_op), anywhere in this node's tree, until the returned
    /// [`OpStartHook`] is dropped.
    ///
    /// The hook runs synchronously on the starting thread with no tree lock held, so it should be
    /// brief.
    pub fn on_op_start(&self, hook: impl Fn(&Operation) + Send + Sync + 'static) -> OpStartHook {
        let shared = self.inner.lock().unwrap().shared.clone();
        let mut reg = shared.op_start.lock().unwrap();
        reg.next_id += 1;
        let id = reg.next_id;
        reg.hooks.push((id, Arc::new(hook)));
        OpStartHook {
            shared: Arc::downgrade(&shared),
            id,
        }
    }

    /// Returns how deep in the operation tree the operation is.
    pub fn depth(&self) -> usize {
        self.inner.lock().unwrap().depth
    }

    /// Returns a pre-order snapshot of this subtree, decoupled from the live tree so holding it
    /// takes no lock.
    pub fn snapshot(&self) -> Vec<OpSnapshot> {
        let mut out = Vec::new();
        self.snapshot_into(&mut out);
        out
    }

    fn snapshot_into(&self, out: &mut Vec<OpSnapshot>) {
        // Recurse with the lock released so two node locks are never held at once.
        let children = {
            let s = self.inner.lock().unwrap();
            out.push(OpSnapshot {
                id: s.id,
                depth: s.depth,
                op: s.op.clone(),
                progress: s.progress,
            });
            s.children
                .iter()
                .filter_map(Weak::upgrade)
                .map(|inner| OpTracker { inner })
                .collect::<Vec<_>>()
        };
        for child in children {
            child.snapshot_into(out);
        }
    }

    /// Returns the tree's change version, which increases on every mutation anywhere in the tree.
    pub fn version(&self) -> u64 {
        *self.inner.lock().unwrap().shared.version.borrow()
    }

    /// Subscribes to changes anywhere in the tree, returning a [`watch`]
    /// receiver carrying the change [`version`](Self::version).
    ///
    /// `changed()` resolves to `Err` once the tree is dropped.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.inner.lock().unwrap().shared.version.subscribe()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn make_tracker() -> OpTracker {
        OpTracker::new_with_root(&None)
    }

    #[test]
    fn set_op_package_build_and_clear_does_not_panic() {
        let t = make_tracker();
        t.set_op(Operation::PackageBuild {
            name: "mypkg".into(),
        });
        t.set_done();
    }

    #[test]
    fn set_op_collect_outputs_and_clear_does_not_panic() {
        let t = make_tracker();
        t.set_op(Operation::CollectOutputs {
            name: "pkg".into(),
            outputs: vec!["out1".into(), "out2".into()],
        });
        t.set_done();
    }

    #[test]
    fn set_op_fetch_pkg_and_clear_does_not_panic() {
        let t = make_tracker();
        t.set_op(Operation::FetchPkg {
            name: "mypkg".into(),
        });
        t.set_done();
    }

    #[test]
    fn set_op_compress_pkg_and_clear_does_not_panic() {
        let t = make_tracker();
        t.set_op(Operation::CompressPkg {
            name: "mypkg".into(),
        });
        t.set_done();
    }

    #[test]
    fn set_op_extract_pkg_and_clear_does_not_panic() {
        let t = make_tracker();
        t.set_op(Operation::ExtractPkg {
            name: "mypkg".into(),
        });
        t.set_done();
    }

    #[test]
    fn set_op_fetch_source_and_clear_does_not_panic() {
        let t = make_tracker();
        t.set_op(Operation::FetchSource {
            url: "https://example.com/src.tar.gz".into(),
        });
        t.set_done();
    }

    #[test]
    fn set_op_check_packages_and_clear_does_not_panic() {
        let t = make_tracker();
        t.set_op(Operation::Check {
            kind: CheckKind::CheckPackages,
            name: "pkg".into(),
        });
        t.set_done();
    }

    #[test]
    fn set_op_check_stacks_and_clear_does_not_panic() {
        let t = make_tracker();
        t.set_op(Operation::Check {
            kind: CheckKind::CheckStacks,
            name: "stk".into(),
        });
        t.set_done();
    }

    #[test]
    fn set_op_check_profiles_and_clear_does_not_panic() {
        let t = make_tracker();
        t.set_op(Operation::Check {
            kind: CheckKind::CheckProfiles,
            name: "prof".into(),
        });
        t.set_done();
    }

    #[test]
    fn set_op_standalone_test_and_clear_does_not_panic() {
        let t = make_tracker();
        t.set_op(Operation::StandaloneTest {
            name: "mytest".into(),
        });
        t.set_done();
    }

    #[test]
    fn set_op_fetch_index_and_clear_does_not_panic() {
        let t = make_tracker();
        t.set_op(Operation::FetchIndex);
        t.set_done();
    }

    #[test]
    fn new_child_after_set_op_does_not_panic() {
        let parent = make_tracker();
        parent.set_op(Operation::PackageBuild {
            name: "parent".into(),
        });
        let child = parent.new_child();
        child.set_op(Operation::ExtractPkg {
            name: "child".into(),
        });
        child.set_done();
        parent.set_done();
    }

    #[test]
    fn set_op_collect_outputs_long_name_truncated_does_not_panic() {
        let t = make_tracker();
        t.set_op(Operation::CollectOutputs {
            name: "pkg".into(),
            outputs: vec!["a-very-long-output-name-that-exceeds-thirty-characters".into()],
        });
        t.set_done();
    }

    #[test]
    fn depth_of_child_is_one_more_than_parent() {
        let parent = make_tracker();
        let parent_depth = parent.depth();
        let child = parent.new_child();
        assert_eq!(child.depth(), parent_depth + 1);
    }

    #[test]
    fn snapshot_is_preorder_with_node_and_children() {
        let root = OpTracker::new_root();
        root.set_op(Operation::PackageBuild {
            name: "root".into(),
        });
        let a = root
            .new_child()
            .with_op(Operation::ExtractPkg { name: "a".into() });
        let _b = root
            .new_child()
            .with_op(Operation::CompressPkg { name: "b".into() });
        let _a1 = a
            .new_child()
            .with_op(Operation::FetchPkg { name: "a1".into() });

        let snap = root.snapshot();
        let names: Vec<_> = snap
            .iter()
            .map(|s| match &s.op {
                Some(Operation::PackageBuild { name })
                | Some(Operation::ExtractPkg { name })
                | Some(Operation::CompressPkg { name })
                | Some(Operation::FetchPkg { name }) => name.clone(),
                other => format!("{other:?}"),
            })
            .collect();
        assert_eq!(names, vec!["root", "a", "a1", "b"]);
        assert_eq!(
            snap.iter().map(|s| s.depth).collect::<Vec<_>>(),
            vec![0, 1, 2, 1]
        );
    }

    #[test]
    fn snapshot_ids_are_unique_within_a_tree() {
        let root = OpTracker::new_root();
        let _a = root.new_child();
        let _b = root.new_child();
        let mut ids: Vec<_> = root.snapshot().iter().map(|s| s.id).collect();
        let total = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), total, "ids must be unique");
    }

    #[test]
    fn version_advances_on_each_mutation() {
        let root = OpTracker::new_root();
        let child = root.new_child();
        let v0 = root.version();
        child.set_op(Operation::FetchPkg { name: "p".into() });
        let v1 = root.version();
        child.set_length(100);
        let v2 = root.version();
        child.increment(10);
        let v3 = root.version();
        child.set_done();
        let v4 = root.version();
        assert!(v0 < v1 && v1 < v2 && v2 < v3 && v3 < v4);
    }

    #[test]
    fn progress_is_tracked_in_state() {
        let root = OpTracker::new_root();
        let child = root.new_child();
        child.set_op(Operation::FetchPkg { name: "p".into() });
        child.set_length(100);
        child.increment(30);
        child.increment(12);

        let row = root
            .snapshot()
            .into_iter()
            .find(|s| s.depth == 1)
            .expect("child row present");
        assert_eq!(
            row.progress,
            Some(Progress {
                pos: 42,
                len: Some(100)
            })
        );
    }

    #[test]
    fn set_op_resets_progress() {
        let root = OpTracker::new_root();
        let child = root.new_child();
        child.set_op(Operation::FetchPkg { name: "p".into() });
        child.set_length(100);
        child.increment(50);
        child.set_op(Operation::ExtractPkg { name: "p".into() });

        let row = root
            .snapshot()
            .into_iter()
            .find(|s| s.depth == 1)
            .expect("child row present");
        assert_eq!(row.progress, None);
    }

    #[test]
    fn distinct_roots_have_independent_versions() {
        let r1 = OpTracker::new_root();
        let r2 = OpTracker::new_root();
        r1.new_child()
            .set_op(Operation::PackageBuild { name: "x".into() });
        assert!(r1.version() > 0);
        assert_eq!(r2.version(), 0, "mutating one tree must not touch another");
    }

    #[test]
    fn dropping_a_node_bumps_version() {
        let root = OpTracker::new_root();
        let child = root.new_child();
        child.set_op(Operation::ExtractPkg { name: "p".into() });
        let before = root.version();
        drop(child);
        assert!(
            root.version() > before,
            "dropping a node must bump the version"
        );
    }

    #[test]
    fn an_op_start_hook_fires_once_per_set_op_and_never_on_done() {
        let root = OpTracker::new_root();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let hook = root.on_op_start({
            let seen = seen.clone();
            move |op| seen.lock().unwrap().push(format!("{op:?}"))
        });
        let child = root.new_child().new_child();
        child.set_op(Operation::FetchPkg { name: "a".into() });
        child.set_length(10);
        child.increment(10);
        child.set_done();
        let _b = root
            .new_child()
            .with_op(Operation::ExtractPkg { name: "b".into() });
        assert_eq!(
            *seen.lock().unwrap(),
            vec![
                format!("{:?}", Operation::FetchPkg { name: "a".into() }),
                format!("{:?}", Operation::ExtractPkg { name: "b".into() }),
            ]
        );

        drop(hook);
        child.set_op(Operation::FetchIndex);
        assert_eq!(seen.lock().unwrap().len(), 2);
    }

    #[test]
    fn an_op_start_hook_may_read_the_tree() {
        let root = OpTracker::new_root();
        let rows = Arc::new(Mutex::new(0));
        let _hook = root.on_op_start({
            let (root, rows) = (root.clone(), rows.clone());
            move |_| *rows.lock().unwrap() = root.snapshot().len()
        });
        let _a = root
            .new_child()
            .with_op(Operation::FetchPkg { name: "a".into() });
        assert_eq!(*rows.lock().unwrap(), 2);
    }

    #[tokio::test]
    async fn changed_wakes_on_node_drop() {
        let root = OpTracker::new_root();
        let child = root.new_child();
        child.set_op(Operation::Check {
            kind: CheckKind::CheckPackages,
            name: "p".into(),
        });
        let mut rx = root.subscribe();
        rx.borrow_and_update();
        let h = tokio::spawn(async move { rx.changed().await });
        tokio::task::yield_now().await;
        drop(child);
        tokio::time::timeout(Duration::from_secs(1), h)
            .await
            .expect("changed() should wake on node drop")
            .expect("waiter task should not panic")
            .expect("watch sender should be alive");
    }

    #[tokio::test]
    async fn changed_wakes_on_mutation() {
        let root = OpTracker::new_root();
        let child = root.new_child();
        let mut rx = root.subscribe();
        let h = tokio::spawn(async move { rx.changed().await });
        tokio::task::yield_now().await;
        child.set_op(Operation::PackageBuild { name: "x".into() });
        tokio::time::timeout(Duration::from_secs(1), h)
            .await
            .expect("changed() should wake within timeout")
            .expect("waiter task should not panic")
            .expect("watch sender should be alive");
    }

    #[tokio::test]
    async fn two_concurrent_watchers_both_wake_on_mutation() {
        let root = OpTracker::new_root();
        let child = root.new_child();
        let mut rx1 = root.subscribe();
        let mut rx2 = root.subscribe();
        let h1 = tokio::spawn(async move { rx1.changed().await });
        let h2 = tokio::spawn(async move { rx2.changed().await });
        tokio::task::yield_now().await;
        child.set_op(Operation::PackageBuild { name: "x".into() });
        for h in [h1, h2] {
            tokio::time::timeout(Duration::from_secs(1), h)
                .await
                .expect("both watchers should wake within timeout")
                .expect("watcher task should not panic")
                .expect("watch sender should be alive");
        }
    }
}
