//! A command inside a running box.
//!
//! `min box exec`, a lifecycle hook and an attach each start a process in a
//! box that already runs: in the box's own namespaces and cgroup, as a box
//! user, under the box's rules. It is launched as a box is, by the same
//! code, with two differences.
//!
//! * Its supervisor enters the box instead of making one. It is cloned into
//!   the box's cgroup, so it is in the leaf before it is in any of the
//!   box's namespaces; then one `setns`, on the descriptor of the box's
//!   first process, takes it into the box's user, mount, network, IPC, UTS
//!   and cgroup namespaces and makes the box's pid namespace the one its
//!   children are born in. It does not enter that pid namespace itself: as
//!   with a box, no process of ours is in it.
//! * The command it then makes is an ordinary process of the box, not the
//!   first of a namespace. It builds no network and no root, because it was
//!   born in the box's, and reports those stages as done. Everything after
//!   is a launch's: the terminal of the box's own when it is to have one,
//!   the gate, the kernel's drop plan, the exec.
//!
//! The daemon may enter the box's user namespace because it made it: the
//! owner of a user namespace holds every capability in it. One call enters
//! every namespace or none, so a command is never half inside a box.
//!
//! Only the namespaces that are the box's own are entered. A box on the
//! host's network is in the daemon's network namespace, and the kernel asks
//! for a capability over a namespace even to enter the one the caller is
//! in: a daemon without privilege has none over the host's.
//!
//! What ends a command is in `child.rs` (`watch`): its process group, by
//! its supervisor, and never the box. A command on a terminal leads a
//! session, and a shell with job control puts each job of it in a group of
//! its own: those the daemon ends, one process at a time, while the
//! command still names the session (`Launching::stop` in `launch.rs`).

use std::io;
use std::os::unix::fs::MetadataExt as _;

use boxplan::status::Stage;

use crate::child::{ChildPlan, errno};

/// The kinds of namespace a box can have of its own, as `/proc` names them
/// and as `setns` does. The pid namespace is joined for the supervisor's
/// children: `setns` never moves the caller into another pid namespace.
const KINDS: [(&str, libc::c_int); 7] = [
    ("user", libc::CLONE_NEWUSER),
    ("mnt", libc::CLONE_NEWNS),
    ("pid", libc::CLONE_NEWPID),
    ("net", libc::CLONE_NEWNET),
    ("ipc", libc::CLONE_NEWIPC),
    ("uts", libc::CLONE_NEWUTS),
    ("cgroup", libc::CLONE_NEWCGROUP),
];

/// What the supervisor of a command needs to enter the box it joins.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RawJoin {
    /// The descriptor, by its number in the daemon, of the box's first
    /// process.
    pub(crate) first: libc::c_int,
    /// The kinds of namespace to enter: those of the box's own.
    pub(crate) namespaces: libc::c_int,
}

/// The kinds of namespace in which the process `first` is not where this
/// process is: the namespaces of the box it is the first process of.
///
/// # Errors
///
/// The error of reading `/proc`, as `NotFound` when the process is gone;
/// `InvalidInput` when the process is in this process's own user
/// namespace, which no box is.
pub(crate) fn namespaces_of_the_box(first: libc::pid_t) -> io::Result<libc::c_int> {
    let mut namespaces = 0;
    for (name, kind) in KINDS {
        let theirs = std::fs::metadata(format!("/proc/{first}/ns/{name}"))?;
        let ours = std::fs::metadata(format!("/proc/self/ns/{name}"))?;
        if (theirs.dev(), theirs.ino()) != (ours.dev(), ours.ino()) {
            namespaces |= kind;
        }
    }
    if namespaces & libc::CLONE_NEWUSER == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the process to join is in this process's own user namespace: it is no box's",
        ));
    }
    Ok(namespaces)
}

impl ChildPlan {
    /// Takes the supervisor of a command into the box it joins, through the
    /// descriptor of the box's first process. Does nothing for a box's own
    /// supervisor. A failure is reported as the first stage's: the daemon
    /// has not released anything yet.
    ///
    /// Async-signal-safe. Calls: `setns`.
    pub(crate) fn enter_the_box(&self) {
        let Some(join) = self.join else {
            return;
        };
        // SAFETY: setns with a descriptor this process holds and a set of
        // namespace kinds; it takes no pointer. This process has one thread
        // and shares its filesystem state with nobody, which entering a
        // user namespace and a mount namespace each require.
        if unsafe { libc::setns(join.first, join.namespaces) } == -1 {
            self.fail(Stage::Cloned, errno());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This process is in every one of its own namespaces, so it is no
    /// box's first process: there is nothing of it to join.
    #[test]
    fn a_process_of_the_daemons_own_namespaces_is_no_box() {
        let ours = libc::pid_t::try_from(std::process::id()).unwrap();
        let refused = namespaces_of_the_box(ours).unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::InvalidInput, "{refused}");
        let gone = namespaces_of_the_box(libc::pid_t::MAX).unwrap_err();
        assert_eq!(gone.kind(), io::ErrorKind::NotFound, "{gone}");
    }
}
