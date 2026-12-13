//! The effectful shell of a box launch.
//!
//! [`boxplan`] decides; this crate executes. It makes the system calls the
//! kernel's plans name, reports each stage over the status pipe, and reads the
//! launch back through [`boxplan::status::observe`]. It stays thin: a decision
//! made here is one the kernel does not make yet, and is marked as such.
//!
//! This is the first slice: the process tree only.
//!
//! ```text
//! daemon ──clone3──▶ supervisor   shares the box's user namespace and nothing else
//!                        └──clone3──▶ launch ══exec══▶ program   pid 1 of the box's pid namespace
//! ```
//!
//! * The daemon's one `clone3`, fork-style, makes a new user namespace and a
//!   pidfd. The child is the supervisor. No process of ours runs in the box's
//!   pid namespace: the supervisor stays outside it, so the box cannot see
//!   it or signal it.
//! * Once the daemon has written the id maps, the supervisor makes the box's
//!   first process with a second `clone3`, in new pid, mount, IPC and cgroup
//!   namespaces, with a network and a host name of its own where it was
//!   given them. That process is the launch, and becomes the program.
//! * The status pipe (close-on-exec) carries one 8-byte
//!   [`boxplan::status::StatusRecord`] per stage. The supervisor closes its
//!   copy once the launch exists, so the daemon sees the close exactly at
//!   the program's exec; a failed exec writes its own record.
//! * The control pipe carries the daemon's "maps written" and "gate open".
//! * The tie to the daemon has two parts. The supervisor holds one end of a
//!   lifeline, a socket whose other end the daemon holds: at end-of-file it
//!   kills the box's first process, and the kernel ends the rest of the
//!   namespace. The same socket carries, the other way, the supervisor's
//!   record of how that process ended ([`FirstExit`]), which its own exit
//!   status cannot say exactly.
//!   No parent-death signal ties the supervisor to the daemon, so a box does
//!   not die with the thread that created it. The launch arms a parent-death
//!   signal to its supervisor, at its first instruction and again where the
//!   id switch will clear it, and each time looks at a pipe only the
//!   supervisor holds, because a signal armed after the parent died never
//!   fires.
//! * What is left: a box whose supervisor is killed by something outside it,
//!   after its program disarmed its own signal, lives on until the daemon
//!   ends it (`Launching::after_supervisor`). Where the kernel has the
//!   auto-kill flag (`LaunchSpec::with_autokill`) that case is closed too.
//!
//! The credential drop is real: the launch executes the kernel's plan
//! ([`boxplan::creds::drop_plan`]) one step at a time, in the kernel's order,
//! and the exec is its last step. On the way it replaces what it was born
//! with as a copy of the daemon: its limits, file-creation mask, signal mask
//! and actions, session, session keyring and working directory, and it marks
//! every descriptor but the standard streams to close at the exec, so a box
//! is given none of them by accident. The standard streams themselves are
//! the three the daemon names for the launch (`Streams`), never its own: the
//! supervisor puts them in place as its first act. A launch given a root
//! builds it from the kernel's mount plan and pivots into it (`BoxRoot`):
//! binds, tmpfs, procfs and the device directory. A launch given a network
//! builds it first, in
//! the kernel's order ([`boxplan::net::net_plan`]): loopback for a box with
//! none, and for a box with an address of its own a tap whose descriptor it
//! hands to the daemon, which then holds the only way out before the box's
//! program exists (`Network`). A launch given a cgroup is born in it: the
//! supervisor is cloned into the leaf, so no process of the box is ever
//! outside it, and ending the leaf ends the box
//! (`LaunchSpec::with_cgroup`). The daemon side reports what it does and
//! sees to an
//! [`EventSink`], in the event-log format of the protocol's prototype
//! ([`protocol::Note`]), and the crate's tests hold real launches to the
//! prototype's recorded runs, which the protocol model is replayed against.
//! With the `telemetry` feature, `telemetry::Telemetry` is a sink that says
//! the same through `tracing`: a span for each stage, a failed stage as an
//! error with its stage and error number, the supervisor's exit, and what
//! the kernel reports for the program once it runs.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

#[cfg(target_os = "linux")]
pub mod authority;
#[cfg(target_os = "linux")]
mod binds;
#[cfg(target_os = "linux")]
mod child;
#[cfg(target_os = "linux")]
mod inherit;
#[cfg(target_os = "linux")]
mod init;
#[cfg(target_os = "linux")]
mod join;
#[cfg(target_os = "linux")]
mod launch;
#[cfg(target_os = "linux")]
mod net;
pub mod protocol;
#[cfg(target_os = "linux")]
mod root;
#[cfg(target_os = "linux")]
mod streams;
#[cfg(all(target_os = "linux", feature = "telemetry"))]
pub mod telemetry;
#[cfg(target_os = "linux")]
mod terminal;

#[cfg(target_os = "linux")]
pub use authority::{DaemonIds, IdsRefused, Unread, daemon_ids};
#[cfg(target_os = "linux")]
pub use inherit::{Limit, Resource};
#[cfg(all(target_os = "linux", feature = "test-faults"))]
pub use launch::Fault;
#[cfg(target_os = "linux")]
pub use launch::{Confinement, Instruction, LaunchSpec, Launching, spawn};
#[cfg(target_os = "linux")]
pub use net::{Network, Tap};
pub use protocol::{FirstExit, Note};
#[cfg(target_os = "linux")]
pub use root::BoxRoot;
#[cfg(target_os = "linux")]
pub use streams::{PipeEnds, Stream, Streams};
#[cfg(target_os = "linux")]
pub use terminal::WindowSize;

/// Where the daemon side reports what it does and sees, one note at a time
/// (see [`protocol::Note`]).
pub trait EventSink {
    /// One note, as it happens.
    fn note(&mut self, note: Note);
}

/// Collects the notes as lines of the event log.
impl EventSink for Vec<String> {
    fn note(&mut self, note: Note) {
        self.push(note.to_string());
    }
}

/// Collects the notes.
impl EventSink for Vec<Note> {
    fn note(&mut self, note: Note) {
        self.push(note);
    }
}

/// Two sinks as one: each note goes to the first, then to the second.
impl<A: EventSink, B: EventSink> EventSink for (A, B) {
    fn note(&mut self, note: Note) {
        self.0.note(note);
        self.1.note(note);
    }
}
