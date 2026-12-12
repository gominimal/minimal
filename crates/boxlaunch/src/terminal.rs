//! A box's terminal.
//!
//! A box whose standard streams are a terminal makes that terminal itself,
//! unless the daemon made one for it (the last paragraph).
//! Once its root is its own, the launch opens a new terminal from the box's
//! own terminal filesystem, so the slave is a node of the box's `/dev/pts`:
//! `tty` names a path that exists there, and `/dev/tty` opens. The launch
//! gives the slave to the box user, sets its window, sends the master to the
//! daemon over the control socket and closes its own copy, and puts the
//! slave in place of its three standard streams. In its session step it
//! makes the terminal its controlling terminal.
//!
//! The daemon takes the master before it opens the gate (the kernel's
//! bookkeeping, [`boxplan::duty`]): a program never runs on a terminal whose
//! other side nobody holds. From then on the daemon's is the only master
//! (the kernel's table, [`boxplan::fds`], theorem D7), so closing it is the
//! terminal's hang-up.
//!
//! The daemon never holds the slave of a terminal the box made, and no
//! terminal of the daemon's own is ever a box's: a box can push input only
//! into a terminal whose every reader is in the box.
//!
//! The other shape is a terminal the daemon makes for one box
//! ([`crate::Streams::given_terminal`]), as minimal did before this crate:
//! the daemon keeps the master and gives the box the slave as its three
//! streams. Nothing is made or sent here then. The launch takes the given
//! terminal as its controlling terminal in the same session step, so job
//! control and `/dev/tty` work whatever the program is, and the daemon's
//! copy of the slave closes with the launch's other streams: every reader
//! is in the box from then on.

use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd, OwnedFd};

use boxplan::status::Stage;

use crate::child::{ChildPlan, close, errno};
use crate::net::{ioctl, receive_descriptor};

/// The byte a terminal's master travels with.
const TERMINAL_BYTE: u8 = b'p';

/// `TIOCSCTTY`: make this terminal the caller's controlling terminal.
const TIOCSCTTY: libc::c_long = 0x540E;
/// `TIOCSWINSZ`: set the terminal's window size.
const TIOCSWINSZ: libc::c_long = 0x5414;
/// `TIOCSPTLCK`: lock or unlock a new terminal's slave.
const TIOCSPTLCK: libc::c_long = 0x4004_5431;
/// `TIOCGPTPEER`: open the slave of this master, by descriptor and not by
/// its path.
const TIOCGPTPEER: libc::c_long = 0x5441;
/// `TIOCGPTN`: the number of this master's slave. Only a master answers.
const TIOCGPTN: libc::c_long = 0x8004_5430;

/// The argument of `TIOCSCTTY` that takes the terminal from no other
/// session.
const FROM_NOBODY: libc::c_long = 0;

/// How many standard streams a process has.
const STREAMS: libc::c_int = 3;

/// The size of a terminal's window, in character cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowSize {
    /// How many rows.
    pub rows: u16,
    /// How many columns.
    pub columns: u16,
}

/// The kernel's `struct winsize`.
#[repr(C)]
struct RawWindow {
    rows: u16,
    columns: u16,
    width_in_pixels: u16,
    height_in_pixels: u16,
}

impl ChildPlan {
    /// The pivot stage failed with the error the last call left: the
    /// terminal is made as that stage's last act.
    fn terminal_failed(&self) -> ! {
        self.fail(Stage::Pivoted, errno())
    }

    /// Makes the box's terminal, for a box that is to have one, and leaves
    /// its slave as this process's three standard streams. Does nothing for
    /// a box without one. The master goes to the daemon before the record
    /// of this stage is written, so the daemon finds it there.
    ///
    /// Async-signal-safe. Calls: `open`, `ioctl`, `fchown`, `sendmsg`,
    /// `dup2`, `close`.
    pub(crate) fn make_terminal(&self) {
        let Some(window) = self.terminal else {
            return;
        };
        // In a box with a root of its own this is a link into the box's own
        // terminal filesystem; without one it is the daemon's, which only
        // the crate's tests want.
        // SAFETY: open with a static NUL-terminated path; async-signal-safe.
        let master = unsafe {
            libc::open(
                c"/dev/ptmx".as_ptr(),
                libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
            )
        };
        if master == -1 {
            self.terminal_failed();
        }
        let mut unlocked: libc::c_int = 0;
        // SAFETY: TIOCSPTLCK reads one `int`, which outlives the call.
        if !unsafe { ioctl(master, TIOCSPTLCK, &raw mut unlocked) } {
            self.terminal_failed();
        }
        let flags = libc::c_long::from(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        // SAFETY: TIOCGPTPEER takes open flags as its argument and no
        // pointer; a raw system call, async-signal-safe.
        let slave = unsafe { libc::syscall(libc::SYS_ioctl, master, TIOCGPTPEER, flags) };
        let Ok(slave) = libc::c_int::try_from(slave) else {
            self.fail(Stage::Pivoted, libc::EOVERFLOW);
        };
        if slave == -1 {
            self.terminal_failed();
        }
        // A terminal's slave belongs to the id that opened its master. A
        // launch born as its namespace's root gives it to the box user,
        // which the program will be; any other launch is the box user.
        if self.becomes_root {
            // SAFETY: fchown on a descriptor this process just opened; it
            // takes no pointer. Async-signal-safe.
            if unsafe { libc::fchown(slave, self.box_uid, self.box_gid) } == -1 {
                self.terminal_failed();
            }
        }
        let mut size = RawWindow {
            rows: window.rows,
            columns: window.columns,
            width_in_pixels: 0,
            height_in_pixels: 0,
        };
        // SAFETY: TIOCSWINSZ reads one `struct winsize`, which `size` is
        // and which outlives the call.
        if !unsafe { ioctl(slave, TIOCSWINSZ, &raw mut size) } {
            self.terminal_failed();
        }
        if !self.faults.keep_terminal && !self.send_descriptor(master, TERMINAL_BYTE) {
            self.terminal_failed();
        }
        // The daemon's is the only master from here on.
        close(master);
        for stream in 0..STREAMS {
            // SAFETY: dup2 onto a standard stream's number; it takes no
            // pointer, and the copy it makes is not close-on-exec.
            if unsafe { libc::dup2(slave, stream) } == -1 {
                self.terminal_failed();
            }
        }
        close(slave);
    }

    /// Makes the box's terminal this session's controlling terminal, for a
    /// box that has one, its own or one the daemon gave: called by the
    /// leader of a new session, which has none yet. The request takes a
    /// terminal from nobody, so one that is some session's already is
    /// refused. A failure is the drop stage's.
    ///
    /// Async-signal-safe. Calls: `ioctl`.
    pub(crate) fn take_controlling_terminal(&self) {
        if !self.on_a_terminal {
            return;
        }
        // SAFETY: TIOCSCTTY on this process's own input, with the argument
        // that takes a terminal from nobody; no pointer. A raw system call,
        // async-signal-safe.
        if unsafe { libc::syscall(libc::SYS_ioctl, 0, TIOCSCTTY, FROM_NOBODY) } == -1 {
            self.fail(Stage::Dropped, errno());
        }
    }
}

/// Whether `descriptor` is a terminal's master: the side the daemon keeps.
pub(crate) fn is_a_master(descriptor: &OwnedFd) -> bool {
    let mut number: libc::c_uint = 0;
    // SAFETY: TIOCGPTN writes one `unsigned int`, which outlives the call.
    unsafe { ioctl(descriptor.as_raw_fd(), TIOCGPTN, &raw mut number) }
}

/// Takes the master of the terminal the launch made, which it sent over
/// `control` before it reported its pivot: this does not wait.
///
/// # Errors
///
/// `WouldBlock` when nothing was sent; `InvalidData` when what was sent is
/// not one terminal's master; otherwise the error of `recvmsg`.
pub(crate) fn receive_terminal(control: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    receive_descriptor(
        control,
        TERMINAL_BYTE,
        "the launch reported its pivot without handing over its terminal's master",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The numbers are the kernel's, which the C library's constants name,
    /// and the window is laid out as the kernel's.
    #[test]
    fn the_requests_are_the_kernels() {
        let named: [(libc::c_long, libc::Ioctl); 4] = [
            (TIOCSCTTY, libc::TIOCSCTTY),
            (TIOCSWINSZ, libc::TIOCSWINSZ),
            (TIOCSPTLCK, libc::TIOCSPTLCK),
            (TIOCGPTPEER, libc::TIOCGPTPEER),
        ];
        for (ours, theirs) in named {
            assert_eq!(i128::from(ours), i128::from(theirs));
        }
        // This one has its top bit set, and a C library that types a request
        // as a signed `int` names it by a negative number: the same 32 bits.
        assert_eq!(
            i128::from(TIOCGPTN),
            i128::from(libc::TIOCGPTN).rem_euclid(1 << 32)
        );
        assert_eq!(size_of::<RawWindow>(), size_of::<libc::winsize>());
    }
}
