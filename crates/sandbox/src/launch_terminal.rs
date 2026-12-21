//! A terminal of the box's own for a run on the caller's terminal
//! ([`Sandbox::run_launched_inheriting`](crate::Sandbox::run_launched_inheriting)),
//! and the relay between the two.
//!
//! The box is given the slave of a new terminal as its input, its
//! controlling terminal and each of its other streams that was a terminal of
//! the caller's, and the caller's terminal is never the box's. While the box runs the relay keeps the caller's terminal
//! raw, so every key reaches the box's terminal and its line discipline makes
//! the signals; it carries the bytes both ways and the window's size, and
//! when it ends it puts the caller's terminal back as it found it. A signal
//! that would end this process meanwhile puts it back first ([`Guard`]).

use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

/// How long the relay waits for a byte before it looks at the size of the
/// caller's window again.
const RESIZE_LOOK_MS: libc::c_int = 250;

/// The most the relay carries in one read.
const CHUNK: usize = 16 * 1024;

/// The relay of one box's terminal. Dropping it ends the relay, once what
/// the box wrote has reached the caller, and restores the caller's terminal.
pub(crate) struct Relay {
    pump: Option<std::thread::JoinHandle<()>>,
    stop: OwnedFd,
    _restore: Restore,
    _guard: Guard,
    /// Dropped last, once the guard has given the signals back.
    _claim: Claim,
}

impl Drop for Relay {
    fn drop(&mut self) {
        let _ = write(self.stop.as_fd(), b"s");
        if let Some(pump) = self.pump.take() {
            let _ = pump.join();
        }
    }
}

/// The caller's terminal and the modes it had: dropping this sets them again.
struct Restore {
    terminal: OwnedFd,
    modes: libc::termios,
}

impl Drop for Restore {
    fn drop(&mut self) {
        let _ = set_modes(self.terminal.as_fd(), &self.modes);
    }
}

/// Makes a terminal for a box with the modes and the size of the caller's,
/// whose input is `input` and whose output is `output`, sets the caller's
/// raw and starts the relay. Gives the box's end.
pub(crate) fn start(input: OwnedFd, output: OwnedFd) -> io::Result<(OwnedFd, Relay)> {
    let claim = Claim::take()?;
    let modes = modes_of(input.as_fd())?;
    let size = size_of(input.as_fd())?;
    let (master, slave) = open_terminal(&modes, &size)?;
    let (stopped, stop) = pipe()?;
    let mut raw = modes;
    // SAFETY: cfmakeraw changes the one termios it is given.
    unsafe { libc::cfmakeraw(&raw mut raw) };
    let restore = Restore {
        terminal: input.try_clone()?,
        modes,
    };
    let guard = Guard::set(input.try_clone()?, &modes);
    set_modes(input.as_fd(), &raw)?;
    let pump = std::thread::Builder::new()
        .name("box-terminal".to_owned())
        .spawn(move || pump(&input, &output, &master, &stopped, size))?;
    Ok((
        slave,
        Relay {
            pump: Some(pump),
            stop,
            _restore: restore,
            _guard: guard,
            _claim: claim,
        },
    ))
}

/// Whether a relay runs in this process. One at a time: the terminal a
/// signal restores, and the handlers that restore it, are the process's.
static RELAYING: AtomicBool = AtomicBool::new(false);

/// The process's one relay, held from its start to its end.
struct Claim;

impl Claim {
    fn take() -> io::Result<Self> {
        if RELAYING.swap(true, Ordering::AcqRel) {
            return Err(io::Error::new(
                io::ErrorKind::ResourceBusy,
                "a terminal relay already runs in this process",
            ));
        }
        Ok(Self)
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        RELAYING.store(false, Ordering::Release);
    }
}

/// The signals that end a process a person or a supervisor sends it.
const ENDING: [libc::c_int; 4] = [libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM];

/// What [`restore_and_die`] sets: a terminal and the modes it had.
struct Saved {
    terminal: libc::c_int,
    modes: libc::termios,
}

/// The terminal a signal that ends this process restores first, while a
/// relay runs.
static SAVED: AtomicPtr<Saved> = AtomicPtr::new(std::ptr::null_mut());

/// Sets the saved modes on the saved terminal, then lets `signal` end the
/// process as it would have with no handler.
extern "C" fn restore_and_die(signal: libc::c_int) {
    let saved = SAVED.load(Ordering::Acquire);
    // SAFETY: a pointer stored in `SAVED` is to a value that is never freed.
    // tcsetattr, signal and raise are async-signal-safe; the raised signal
    // is delivered, with its default action, when this handler returns.
    unsafe {
        if let Some(saved) = saved.as_ref() {
            libc::tcsetattr(saved.terminal, libc::TCSANOW, &raw const saved.modes);
        }
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
    }
}

/// While this lives, a signal of [`ENDING`] that had its default action
/// restores the caller's terminal before it ends the process. Dropping it
/// gives those signals their default action back.
struct Guard {
    handled: Vec<libc::c_int>,
    /// The descriptor the handler sets the modes on, open until the handler
    /// is gone.
    _terminal: OwnedFd,
}

impl Guard {
    fn set(terminal: OwnedFd, modes: &libc::termios) -> Self {
        // Never freed: a handler on another thread may still read it after
        // the guard is dropped.
        let saved = Box::leak(Box::new(Saved {
            terminal: terminal.as_raw_fd(),
            modes: *modes,
        }));
        SAVED.store(saved, Ordering::Release);
        let mut handled = Vec::new();
        for signal in ENDING {
            // SAFETY: sigaction with a null new action writes the current
            // one into `old`; the second call reads an action that outlives
            // it, whose handler is async-signal-safe.
            unsafe {
                let mut old: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(signal, std::ptr::null(), &raw mut old) == -1
                    || old.sa_sigaction != libc::SIG_DFL
                {
                    continue;
                }
                let mut new: libc::sigaction = std::mem::zeroed();
                new.sa_sigaction = restore_and_die as extern "C" fn(libc::c_int) as usize;
                libc::sigemptyset(&raw mut new.sa_mask);
                if libc::sigaction(signal, &raw const new, std::ptr::null_mut()) == 0 {
                    handled.push(signal);
                }
            }
        }
        Self {
            handled,
            _terminal: terminal,
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        for signal in &self.handled {
            // SAFETY: signal with a valid signal number and the default
            // action.
            unsafe { libc::signal(*signal, libc::SIG_DFL) };
        }
        SAVED.store(std::ptr::null_mut(), Ordering::Release);
    }
}

/// Carries bytes between the caller's terminal and the box's until the
/// box's is gone or `stopped` is written to, and the caller's window size to
/// the box's whenever it changes.
fn pump(
    input: &OwnedFd,
    output: &OwnedFd,
    master: &OwnedFd,
    stopped: &OwnedFd,
    size: libc::winsize,
) {
    let mut size = size;
    let mut typed: Vec<u8> = Vec::new();
    let mut input_open = true;
    let mut chunk = vec![0_u8; CHUNK];
    loop {
        let mut waited = [
            libc::pollfd {
                fd: if input_open && typed.is_empty() {
                    input.as_raw_fd()
                } else {
                    -1
                },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: master.as_raw_fd(),
                events: if typed.is_empty() {
                    libc::POLLIN
                } else {
                    libc::POLLIN | libc::POLLOUT
                },
                revents: 0,
            },
            libc::pollfd {
                fd: stopped.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        // SAFETY: poll reads and writes the three entries of an array that
        // outlives the call.
        let ready = unsafe { libc::poll(waited.as_mut_ptr(), 3, RESIZE_LOOK_MS) };
        if ready == -1 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return;
        }
        if let Ok(now) = size_of(input.as_fd())
            && (now.ws_row, now.ws_col, now.ws_xpixel, now.ws_ypixel)
                != (size.ws_row, size.ws_col, size.ws_xpixel, size.ws_ypixel)
        {
            let _ = set_size(master.as_fd(), &now);
            size = now;
        }
        if ready <= 0 {
            continue;
        }
        let [from_caller, with_box, stop] = waited;
        if with_box.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
            match read(master.as_fd(), &mut chunk) {
                Ok(0) => return,
                Ok(count) => {
                    if write_all(output.as_fd(), &chunk[..count]).is_err() {
                        return;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return,
            }
        }
        if with_box.revents & libc::POLLOUT != 0 {
            match write(master.as_fd(), &typed) {
                Ok(count) => {
                    typed.drain(..count);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return,
            }
        }
        if from_caller.revents != 0 {
            match read(input.as_fd(), &mut chunk) {
                Ok(count) if count > 0 => typed.extend_from_slice(&chunk[..count]),
                _ => input_open = false,
            }
        }
        if stop.revents != 0 {
            // What the box wrote before it ended is still the caller's.
            while let Ok(count) = read(master.as_fd(), &mut chunk)
                && count > 0
                && write_all(output.as_fd(), &chunk[..count]).is_ok()
            {}
            return;
        }
    }
}

/// A new terminal with these modes and this size: its master, which does not
/// block, and its slave. Neither outlives an exec.
fn open_terminal(modes: &libc::termios, size: &libc::winsize) -> io::Result<(OwnedFd, OwnedFd)> {
    let (mut master, mut slave) = (-1, -1);
    // SAFETY: openpty writes two descriptors into locals that outlive the
    // call and reads one termios and one winsize; it is given no name buffer.
    let made = unsafe {
        libc::openpty(
            &raw mut master,
            &raw mut slave,
            std::ptr::null_mut(),
            std::ptr::from_ref(modes),
            std::ptr::from_ref(size),
        )
    };
    if made == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: openpty succeeded, so both are open descriptors nothing else
    // owns.
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    for fd in [&master, &slave] {
        // SAFETY: fcntl on a descriptor this function owns; it touches no
        // memory.
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    // SAFETY: as above.
    let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
    // SAFETY: as above.
    if flags == -1
        || unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1
    {
        return Err(io::Error::last_os_error());
    }
    Ok((master, slave))
}

/// A pipe: its read end, then its write end. Neither outlives an exec.
fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut ends = [-1; 2];
    // SAFETY: pipe2 writes two descriptors into an array that outlives the
    // call.
    if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe2 succeeded, so both are open descriptors nothing else
    // owns.
    Ok(unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) })
}

/// A terminal's modes.
fn modes_of(terminal: BorrowedFd<'_>) -> io::Result<libc::termios> {
    let mut modes = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: tcgetattr writes one termios into memory of that size on this
    // stack.
    if unsafe { libc::tcgetattr(terminal.as_raw_fd(), modes.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: tcgetattr succeeded, so it filled the structure.
    Ok(unsafe { modes.assume_init() })
}

/// Sets a terminal's modes once what was written to it has been sent.
fn set_modes(terminal: BorrowedFd<'_>, modes: &libc::termios) -> io::Result<()> {
    // SAFETY: tcsetattr reads one termios, which outlives the call.
    if unsafe { libc::tcsetattr(terminal.as_raw_fd(), libc::TCSADRAIN, modes) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A terminal's window size.
fn size_of(terminal: BorrowedFd<'_>) -> io::Result<libc::winsize> {
    let mut size = std::mem::MaybeUninit::<libc::winsize>::uninit();
    // SAFETY: TIOCGWINSZ writes one winsize into memory of that size on this
    // stack.
    if unsafe { libc::ioctl(terminal.as_raw_fd(), libc::TIOCGWINSZ, size.as_mut_ptr()) } == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the ioctl succeeded, so it filled the structure.
    Ok(unsafe { size.assume_init() })
}

/// Sets a terminal's window size, which the kernel tells its foreground
/// process group.
fn set_size(terminal: BorrowedFd<'_>, size: &libc::winsize) -> io::Result<()> {
    // SAFETY: TIOCSWINSZ reads one winsize, which outlives the call.
    if unsafe {
        libc::ioctl(
            terminal.as_raw_fd(),
            libc::TIOCSWINSZ,
            std::ptr::from_ref(size),
        )
    } == -1
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn read(fd: BorrowedFd<'_>, into: &mut [u8]) -> io::Result<usize> {
    loop {
        // SAFETY: read writes at most `into.len()` bytes into `into`.
        let count = unsafe { libc::read(fd.as_raw_fd(), into.as_mut_ptr().cast(), into.len()) };
        match usize::try_from(count) {
            Ok(count) => return Ok(count),
            Err(_) => {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }
    }
}

fn write(fd: BorrowedFd<'_>, bytes: &[u8]) -> io::Result<usize> {
    loop {
        // SAFETY: write reads `bytes.len()` bytes of `bytes`.
        let count = unsafe { libc::write(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) };
        match usize::try_from(count) {
            Ok(count) => return Ok(count),
            Err(_) => {
                let e = io::Error::last_os_error();
                if e.kind() != io::ErrorKind::Interrupted {
                    return Err(e);
                }
            }
        }
    }
}

fn write_all(fd: BorrowedFd<'_>, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        let count = write(fd, bytes)?;
        bytes = &bytes[count..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A second relay is refused while one runs, and allowed once it ends.
    #[test]
    fn a_second_relay_is_refused_while_one_runs() {
        let first = Claim::take().expect("the first relay");
        assert_eq!(
            Claim::take().err().map(|e| e.kind()),
            Some(io::ErrorKind::ResourceBusy)
        );
        drop(first);
        assert!(Claim::take().is_ok());
    }
}
