//! The image in memory, and the exec of it.

use std::ffi::CStr;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd, RawFd};
use std::sync::OnceLock;

use crate::logic;

/// The init's image, as `build.rs` built it for this target.
static BYTES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/box-init"));

/// The name the image's file has in `/proc`.
const NAME: &CStr = c"box-init";

/// What the first process exits with when it cannot become the init.
const NO_INIT: libc::c_int = 125;

/// That this machine was seen to run the init's image. A process that
/// becomes the init runs a copy of the image it makes itself.
#[derive(Debug)]
pub struct Image(());

/// The image in a new file in memory that nothing can change, ready for an
/// exec: the descriptor, close-on-exec, or the step that failed and its
/// errno. It is async-signal-safe.
fn sealed() -> Result<RawFd, (&'static str, libc::c_int)> {
    let errno = || {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO)
    };
    // An older kernel does not know the flag that says the file is to be
    // run, and runs it without.
    let flags = libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING;
    // SAFETY: memfd_create with a NUL-terminated name.
    let mut fd = unsafe { libc::memfd_create(NAME.as_ptr(), flags | libc::MFD_EXEC) };
    if fd == -1 && errno() == libc::EINVAL {
        // SAFETY: as above.
        fd = unsafe { libc::memfd_create(NAME.as_ptr(), flags) };
    }
    if fd == -1 {
        return Err(("making a file in memory", errno()));
    }
    let failed = |what| {
        let failed = (what, errno());
        // SAFETY: closing the descriptor made above.
        unsafe { libc::close(fd) };
        failed
    };
    let mut rest = BYTES;
    while !rest.is_empty() {
        // SAFETY: writing from a slice of the image.
        let wrote = unsafe { libc::write(fd, rest.as_ptr().cast(), rest.len()) };
        match usize::try_from(wrote) {
            Ok(wrote) if wrote > 0 => rest = rest.get(wrote..).unwrap_or_default(),
            _ if wrote == -1 && errno() == libc::EINTR => {}
            _ => return Err(failed("writing the image")),
        }
    }
    // Nothing changes the image after this: not its bytes, its length or
    // the seals themselves.
    let seals = libc::F_SEAL_SEAL | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_WRITE;
    // SAFETY: fcntl on the descriptor made above.
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } == -1 {
        return Err(failed("sealing the image"));
    }
    Ok(fd)
}

/// The step of [`Image::fork_under_init`] that failed, with its errno.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed {
    /// Making the copy of the image this process runs. No process was made.
    Image(libc::c_int),
    /// Making the pipe the program's process waits on. No process was made.
    Pipe(libc::c_int),
    /// Making the program's process. No process was made.
    Fork(libc::c_int),
    /// The exec of the image. The program's process ends itself.
    Exec(libc::c_int),
}

impl Failed {
    /// The errno of the step.
    #[must_use]
    pub const fn errno(self) -> libc::c_int {
        match self {
            Self::Image(errno) | Self::Pipe(errno) | Self::Fork(errno) | Self::Exec(errno) => errno,
        }
    }
}

/// Why this machine gives no init.
#[derive(Debug)]
pub struct Unavailable {
    what: &'static str,
    error: std::io::Error,
}

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "this machine does not run a program held in memory, which a box needs to start: \
             {} failed: {}",
            self.what, self.error
        )?;
        if self.error.raw_os_error() == Some(libc::EACCES) {
            write!(
                f,
                ". The kernel setting vm.memfd_noexec forbids it at 2; set it to 0 or 1"
            )?;
        }
        Ok(())
    }
}

impl Unavailable {
    /// The kernel's error for the step that failed.
    #[must_use]
    pub const fn error(&self) -> &std::io::Error {
        &self.error
    }
}

/// No source: the message already ends with the kernel's error, and a report
/// that prints the chain would say it twice. [`Unavailable::error`] gives it.
impl std::error::Error for Unavailable {}

/// The image, made once for the process and run once to see that this
/// machine runs it. A machine that refuses to run a program held in memory
/// (`vm.memfd_noexec` at 2) is refused here, before any box.
///
/// # Errors
///
/// The step that failed and the kernel's error. A failure is not kept: the
/// next call tries again.
pub fn image() -> Result<&'static Image, Unavailable> {
    static IMAGE: OnceLock<Image> = OnceLock::new();
    if let Some(image) = IMAGE.get() {
        return Ok(image);
    }
    let made = Image::make()?;
    Ok(IMAGE.get_or_init(|| made))
}

impl Image {
    fn make() -> Result<Self, Unavailable> {
        let fd = sealed().map_err(|(what, errno)| Unavailable {
            what,
            error: std::io::Error::from_raw_os_error(errno),
        })?;
        // SAFETY: `sealed` returned a descriptor nothing else owns.
        let file = unsafe { OwnedFd::from_raw_fd(fd) };
        Self::check(&file).map_err(|error| Unavailable {
            what: "running the image",
            error,
        })?;
        Ok(Self(()))
    }

    /// A new copy of the image in a file in memory that nothing can change,
    /// close-on-exec.
    ///
    /// # Errors
    ///
    /// The kernel's error.
    pub fn copy(&self) -> std::io::Result<OwnedFd> {
        let fd = sealed().map_err(|(_, errno)| std::io::Error::from_raw_os_error(errno))?;
        // SAFETY: `sealed` returned a descriptor nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Runs the image once, asked only whether it runs.
    fn check(file: &OwnedFd) -> std::io::Result<()> {
        let path = format!("/proc/self/fd/{}", file.as_raw_fd());
        let status = std::process::Command::new(path)
            .arg("check")
            .env_clear()
            .stdin(std::process::Stdio::null())
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(std::io::Error::other(format!("it ended with {status}")))
        }
    }

    /// Makes the process that will run the box's program, and makes this
    /// process its init.
    ///
    /// Returns `Ok` in the new process, which goes on to exec the program
    /// once this one has become the init. In this process it does not
    /// return when the exec of the image succeeds. It returns `Err` in this
    /// process when a step failed. After [`Failed::Exec`] the caller must
    /// end the process, and the new one ends itself. After any other, no
    /// process was made and the signal mask is as it was.
    ///
    /// `report` is where the init writes the signal that ended the program.
    /// The init is given that descriptor and no other where the kernel can
    /// mark a range of descriptors to close at the exec (Linux 5.11). On an
    /// older kernel it also keeps what the caller left open without the mark.
    ///
    /// The init runs from a copy of the image this process makes, so the
    /// process needs no descriptor from before it was made.
    ///
    /// # Errors
    ///
    /// The step that failed and its errno.
    ///
    /// # Safety
    ///
    /// Call it in a single-threaded process, such as the box's first
    /// process just before it execs its program. It is async-signal-safe.
    pub unsafe fn fork_under_init(&self, report: Option<RawFd>) -> Result<(), Failed> {
        let errno = || {
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO)
        };
        // The signals the init passes on are blocked from here until the
        // init has its handlers, so none sent while it starts is lost: the
        // first process drops a signal it has no handler for, and a blocked
        // one waits. The new process takes back the mask it had.
        // SAFETY: zeroed signal sets are valid, and the calls get valid
        // pointers.
        let mut previous: libc::sigset_t = unsafe { std::mem::zeroed() };
        unsafe {
            let mut blocked: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&raw mut blocked);
            for signal in logic::FORWARDED {
                libc::sigaddset(&raw mut blocked, signal);
            }
            libc::sigprocmask(libc::SIG_BLOCK, &raw const blocked, &raw mut previous);
        }
        // SAFETY: the mask saved above.
        let unblock = || unsafe {
            libc::sigprocmask(libc::SIG_SETMASK, &raw const previous, std::ptr::null_mut());
        };
        let image = match sealed() {
            Ok(image) => image,
            Err((_, errno)) => {
                unblock();
                return Err(Failed::Image(errno));
            }
        };
        // The new process waits on this pipe for the exec below: the write
        // end closes with it.
        let mut ends = [0; 2];
        // SAFETY: pipe2 writes two descriptors into the array.
        if unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC) } == -1 {
            let failed = Failed::Pipe(errno());
            // SAFETY: closing the descriptor made above.
            unsafe { libc::close(image) };
            unblock();
            return Err(failed);
        }
        let [waits, closes] = ends;
        // SAFETY: the caller is single-threaded.
        let program = unsafe { libc::fork() };
        if program <= 0 {
            let failed = Failed::Fork(errno());
            // SAFETY: closing and reading this process's own descriptors,
            // restoring the mask saved above, and ending the process.
            unsafe {
                libc::close(closes);
                libc::close(image);
                if program == 0 {
                    let mut byte = 0u8;
                    let read = loop {
                        let read = libc::read(waits, (&raw mut byte).cast(), 1);
                        if read != -1 || errno() != libc::EINTR {
                            break read;
                        }
                    };
                    if read != 0 {
                        // The first process did not become the init.
                        libc::_exit(NO_INIT);
                    }
                }
                libc::close(waits);
                libc::sigprocmask(libc::SIG_SETMASK, &raw const previous, std::ptr::null_mut());
            }
            return if program == 0 { Ok(()) } else { Err(failed) };
        }
        // An ignored SIGCHLD stays ignored across the exec, and the kernel
        // keeps no status for a child that ends while it is. The program can
        // end before the image sets the action itself. The program's process
        // has its own copy, which keeps the caller's.
        // SAFETY: the default action runs no handler.
        unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
        // The init reads no input and writes no output. Its copies of the
        // standard streams would keep the program's pipes open after the
        // program closed them, so a writer to its stdin would never see
        // EPIPE. They close with the exec, so a failed one can still say so.
        // SAFETY: flags of this process's own descriptors; the report is
        // this process's to hand on.
        unsafe {
            libc::close(waits);
            for stream in 0..=2 {
                libc::fcntl(stream, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            // Whatever else the caller left open closes with the exec too.
            // A kernel older than the flag leaves that to the caller.
            libc::syscall(
                libc::SYS_close_range,
                3 as libc::c_uint,
                libc::c_uint::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            );
            if let Some(report) = report {
                libc::fcntl(report, libc::F_SETFD, 0);
            }
        }
        // The kernel's mask is the first word of the C library's.
        // SAFETY: a `sigset_t` is at least that long.
        let mask = unsafe { (&raw const previous).cast::<u64>().read_unaligned() };
        let failed = exec(image, program, mask, report);
        // SAFETY: telling the new process, and nothing else is done here.
        unsafe {
            let byte = 1u8;
            libc::write(closes, (&raw const byte).cast(), 1);
        }
        Err(Failed::Exec(failed))
    }
}

/// Execs `image` as the init of `program`. Returns the errno when the exec
/// fails.
fn exec(image: RawFd, program: libc::pid_t, mask: u64, report: Option<RawFd>) -> libc::c_int {
    // Each argument and its zero byte, on this stack.
    let mut words = [[0u8; logic::WORD + 1]; 3];
    logic::write_decimal(program.unsigned_abs(), first(&mut words[0]));
    logic::write_hex(mask, first(&mut words[1]));
    if let Some(report) = report {
        logic::write_decimal(report.unsigned_abs(), first(&mut words[2]));
    }
    let arguments = [
        NAME.as_ptr(),
        words[0].as_ptr().cast(),
        words[1].as_ptr().cast(),
        if report.is_some() {
            words[2].as_ptr().cast()
        } else {
            std::ptr::null()
        },
        std::ptr::null(),
    ];
    let environment: [*const libc::c_char; 1] = [std::ptr::null()];
    // SAFETY: execveat with the image's descriptor, an empty path, and
    // null-terminated arrays of NUL-terminated strings on this stack.
    unsafe {
        libc::syscall(
            libc::SYS_execveat,
            image,
            c"".as_ptr(),
            arguments.as_ptr(),
            environment.as_ptr(),
            libc::AT_EMPTY_PATH,
        );
    }
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO)
}

/// The part of `word` a number is written into, which leaves its zero byte.
fn first(word: &mut [u8; logic::WORD + 1]) -> &mut [u8; logic::WORD] {
    word.first_chunk_mut()
        .expect("a word is longer than its number")
}
