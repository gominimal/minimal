//! The init a box's program runs under where its launch asks for one
//! ([`crate::LaunchSpec::with_init`]): the last step of that launch's drop,
//! [`boxplan::creds::DropStep::ExecUnderInit`].
//!
//! The kernel delivers a signal to a PID namespace's first process only
//! where that process has a handler for it. A program with none, as the
//! box's first process, takes no interrupt from its terminal, ends an
//! `abort` by a fault, and ignores a stop's SIGTERM. Under the init the
//! program is the init's child, and a signal does to it what it does to any
//! process.
//!
//! The launch makes the program's process at the end of its drop, and then
//! becomes the init by an exec of the init's own program ([`boxinit`]). The
//! program's process execs the program once the launch has done so. The init
//! has the box's ids, no capability and the box's system-call filter, as the
//! program has, and holds its report and nothing else of the launch. It
//! passes on the signals sent to it from inside the box, reaps every child
//! that ends, and exits with the program's status: its exit code, or
//! `128 + n` when signal `n` ended it. The namespace's other processes end
//! with the init, as they end with a program that is first.
//!
//! Everything here is async-signal-safe, as everything in
//! [`crate::child`] is.

use boxplan::status::Stage;

use crate::child::ChildPlan;

impl ChildPlan {
    /// Opens the init's report for writing, created and emptied,
    /// close-on-exec, and returns its descriptor: -1 for a launch that has
    /// none, and where it cannot be opened. Such an init still runs, and
    /// its exit code is all it says. Opened before the drop, while a launch
    /// that starts as its namespace's root may still write where the box
    /// user may not.
    ///
    /// The path is in the box's `/run`, which a program of the box can
    /// write: the open does not wait on a FIFO, and anything but a regular
    /// file is no report.
    ///
    /// Calls: `open`, `fstat`, `close`.
    pub(crate) fn open_init_report(&self) -> libc::c_int {
        let Some(init) = self.init else {
            return -1;
        };
        if init.report.is_null() {
            return -1;
        }
        // SAFETY: open with a NUL-terminated path built before the clone, of
        // which this process holds a copy; fstat writes into a stack
        // variable that outlives the call, and close takes the descriptor
        // just opened. All three are async-signal-safe.
        unsafe {
            let report = libc::open(
                init.report,
                libc::O_WRONLY
                    | libc::O_CREAT
                    | libc::O_TRUNC
                    | libc::O_CLOEXEC
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK,
                0o600 as libc::c_uint,
            );
            if report < 0 {
                return -1;
            }
            let mut found = std::mem::MaybeUninit::<libc::stat>::zeroed();
            if libc::fstat(report, found.as_mut_ptr()) != 0
                || found.assume_init().st_mode & libc::S_IFMT != libc::S_IFREG
            {
                libc::close(report);
                return -1;
            }
            report
        }
    }

    /// The last step of the drop for a launch that becomes its program's
    /// init: the program's process, which execs the program, and the exec
    /// of the init here. A step that fails is reported under the drop
    /// stage: the program does not run as the first process in the init's
    /// place.
    ///
    /// Calls: those of [`boxinit::Image::fork_under_init`]; and in the
    /// program's process, those of [`Self::exec`].
    pub(crate) fn exec_under_init(&self, report: libc::c_int) -> ! {
        let Some(init) = self.init else {
            self.fail(Stage::Dropped, libc::EINVAL);
        };
        // SAFETY: the launch is single-threaded, and the call is
        // async-signal-safe.
        match unsafe { init.image.fork_under_init((report >= 0).then_some(report)) } {
            Ok(()) => self.exec(),
            Err(failed) => self.fail(Stage::Dropped, failed.errno()),
        }
    }
}
