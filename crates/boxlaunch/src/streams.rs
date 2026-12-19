//! What a box's program reads and writes: its standard streams.
//!
//! A program starts with three descriptors, and a launch is a copy of the
//! daemon: left alone, the three would be the daemon's own. A box that held
//! the daemon's terminal could type into it, and one that held the daemon's
//! log could write the daemon's lines. So a box's streams are always given.
//! The daemon names three descriptors for each launch, the supervisor puts
//! them in place of its own as its first act, and the box's first process is
//! born with them and never holds the others (the kernel's table,
//! [`boxplan::fds`], theorem D6). With nothing to give, a box gets the null
//! device.
//!
//! A pipe belongs to the id that made it, and only that id may open it
//! again, as a program does when it writes to `/dev/stdout` or to
//! `/proc/self/fd/2`. A box mapped onto the daemon's own ids is that id. A
//! box with a range of ids is not: a stream the daemon made for the box is
//! given to the box user before the launch
//! ([`Stream::made_for_the_box`]). A stream the daemon shares with anything
//! else is left as it is ([`Stream::given`]).
//!
//! A terminal is neither. The box makes its own ([`Streams::terminal`], and
//! `terminal.rs` for how), or the daemon makes one for the box and gives the
//! box its end ([`Streams::given_terminal`]). Either way the launch takes it
//! as its controlling terminal, and no terminal of the daemon's own is ever
//! a box's.

use std::io;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, FromRawFd as _, OwnedFd};

use crate::launch::pipe;
use crate::terminal::{WindowSize, is_a_master};

/// The null device's number: character device 1, 3.
const NULL_DEVICE: (u32, u32) = (1, 3);

/// One standard stream of a box.
#[derive(Debug)]
pub struct Stream {
    descriptor: OwnedFd,
    /// Whether the daemon made it for this box alone, so that it is the box
    /// user's to own.
    for_the_box: bool,
}

impl Stream {
    /// The null device: nothing to read, and what is written is dropped.
    ///
    /// # Errors
    ///
    /// The error of opening `/dev/null`; `InvalidData` when what is there
    /// is not the null device.
    pub fn null() -> io::Result<Self> {
        // SAFETY: open with a static NUL-terminated path.
        let fd = unsafe { libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
        if fd == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: open succeeded, so `fd` is an open descriptor nothing else
        // owns.
        let descriptor = unsafe { OwnedFd::from_raw_fd(fd) };
        let found = status(&descriptor)?;
        let is_a_device = found.st_mode & libc::S_IFMT == libc::S_IFCHR;
        let number = (libc::major(found.st_rdev), libc::minor(found.st_rdev));
        if !is_a_device || number != NULL_DEVICE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "/dev/null is not the null device",
            ));
        }
        Ok(Self {
            descriptor,
            for_the_box: false,
        })
    }

    /// A descriptor as it is: a file, a socket, a stream the box shares
    /// with another program. Its owner is not changed, so a box with a
    /// range of ids can read and write it and cannot open it again.
    #[must_use]
    pub fn given(descriptor: OwnedFd) -> Self {
        Self {
            descriptor,
            for_the_box: false,
        }
    }

    /// A descriptor the daemon made for this box and nothing else: the
    /// box's end of a pipe. It is given to the box user when the box is
    /// launched, so that the box's programs can open it again.
    #[must_use]
    pub fn made_for_the_box(descriptor: OwnedFd) -> Self {
        Self {
            descriptor,
            for_the_box: true,
        }
    }
}

/// The three standard streams of one launch. A launch takes them, and the
/// daemon's copies close when the launch has been made: a pipe among them
/// then reads as closed once the box is gone.
#[derive(Debug)]
pub struct Streams {
    input: Stream,
    output: Stream,
    error: Stream,
    /// The terminal the box's streams are, when they are one.
    terminal: Option<BoxTerminal>,
}

/// The terminal a box's streams are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BoxTerminal {
    /// One the launch makes inside the box, with this window.
    Own(WindowSize),
    /// One the daemon made for the box: the three streams are its box end.
    Given,
}

/// The daemon's ends of the three pipes of [`Streams::pipes`].
#[derive(Debug)]
pub struct PipeEnds {
    /// What the daemon writes here, the box reads as its input. Closing it
    /// is the end of the box's input.
    pub input: OwnedFd,
    /// What the box writes to its output.
    pub output: OwnedFd,
    /// What the box writes to its error stream.
    pub error: OwnedFd,
}

impl Streams {
    /// These three, as the program's descriptors 0, 1 and 2.
    #[must_use]
    pub fn new(input: Stream, output: Stream, error: Stream) -> Self {
        Self {
            input,
            output,
            error,
            terminal: None,
        }
    }

    /// A terminal of the box's own, with a window of `size`: the launch
    /// makes it inside the box, takes its slave as the program's three
    /// streams and controlling terminal, and sends the daemon its master
    /// ([`crate::Launching::take_terminal`]). Until the launch has made it,
    /// the box's processes hold the null device.
    ///
    /// # Errors
    ///
    /// As [`Stream::null`].
    pub fn terminal(size: WindowSize) -> io::Result<Self> {
        let mut streams = Self::null()?;
        streams.terminal = Some(BoxTerminal::Own(size));
        Ok(streams)
    }

    /// A terminal the daemon made for this box and nothing else, by the end
    /// a program reads and writes (its slave): the program's three streams
    /// are that end, and the launch takes the terminal as its controlling
    /// terminal, whatever the program is. The daemon keeps the master, and
    /// its copy of this end closes when the launch has been made, so closing
    /// the master is then the terminal's hang-up. The end is given to the
    /// box user, as a pipe made for the box is.
    ///
    /// The terminal's name is one of the daemon's `/dev/pts`, which a box
    /// with a root of its own does not show. So in such a box the launch
    /// binds it at `/dev/console` in the box's device directory, where the
    /// kernel places it (M7), and the box finds its terminal by that name; a
    /// root with no device directory at `/dev`, or with a mount at
    /// `/dev/console`, is refused when the box is launched. The terminal
    /// also opens as `/dev/tty`.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when `end` is not a terminal (the box end of one
    /// whose master is closed is none), is a terminal's master, or is the
    /// daemon's own controlling terminal, which is never a box's; otherwise
    /// the error of duplicating it.
    pub fn given_terminal(end: OwnedFd) -> io::Result<Self> {
        let refused = |why: &'static str| Err(io::Error::new(io::ErrorKind::InvalidInput, why));
        // SAFETY: isatty on an open descriptor; it takes no pointer.
        if unsafe { libc::isatty(end.as_raw_fd()) } != 1 {
            return refused("what was given as a box's terminal is not a terminal");
        }
        if is_a_master(&end) {
            return refused("a terminal's master is the daemon's to keep, not a box's stream");
        }
        // The session of a terminal is told only to a process whose own
        // controlling terminal it is.
        // SAFETY: tcgetsid on an open descriptor; it takes no pointer.
        if unsafe { libc::tcgetsid(end.as_raw_fd()) } != -1 {
            return refused("the daemon's own controlling terminal is never a box's");
        }
        let (input, output) = (end.try_clone()?, end.try_clone()?);
        let mut streams = Self::new(
            Stream::made_for_the_box(input),
            Stream::made_for_the_box(output),
            Stream::made_for_the_box(end),
        );
        streams.terminal = Some(BoxTerminal::Given);
        Ok(streams)
    }

    /// A caller's own `output` and `error` beside a terminal the daemon gave
    /// ([`Streams::given_terminal`]): each one given is the program's output
    /// or error stream in place of the terminal's end, as it is
    /// ([`Stream::given`]). The terminal stays the program's input and its
    /// controlling terminal.
    ///
    /// # Errors
    ///
    /// `InvalidInput` when these streams are not a given terminal, or when
    /// a stream given beside it is a terminal itself: a box with a terminal
    /// of its own has no other (`boxplan::streams::run_streams`, R1).
    pub fn beside_its_terminal(
        mut self,
        output: Option<OwnedFd>,
        error: Option<OwnedFd>,
    ) -> io::Result<Self> {
        let refused = |why: &'static str| Err(io::Error::new(io::ErrorKind::InvalidInput, why));
        if self.terminal != Some(BoxTerminal::Given) {
            return refused("only a terminal the daemon gave has streams beside it");
        }
        for beside in [&output, &error].into_iter().flatten() {
            // SAFETY: isatty on an open descriptor; it takes no pointer.
            if unsafe { libc::isatty(beside.as_raw_fd()) } == 1 {
                return refused("a stream beside a box's terminal is no terminal");
            }
        }
        if let Some(output) = output {
            self.output = Stream::given(output);
        }
        if let Some(error) = error {
            self.error = Stream::given(error);
        }
        Ok(self)
    }

    /// Whether the box's streams are a terminal: one of its own
    /// ([`Streams::terminal`]) or one the daemon gave
    /// ([`Streams::given_terminal`]).
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        self.terminal.is_some()
    }

    /// The box's end of the terminal the daemon gave it, when its streams
    /// are one ([`Streams::given_terminal`]): its input, which is that end
    /// whatever is beside it ([`Streams::beside_its_terminal`]).
    pub(crate) fn given_end(&self) -> Option<BorrowedFd<'_>> {
        match self.terminal {
            Some(BoxTerminal::Given) => Some(self.input.descriptor.as_fd()),
            Some(BoxTerminal::Own(_)) | None => None,
        }
    }

    /// The window of the terminal the launch is to make, when the box's
    /// streams are to be a terminal of its own.
    pub(crate) fn window(&self) -> Option<WindowSize> {
        match self.terminal {
            Some(BoxTerminal::Own(size)) => Some(size),
            Some(BoxTerminal::Given) | None => None,
        }
    }

    /// The null device, three times: a box with nothing to read and nobody
    /// to hear it.
    ///
    /// # Errors
    ///
    /// As [`Stream::null`].
    pub fn null() -> io::Result<Self> {
        Ok(Self::new(Stream::null()?, Stream::null()?, Stream::null()?))
    }

    /// Three new pipes, made for the box: the box's streams, and the
    /// daemon's ends of them. Every end is close-on-exec in the daemon.
    ///
    /// # Errors
    ///
    /// The error of `pipe2`.
    pub fn pipes() -> io::Result<(Self, PipeEnds)> {
        let (input_read, input_write) = pipe()?;
        let (output_read, output_write) = pipe()?;
        let (error_read, error_write) = pipe()?;
        let streams = Self::new(
            Stream::made_for_the_box(input_read),
            Stream::made_for_the_box(output_write),
            Stream::made_for_the_box(error_write),
        );
        let ends = PipeEnds {
            input: input_write,
            output: output_read,
            error: error_read,
        };
        Ok((streams, ends))
    }

    /// Gives each stream made for the box to the box user: the kernel ids
    /// `uid` and `gid`, as the daemon counts ids. One that is theirs already
    /// is left alone, which is every one of a box mapped onto the daemon's
    /// own ids.
    ///
    /// # Errors
    ///
    /// The error of `fstat` or `fchown`: `EPERM` from a daemon that may not
    /// give a file to those ids.
    pub(crate) fn give_to(&self, uid: u32, gid: u32) -> io::Result<()> {
        for stream in [&self.input, &self.output, &self.error] {
            if !stream.for_the_box {
                continue;
            }
            let found = status(&stream.descriptor)?;
            if found.st_uid == uid && found.st_gid == gid {
                continue;
            }
            // SAFETY: fchown on an open descriptor; it takes no pointer.
            if unsafe { libc::fchown(stream.descriptor.as_raw_fd(), uid, gid) } == -1 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    /// The three descriptors' numbers in the daemon, in the order the
    /// program is to have them.
    pub(crate) fn numbers(&self) -> [libc::c_int; 3] {
        [
            self.input.descriptor.as_raw_fd(),
            self.output.descriptor.as_raw_fd(),
            self.error.descriptor.as_raw_fd(),
        ]
    }
}

/// What the kernel says `descriptor` is.
fn status(descriptor: &OwnedFd) -> io::Result<libc::stat> {
    // SAFETY: an all-zero `stat` is a valid one to overwrite.
    let mut found: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat writes one `stat`, which outlives the call.
    if unsafe { libc::fstat(descriptor.as_raw_fd(), &raw mut found) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::io::{Read as _, Write as _};

    use super::*;

    /// What is written to a box's end of a pipe is read at the daemon's,
    /// and the other way for the input.
    #[test]
    fn a_pipe_made_for_a_box_has_the_daemons_end() {
        let (streams, ends) = Streams::pipes().unwrap();
        let [input, output, error] = streams.numbers();
        assert!(input != output && output != error && input != error);
        File::from(ends.input).write_all(b"in").unwrap();
        let mut read = String::new();
        File::from(streams.input.descriptor)
            .read_to_string(&mut read)
            .unwrap();
        assert_eq!(read, "in");
        File::from(streams.output.descriptor)
            .write_all(b"out")
            .unwrap();
        File::from(streams.error.descriptor)
            .write_all(b"err")
            .unwrap();
        for (end, said) in [(ends.output, "out"), (ends.error, "err")] {
            let mut read = String::new();
            File::from(end).read_to_string(&mut read).unwrap();
            assert_eq!(read, said);
        }
    }

    /// Only a stream made for the box changes hands, and one that is the
    /// box user's already is not touched: giving the daemon's own pipes to
    /// the daemon's own ids asks the kernel for nothing, and a given stream
    /// is left alone whatever the ids.
    #[test]
    fn only_a_stream_made_for_the_box_is_given_to_the_box_user() {
        // SAFETY: geteuid and getegid have no preconditions and cannot fail.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let (streams, _ends) = Streams::pipes().unwrap();
        streams.give_to(uid, gid).unwrap();
        // Ids nobody here may give a file to without `CAP_CHOWN` (number 0).
        let nobody_here = (uid.wrapping_add(4242), gid.wrapping_add(4242));
        let given = Streams::null().unwrap();
        given.give_to(nobody_here.0, nobody_here.1).unwrap();
        if !crate::authority::daemon_ids().unwrap().holds(0) {
            let refused = streams.give_to(nobody_here.0, nobody_here.1).unwrap_err();
            assert_eq!(refused.raw_os_error(), Some(libc::EPERM));
        }
    }

    #[test]
    fn the_null_device_is_the_null_device() {
        let null = Stream::null().unwrap();
        assert!(!null.for_the_box);
        File::from(null.descriptor).write_all(b"dropped").unwrap();
    }

    /// Streams are a terminal of the box's own when they were asked to be
    /// one, and only then, with the window they were asked for.
    #[test]
    fn streams_are_a_terminal_only_when_asked_for_one() {
        let window = WindowSize {
            rows: 33,
            columns: 101,
        };
        let terminal = Streams::terminal(window).unwrap();
        assert!(terminal.is_terminal());
        assert_eq!(terminal.window(), Some(window));
        assert!(!Streams::null().unwrap().is_terminal());
        assert!(!Streams::pipes().unwrap().0.is_terminal());
    }
}
