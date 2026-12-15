//! The shell's pure pieces: the event log's lines, a map file's text, how
//! bytes read from the status pipe become a [`boxplan::status::Event`], and
//! which descriptors the supervisor closes. No I/O; each is unit-tested
//! here. What the daemon owes the launch after each event is the kernel's
//! to say ([`boxplan::duty`]).
//!
//! [`event_from_read`] and [`stray_ranges`] are decisions, and by the
//! crate's rule they belong in `boxplan`; the kernel has no function for
//! them yet, so they live here until it does.

use std::fmt;

use boxplan::ids::MapLine;
use boxplan::status::{Event, RECORD_LEN, StatusRecord};

/// The byte the daemon sends on the control pipe once the id maps are
/// written.
pub const MAPS_WRITTEN: u8 = b'm';

/// The byte the daemon sends on the control pipe to open the start gate.
pub const GATE_OPEN: u8 = b'g';

// The exit statuses below are the supervisor's or the launch's own. The
// supervisor ends with the launch's status when the launch ends first, so
// the daemon reads either kind from the supervisor.

/// A stage failed and was reported.
pub const EXIT_STAGE_FAILED: i32 = 1;

/// Nobody reads the status pipe any more.
pub const EXIT_NOBODY_READS: i32 = 111;

/// The control pipe closed, or carried a byte other than the one awaited.
pub const EXIT_CONTROL_CLOSED: i32 = 112;

/// The supervisor's exit status when the lifeline reached end-of-file: the
/// daemon is gone, so the supervisor ended the box.
pub const EXIT_LIFELINE_CLOSED: i32 = 113;

/// The bit that makes a signal's byte on the lifeline a stop. The supervisor
/// of a command sends the signal to the command's group either way. After
/// a stop it also keeps the command, once that has ended, unreaped until
/// the daemon's `SIGKILL` or the lifeline's close: the command's number
/// then goes on naming its group and its session, while the daemon looks
/// for what the signal did not end and ends it.
pub const STOP: u8 = 0x80;

/// The launch's exit status when it looked and its supervisor was gone: a
/// signal armed after the parent died never fires, so the launch does not
/// go on.
pub const EXIT_SUPERVISOR_GONE: i32 = 114;

/// The launch's exit status when it is not the first process of a new pid
/// namespace.
pub const EXIT_NOT_FIRST: i32 = 115;

/// The supervisor's exit status when it could not tell the daemon which
/// process is the box's first.
pub const EXIT_NOBODY_ASKS: i32 = 116;

/// The supervisor's exit status when it could not watch the launch.
pub const EXIT_WATCH_FAILED: i32 = 117;

/// The launch's exit status when the program's exec failed.
pub const EXIT_EXEC_FAILED: i32 = 127;

/// The first descriptor that is not a standard stream.
pub const FIRST_STRAY_FD: u32 = 3;

/// One line of the daemon's event log.
///
/// The log is a contract: a tool replays it against the protocol model, so
/// the words, and the order they are emitted in relative to the actions, are
/// the prototype's (`launch_proto.c`). Lines starting with `#` are comments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Note {
    /// The id maps were written; emitted before the control byte is sent.
    Maps,
    /// The gate is opening; emitted before the control byte is sent.
    Gate,
    /// A record arrived: `read <stage tag> <errno>`.
    Read(StatusRecord),
    /// The status pipe reached end-of-file.
    Closed,
    /// The thread that created the box has exited (emitted by a caller that
    /// creates boxes from a thread; the launcher itself never does).
    Thread,
    /// The daemon ended the box.
    End,
    /// The supervisor was killed by something outside the box (emitted by
    /// whoever killed it; the launcher never does).
    Supgone,
    /// The daemon saw that no process of the box is left.
    Gone,
    /// The box's program disarmed its own parent-death signal (emitted by a
    /// caller that started a program which does).
    Disarm,
    /// Eight bytes arrived that are not a record; reading stops.
    Malformed,
    /// The daemon took the tap's descriptor the launch handed over. A
    /// comment in the log: the prototype and the model have no network.
    Tap,
    /// The daemon cloned the box's binds and sent them to the launch. A
    /// comment in the log: the prototype and the model have no mounts.
    Binds,
    /// The control channel was gone when the binds were to be sent.
    GoneBeforeBinds,
    /// The daemon took the master of the terminal the launch made. A
    /// comment in the log: the prototype and the model have no terminal.
    Terminal,
    /// The control pipe was gone when the maps were to be announced.
    GoneBeforeMaps,
    /// The control pipe was gone when the gate was to open.
    GoneBeforeGate,
}

impl fmt::Display for Note {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Note::Maps => f.write_str("maps"),
            Note::Gate => f.write_str("gate"),
            Note::Read(record) => write!(f, "read {} {}", record.stage.tag(), record.errno),
            Note::Closed => f.write_str("closed"),
            Note::Thread => f.write_str("thread"),
            Note::End => f.write_str("end"),
            Note::Supgone => f.write_str("supgone"),
            Note::Gone => f.write_str("gone"),
            Note::Disarm => f.write_str("disarm"),
            Note::Malformed => f.write_str("# malformed record"),
            Note::Tap => f.write_str("# the launch handed over its tap"),
            Note::Binds => f.write_str("# the daemon sent the launch its binds"),
            Note::GoneBeforeBinds => f.write_str("# the box was gone before its binds were sent"),
            Note::Terminal => f.write_str("# the launch handed over its terminal's master"),
            Note::GoneBeforeMaps => {
                f.write_str("# the box was gone before the maps were announced")
            }
            Note::GoneBeforeGate => f.write_str("# the box was gone before the gate opened"),
        }
    }
}

/// One line of a `uid_map` or `gid_map` file: inside, outside, count.
#[must_use]
pub fn map_file_line(line: MapLine) -> String {
    format!("{} {} {}\n", line.inside, line.outside, line.count)
}

/// What one read of the status pipe says: no bytes is the close, eight
/// bytes that decode are a record, anything else is malformed.
#[must_use]
pub fn event_from_read(bytes: &[u8]) -> Event {
    if bytes.is_empty() {
        return Event::Closed;
    }
    let Ok(whole) = <&[u8; RECORD_LEN]>::try_from(bytes) else {
        return Event::Malformed;
    };
    match StatusRecord::decode(whole) {
        Ok(record) => Event::Record(record),
        Err(_) => Event::Malformed,
    }
}

/// How a box's first process, or a command that joined a box, ended, as its
/// supervisor read it when it reaped it.
///
/// The supervisor's own exit status says the same in one number, which
/// cannot tell a program that exits with 137 from one `SIGKILL` ended, nor
/// a program that exits with 113 from a supervisor whose lifeline closed
/// ([`EXIT_LIFELINE_CLOSED`]). The supervisor therefore also writes this,
/// as a record, to the daemon's end of the lifeline before it exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstExit {
    /// It exited with this code, from 0 to 255.
    Code(i32),
    /// This signal ended it, from 1 to 64.
    Signal(i32),
}

impl From<FirstExit> for boxplan::status::FirstEnd {
    fn from(exit: FirstExit) -> Self {
        match exit {
            FirstExit::Code(code) => Self::Code(code),
            FirstExit::Signal(signal) => Self::Signal(signal),
        }
    }
}

/// How many bytes the record of a [`FirstExit`] has.
pub const EXIT_RECORD_LEN: usize = 8;

/// The record's first word for [`FirstExit::Code`].
const EXIT_RECORD_CODE: u32 = 1;

/// The record's first word for [`FirstExit::Signal`].
const EXIT_RECORD_SIGNAL: u32 = 2;

impl FirstExit {
    /// The record: which of the two, then the number, each four bytes in
    /// this machine's order, which is the reader's. Allocates nothing.
    #[must_use]
    pub fn record(self) -> [u8; EXIT_RECORD_LEN] {
        let (kind, number) = match self {
            Self::Code(code) => (EXIT_RECORD_CODE, code),
            Self::Signal(signal) => (EXIT_RECORD_SIGNAL, signal),
        };
        let mut record = [0_u8; EXIT_RECORD_LEN];
        let (first, second) = record.split_at_mut(size_of::<u32>());
        first.copy_from_slice(&kind.to_ne_bytes());
        second.copy_from_slice(&number.to_ne_bytes());
        record
    }

    /// What `bytes` record: `None` unless they are exactly one record, of a
    /// code from 0 to 255 or a signal from 1 to 64.
    #[must_use]
    pub fn from_record(bytes: &[u8]) -> Option<Self> {
        let (kind, number) = bytes.split_first_chunk::<4>()?;
        let number = i32::from_ne_bytes(number.try_into().ok()?);
        match u32::from_ne_bytes(*kind) {
            EXIT_RECORD_CODE if (0..=255).contains(&number) => Some(Self::Code(number)),
            EXIT_RECORD_SIGNAL if (1..=64).contains(&number) => Some(Self::Signal(number)),
            _ => None,
        }
    }
}

/// The descriptor ranges, inclusive, the supervisor closes so that it holds
/// only the standard streams and the five it is given (`keep`). Up to six
/// ranges: before, between and after the kept ones. A supervisor with fewer
/// to keep names one of them twice.
///
/// Every other descriptor of the daemon arrives in a fork-style clone,
/// close-on-exec or not, and the supervisor never execs in this slice. A
/// supervisor that kept another box's lifeline would keep that box alive.
#[must_use]
pub fn stray_ranges(keep: [u32; 5]) -> [Option<(u32, u32)>; 6] {
    let mut keep = keep;
    keep.sort_unstable();
    let mut ranges = [None; 6];
    // The first descriptor not yet decided; `None` once past `u32::MAX`.
    let mut next = Some(FIRST_STRAY_FD);
    for (slot, fd) in ranges.iter_mut().zip(keep) {
        let Some(from) = next else {
            break;
        };
        if fd > from {
            *slot = Some((from, fd - 1));
        }
        if fd >= from {
            next = fd.checked_add(1);
        }
    }
    if let (Some(from), Some(last)) = (next, ranges.last_mut()) {
        *last = Some((from, u32::MAX));
    }
    ranges
}

#[cfg(test)]
mod tests {
    use boxplan::ids::{Authority, Identity, MapLine, plan_ids};
    use boxplan::status::{Event, Stage, StatusRecord};

    use super::{EXIT_RECORD_LEN, FirstExit, Note, event_from_read, map_file_line, stray_ranges};

    /// Every code and every signal reads back from its record as itself,
    /// and the two never read as each other.
    #[test]
    fn an_exit_reads_back_from_its_record() {
        for code in 0..=255 {
            let exit = FirstExit::Code(code);
            assert_eq!(FirstExit::from_record(&exit.record()), Some(exit));
        }
        for signal in 1..=64 {
            let exit = FirstExit::Signal(signal);
            assert_eq!(FirstExit::from_record(&exit.record()), Some(exit));
            assert_ne!(exit.record(), FirstExit::Code(signal).record());
        }
        assert_eq!(FirstExit::Code(137).record().len(), EXIT_RECORD_LEN);
    }

    /// Anything that is not exactly one record of a code from 0 to 255 or a
    /// signal from 1 to 64 records nothing: a part of one, one and more, a
    /// kind nobody writes, a number out of its range.
    #[test]
    fn what_is_not_one_record_records_nothing() {
        let record = FirstExit::Code(7).record();
        assert_eq!(FirstExit::from_record(&[]), None);
        assert_eq!(FirstExit::from_record(&record[..7]), None);
        let mut longer = record.to_vec();
        longer.push(0);
        assert_eq!(FirstExit::from_record(&longer), None);
        let word = |kind: u32, number: i32| {
            let mut bytes = kind.to_ne_bytes().to_vec();
            bytes.extend(number.to_ne_bytes());
            bytes
        };
        assert_eq!(
            FirstExit::from_record(&word(1, 7)),
            Some(FirstExit::Code(7))
        );
        assert_eq!(
            FirstExit::from_record(&word(2, 9)),
            Some(FirstExit::Signal(9))
        );
        for (kind, number) in [(0, 7), (3, 7), (1, -1), (1, 256), (2, 0), (2, 65), (2, -9)] {
            assert_eq!(
                FirstExit::from_record(&word(kind, number)),
                None,
                "{kind} {number}"
            );
        }
    }

    #[test]
    fn a_map_line_is_inside_outside_count() {
        let line = MapLine {
            inside: 1000,
            outside: 1234,
            count: 1,
        };
        assert_eq!(map_file_line(line), "1000 1234 1\n");
    }

    #[test]
    fn a_self_mapped_plan_writes_the_prototypes_lines() {
        let plan = plan_ids(
            Identity::SelfMapped {
                box_uid: 1000,
                box_gid: 1000,
                daemon_uid: 501,
                daemon_gid: 20,
            },
            Authority {
                may_set_uids: false,
                may_set_gids: false,
                may_set_file_capabilities: false,
                uid_extents: &[],
                gid_extents: &[],
                groups_may_be_cleared: false,
                kernel_root_uid: Some(0),
                kernel_root_gid: Some(0),
            },
        )
        .unwrap();
        assert_eq!(map_file_line(plan.uid_map), "1000 501 1\n");
        assert_eq!(map_file_line(plan.gid_map), "1000 20 1\n");
    }

    #[test]
    fn a_read_is_a_close_a_record_or_malformed() {
        assert_eq!(event_from_read(&[]), Event::Closed);
        assert_eq!(
            event_from_read(&[1, 8, 0, 0, 2, 0, 0, 0]),
            Event::Record(StatusRecord {
                stage: Stage::Exec,
                errno: 2
            })
        );
        assert_eq!(event_from_read(&[1, 8, 0, 0]), Event::Malformed);
        assert_eq!(event_from_read(&[2, 1, 0, 0, 0, 0, 0, 0]), Event::Malformed);
        assert_eq!(event_from_read(&[1, 9, 0, 0, 0, 0, 0, 0]), Event::Malformed);
    }

    #[test]
    fn notes_are_the_prototypes_words() {
        let read = Note::Read(StatusRecord {
            stage: Stage::GateOpen,
            errno: 5,
        });
        assert_eq!(read.to_string(), "read 6 5");
        let lines: Vec<String> = [
            Note::Maps,
            Note::Gate,
            Note::Closed,
            Note::Thread,
            Note::End,
            Note::Supgone,
            Note::Gone,
            Note::Disarm,
        ]
        .iter()
        .map(ToString::to_string)
        .collect();
        assert_eq!(
            lines,
            [
                "maps", "gate", "closed", "thread", "end", "supgone", "gone", "disarm"
            ]
        );
        assert!(Note::Malformed.to_string().starts_with('#'));
        assert!(Note::Tap.to_string().starts_with('#'));
        assert!(Note::Binds.to_string().starts_with('#'));
        assert!(Note::GoneBeforeBinds.to_string().starts_with('#'));
        assert!(Note::Terminal.to_string().starts_with('#'));
    }

    #[test]
    fn strays_are_everything_but_stdio_and_the_kept() {
        assert_eq!(
            stray_ranges([9, 3, 5, 12, 7]),
            [
                None,
                Some((4, 4)),
                Some((6, 6)),
                Some((8, 8)),
                Some((10, 11)),
                Some((13, u32::MAX))
            ]
        );
        assert_eq!(
            stray_ranges([9, 3, 5, 12, 12]),
            [
                None,
                Some((4, 4)),
                Some((6, 8)),
                Some((10, 11)),
                None,
                Some((13, u32::MAX))
            ]
        );
        assert_eq!(
            stray_ranges([0, 1, 2, 2, 2]),
            [None, None, None, None, None, Some((3, u32::MAX))]
        );
        assert_eq!(
            stray_ranges([7, 7, 8, 9, 9]),
            [Some((3, 6)), None, None, None, None, Some((10, u32::MAX))]
        );
        assert_eq!(
            stray_ranges([4, 5, 6, u32::MAX, u32::MAX]),
            [
                Some((3, 3)),
                None,
                None,
                Some((7, u32::MAX - 1)),
                None,
                None
            ]
        );
    }
}
