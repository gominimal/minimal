//! How the daemon reads a launch's progress.
//!
//! The launch process reports over a pipe it inherited, never through a file
//! the box could reach. After each stage it writes one fixed-size record. The
//! pipe is close-on-exec, so the daemon sees end-of-file when the box's
//! program has been exec'd, or when the launch process died, and at no
//! other time. The first is the kernel's (A10); the second holds while no
//! other process holds the pipe's write end, and who holds it is `fds`'s
//! (D1). This
//! module is the record's byte form and the daemon's reading of the stream.

// Checked by Verus against this file as compiled; see `src/ids.rs`.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

#[cfg(verus_keep_ghost)]
verus! {

/// [`Stage::tag`], as a specification.
pub open spec fn stage_tag(stage: Stage) -> u8 {
    match stage {
        Stage::Cloned => 1u8,
        Stage::Mapped => 2u8,
        Stage::NetworkReady => 3u8,
        Stage::Mounted => 4u8,
        Stage::Pivoted => 5u8,
        Stage::GateOpen => 6u8,
        Stage::Dropped => 7u8,
        Stage::Exec => 8u8,
    }
}

/// [`Stage::following`], as a specification.
pub open spec fn stage_following(stage: Stage) -> Option<Stage> {
    match stage {
        Stage::Cloned => Some(Stage::Mapped),
        Stage::Mapped => Some(Stage::NetworkReady),
        Stage::NetworkReady => Some(Stage::Mounted),
        Stage::Mounted => Some(Stage::Pivoted),
        Stage::Pivoted => Some(Stage::GateOpen),
        Stage::GateOpen => Some(Stage::Dropped),
        Stage::Dropped => None,
        Stage::Exec => None,
    }
}

/// [`observe`], as a specification: the same table over mathematical values.
/// The contract on [`observe`] says the code computes exactly this.
pub open spec fn observed(launch: Launch, event: Event) -> Launch {
    match launch {
        Launch::Expecting(expected) => match event {
            Event::Record(record) => if record.stage != expected {
                Launch::Broken { expecting: Some(expected) }
            } else if record.errno != 0 {
                Launch::Failed { stage: expected, errno: record.errno }
            } else {
                match stage_following(expected) {
                    Some(next) => Launch::Expecting(next),
                    None => Launch::Ready,
                }
            },
            _ => Launch::Broken { expecting: Some(expected) },
        },
        Launch::Ready => match event {
            Event::Closed => Launch::Started,
            Event::Record(record) => if record.stage == Stage::Exec && record.errno != 0 {
                Launch::Failed { stage: Stage::Exec, errno: record.errno }
            } else {
                Launch::Broken { expecting: None }
            },
            Event::Malformed => Launch::Broken { expecting: None },
        },
        _ => launch,
    }
}

/// Whether a reading is final: started, failed or broken.
pub open spec fn launch_is_final(launch: Launch) -> bool {
    launch is Started || launch is Failed || launch is Broken
}

/// The reading after the first `count` of `events`, from [`Launch::START`].
pub open spec fn reading_after(events: Seq<Event>, count: nat) -> Launch
    decreases count,
{
    if count == 0 {
        Launch::Expecting(Stage::Cloned)
    } else {
        observed(reading_after(events, (count - 1) as nat), events[count - 1])
    }
}

/// [`end`], as a specification: the same table over mathematical values.
pub open spec fn ended(launch: Launch, first: Option<FirstEnd>) -> End {
    match launch {
        Launch::Started => match first {
            Some(FirstEnd::Code(code)) => End::Exited(code),
            Some(FirstEnd::Signal(signal)) => End::Signalled(signal),
            None => End::Unrecorded,
        },
        Launch::Failed { stage, errno } => if stage == Stage::Exec {
            End::ExecFailed(errno)
        } else {
            End::Unstarted
        },
        _ => End::Unstarted,
    }
}

/// Whether an end is the program's own: its exit, or a signal that ended it.
pub open spec fn end_is_the_programs(end: End) -> bool {
    end is Exited || end is Signalled
}

/// Where every reading begins. S2 is stated from the reading before any
/// event, and the shell starts from [`Launch::START`]: this ties the two, so
/// the constants are not free to name another stage.
pub proof fn lemma_a_launch_starts_at_the_first_stage(events: Seq<Event>)
    ensures
        Launch::START == Launch::Expecting(Stage::FIRST),
        stage_tag(Stage::FIRST) == 1,
        reading_after(events, 0) == Launch::START,
{
}

/// Whether `event` is the success record of the stage with this tag.
pub open spec fn is_success_of(event: Event, tag: int) -> bool {
    match event {
        Event::Record(record) => stage_tag(record.stage) == tag && record.errno == 0,
        _ => false,
    }
}

/// The first `count` events are the success records of the first `count`
/// stages, in order.
pub open spec fn clean_prefix(events: Seq<Event>, count: int) -> bool {
    forall|i: int| 0 <= i < count ==> is_success_of(#[trigger] events[i], i + 1)
}

/// What a reading says about the `count` events that led to it.
pub open spec fn reading_is_honest(events: Seq<Event>, count: nat, launch: Launch) -> bool {
    match launch {
        Launch::Expecting(stage) => {
            &&& stage_tag(stage) <= 7
            &&& count == stage_tag(stage) - 1
            &&& clean_prefix(events, count as int)
        },
        Launch::Ready => count == 7 && clean_prefix(events, 7),
        Launch::Started => count >= 8 && clean_prefix(events, 7) && events[7] == Event::Closed,
        _ => true,
    }
}

/// THEOREM S2, for event sequences of any length: a reading of started means
/// the first seven events were every stage's success record in order, and
/// the eighth was the close.
pub proof fn lemma_a_start_is_honest(events: Seq<Event>, count: nat)
    requires
        count <= events.len(),
    ensures
        reading_is_honest(events, count, reading_after(events, count)),
    decreases count,
{
    if count > 0 {
        lemma_a_start_is_honest(events, (count - 1) as nat);
    }
}

/// THEOREM S3, for any number of further events: a final reading stays.
pub proof fn lemma_a_final_reading_stays(events: Seq<Event>, from: nat, to: nat)
    requires
        from <= to <= events.len(),
        launch_is_final(reading_after(events, from)),
    ensures
        reading_after(events, to) == reading_after(events, from),
    decreases to - from,
{
    if from < to {
        lemma_a_final_reading_stays(events, from, (to - 1) as nat);
    }
}

/// THEOREM S4, for event sequences of any length: a box is read as its
/// program's end only after a start, which S2 says is every stage's success
/// record in order and then the close, and only with its supervisor's record.
pub proof fn lemma_a_programs_end_follows_a_start(
    events: Seq<Event>,
    count: nat,
    first: Option<FirstEnd>,
)
    requires
        count <= events.len(),
        end_is_the_programs(ended(reading_after(events, count), first)),
    ensures
        reading_after(events, count) is Started,
        first is Some,
        count >= 8,
        clean_prefix(events, 7),
        events[7] == Event::Closed,
{
    lemma_a_start_is_honest(events, count);
}

} // verus!

/// The stages of a launch, in the order they happen and are reported.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify, derive(Structural))]
pub enum Stage {
    /// The process exists in its namespaces and its cgroup.
    Cloned,
    /// Its id maps are written.
    Mapped,
    /// Its network is built and handed over. Before the mounts: the launch
    /// still sees the daemon's `/dev` and `/proc`, so neither the device it
    /// makes a tap from nor a writable network setting ever has to exist
    /// inside the box.
    NetworkReady,
    /// Its mounts are made.
    Mounted,
    /// It has pivoted into the box's root.
    Pivoted,
    /// The daemon released its start gate.
    GateOpen,
    /// It has dropped to the box's credentials; the exec is next.
    Dropped,
    /// The exec itself. Reported only when it fails: a successful exec
    /// closes the pipe instead, and there is nobody left to write.
    Exec,
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Stage {
    /// The first stage a launch reports.
    pub const FIRST: Stage = Stage::Cloned;

    /// The stage's byte in a record. Never zero, so a zeroed buffer is not a
    /// record.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == stage_tag(self),
    ))]
    pub fn tag(self) -> u8 {
        match self {
            Stage::Cloned => 1,
            Stage::Mapped => 2,
            Stage::NetworkReady => 3,
            Stage::Mounted => 4,
            Stage::Pivoted => 5,
            Stage::GateOpen => 6,
            Stage::Dropped => 7,
            Stage::Exec => 8,
        }
    }

    /// The stage a tag byte names.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            // A tag names at most one stage, and that stage has the tag.
            match result {
                Some(stage) => stage_tag(stage) == tag,
                None => tag == 0 || tag > 8,
            },
    ))]
    pub fn from_tag(tag: u8) -> Option<Stage> {
        match tag {
            1 => Some(Stage::Cloned),
            2 => Some(Stage::Mapped),
            3 => Some(Stage::NetworkReady),
            4 => Some(Stage::Mounted),
            5 => Some(Stage::Pivoted),
            6 => Some(Stage::GateOpen),
            7 => Some(Stage::Dropped),
            8 => Some(Stage::Exec),
            0 | 9..=u8::MAX => None,
        }
    }

    /// The stage whose success record follows this one's, or `None` when no
    /// success record follows: after [`Stage::Dropped`] comes the exec, which
    /// reports nothing when it succeeds.
    #[must_use]
    #[cfg_attr(verus_keep_ghost, verus_spec(result =>
        ensures
            result == stage_following(self),
    ))]
    pub fn following(self) -> Option<Stage> {
        match self {
            Stage::Cloned => Some(Stage::Mapped),
            Stage::Mapped => Some(Stage::NetworkReady),
            Stage::NetworkReady => Some(Stage::Mounted),
            Stage::Mounted => Some(Stage::Pivoted),
            Stage::Pivoted => Some(Stage::GateOpen),
            Stage::GateOpen => Some(Stage::Dropped),
            Stage::Dropped | Stage::Exec => None,
        }
    }
}

/// The length of a record on the pipe.
pub const RECORD_LEN: usize = 8;

/// The record format's version, its first byte.
pub const RECORD_VERSION: u8 = 1;

/// One report from the launch process: a stage, and `0` for done or the
/// `errno` it failed with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct StatusRecord {
    /// The stage reported.
    pub stage: Stage,
    /// `0` when the stage completed, else the error number it failed with.
    pub errno: i32,
}

/// Why eight bytes are not a record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    /// The version byte is not [`RECORD_VERSION`].
    UnknownVersion(u8),
    /// The stage byte names no stage.
    UnknownStage(u8),
    /// The two reserved bytes are not zero.
    ReservedNotZero,
}

impl StatusRecord {
    /// The record's bytes: version, stage tag, two reserved zero bytes, then
    /// the error number, little-endian.
    ///
    /// THEOREM S1: records and accepted byte strings correspond
    /// one to one: `decode(&r.encode()) == Ok(r)` for every record, and
    /// `decode(&b) == Ok(r)` implies `r.encode() == b`.
    #[must_use]
    pub fn encode(self) -> [u8; RECORD_LEN] {
        let errno = self.errno.to_le_bytes();
        [
            RECORD_VERSION,
            self.stage.tag(),
            0,
            0,
            errno[0],
            errno[1],
            errno[2],
            errno[3],
        ]
    }

    /// Reads a record from its bytes.
    ///
    /// # Errors
    ///
    /// Returns the [`RecordError`] for the first field that is not as
    /// [`Self::encode`] writes it.
    pub fn decode(bytes: &[u8; RECORD_LEN]) -> Result<StatusRecord, RecordError> {
        if bytes[0] != RECORD_VERSION {
            return Err(RecordError::UnknownVersion(bytes[0]));
        }
        let Some(stage) = Stage::from_tag(bytes[1]) else {
            return Err(RecordError::UnknownStage(bytes[1]));
        };
        if bytes[2] != 0 || bytes[3] != 0 {
            return Err(RecordError::ReservedNotZero);
        }
        let errno = i32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        Ok(StatusRecord { stage, errno })
    }
}

/// What the daemon learns from the pipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Event {
    /// A whole record arrived.
    Record(StatusRecord),
    /// Eight bytes arrived that are not a record.
    Malformed,
    /// The pipe closed.
    Closed,
}

/// The daemon's reading of a launch so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum Launch {
    /// Waiting for this stage's record.
    Expecting(Stage),
    /// Every stage reported success; waiting for the exec to close the pipe.
    Ready,
    /// The box's program is running.
    Started,
    /// This stage failed with this error number.
    Failed {
        /// The stage that failed.
        stage: Stage,
        /// Its error number, never zero.
        errno: i32,
    },
    /// The launch process died, or wrote something a launch never writes,
    /// while this stage was expected (`None`: after the last stage).
    Broken {
        /// The stage that was expected when the stream went wrong.
        expecting: Option<Stage>,
    },
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Launch {
    /// The reading before anything arrived.
    pub const START: Launch = Launch::Expecting(Stage::FIRST);
}

/// The reading after one more `event`.
///
/// THEOREM S2: from [`Launch::START`], a sequence of events ends
/// in [`Launch::Started`] only if it begins with the record of every stage in
/// order from [`Stage::Cloned`] to [`Stage::Dropped`], each with error number
/// zero, followed by [`Event::Closed`]. A start says the launch handed over:
/// the program was exec'd, or the process died between its last record and
/// the exec, which the pipe cannot tell apart and the daemon reads from the
/// process's pidfd (see `crates/boxplan-model`, `started_means_execed`).
///
/// THEOREM S3: [`Launch::Started`], [`Launch::Failed`] and
/// [`Launch::Broken`] are final: no event changes them. A launch that failed
/// or went wrong is never read as started afterwards.
///
/// Both are proved by Verus for event sequences of any length, of the table
/// this function is checked to compute (`lemma_a_start_is_honest`,
/// `lemma_a_final_reading_stays`); Kani checks them on the compiled code for
/// every sequence of ten events.
#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        // The code is the table S2 and S3 are proved of, for sequences of
        // any length (`lemma_a_start_is_honest`, `lemma_a_final_reading_stays`).
        result == observed(launch, event),
        // S3, one step.
        launch_is_final(launch) ==> result == launch,
))]
pub fn observe(launch: Launch, event: Event) -> Launch {
    match launch {
        Launch::Expecting(expected) => match event {
            Event::Record(record) => {
                if record.stage != expected {
                    Launch::Broken {
                        expecting: Some(expected),
                    }
                } else if record.errno != 0 {
                    Launch::Failed {
                        stage: expected,
                        errno: record.errno,
                    }
                } else {
                    match expected.following() {
                        Some(next) => Launch::Expecting(next),
                        None => Launch::Ready,
                    }
                }
            }
            Event::Malformed | Event::Closed => Launch::Broken {
                expecting: Some(expected),
            },
        },
        Launch::Ready => match event {
            Event::Closed => Launch::Started,
            Event::Record(record) => {
                if record.stage == Stage::Exec && record.errno != 0 {
                    Launch::Failed {
                        stage: Stage::Exec,
                        errno: record.errno,
                    }
                } else {
                    Launch::Broken { expecting: None }
                }
            }
            Event::Malformed => Launch::Broken { expecting: None },
        },
        Launch::Started => Launch::Started,
        Launch::Failed { stage, errno } => Launch::Failed { stage, errno },
        Launch::Broken { expecting } => Launch::Broken { expecting },
    }
}

/// How a box's first process ended, as its supervisor recorded it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum FirstEnd {
    /// It exited with this code.
    Code(i32),
    /// This signal ended it.
    Signal(i32),
}

/// The daemon's reading of a box that has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum End {
    /// The program ran and exited with this code.
    Exited(i32),
    /// The program ran and this signal ended it.
    Signalled(i32),
    /// The program's exec failed with this error number.
    ExecFailed(i32),
    /// The program ran, and its supervisor left no record of its end.
    Unrecorded,
    /// The launch ended before its program ran.
    Unstarted,
}

/// The reading of a box that has ended, from the last reading of its launch
/// and its supervisor's record of its first process, when it left one.
///
/// THEOREM S4: a box is read as its program's exit or as a signal that ended
/// its program only when its launch was read as started and its supervisor
/// recorded that end, and the code or signal read is the one recorded. A
/// launch that was not read as started is never read as its program's end,
/// whatever the record says.
///
/// Proved by Verus of the table this function is checked to compute, with S2
/// for event sequences of any length
/// (`lemma_a_programs_end_follows_a_start`); Kani checks it on the compiled
/// code for every sequence of nine events and every record.
#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        result == ended(launch, first),
        end_is_the_programs(result) ==> (launch is Started && first is Some),
))]
pub fn end(launch: Launch, first: Option<FirstEnd>) -> End {
    match launch {
        Launch::Started => match first {
            Some(FirstEnd::Code(code)) => End::Exited(code),
            Some(FirstEnd::Signal(signal)) => End::Signalled(signal),
            None => End::Unrecorded,
        },
        Launch::Failed { stage, errno } => {
            if stage == Stage::Exec {
                End::ExecFailed(errno)
            } else {
                End::Unstarted
            }
        }
        Launch::Expecting(_) | Launch::Ready | Launch::Broken { .. } => End::Unstarted,
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        End, Event, FirstEnd, Launch, RECORD_LEN, RecordError, Stage, StatusRecord, end, observe,
    };

    const STAGES: [Stage; 7] = [
        Stage::Cloned,
        Stage::Mapped,
        Stage::NetworkReady,
        Stage::Mounted,
        Stage::Pivoted,
        Stage::GateOpen,
        Stage::Dropped,
    ];

    fn ok(stage: Stage) -> Event {
        Event::Record(StatusRecord { stage, errno: 0 })
    }

    #[test]
    fn the_whole_sequence_then_a_close_is_a_start() {
        let mut launch = Launch::START;
        for stage in STAGES {
            launch = observe(launch, ok(stage));
        }
        assert_eq!(launch, Launch::Ready);
        assert_eq!(observe(launch, Event::Closed), Launch::Started);
    }

    #[test]
    fn a_close_before_the_last_stage_is_not_a_start() {
        let mut launch = Launch::START;
        for stage in &STAGES[..6] {
            launch = observe(launch, ok(*stage));
        }
        assert_eq!(
            observe(launch, Event::Closed),
            Launch::Broken {
                expecting: Some(Stage::Dropped)
            }
        );
    }

    #[test]
    fn a_failed_stage_stays_failed() {
        let failed = observe(
            Launch::START,
            Event::Record(StatusRecord {
                stage: Stage::Cloned,
                errno: 13,
            }),
        );
        assert_eq!(
            failed,
            Launch::Failed {
                stage: Stage::Cloned,
                errno: 13
            }
        );
        assert_eq!(observe(failed, Event::Closed), failed);
        assert_eq!(observe(failed, ok(Stage::Mapped)), failed);
    }

    #[test]
    fn a_failed_exec_is_reported_with_its_error() {
        let mut launch = Launch::START;
        for stage in STAGES {
            launch = observe(launch, ok(stage));
        }
        let failed = observe(
            launch,
            Event::Record(StatusRecord {
                stage: Stage::Exec,
                errno: 2,
            }),
        );
        assert_eq!(
            failed,
            Launch::Failed {
                stage: Stage::Exec,
                errno: 2
            }
        );
        // An exec "success" record is never written: the pipe closes instead.
        assert_eq!(
            observe(launch, ok(Stage::Exec)),
            Launch::Broken { expecting: None }
        );
    }

    #[test]
    fn a_record_is_eight_bytes_with_a_version_and_a_tag() {
        let record = StatusRecord {
            stage: Stage::Mounted,
            errno: 13,
        };
        assert_eq!(record.encode(), [1, 4, 0, 0, 13, 0, 0, 0]);
        assert_eq!(
            StatusRecord::decode(&[0; RECORD_LEN]),
            Err(RecordError::UnknownVersion(0))
        );
        assert_eq!(
            StatusRecord::decode(&[1, 9, 0, 0, 0, 0, 0, 0]),
            Err(RecordError::UnknownStage(9))
        );
        assert_eq!(
            StatusRecord::decode(&[1, 3, 0, 1, 0, 0, 0, 0]),
            Err(RecordError::ReservedNotZero)
        );
        assert_eq!(
            StatusRecord::decode(&[1, 3, 1, 0, 0, 0, 0, 0]),
            Err(RecordError::ReservedNotZero)
        );
        // What is written is read back as it was, for every stage, with an
        // error number or without one.
        for stage in [
            Stage::Cloned,
            Stage::Mapped,
            Stage::NetworkReady,
            Stage::Mounted,
            Stage::Pivoted,
            Stage::GateOpen,
            Stage::Dropped,
            Stage::Exec,
        ] {
            for errno in [0, 13, i32::MAX] {
                let record = StatusRecord { stage, errno };
                assert_eq!(StatusRecord::decode(&record.encode()), Ok(record));
            }
        }
    }

    #[test]
    fn only_a_started_launch_ends_as_its_program() {
        let exited = Some(FirstEnd::Code(7));
        let signalled = Some(FirstEnd::Signal(9));
        assert_eq!(end(Launch::Started, exited), End::Exited(7));
        assert_eq!(end(Launch::Started, signalled), End::Signalled(9));
        assert_eq!(end(Launch::Started, None), End::Unrecorded);
        let exec = Launch::Failed {
            stage: Stage::Exec,
            errno: 2,
        };
        assert_eq!(end(exec, exited), End::ExecFailed(2));
        let unstarted = [
            Launch::START,
            Launch::Ready,
            Launch::Failed {
                stage: Stage::Mounted,
                errno: 13,
            },
            Launch::Broken { expecting: None },
        ];
        for launch in unstarted {
            for first in [exited, signalled, None] {
                assert_eq!(end(launch, first), End::Unstarted, "{launch:?} {first:?}");
            }
        }
    }

    /// A reading, as model/traces.tsv writes it.
    fn reading_name(launch: Launch) -> String {
        match launch {
            Launch::Expecting(stage) => format!("E{}", stage.tag()),
            Launch::Ready => "READY".to_owned(),
            Launch::Started => "STARTED".to_owned(),
            Launch::Failed { stage, errno } => format!("F{}:{errno}", stage.tag()),
            Launch::Broken { .. } => "BROKEN".to_owned(),
        }
    }

    /// An event, from model/traces.tsv's `R<stage>:<errno>` or `C`.
    fn event_of(text: &str) -> Event {
        if text == "C" {
            return Event::Closed;
        }
        let (stage, errno) = text.strip_prefix('R').unwrap().split_once(':').unwrap();
        Event::Record(StatusRecord {
            stage: Stage::from_tag(stage.parse().unwrap()).unwrap(),
            errno: errno.parse().unwrap(),
        })
    }

    /// Replays one recorded run of the protocol model through `observe`.
    /// Returns the first step at which the code's reading is not the
    /// model's, or `None` when they agree throughout.
    fn first_divergence(run: &str) -> Option<usize> {
        let mut launch = Launch::START;
        for (index, step) in run.split(' ').enumerate() {
            let (event, expected) = step.split_once('>').unwrap();
            launch = observe(launch, event_of(event));
            if reading_name(launch) != expected {
                return Some(index);
            }
        }
        None
    }

    fn recorded_runs(file: &'static str) -> Vec<&'static str> {
        file.lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| line.split_once('\t').unwrap().1)
            .collect()
    }

    /// Recorded runs of the protocol model (`crates/boxplan-model`), which
    /// `crates/fv-boxplan` holds to that model. Every one reads the same here.
    #[test]
    fn the_models_runs_read_the_same_here() {
        let runs = recorded_runs(include_str!("../model/traces.tsv"));
        assert!(runs.len() >= 10, "{} runs recorded", runs.len());
        for run in &runs {
            assert_eq!(first_divergence(run), None, "{run}");
        }
        // The runs reach every kind of reading, a failed exec included.
        let all = runs.join(" ");
        for reading in [">E2", ">READY", ">STARTED", ">BROKEN", ">F8:"] {
            assert!(all.contains(reading), "no recorded run reaches {reading}");
        }
    }

    /// The replay can fail: a model broken on purpose reads the last stage's
    /// record as a start, and the code disagrees at exactly that step.
    #[test]
    fn a_broken_models_runs_are_refused_at_the_broken_step() {
        let runs = recorded_runs(include_str!("../model/traces-mutant.tsv"));
        assert!(!runs.is_empty());
        for run in runs {
            let broken_at = run.split(' ').position(|step| step == "R7:0>STARTED");
            assert!(broken_at.is_some(), "{run}");
            assert_eq!(first_divergence(run), broken_at, "{run}");
        }
    }

    proptest! {
        /// S1, both directions, over arbitrary bytes and records.
        #[test]
        fn records_and_accepted_bytes_correspond(bytes in any::<[u8; RECORD_LEN]>()) {
            if let Ok(record) = StatusRecord::decode(&bytes) {
                prop_assert_eq!(record.encode(), bytes);
                prop_assert_eq!(StatusRecord::decode(&record.encode()), Ok(record));
            }
        }

        /// Every stage's tag names that stage, and the order is the tags'.
        #[test]
        fn a_tag_names_its_stage(index in 0usize..7) {
            let stage = STAGES[index];
            prop_assert_eq!(Stage::from_tag(stage.tag()), Some(stage));
            prop_assert_eq!(usize::from(stage.tag()), index + 1);
            prop_assert_eq!(stage.following(), STAGES.get(index + 1).copied());
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{End, Event, FirstEnd, Launch, RECORD_LEN, Stage, StatusRecord, end, observe};

    fn any_stage() -> Stage {
        let tag: u8 = kani::any();
        match Stage::from_tag(tag) {
            Some(stage) => stage,
            None => {
                kani::assume(false);
                Stage::FIRST
            }
        }
    }

    fn any_event() -> Event {
        let kind: u8 = kani::any();
        kani::assume(kind < 3);
        if kind == 0 {
            Event::Record(StatusRecord {
                stage: any_stage(),
                errno: kani::any(),
            })
        } else if kind == 1 {
            Event::Malformed
        } else {
            Event::Closed
        }
    }

    /// S1 over every eight bytes: what decodes, encodes back to itself.
    #[kani::proof]
    fn accepted_bytes_encode_back_to_themselves() {
        let bytes: [u8; RECORD_LEN] = kani::any();
        if let Ok(record) = StatusRecord::decode(&bytes) {
            assert!(record.encode() == bytes);
            kani::cover!(
                record.stage == Stage::Exec && record.errno < 0,
                "the last stage with a negative error number is among the accepted"
            );
        }
    }

    /// S1 over every record: it decodes from its own bytes.
    #[kani::proof]
    fn a_record_decodes_from_its_bytes() {
        let record = StatusRecord {
            stage: any_stage(),
            errno: kani::any(),
        };
        assert!(StatusRecord::decode(&record.encode()) == Ok(record));
        kani::cover!(
            record.stage == Stage::FIRST,
            "a record of the first stage is among those checked"
        );
        kani::cover!(
            record.stage == Stage::Exec,
            "a record of the last stage is among those checked"
        );
    }

    /// S2 and S3 over every sequence of ten events: a start means the first
    /// eight were the seven successes in order and then the close, and once
    /// the reading is final nothing changes it.
    #[kani::proof]
    #[kani::unwind(11)]
    fn a_start_means_every_stage_succeeded_in_order() {
        let mut launch = Launch::START;
        let mut expected: Option<Stage> = Some(Stage::FIRST);
        // Whether every event so far was the next success in order.
        let mut clean = true;
        // Whether the close arrived right after the last success.
        let mut closed_clean = false;
        let mut taken = 0;
        while taken < 10 {
            let event = any_event();
            let before = launch;
            launch = observe(launch, event);

            // S3: final readings do not change.
            match before {
                Launch::Started | Launch::Failed { .. } | Launch::Broken { .. } => {
                    assert!(launch == before);
                }
                Launch::Expecting(_) | Launch::Ready => {}
            }

            // The reference: track the one sequence that may start.
            if clean && !closed_clean {
                match (expected, event) {
                    (Some(stage), Event::Record(record))
                        if record.stage == stage && record.errno == 0 =>
                    {
                        expected = stage.following();
                    }
                    (None, Event::Closed) => {
                        closed_clean = true;
                    }
                    _ => {
                        clean = false;
                    }
                }
            }

            // S2: started exactly when the reference sequence completed.
            assert!((launch == Launch::Started) == (clean && closed_clean));
            taken += 1;
            kani::cover!(
                launch == Launch::Started,
                "a start is read inside the ten events"
            );
            kani::cover!(
                matches!(before, Launch::Started),
                "an event arrives after a start"
            );
            kani::cover!(
                matches!(before, Launch::Failed { .. }),
                "an event arrives after a failure"
            );
            kani::cover!(
                matches!(before, Launch::Broken { .. }),
                "an event arrives after a broken reading"
            );
        }
    }

    /// S4 over every sequence of nine events and every record: a box is read
    /// as its program's end only after a start, with the record's own code
    /// or signal.
    #[kani::proof]
    #[kani::unwind(10)]
    fn a_programs_end_follows_a_start() {
        let mut launch = Launch::START;
        let mut taken = 0;
        while taken < 9 {
            launch = observe(launch, any_event());
            taken += 1;
        }
        let kind: u8 = kani::any();
        kani::assume(kind < 3);
        let first = if kind == 0 {
            Some(FirstEnd::Code(kani::any()))
        } else if kind == 1 {
            Some(FirstEnd::Signal(kani::any()))
        } else {
            None
        };
        let read = end(launch, first);
        match read {
            End::Exited(code) => {
                assert!(launch == Launch::Started && first == Some(FirstEnd::Code(code)));
            }
            End::Signalled(signal) => {
                assert!(launch == Launch::Started && first == Some(FirstEnd::Signal(signal)));
            }
            End::ExecFailed(errno) => {
                assert!(
                    launch
                        == Launch::Failed {
                            stage: Stage::Exec,
                            errno
                        }
                );
            }
            End::Unrecorded => assert!(launch == Launch::Started && first.is_none()),
            End::Unstarted => assert!(launch != Launch::Started),
        }
        kani::cover!(matches!(read, End::Exited(_)), "an exit is read");
        kani::cover!(matches!(read, End::Signalled(_)), "a signal's end is read");
        kani::cover!(matches!(read, End::ExecFailed(_)), "a failed exec is read");
        kani::cover!(
            matches!(read, End::Unstarted) && first.is_some(),
            "a record of a launch that never started is among those checked"
        );
    }
}
