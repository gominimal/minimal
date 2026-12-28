//! A launch as spans and events: an [`EventSink`] that says through
//! `tracing` what the daemon side does and reads.
//!
//! The launch itself never traces. Between its clone and its exec it writes
//! status records and nothing else, because a lock a subscriber held at the
//! clone would never be released in the child. Everything here happens in
//! the daemon, as the records arrive.
//!
//! What it emits, under the launch span the caller gives it (the daemon's
//! `box.launch`):
//!
//! * One span per stage, `box.stage`, with `stage` set to the stage's word
//!   ([`stage_word`]). A stage's span opens when the record before it
//!   arrives and closes on its own record, so its length is the time the
//!   stage took, the daemon's own part of it included (the id maps for
//!   `mapped`, the release of the gate for `gate`). The `exec` span closes
//!   when the status pipe does.
//! * A stage that fails records `otel.status_code = "ERROR"` and `errno` on
//!   its span, and an error event inside it with `stage`, `errno` and the
//!   error's text. So does a launch that ends at a stage without a record,
//!   and one that writes bytes that are not a record. Each also records
//!   `ERROR` on the launch span, when that span declares the field.
//! * The supervisor's exit, with its code as a word ([`exit_word`]).
//! * What took effect, read from the program's `/proc` status after the
//!   exec: its ids, its capability sets, `no_new_privs` and its seccomp
//!   mode. The daemon's posture lines say what was asked for; this says what
//!   the kernel reports.
//!
//! A path, an argument or a value of the environment never goes on a span or
//! an event here: stages, numbers and fixed words only.

use std::io;
use std::os::unix::process::ExitStatusExt as _;
use std::process::ExitStatus;

use boxplan::status::Stage;
use tracing::Span;
use tracing::field::Empty;

use crate::protocol::{
    EXIT_CONTROL_CLOSED, EXIT_EXEC_FAILED, EXIT_LIFELINE_CLOSED, EXIT_NOBODY_ASKS,
    EXIT_NOBODY_READS, EXIT_NOT_FIRST, EXIT_STAGE_FAILED, EXIT_SUPERVISOR_GONE, EXIT_WATCH_FAILED,
};
use crate::{EventSink, Note};

/// The word a stage goes by on its span and in its events.
#[must_use]
pub fn stage_word(stage: Stage) -> &'static str {
    match stage {
        Stage::Cloned => "cloned",
        Stage::Mapped => "mapped",
        Stage::NetworkReady => "network",
        Stage::Mounted => "mounted",
        Stage::Pivoted => "pivoted",
        Stage::GateOpen => "gate",
        Stage::Dropped => "dropped",
        Stage::Exec => "exec",
    }
}

/// The stage whose record is awaited once `stage` has reported: the next
/// one, and after the last the exec, which reports only by failing.
fn awaited_after(stage: Stage) -> Option<Stage> {
    match stage {
        Stage::Exec => None,
        Stage::Cloned
        | Stage::Mapped
        | Stage::NetworkReady
        | Stage::Mounted
        | Stage::Pivoted
        | Stage::GateOpen
        | Stage::Dropped => Some(stage.following().unwrap_or(Stage::Exec)),
    }
}

/// What an exit status of the supervisor means, as a fixed word.
///
/// The supervisor ends with the status of the box's first process when that
/// ends first, so a code is the launch's own only until the program runs.
/// Once the launch has `started`, every code but the supervisor's own three
/// is the `program`'s. A program that exits with one of those three (113,
/// 116, 117) is read as the supervisor's: the codes were chosen to be
/// unlikely, and the pipe cannot tell.
#[must_use]
pub fn exit_word(status: ExitStatus, started: bool) -> &'static str {
    match (status.code(), started) {
        (None, _) => "signal",
        (Some(0), _) => "ended",
        (Some(EXIT_LIFELINE_CLOSED), _) => "lifeline-closed",
        (Some(EXIT_NOBODY_ASKS), _) => "nobody-asks",
        (Some(EXIT_WATCH_FAILED), _) => "watch-failed",
        (Some(_), true) => "program",
        (Some(EXIT_STAGE_FAILED), false) => "stage-failed",
        (Some(EXIT_NOBODY_READS), false) => "nobody-reads",
        (Some(EXIT_CONTROL_CLOSED), false) => "control-closed",
        (Some(EXIT_SUPERVISOR_GONE), false) => "supervisor-gone",
        (Some(EXIT_NOT_FIRST), false) => "not-first",
        (Some(EXIT_EXEC_FAILED), false) => "exec-failed",
        (Some(_), false) => "other",
    }
}

/// The sink. Make it before the launch is spawned, so that the first
/// stage's span covers the clone, and hand it to
/// [`crate::Launching::drive`].
#[derive(Debug)]
pub struct Telemetry {
    /// The caller's span for the whole launch.
    launch: Span,
    /// The stage awaited, and its open span.
    awaited: Option<(Stage, Span)>,
    /// Whether the status pipe's story is over: it closed, a stage failed,
    /// or it carried something that is not a record.
    over: bool,
}

impl Telemetry {
    /// A sink whose spans and events are children of `launch`. The first
    /// stage's span opens here.
    #[must_use]
    pub fn begin(launch: &Span) -> Self {
        let mut telemetry = Self {
            launch: launch.clone(),
            awaited: None,
            over: false,
        };
        telemetry.await_stage(Some(Stage::FIRST));
        telemetry
    }

    /// Opens the span of the stage awaited next.
    fn await_stage(&mut self, stage: Option<Stage>) {
        self.awaited = stage.map(|stage| {
            let span = tracing::info_span!(
                parent: &self.launch,
                "box.stage",
                stage = stage_word(stage),
                errno = Empty,
                otel.status_code = Empty
            );
            (stage, span)
        });
    }

    /// Marks `span` and the launch span as failed.
    fn failed(&mut self, span: &Span) {
        span.record("otel.status_code", "ERROR");
        self.launch.record("otel.status_code", "ERROR");
        self.over = true;
    }

    /// A record arrived for `stage`, with `errno`.
    fn read(&mut self, stage: Stage, errno: i32) {
        match self.awaited.take() {
            Some((awaited, span)) if awaited == stage && errno == 0 && stage != Stage::Exec => {
                drop(span);
                self.await_stage(awaited_after(stage));
            }
            Some((awaited, span)) if awaited == stage && errno != 0 => {
                span.record("errno", errno);
                self.failed(&span);
                tracing::error!(
                    parent: &span,
                    stage = stage_word(stage),
                    errno,
                    error = %io::Error::from_raw_os_error(errno),
                    "the box's launch failed at a stage"
                );
            }
            Some((awaited, span)) => {
                self.failed(&span);
                tracing::error!(
                    parent: &span,
                    stage = stage_word(stage),
                    awaited = stage_word(awaited),
                    errno,
                    "the box's launch wrote a record it should not have at this stage"
                );
            }
            // Nothing is awaited only once the story is over: the first arm
            // awaits a next stage after every stage but the exec, and the
            // others end the story. What comes after says nothing new.
            None => {}
        }
    }

    /// The status pipe closed.
    fn closed(&mut self) {
        match self.awaited.take() {
            // The exec closes the pipe: the last stage's ordinary end.
            Some((Stage::Exec, span)) => drop(span),
            Some((awaited, span)) => {
                self.failed(&span);
                tracing::error!(
                    parent: &span,
                    stage = stage_word(awaited),
                    "the box's launch ended at a stage without a record"
                );
            }
            None => {}
        }
        self.over = true;
    }

    /// The status pipe carried bytes that are not a record.
    fn malformed(&mut self) {
        let span = self
            .awaited
            .take()
            .map_or_else(|| self.launch.clone(), |(_, span)| span);
        self.failed(&span);
        tracing::error!(
            parent: &span,
            "the box's launch wrote bytes that are not a status record"
        );
    }

    /// The span a note of the daemon's own acts belongs in: the stage
    /// awaited, or the launch when none is.
    fn within(&self) -> &Span {
        self.awaited.as_ref().map_or(&self.launch, |(_, span)| span)
    }

    /// Says how the supervisor ended, with [`exit_word`]'s word; `started`
    /// is whether the launch read as started. At info for an end that is
    /// the box's own or was already said as a failed stage, at warn for a
    /// supervisor or a launch that gave up on its own account.
    pub fn supervisor_exit(&self, status: ExitStatus, started: bool) {
        let word = exit_word(status, started);
        let (code, signal) = (status.code(), status.signal());
        match word {
            "ended" | "program" | "signal" | "stage-failed" | "exec-failed" => tracing::info!(
                parent: &self.launch,
                exit = word,
                code,
                signal,
                "the box's supervisor ended"
            ),
            _ => tracing::warn!(
                parent: &self.launch,
                exit = word,
                code,
                signal,
                "the box's supervisor ended on its own account"
            ),
        }
    }

    /// Says what took effect for the process `pid`, the box's first, as the
    /// kernel reports it to the daemon: read from `/proc/<pid>/status`. Call
    /// it once the launch reads as started. A process already gone is said
    /// at debug and is no error: a short program may have ended.
    pub fn confirm(&self, pid: libc::pid_t) {
        let text = match std::fs::read_to_string(format!("/proc/{pid}/status")) {
            Ok(text) => text,
            Err(error) => {
                tracing::debug!(
                    parent: &self.launch,
                    pid,
                    error = %error,
                    "the box's first process was gone before its state could be read"
                );
                return;
            }
        };
        let effect = Effect::parse(&text);
        tracing::info!(
            parent: &self.launch,
            pid,
            uid = effect.uid,
            gid = effect.gid,
            cap_inheritable = effect.inheritable,
            cap_permitted = effect.permitted,
            cap_effective = effect.effective,
            cap_bounding = effect.bounding,
            cap_ambient = effect.ambient,
            no_new_privs = effect.no_new_privs,
            seccomp = effect.seccomp,
            "box launch: the program's ids, capabilities and seals as the kernel reports them"
        );
    }
}

/// What `/proc/<pid>/status` says took effect. A line that is missing or
/// does not parse leaves its field `None`, which is not recorded.
#[derive(Debug, Default, PartialEq, Eq)]
struct Effect<'a> {
    /// The effective user id, in the daemon's user namespace.
    uid: Option<u32>,
    /// The effective group id, in the daemon's user namespace.
    gid: Option<u32>,
    /// `CapInh`, the kernel's hexadecimal text.
    inheritable: Option<&'a str>,
    /// `CapPrm`.
    permitted: Option<&'a str>,
    /// `CapEff`.
    effective: Option<&'a str>,
    /// `CapBnd`.
    bounding: Option<&'a str>,
    /// `CapAmb`.
    ambient: Option<&'a str>,
    /// `NoNewPrivs`.
    no_new_privs: Option<bool>,
    /// `Seccomp`: 0 none, 1 strict, 2 a filter.
    seccomp: Option<u32>,
}

impl<'a> Effect<'a> {
    /// Reads the lines this cares about out of a status file's text.
    fn parse(text: &'a str) -> Self {
        let mut effect = Self::default();
        for line in text.lines() {
            let Some((key, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.trim();
            // `Uid` and `Gid` hold four ids: real, effective, saved, filesystem.
            let effective_id = || {
                value
                    .split_whitespace()
                    .nth(1)
                    .and_then(|id| id.parse().ok())
            };
            match key {
                "Uid" => effect.uid = effective_id(),
                "Gid" => effect.gid = effective_id(),
                "CapInh" => effect.inheritable = Some(value),
                "CapPrm" => effect.permitted = Some(value),
                "CapEff" => effect.effective = Some(value),
                "CapBnd" => effect.bounding = Some(value),
                "CapAmb" => effect.ambient = Some(value),
                "NoNewPrivs" => {
                    effect.no_new_privs = value.parse::<u8>().ok().map(|flag| flag != 0);
                }
                "Seccomp" => effect.seccomp = value.parse().ok(),
                _ => {}
            }
        }
        effect
    }
}

impl EventSink for Telemetry {
    fn note(&mut self, note: Note) {
        match note {
            Note::Read(record) => self.read(record.stage, record.errno),
            Note::Closed => self.closed(),
            Note::Malformed => self.malformed(),
            Note::Maps => tracing::debug!(parent: self.within(), "wrote the box's id maps"),
            Note::Gate => {
                tracing::debug!(parent: self.within(), "released the box's start gate");
            }
            Note::GoneBeforeMaps => tracing::warn!(
                parent: self.within(),
                "the box was gone before its id maps were announced"
            ),
            Note::GoneBeforeGate => {
                tracing::warn!(parent: self.within(), "the box was gone before its gate opened");
            }
            Note::Tap => tracing::debug!(
                parent: self.within(),
                "took the tap's descriptor the launch handed over"
            ),
            Note::Binds => {
                tracing::debug!(parent: self.within(), "sent the launch the box's binds");
            }
            Note::GoneBeforeBinds => {
                tracing::warn!(parent: self.within(), "the box was gone before its binds were sent");
            }
            Note::Terminal => tracing::debug!(
                parent: self.within(),
                "took the master of the terminal the launch made"
            ),
            Note::End => tracing::debug!(parent: &self.launch, "ended the box"),
            Note::Gone => tracing::debug!(parent: &self.launch, "no process of the box is left"),
            // Said by a caller about something it did itself, never by the
            // launcher: kept in the log for whoever reads a test's run.
            Note::Thread | Note::Supgone | Note::Disarm => {
                tracing::debug!(parent: &self.launch, note = %note, "a caller's own note");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::{self, Write as _};
    use std::sync::{Arc, Mutex};

    use boxplan::status::StatusRecord;
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Subscriber};
    use tracing_subscriber::layer::{Context, Layer, SubscriberExt as _};
    use tracing_subscriber::registry::LookupSpan;

    use super::*;

    /// Every span opened, recorded into and closed, and every event, as one
    /// line each, in order.
    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<String>>>);

    impl Capture {
        fn push(&self, line: String) {
            self.0.lock().unwrap().push(line);
        }

        fn lines(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }

    /// The fields of a span or an event as ` name=value`, in the order
    /// given.
    #[derive(Default)]
    struct Fields(String);

    impl Visit for Fields {
        fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
            let _ = write!(self.0, " {}={value:?}", field.name());
        }

        fn record_str(&mut self, field: &Field, value: &str) {
            let _ = write!(self.0, " {}={value}", field.name());
        }
    }

    impl<S> Layer<S> for Capture
    where
        S: Subscriber + for<'lookup> LookupSpan<'lookup>,
    {
        fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
            let mut fields = Fields::default();
            attrs.record(&mut fields);
            let parent = ctx
                .span(id)
                .and_then(|span| span.parent().map(|parent| parent.name()))
                .unwrap_or("-");
            self.push(format!(
                "open {} in {parent}:{}",
                attrs.metadata().name(),
                fields.0
            ));
        }

        fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
            let mut fields = Fields::default();
            values.record(&mut fields);
            let name = ctx.span(id).map_or("?", |span| span.name());
            self.push(format!("record {name}:{}", fields.0));
        }

        fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
            let mut fields = Fields::default();
            event.record(&mut fields);
            let within = ctx.event_span(event).map_or("-", |span| span.name());
            self.push(format!(
                "{} in {within}:{}",
                event.metadata().level(),
                fields.0
            ));
        }

        fn on_close(&self, id: Id, ctx: Context<'_, S>) {
            let name = ctx.span(&id).map_or("?", |span| span.name());
            self.push(format!("close {name}"));
        }
    }

    /// Runs `body` with a launch span under a capturing subscriber and
    /// returns what was captured, the launch span's own lines included.
    fn captured(body: impl FnOnce(&Span)) -> Vec<String> {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::registry().with(capture.clone());
        tracing::subscriber::with_default(subscriber, || {
            let launch = tracing::info_span!("box.launch", otel.status_code = Empty);
            body(&launch);
        });
        capture.lines()
    }

    /// An exit status from the raw value `wait` gives.
    fn raw_status(raw: i32) -> ExitStatus {
        <ExitStatus as std::os::unix::process::ExitStatusExt>::from_raw(raw)
    }

    fn done(stage: Stage) -> Note {
        Note::Read(StatusRecord { stage, errno: 0 })
    }

    fn failed(stage: Stage, errno: i32) -> Note {
        Note::Read(StatusRecord { stage, errno })
    }

    /// Every stage in order, each with the stage after it.
    fn stages() -> Vec<Stage> {
        let mut stages = vec![Stage::FIRST];
        while let Some(next) = stages.last().and_then(|stage| stage.following()) {
            stages.push(next);
        }
        stages
    }

    /// A launch that starts: one span per stage in the kernel's order, the
    /// exec's last, each a child of the launch span, each closed before the
    /// next opens, no error anywhere, and the daemon's own two acts said
    /// inside the stage they belong to.
    #[test]
    fn a_started_launch_is_one_span_per_stage_in_order() {
        let lines = captured(|launch| {
            let mut telemetry = Telemetry::begin(launch);
            for stage in stages() {
                // The daemon acts when it comes to await these two.
                match stage {
                    Stage::Mapped => telemetry.note(Note::Maps),
                    Stage::GateOpen => telemetry.note(Note::Gate),
                    _ => {}
                }
                telemetry.note(done(stage));
            }
            telemetry.note(Note::Closed);
        });

        let mut want = vec!["open box.launch in -:".to_owned()];
        for stage in stages().into_iter().chain([Stage::Exec]) {
            let word = stage_word(stage);
            want.push(format!("open box.stage in box.launch: stage={word}"));
            match stage {
                Stage::Mapped => {
                    want.push("DEBUG in box.stage: message=wrote the box's id maps".to_owned());
                }
                Stage::GateOpen => want
                    .push("DEBUG in box.stage: message=released the box's start gate".to_owned()),
                _ => {}
            }
            want.push("close box.stage".to_owned());
        }
        want.push("close box.launch".to_owned());
        assert_eq!(lines, want);
        assert_eq!(
            stages().len(),
            7,
            "a stage was added or removed: give it a word and a place here"
        );
    }

    /// A stage that fails: its span carries the error number and the error
    /// status, the launch span carries the status, one error event inside
    /// the stage's span names the stage and the error, and no later stage
    /// gets a span.
    #[test]
    fn a_failed_stage_marks_its_span_and_the_launch() {
        let lines = captured(|launch| {
            let mut telemetry = Telemetry::begin(launch);
            telemetry.note(done(Stage::Cloned));
            telemetry.note(done(Stage::Mapped));
            telemetry.note(failed(Stage::NetworkReady, libc::EACCES));
            telemetry.note(Note::Closed);
        });
        let errno = libc::EACCES;
        let text = io::Error::from_raw_os_error(errno);
        assert_eq!(
            lines,
            [
                "open box.launch in -:".to_owned(),
                "open box.stage in box.launch: stage=cloned".to_owned(),
                "close box.stage".to_owned(),
                "open box.stage in box.launch: stage=mapped".to_owned(),
                "close box.stage".to_owned(),
                "open box.stage in box.launch: stage=network".to_owned(),
                format!("record box.stage: errno={errno}"),
                "record box.stage: otel.status_code=ERROR".to_owned(),
                "record box.launch: otel.status_code=ERROR".to_owned(),
                format!(
                    "ERROR in box.stage: message=the box's launch failed at a stage \
                     stage=network errno={errno} error={text}"
                ),
                "close box.stage".to_owned(),
                "close box.launch".to_owned(),
            ]
        );
    }

    /// A record for a stage other than the one awaited is the launch writing
    /// what it should not, whatever its error number says: the error names
    /// the stage awaited, and the stage's span gets no error number, which
    /// belongs to a stage that failed.
    #[test]
    fn a_record_for_another_stage_is_one_it_should_not_have_written() {
        for errno in [0, libc::EIO] {
            let lines = captured(|launch| {
                let mut telemetry = Telemetry::begin(launch);
                telemetry.note(failed(Stage::Pivoted, errno));
            });
            assert_eq!(
                lines,
                [
                    "open box.launch in -:".to_owned(),
                    "open box.stage in box.launch: stage=cloned".to_owned(),
                    "record box.stage: otel.status_code=ERROR".to_owned(),
                    "record box.launch: otel.status_code=ERROR".to_owned(),
                    format!(
                        "ERROR in box.stage: message=the box's launch wrote a record it should not \
                         have at this stage stage=pivoted awaited=cloned errno={errno}"
                    ),
                    "close box.stage".to_owned(),
                    "close box.launch".to_owned(),
                ],
                "errno {errno}"
            );
        }
    }

    /// A failed exec is the exec stage's failure.
    #[test]
    fn a_failed_exec_marks_the_exec_span() {
        let lines = captured(|launch| {
            let mut telemetry = Telemetry::begin(launch);
            for stage in stages() {
                telemetry.note(done(stage));
            }
            telemetry.note(failed(Stage::Exec, libc::ENOENT));
            telemetry.note(Note::Closed);
        });
        let marked: Vec<&str> = lines
            .iter()
            .map(String::as_str)
            .filter(|line| line.starts_with("record ") || line.starts_with("ERROR "))
            .collect();
        let errno = libc::ENOENT;
        let number = format!("record box.stage: errno={errno}");
        let said = format!(
            "ERROR in box.stage: message=the box's launch failed at a stage stage=exec \
             errno={errno} error={}",
            io::Error::from_raw_os_error(errno)
        );
        assert_eq!(
            marked,
            [
                number.as_str(),
                "record box.stage: otel.status_code=ERROR",
                "record box.launch: otel.status_code=ERROR",
                said.as_str(),
            ]
        );
        assert!(
            lines.contains(&"open box.stage in box.launch: stage=exec".to_owned()),
            "{lines:#?}"
        );
    }

    /// A launch that dies without a word: the stage it was in is marked,
    /// and named in one error event.
    #[test]
    fn a_launch_that_ends_without_a_record_marks_the_stage_it_was_in() {
        let lines = captured(|launch| {
            let mut telemetry = Telemetry::begin(launch);
            telemetry.note(done(Stage::Cloned));
            telemetry.note(Note::Closed);
        });
        assert_eq!(
            lines.iter().skip(3).map(String::as_str).collect::<Vec<_>>(),
            [
                "open box.stage in box.launch: stage=mapped",
                "record box.stage: otel.status_code=ERROR",
                "record box.launch: otel.status_code=ERROR",
                "ERROR in box.stage: message=the box's launch ended at a stage without a \
                 record stage=mapped",
                "close box.stage",
                "close box.launch",
            ]
        );
    }

    /// A record for another stage than the one awaited, and bytes that are
    /// no record: both are errors on the stage awaited and on the launch,
    /// and nothing after them opens a span or says a second error.
    #[test]
    fn a_broken_stream_is_one_error_and_no_more_spans() {
        for broken in [done(Stage::Pivoted), Note::Malformed] {
            let lines = captured(|launch| {
                let mut telemetry = Telemetry::begin(launch);
                telemetry.note(broken);
                telemetry.note(done(Stage::Cloned));
                telemetry.note(Note::Closed);
            });
            let opened = lines
                .iter()
                .filter(|line| line.starts_with("open box.stage"))
                .count();
            let errors: Vec<&str> = lines
                .iter()
                .map(String::as_str)
                .filter(|line| line.starts_with("ERROR "))
                .collect();
            assert_eq!(opened, 1, "{lines:#?}");
            assert_eq!(errors.len(), 1, "{lines:#?}");
            assert!(errors[0].starts_with("ERROR in box.stage:"), "{lines:#?}");
            assert!(
                lines.contains(&"record box.launch: otel.status_code=ERROR".to_owned()),
                "{lines:#?}"
            );
        }
    }

    /// A launch span that declares no status field is left alone, and the
    /// stage's own span still carries the failure.
    #[test]
    fn a_launch_span_without_a_status_field_is_not_recorded_into() {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::registry().with(capture.clone());
        tracing::subscriber::with_default(subscriber, || {
            let launch = tracing::info_span!("box.launch");
            let mut telemetry = Telemetry::begin(&launch);
            telemetry.note(failed(Stage::Cloned, libc::EPERM));
        });
        let lines = capture.lines();
        assert!(
            lines.contains(&"record box.stage: otel.status_code=ERROR".to_owned()),
            "{lines:#?}"
        );
        assert!(
            !lines
                .iter()
                .any(|line| line.starts_with("record box.launch")),
            "{lines:#?}"
        );
    }

    /// The supervisor's exit: a word for every code of the protocol, a
    /// supervisor or a launch that gave up at warn, the box's own end at
    /// info; and once the program runs, a code is the program's unless it
    /// is one of the supervisor's own three.
    #[test]
    fn the_supervisors_exit_is_a_word_at_the_level_it_deserves() {
        let exited = |code: i32| raw_status(code << 8);
        let table = [
            (exited(0), false, "ended", "INFO"),
            (exited(0), true, "ended", "INFO"),
            (raw_status(libc::SIGKILL), false, "signal", "INFO"),
            (raw_status(libc::SIGKILL), true, "signal", "INFO"),
            (exited(EXIT_STAGE_FAILED), false, "stage-failed", "INFO"),
            (exited(EXIT_EXEC_FAILED), false, "exec-failed", "INFO"),
            (exited(EXIT_NOBODY_READS), false, "nobody-reads", "WARN"),
            (exited(EXIT_CONTROL_CLOSED), false, "control-closed", "WARN"),
            (
                exited(EXIT_SUPERVISOR_GONE),
                false,
                "supervisor-gone",
                "WARN",
            ),
            (exited(EXIT_NOT_FIRST), false, "not-first", "WARN"),
            (exited(3), false, "other", "WARN"),
            (
                exited(EXIT_LIFELINE_CLOSED),
                false,
                "lifeline-closed",
                "WARN",
            ),
            (exited(EXIT_NOBODY_ASKS), false, "nobody-asks", "WARN"),
            (exited(EXIT_WATCH_FAILED), false, "watch-failed", "WARN"),
            (
                exited(EXIT_LIFELINE_CLOSED),
                true,
                "lifeline-closed",
                "WARN",
            ),
            (exited(EXIT_NOBODY_ASKS), true, "nobody-asks", "WARN"),
            (exited(EXIT_WATCH_FAILED), true, "watch-failed", "WARN"),
            (exited(3), true, "program", "INFO"),
            (exited(EXIT_STAGE_FAILED), true, "program", "INFO"),
            (exited(EXIT_EXEC_FAILED), true, "program", "INFO"),
            (exited(EXIT_SUPERVISOR_GONE), true, "program", "INFO"),
        ];
        for (status, started, word, level) in table {
            assert_eq!(exit_word(status, started), word);
            let lines =
                captured(|launch| Telemetry::begin(launch).supervisor_exit(status, started));
            let said: Vec<&str> = lines
                .iter()
                .map(String::as_str)
                .filter(|line| line.contains("the box's supervisor ended"))
                .collect();
            assert_eq!(said.len(), 1, "{lines:#?}");
            assert!(
                said[0].starts_with(&format!("{level} in box.launch:")),
                "{word}: {lines:#?}"
            );
            assert!(said[0].contains(&format!(" exit={word}")), "{lines:#?}");
        }
    }

    /// The lines of a status file that say what took effect, and nothing
    /// invented for a line that is not there.
    #[test]
    fn the_effect_is_read_from_a_status_file() {
        let text = "Name:\tsleep\nUid:\t1000\t1001\t1000\t1000\nGid:\t100\t101\t100\t100\n\
                    CapInh:\t0000000000000000\nCapPrm:\t0000000000000000\n\
                    CapEff:\t0000000000000000\nCapBnd:\t000001ffffffcfff\n\
                    CapAmb:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n";
        assert_eq!(
            Effect::parse(text),
            Effect {
                uid: Some(1001),
                gid: Some(101),
                inheritable: Some("0000000000000000"),
                permitted: Some("0000000000000000"),
                effective: Some("0000000000000000"),
                bounding: Some("000001ffffffcfff"),
                ambient: Some("0000000000000000"),
                no_new_privs: Some(true),
                seccomp: Some(2),
            }
        );
        assert_eq!(Effect::parse("Name:\tsleep\nUid:\tx\n"), Effect::default());
    }
}
