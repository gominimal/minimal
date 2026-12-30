//! Whether the launch model can produce a run that real code recorded.
//!
//! A recorded run is what the daemon did and saw, one event to a line
//! (`axioms/proto/traces` of the launch kernel's crate). The model is run
//! beside a cursor over the events: the daemon's actions happen only as
//! the next recorded event, and the launch's own steps are free. What
//! happens to the box that the daemon does not do (a kill, the program
//! disarming its signal) is free in the designs the table does not call
//! quiet, and in a quiet one happens only as recorded. The supervisor's
//! death happens only as recorded, and the daemon does not die. The run is
//! accepted when some run of the model takes every event,
//! and rejected when the whole graph is explored and none does. The graph
//! is given to the checker, and the answer is the checker's.
//!
//! `model/replay.tsv` says beforehand which design must accept and which
//! must reject each recorded run, and for a rejected one how many of its
//! events the model can take before it can take no more: a run rejected at
//! another event than the one its row is about is rejected for another
//! reason. This test holds the model to every row.
#![allow(clippy::unwrap_used, clippy::panic, missing_docs)]

use boxplan::creds::StartsAs;
use boxplan_model::{Act, Design, Mut, S};
use fv_cert::check;
use fv_explore::explore;
use fv_model::Model;

const CRATE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../boxplan");

/// One recorded event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    Read(u8, u8),
    Closed,
    Maps,
    Gate,
    End,
    Thread,
    SupervisorGone,
    Gone,
    Disarm,
}

fn events(text: &str, path: &str) -> Vec<Event> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let event = match words.as_slice() {
            ["read", stage, errno] => {
                // Any errno is the model's one: a failure.
                let failed = errno.parse::<u32>().unwrap() != 0;
                Event::Read(stage.parse().unwrap(), if failed { 5 } else { 0 })
            }
            ["closed"] => Event::Closed,
            ["maps"] => Event::Maps,
            ["gate"] => Event::Gate,
            ["end"] => Event::End,
            ["thread"] => Event::Thread,
            ["supgone"] => Event::SupervisorGone,
            ["gone"] => Event::Gone,
            ["disarm"] => Event::Disarm,
            _ => panic!("{path}: not an event: {line:?}"),
        };
        out.push(event);
    }
    assert!(!out.is_empty(), "{path}: no events");
    out
}

/// The model beside a recorded run.
#[derive(Clone)]
struct Replay {
    design: Design,
    events: Vec<Event>,
    /// Whether things may happen to the box that the run does not record.
    unrecorded: bool,
}

/// A step of the replay: the next event taken, or one the daemon does not see.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Move {
    Observed,
    Unobserved(Act),
}

/// What the daemon does not see: the box's own steps.
const UNOBSERVED: [Act; 8] = [
    Act::ChildReports,
    Act::ChildSkipsReport,
    Act::ChildFails,
    Act::ChildSwitchesIds,
    Act::ChildArms,
    Act::ChildFilters,
    Act::ChildExecs,
    Act::SupervisorClosesItsCopy,
];

impl Model for Replay {
    type State = (S, usize);
    type Action = Move;

    fn init(&self) -> (S, usize) {
        (boxplan_model::init(&self.design), 0)
    }

    fn actions(&self, _: &(S, usize), actions: &mut Vec<Move>) {
        actions.push(Move::Observed);
        actions.extend(UNOBSERVED.map(Move::Unobserved));
        if self.unrecorded {
            actions.push(Move::Unobserved(Act::BoxDisarmsItsSignal));
            actions.push(Move::Unobserved(Act::BoxIsKilled));
        }
    }

    fn step(&self, (state, at): &(S, usize), action: &Move) -> Option<(S, usize)> {
        let take = |act| boxplan_model::step(&self.design, state, act);
        match action {
            Move::Unobserved(act) => Some((take(*act)?, *at)),
            Move::Observed => {
                let next = match self.events.get(*at)? {
                    Event::Read(tag, errno) => {
                        if state.pipe.oldest() != Some((*tag, *errno)) {
                            return None;
                        }
                        take(Act::DaemonReads)?
                    }
                    Event::Closed => take(Act::DaemonSeesTheClose)?,
                    Event::Maps => take(Act::DaemonWritesMaps)?,
                    Event::Gate => take(Act::DaemonOpensGate)?,
                    Event::End => take(Act::DaemonEndsBox)?,
                    Event::Thread => take(Act::ForkingThreadExits)?,
                    Event::SupervisorGone => take(Act::SupervisorDies)?,
                    Event::Disarm => take(Act::BoxDisarmsItsSignal)?,
                    // The daemon saw that no process of the box is left.
                    Event::Gone => {
                        if state.box_alive {
                            return None;
                        }
                        *state
                    }
                };
                Some((next, at.checked_add(1)?))
            }
        }
    }
}

/// The designs a recorded run is played against, as the table names them:
/// supervised, re-arm, lifeline, place, mutant, and whether things happen
/// that the run does not record.
fn design(name: &str) -> (Design, bool) {
    let (rearm, lifeline, place, mutant, unrecorded) = match name {
        "outside" => (true, true, 1, Mut::None, true),
        "outside-quiet" => (true, true, 1, Mut::None, false),
        "outside-norearm-quiet" => (false, true, 1, Mut::None, false),
        "outside-autokill-quiet" => (true, true, 2, Mut::None, false),
        "inside" => (true, true, 0, Mut::None, true),
        "inside-signal" => (true, false, 0, Mut::None, true),
        "drifted" => (true, true, 1, Mut::SilentStage, true),
        _ => panic!("no design {name:?}"),
    };
    let design = Design {
        supervised: true,
        rearm,
        lifeline,
        // The range start: a replay compares the order of the status
        // records, which the credential state does not touch.
        starts_as: StartsAs::NamespaceRoot,
        place,
        mutant,
        owes: 0,
        hold: false,
    };
    (design, unrecorded)
}

#[test]
fn every_recorded_run_is_accepted_or_rejected_as_the_table_says() {
    let table = std::fs::read_to_string(format!("{CRATE}/model/replay.tsv")).unwrap();
    let (mut rows, mut accepted, mut wrong) = (0_usize, 0_usize, Vec::new());
    for line in table
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let fields: Vec<&str> = line.split('\t').collect();
        let [trace, name, expect, stuck, _why] = fields.as_slice() else {
            panic!("replay.tsv: not a row: {line:?}");
        };
        assert!(["accepted", "rejected"].contains(expect), "{line:?}");
        let text = std::fs::read_to_string(format!("{CRATE}/{trace}")).unwrap();
        let (design, unrecorded) = design(name);
        let model = Replay {
            design,
            events: events(&text, trace),
            unrecorded,
        };
        let length = model.events.len();
        let certified = check(model.clone(), None, explore(&model, None)).unwrap();
        // More than the first state, or the model did not start.
        assert!(certified.states() > 1, "{trace} against {name}: one state");
        let done = certified.judge(|model, (_, at)| *at < model.events.len());
        let verdict = if done.is_some() {
            "accepted"
        } else {
            "rejected"
        };
        // How far the model gets: the most events any run of it takes.
        let most = certified
            .nodes()
            .iter()
            .map(|node| node.state.1)
            .max()
            .unwrap();
        let told = if done.is_some() {
            "-".to_owned()
        } else {
            most.to_string()
        };
        if told != *stuck {
            wrong.push(format!(
                "{trace} against {name}: the model takes {told} of {length} events, and the table says {stuck}"
            ));
        }
        if let Some(found) = &done {
            assert!(
                found.path.len() >= length,
                "{trace}: a run shorter than its events"
            );
        }
        rows += 1;
        accepted += usize::from(done.is_some());
        if verdict != *expect {
            wrong.push(format!(
                "{trace} against {name}: {verdict}, and the table says {expect} ({} states)",
                certified.states()
            ));
        }
    }
    println!(
        "{rows} rows, {accepted} accepted, {} rejected",
        rows - accepted
    );
    // The table as it stands: a row that goes, or changes sides, is seen here.
    assert_eq!((rows, accepted), (41, 27));
    // Every run that was recorded is in the table.
    for entry in std::fs::read_dir(format!("{CRATE}/axioms/proto/traces")).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        assert!(
            table.contains(&format!("axioms/proto/traces/{name}\t")),
            "{name} is in no row"
        );
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
