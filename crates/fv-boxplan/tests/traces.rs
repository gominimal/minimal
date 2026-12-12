//! The recorded runs the launch kernel's own test replays are runs of the
//! launch model.
//!
//! `model/traces.tsv` holds runs as the daemon reads them: each step a
//! record read (`R<stage>:<errno>`) or the pipe's close (`C`), and the
//! reading after it. A test of the kernel replays them through
//! `status::observe`. Here each is held to the model: the model is run
//! beside a cursor over the steps, a read or a close of the daemon's may
//! happen only as the next recorded step with the recorded reading, and
//! every other action is free. A run is the model's when some run of it
//! takes every step. The model's reading is the kernel's own function of
//! the events, so what this holds is the order of the events: which
//! records the launch can write, and when the pipe can close.
//!
//! `model/traces-mutant.tsv` holds runs of a model broken on purpose (the
//! last stage's record read as started). Each must be a run of that model
//! and of no sound one.
//!
//! What it must show: every run of the first file is the
//! sound model's; every run of the second is the broken model's and not
//! the sound one's; a run with one reading changed is not the sound
//! model's.
#![allow(clippy::unwrap_used, clippy::panic, missing_docs)]

use boxplan::status::Launch;
use boxplan_model::{Act, Design, S, instance};
use fv_cert::check;
use fv_explore::explore;
use fv_model::Model;

const CRATE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../boxplan");

/// A reading, as the recorded runs write it.
fn reading_name(launch: Launch) -> String {
    match launch {
        Launch::Expecting(stage) => format!("E{}", stage.tag()),
        Launch::Ready => "READY".to_owned(),
        Launch::Started => "STARTED".to_owned(),
        Launch::Failed { stage, errno } => format!("F{}:{errno}", stage.tag()),
        Launch::Broken { .. } => "BROKEN".to_owned(),
    }
}

/// The model beside a recorded run.
#[derive(Clone)]
struct Told {
    design: Design,
    /// Each step as written: `<event>><reading>`.
    steps: Vec<String>,
}

impl Model for Told {
    type State = (S, usize);
    type Action = Act;

    fn init(&self) -> (S, usize) {
        (boxplan_model::init(&self.design), 0)
    }

    fn actions(&self, _: &(S, usize), actions: &mut Vec<Act>) {
        actions.extend(Act::ALL);
    }

    fn step(&self, (state, at): &(S, usize), act: &Act) -> Option<(S, usize)> {
        let next = boxplan_model::step(&self.design, state, *act)?;
        let event = match act {
            Act::DaemonReads => {
                let (tag, errno) = state.pipe.oldest()?;
                format!("R{tag}:{errno}")
            }
            Act::DaemonSeesTheClose => "C".to_owned(),
            _ => return Some((next, *at)),
        };
        let step = format!("{event}>{}", reading_name(next.reading.0));
        (self.steps.get(*at) == Some(&step)).then_some((next, at.checked_add(1)?))
    }
}

/// Whether some run of the design takes every step.
fn is_a_run_of(design: Design, steps: &[String]) -> bool {
    let model = Told {
        design,
        steps: steps.to_vec(),
    };
    let certified = check(model.clone(), None, explore(&model, None)).unwrap();
    assert!(certified.states() > 1, "the model did not start");
    certified
        .judge(|model, (_, at)| *at < model.steps.len())
        .is_some()
}

/// The runs of a file: where each came from, and its steps.
fn runs(name: &str) -> Vec<(String, Vec<String>)> {
    let text = std::fs::read_to_string(format!("{CRATE}/model/{name}")).unwrap();
    let mut out = Vec::new();
    for line in text
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let (origin, steps) = line.split_once('\t').unwrap();
        let steps: Vec<String> = steps.split(' ').map(str::to_owned).collect();
        assert!(
            steps.iter().all(|step| step.contains('>')),
            "{name}: {line:?}"
        );
        out.push((origin.to_owned(), steps));
    }
    assert!(!out.is_empty(), "{name}: no runs");
    out
}

#[test]
fn the_recorded_runs_are_the_models() {
    let sound = instance("launchOutside").unwrap();
    let broken = instance("launchMutStarted").unwrap();
    let good = runs("traces.tsv");
    for (origin, steps) in &good {
        assert!(origin.starts_with("launchOutside/"), "{origin}");
        assert!(
            is_a_run_of(sound, steps),
            "{origin}: {steps:?} is not the model's"
        );
    }
    let mutant = runs("traces-mutant.tsv");
    for (origin, steps) in &mutant {
        assert!(origin.starts_with("launchMutStarted/"), "{origin}");
        assert!(
            is_a_run_of(broken, steps),
            "{origin}: {steps:?} is not the broken model's"
        );
        assert!(
            !is_a_run_of(sound, steps),
            "{origin}: {steps:?} is the sound model's too"
        );
    }
    // The last reading of each run changed: the reading follows from the
    // events, so that is no run of the sound model.
    for (origin, steps) in &good {
        let (last, rest) = steps.split_last().unwrap();
        let (event, reading) = last.split_once('>').unwrap();
        let other = if reading == "BROKEN" {
            "READY"
        } else {
            "BROKEN"
        };
        let mut told = rest.to_vec();
        told.push(format!("{event}>{other}"));
        assert!(
            !is_a_run_of(sound, &told),
            "{origin}: {told:?} is the model's"
        );
    }
    println!("{} runs, {} of the broken model", good.len(), mutant.len());
    assert_eq!((good.len(), mutant.len()), (18, 4));
}
