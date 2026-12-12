//! A small model's certificate as a file: written, checked with the model
//! and checked without it; and each way a file can be wrong, with which of
//! the two checkers says so. Each answer was written before the first run.
#![allow(clippy::unwrap_used, clippy::panic, missing_docs)]

use fv_cert::check;
use fv_certfile::{Refused, text, verify};
use fv_explore::explore;
use fv_model::{Model, Property};
use fv_recheck::recheck;

/// Two hands on a dial of `hours`. Each may tick on; the long one may also
/// break, after which nothing moves.
#[derive(Clone, Debug)]
struct Clock {
    hours: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct Hands {
    short: u8,
    long: u8,
    broken: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Tick {
    Short,
    Long,
    Break,
}

impl Model for Clock {
    type State = Hands;
    type Action = Tick;

    fn init(&self) -> Hands {
        Hands {
            short: 0,
            long: 1,
            broken: false,
        }
    }

    fn actions(&self, state: &Hands, actions: &mut Vec<Tick>) {
        if !state.broken {
            actions.extend([Tick::Short, Tick::Long, Tick::Break]);
        }
    }

    fn step(&self, state: &Hands, action: &Tick) -> Option<Hands> {
        if state.broken {
            return None;
        }
        Some(match action {
            Tick::Short => Hands {
                short: (state.short + 1) % self.hours,
                ..*state
            },
            Tick::Long => Hands {
                long: (state.long + 1) % self.hours,
                ..*state
            },
            Tick::Break => Hands {
                broken: true,
                ..*state
            },
        })
    }
}

fn properties() -> Vec<Property<Clock>> {
    vec![
        Property::always("the hands never meet", |_, s: &Hands| s.short != s.long),
        Property::always("the short hand is on the dial", |m: &Clock, s: &Hands| {
            s.short < m.hours
        }),
        Property::sometimes("the long hand comes to two", |_, s: &Hands| s.long == 2),
        Property::sometimes("the short hand leaves the dial", |m: &Clock, s: &Hands| {
            s.short >= m.hours
        }),
        Property::always_can("both hands can come home", |_, s: &Hands| {
            s.short == 0 && s.long == 0
        }),
        Property::always_can("some state is reached again", |_, _| true),
    ]
}

fn written(hours: u8) -> String {
    let model = Clock { hours };
    let certified = check(model.clone(), None, explore(&model, None)).unwrap();
    text("clock", &certified, &properties())
}

// Three hours: nine places of the hands, each broken or not. The hands
// meet after one tick; a broken clock cannot come home.
#[test]
fn a_certificate_is_written_and_both_checkers_accept_it() {
    let file = written(3);
    assert!(
        file.starts_with("fv certificate 1\nmodel\tclock\nwithout\t-\nstates\t18\nconditions\t6\n")
    );
    assert!(
        file.ends_with("end\t18\t27\n"),
        "{}",
        file.lines().last().unwrap()
    );
    let verdicts: Vec<&str> = file
        .lines()
        .filter(|line| line.starts_with("v\t"))
        .collect();
    assert_eq!(
        verdicts,
        [
            "v\t0\tfails\t1\tShort",
            "v\t1\tholds\t-\t-",
            "v\t2\tholds\t1\tLong",
            "v\t3\tfails\t-\t-",
            "v\t4\tfails\t1\tBreak",
            "v\t5\tholds\t-\t-",
        ]
    );
    let model = Clock { hours: 3 };
    let certified = verify(&model, "clock", &properties(), &file).unwrap();
    assert_eq!(certified.states(), 18);
    let summary = recheck(&file).unwrap();
    assert_eq!(
        (summary.model.as_str(), summary.states, summary.steps),
        ("clock", 18, 27)
    );
    let held: Vec<bool> = summary
        .verdicts
        .iter()
        .map(|(_, _, holds)| *holds)
        .collect();
    assert_eq!(held, [false, true, true, false, false, true]);
}

/// The file with one line's text changed, and what each checker says.
fn changed(old: &str, new: &str) -> (Result<(), Refused<Tick>>, Result<(), String>) {
    let file = written(3);
    assert_eq!(file.matches(old).count(), 1, "the edit's place: {old:?}");
    let file = file.replacen(old, new, 1);
    (
        verify(&Clock { hours: 3 }, "clock", &properties(), &file).map(|_| ()),
        recheck(&file).map(|_| ()),
    )
}

// Each wrong file is refused by the checker that has the model. The one
// without it refuses what contradicts the file itself, and cannot see what
// only the model knows: a state's own text, or a file whole and of another
// model.
#[test]
fn a_wrong_certificate_is_refused() {
    // A verdict the states do not give.
    let (with, without) = changed("v\t1\tholds\t-\t-", "v\t1\tfails\t-\t-");
    assert!(matches!(with, Err(Refused::Differs(_))), "{with:?}");
    assert!(
        without
            .unwrap_err()
            .contains("the verdict is not what the states give")
    );
    // A violation said to be deeper than it is.
    let (with, without) = changed("v\t0\tfails\t1\tShort", "v\t0\tfails\t2\tShort ; Short");
    assert!(matches!(with, Err(Refused::Differs(_))), "{with:?}");
    assert!(
        without
            .unwrap_err()
            .contains("the shallowest such state is at Some(1)")
    );
    // A run that takes a step there is not.
    let (with, without) = changed("v\t4\tfails\t1\tBreak", "v\t4\tfails\t1\tMend");
    assert!(with.is_err());
    assert!(
        without
            .unwrap_err()
            .contains("its run takes a step there is not")
    );
    // The end's counts.
    let (with, without) = changed("end\t18\t27", "end\t18\t26");
    assert!(matches!(with, Err(Refused::Differs(_))), "{with:?}");
    assert!(
        without
            .unwrap_err()
            .contains("the counts are not the counts of the lines")
    );
    // What it was reached without.
    let (with, without) = changed("without\t-", "without\tBreak");
    assert!(with.is_err());
    assert!(without.is_ok(), "the file is still at one with itself");
    // Another model's whole file is at one with itself, and is not this
    // model's.
    let other = written(4);
    assert!(recheck(&other).is_ok());
    assert!(verify(&Clock { hours: 3 }, "clock", &properties(), &other).is_err());
}

// A state's line: its depth, its parent, its bits, its own text.
#[test]
fn a_wrong_state_is_refused() {
    let file = written(3);
    let line = file
        .lines()
        .find(|line| line.starts_with("n\t5\t"))
        .unwrap();
    let fields: Vec<&str> = line.split('\t').collect();
    let with_field = |at: usize, new: &str| {
        let mut fields = fields.clone();
        *fields.get_mut(at).unwrap() = new;
        let (with, without) = changed(line, &fields.join("\t"));
        (with.is_err(), without.is_err())
    };
    let deeper = (fields.get(2).unwrap().parse::<usize>().unwrap() + 1).to_string();
    assert_eq!(with_field(2, &deeper), (true, true), "a depth");
    assert_eq!(with_field(3, "17"), (true, true), "a parent");
    let flipped: String = fields
        .get(5)
        .unwrap()
        .chars()
        .map(|bit| if bit == '1' { '0' } else { '1' })
        .collect();
    assert_eq!(with_field(5, &flipped), (true, true), "the bits");
    // Its text is the model's to know.
    assert_eq!(
        with_field(6, "Hands { short: 9, long: 9, broken: false }"),
        (true, false),
        "a text"
    );
}
