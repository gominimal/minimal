//! Every row of the model's table of expected results, answered from a
//! certified graph: one complete exploration per instance, and one more for
//! each action a row says every shortest breaking run takes.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::many_single_char_names,
    clippy::trivially_copy_pass_by_ref,
    missing_docs
)]

use boxplan_model::explore as theirs;
use boxplan_model::props::{PROPERTIES, Row};
use boxplan_model::{Act, Design, INSTANCES, S};
use fv_boxplan::Launch;
use fv_cert::{Certified, check};
use fv_explore::explore;
use fv_model::Of;
use std::collections::BTreeSet;

const TABLE: &str = include_str!("../../boxplan/model/expected.tsv");
/// Fewer states than this means the instance pruned its own search.
const MIN_STATES: usize = 200;

fn certified(d: &Design, without: Option<Act>) -> Certified<Of<Launch>> {
    check(
        Of::<Launch>(*d),
        without,
        explore(&Of::<Launch>(*d), without.as_ref()),
    )
    .unwrap_or_else(|e| panic!("the graph without {without:?} is refused: {e:?}"))
}

/// The table's name for an action: the variant with its first letter lowered.
fn act(name: &str) -> Act {
    Act::ALL
        .into_iter()
        .find(|a| {
            let d = format!("{a:?}");
            d[..1].to_lowercase() + &d[1..] == name
        })
        .unwrap_or_else(|| panic!("no action {name}"))
}

fn property(text: &str) -> Row {
    if let Some(name) = text
        .strip_prefix("last != \"")
        .and_then(|t| t.strip_suffix('"'))
    {
        return Row::LastIsNot(act(name));
    }
    PROPERTIES
        .iter()
        .find(|p| p.0 == text)
        .map_or_else(|| panic!("no property {text:?}"), |p| Row::Named(p.1))
}

/// One row against the certified graphs. `Err` says how it differs.
fn row(d: &Design, all: &Certified<Of<Launch>>, c: &[&str]) -> Result<(), String> {
    let (text, expect, via, pin) = (c[2], c[3], c[4], c[5]);
    let prop = property(text);
    let holds = |d: &Design, s: &S| prop.holds(d, s);
    let ours = |m: &Of<Launch>, s: &S| prop.holds(&m.0, s);
    if let Ok(pin) = pin.parse::<usize>()
        && all.states() != pin
    {
        return Err(format!("{} states, pinned {pin}", all.states()));
    }
    let found = all.judge(ours);
    // Parity with the model's own explorer.
    let old = theirs::explore(d, &holds, None, None);
    let old_v = old.violation.as_ref().map(|v| (v.depth, v.vias.clone()));
    let new_v = found.as_ref().map(|v| (v.depth, v.vias.clone()));
    if (old.states, old.depth, &old_v) != (all.states(), all.depth(), &new_v) {
        return Err(format!(
            "the model's explorer says {old_v:?}, the certificate {new_v:?}"
        ));
    }
    match (expect, found) {
        ("ok", None) => Ok(()),
        ("ok", Some(v)) => Err(format!("expected ok, found {v:?}")),
        ("violation", None) => Err("expected a violation".to_owned()),
        ("violation", Some(v)) => {
            if v.depth == 0 {
                return Err("the initial state breaks it".to_owned());
            }
            let mut s = boxplan_model::init(d);
            for &a in &v.path {
                s = boxplan_model::step(d, &s, a)
                    .ok_or(format!("{a:?} is not enabled on the path"))?;
            }
            if v.path.len() != v.depth || prop.holds(d, &s) {
                return Err("the path does not replay to a violation".to_owned());
            }
            if let Some(x) = via.strip_prefix('~') {
                // Every shortest breaking run takes x: without x, nothing
                // breaks it, or only a longer run does.
                match certified(d, Some(act(x))).judge(ours) {
                    Some(r) if r.depth <= v.depth => {
                        Err(format!("a run of {} avoids {x}", r.depth))
                    }
                    _ => Ok(()),
                }
            } else if via != "-" && v.vias != BTreeSet::from([act(via)]) {
                Err(format!("via {:?} at {}, expected {via}", v.vias, v.depth))
            } else {
                Ok(())
            }
        }
        _ => Err(format!("unknown expectation {expect}")),
    }
}

#[test]
fn every_row_of_the_table_is_as_it_says() {
    let rows: Vec<Vec<&str>> = TABLE
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .filter(|c| c.len() >= 6)
        .collect();
    assert_eq!(rows.len(), 152, "the table's rows");
    let mut differ = Vec::new();
    let mut answered = 0;
    for (name, d) in INSTANCES {
        let mine: Vec<&Vec<&str>> = rows.iter().filter(|c| c[1] == name).collect();
        if mine.is_empty() {
            continue;
        }
        let all = certified(&d, None);
        assert!(
            all.states() >= MIN_STATES,
            "{name}: {} states",
            all.states()
        );
        println!(
            "{name}: {} states, depth {}, {} rows, never enabled {:?}",
            all.states(),
            all.depth(),
            mine.len(),
            Act::ALL
                .into_iter()
                .filter(|a| !all.taken().contains(a))
                .collect::<Vec<_>>()
        );
        for c in mine {
            answered += 1;
            if let Err(why) = row(&d, &all, c) {
                differ.push(format!("{} {name} {}: {why}", c[0], c[2]));
            }
        }
    }
    assert_eq!(answered, 152, "rows of instances the model does not have");
    assert!(
        differ.is_empty(),
        "rows that differ:\n{}",
        differ.join("\n")
    );
}
