//! What each property of the launch model says, held by its extent.
//!
//! A row of `model/expected.tsv` says a property holds, or does not, on one
//! instance. A row that says it holds cannot tell the property from a
//! weaker one, and a property that is only ever said to hold can be made
//! `true` with every row still as it was. So each property is also held to
//! a number: over every instance of the model, how many reachable states
//! it is false in. `model/extent.tsv` has that number for each, a pin as
//! the state counts are: the model's own, and not to move unless the
//! model or the property does.
//!
//! A property that is false nowhere, in any instance, says nothing that a
//! check could notice: one is allowed only where the table names it so.
//!
//! What it must show: every property is false in as many states as its pin
//! says, and false somewhere, but for those built to hold of every design.
#![allow(clippy::unwrap_used, clippy::panic, missing_docs)]

use boxplan_model::INSTANCES;
use boxplan_model::props::PROPERTIES;
use fv_boxplan::Launch;
use fv_cert::check;
use fv_explore::explore;
use fv_model::Of;
use std::collections::BTreeMap;

const CRATE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../boxplan");

#[test]
fn every_property_is_false_in_as_many_states_as_its_pin_says() {
    let mut found: BTreeMap<&str, usize> = PROPERTIES.iter().map(|p| (p.0, 0)).collect();
    let mut states = 0_usize;
    for (_, d) in INSTANCES {
        let model = Of::<Launch>(d);
        let certified = check(model, None, explore(&model, None)).unwrap();
        states += certified.states();
        for node in certified.nodes() {
            for (name, holds) in PROPERTIES {
                if !holds(&d, &node.state) {
                    *found.get_mut(name).unwrap() += 1;
                }
            }
        }
    }
    let table = std::fs::read_to_string(format!("{CRATE}/model/extent.tsv")).unwrap();
    let mut pinned: BTreeMap<&str, &str> = BTreeMap::new();
    for line in table
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let (name, count) = line.split_once('\t').unwrap();
        assert!(
            pinned.insert(name, count).is_none(),
            "{name} is there twice"
        );
    }
    let mut wrong = Vec::new();
    for (name, count) in &found {
        match pinned.remove(name) {
            Some(pin) if pin == count.to_string() => {}
            Some(pin) => wrong.push(format!("{name}\t{count}\t(the table says {pin})")),
            None => wrong.push(format!("{name}\t{count}\t(not in the table)")),
        }
    }
    for name in pinned.keys() {
        wrong.push(format!(
            "{name}\t-\t(in the table, and no property of the model)"
        ));
    }
    println!(
        "{} properties over {states} states of {} instances",
        found.len(),
        INSTANCES.len()
    );
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
    // False nowhere, in any instance: nothing would notice it made `true`.
    let idle: Vec<&&str> = found
        .iter()
        .filter(|(_, n)| **n == 0)
        .map(|(name, _)| name)
        .collect();
    assert!(
        idle.is_empty(),
        "false in no state of any instance: {idle:?}"
    );
}
