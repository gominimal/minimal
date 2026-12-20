//! How a box ends (`boxplan_model::ends`): each instance explored,
//! certified, written as a certificate and checked again without the model.
//!
//! What it must show: with the design as it is, the slot of a box that can
//! run is free only where its supervisor was killed, and the slot can always
//! be freed. A supervisor that leaves when it has sent the kill, and a lock
//! that is the daemon's alone, each free the slot under a running box, by
//! the run the table names.
#![allow(clippy::unwrap_used, clippy::panic, missing_docs)]

use boxplan_model::ends::{E, ENDS_INSTANCES, ENDS_PROPERTIES, EndAct, EndsDesign, slot_is_free};
use fv_boxplan::Ends;
use fv_cert::check;
use fv_certfile::{text, verify};
use fv_explore::explore;
use fv_model::Of;
use fv_recheck::recheck;
use std::collections::BTreeSet;

/// The file, kept under `FV_CERT_DIR` where that is set.
fn keep(name: &str, file: &str) {
    if let Some(dir) = std::env::var_os("FV_CERT_DIR") {
        let dir = std::path::Path::new(&dir);
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(format!("{name}.cert")), file).unwrap();
    }
}

/// instance, states, property, false in, and the last action of every
/// shortest breaking run (their length is the run's own).
const TABLE: &[(&str, usize, &str, usize, &[EndAct])] = &[
    (
        "endsHonest",
        15,
        "slotHeldWhileTheBoxRuns",
        2,
        &[EndAct::DaemonDies, EndAct::SupervisorIsKilled],
    ),
    ("endsHonest", 15, "freeSlotNeedsSupervisorKilled", 0, &[]),
    (
        "endsMutLeavesEarly",
        16,
        "slotHeldWhileTheBoxRuns",
        3,
        &[EndAct::DaemonDies, EndAct::SupervisorIsKilled],
    ),
    (
        "endsMutLeavesEarly",
        16,
        "freeSlotNeedsSupervisorKilled",
        1,
        &[EndAct::SupervisorLeaves],
    ),
    (
        "endsMutDaemonsLockAlone",
        15,
        "slotHeldWhileTheBoxRuns",
        4,
        &[EndAct::DaemonDies],
    ),
    (
        "endsMutDaemonsLockAlone",
        15,
        "freeSlotNeedsSupervisorKilled",
        2,
        &[EndAct::DaemonDies],
    ),
];

#[test]
fn every_row_of_how_a_box_ends_is_as_it_says() {
    let mut differ = Vec::new();
    for (name, d) in ENDS_INSTANCES {
        let model = Of::<Ends>(d);
        let certified = check(model, None, explore(&model, None)).unwrap();
        // The certificate, with the model and without it.
        let file = text(name, &certified, &[]);
        keep(name, &file);
        let again = verify(&model, name, &[], &file).unwrap();
        let summary = recheck(&file).unwrap();
        assert_eq!(again.states(), certified.states(), "{name}");
        assert_eq!(summary.states, certified.states(), "{name}");
        // No run is cut off from a free slot: the lock is never left held.
        assert!(
            certified.trap(|m, s| slot_is_free(&m.0, s)).is_none(),
            "{name}: a state the slot is never freed from"
        );
        for (property, holds) in ENDS_PROPERTIES {
            let ours = |m: &Of<Ends>, s: &E| holds(&m.0, s);
            let false_in = certified
                .nodes()
                .iter()
                .filter(|node| !holds(&d, &node.state))
                .count();
            let found = certified.judge(ours);
            let vias: BTreeSet<EndAct> = found.as_ref().map(|v| v.vias.clone()).unwrap_or_default();
            let path: Vec<EndAct> = found.as_ref().map(|v| v.path.clone()).unwrap_or_default();
            if let Some(v) = &found {
                assert_eq!(v.path.len(), v.depth, "{name} {property}");
                assert!(!holds(&d, &replay(&d, &v.path)), "{name} {property}");
            }
            println!(
                "{name}\t{}\t{property}\t{false_in}\t{vias:?}\t{path:?}",
                certified.states()
            );
            let row = TABLE
                .iter()
                .find(|row| row.0 == name && row.2 == *property)
                .unwrap_or_else(|| panic!("no row for {name} {property}"));
            let expected: BTreeSet<EndAct> = row.4.iter().copied().collect();
            if (row.1, row.3) != (certified.states(), false_in) || expected != vias {
                differ.push(format!(
                    "{name} {property}: {} states, false in {false_in}, by {vias:?} ({path:?})",
                    certified.states()
                ));
            }
        }
    }
    assert!(differ.is_empty(), "\n{}", differ.join("\n"));
    assert_eq!(TABLE.len(), ENDS_INSTANCES.len() * ENDS_PROPERTIES.len());
}

/// The state `path` ends in.
fn replay(d: &EndsDesign, path: &[EndAct]) -> E {
    let mut s = boxplan_model::ends::init(d);
    for &a in path {
        s = boxplan_model::ends::step(d, &s, a)
            .unwrap_or_else(|| panic!("{a:?} is not enabled on the path"));
    }
    s
}
