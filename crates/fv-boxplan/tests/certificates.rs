//! The launch model's reachable sets as certificate files: each instance's
//! graph written down, checked again with the model, and checked without
//! it by a second checker that shares no code with the first.
//!
//! What it must show: every instance's file is accepted by
//! both, with the states the rows test counts; a file with one step's end
//! moved is refused by both.
#![allow(clippy::unwrap_used, clippy::panic, missing_docs)]

use boxplan_model::INSTANCES;
use fv_boxplan::Launch;
use fv_cert::check;
use fv_certfile::{text, verify};
use fv_explore::explore;
use fv_model::Of;
use fv_recheck::recheck;
use std::time::Instant;

/// The file, kept under `FV_CERT_DIR` where that is set.
fn keep(name: &str, file: &str) {
    if let Some(dir) = std::env::var_os("FV_CERT_DIR") {
        let dir = std::path::Path::new(&dir);
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(format!("{name}.cert")), file).unwrap();
    }
}

#[test]
fn every_instance_has_a_certificate_both_checkers_accept() {
    let (mut files, mut bytes, mut states) = (0_usize, 0_usize, 0_usize);
    let mut last = String::new();
    for (name, d) in INSTANCES {
        let model = Of::<Launch>(d);
        let started = Instant::now();
        let certified = check(model, None, explore(&model, None)).unwrap();
        let file = text(name, &certified, &[]);
        let wrote = started.elapsed();
        keep(name, &file);
        let started = Instant::now();
        let again = verify(&model, name, &[], &file)
            .unwrap_or_else(|why| panic!("{name}: with the model: {why:?}"));
        let with = started.elapsed();
        let started = Instant::now();
        let summary = recheck(&file).unwrap_or_else(|why| panic!("{name}: without it: {why}"));
        let without = started.elapsed();
        assert_eq!(again.states(), certified.states(), "{name}");
        assert_eq!(summary.states, certified.states(), "{name}");
        println!(
            "{name}: {} states, {} steps, {} bytes; written in {wrote:.1?}, checked with the model in {with:.1?}, without in {without:.1?}",
            summary.states,
            summary.steps,
            file.len()
        );
        files += 1;
        bytes += file.len();
        states += summary.states;
        last = file;
    }
    println!("{files} certificates, {states} states, {bytes} bytes in all");
    assert!(files >= 28, "{files} instances");
    // One step's end moved to another state: refused by both.
    let step = last.lines().find(|line| line.starts_with("e\t")).unwrap();
    let fields: Vec<&str> = step.split('\t').collect();
    let moved = format!(
        "e\t{}\t{}\t{}",
        fields.get(1).unwrap(),
        fields.get(1).unwrap(),
        fields.get(3).unwrap()
    );
    assert_ne!(moved, step);
    let wrong = last.replacen(step, &moved, 1);
    let (name, d) = INSTANCES.into_iter().last().unwrap();
    assert!(verify(&Of::<Launch>(d), name, &[], &wrong).is_err());
    assert!(recheck(&wrong).is_err());
}
