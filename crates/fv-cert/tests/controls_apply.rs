//! Every row of `controls.tsv` still applies: its line is in `src/lib.rs`
//! exactly once, its replacement changes it, and its harness and assertion
//! are in `src/proofs.rs`. A control whose line an edit has moved would
//! otherwise stop being run without anything turning red.
#![allow(clippy::panic, missing_docs)]

#[test]
fn every_control_row_still_applies() {
    let lib = include_str!("../src/lib.rs");
    let proofs = include_str!("../src/proofs.rs");
    let rows = include_str!("../controls.tsv");
    let mut count = 0;
    for row in rows
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let fields: Vec<&str> = row.split('\t').collect();
        let [name, line, replacement, fails, harness] = fields.as_slice() else {
            panic!("{row}: not five fields");
        };
        let line = line.replace("\\n", "\n");
        let replacement = replacement.replace("\\n", "\n");
        assert_eq!(
            lib.matches(line.as_str()).count(),
            1,
            "{name}: its line is in lib.rs exactly once"
        );
        assert_ne!(
            line, replacement,
            "{name}: the replacement changes the line"
        );
        assert!(
            proofs.contains(&format!("fn {harness}()")),
            "{name}: its harness is in proofs.rs"
        );
        assert!(
            proofs.contains(&format!("\"{fails}\"")),
            "{name}: its assertion is in proofs.rs"
        );
        count += 1;
    }
    assert_eq!(count, 26, "the controls the last full run covered");
}
