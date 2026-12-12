#!/usr/bin/env python3
"""Attacks the gates of netcore, on temporary copies of the crate and of the gates.

    python3 statements_selftest.py [--crate DIR] [--verus-script PATH] [--vir FILE] [-v]

`--vir` is Verus's account of the crate (`--log vir`'s `crate.vir`), which the
second lock's attacks edit; without it, the path `VIEW.source` names.

Each attack is a way to make a proof pass without proving the claim, or to
ship code the proofs do not see. The text lock (`statements.py --check`) must
fail on every one, and for the reason the entry names: a refusal (`refused`)
or a difference from the lock (`changed`). Each honest edit changes only what
is free, and the gate must pass it. A gate that nothing has tried to get past
is not known to hold.

The same is asked of the other gates and tools:
  * the second lock (`view.py --check`), on edited copies of Verus's account;
  * `controls.py --check`, on edited copies of controls.toml and the recorded
    run: it must fail with the words the entry names, or pass an honest edit;
  * `controls.py --judge`, on a run of one control whose verifier output the
    entry writes: the run file must hold what the entry names;
  * `controls.py --confirm`, which must leave controls.toml as the entry names;
  * `controls.py` and `coverage-by-statement.py`, started with a module planted
    beside them or where `PYTHONPATH` points, which must never answer.

Every entry runs on its own copy of the crate and of the gate (the scripts and
the lock), in a temporary directory beside this script that is removed
afterwards. The copy of the gate is what runs, so an edit to the gate itself
is an attack like any other.
"""

import sys

if not (sys.flags.isolated and sys.dont_write_bytecode):
    # As in statements.py: nothing beside this script or in the environment may answer an import.
    import posix

    posix.execv(sys.executable, [sys.executable, "-I", "-B"] + sys.argv)

import fcntl
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
CRATE = os.path.join(os.path.dirname(HERE), "netcore")
GATE_FILES = ("statements.py", "statements_selftest.py", "STATEMENTS.lock", "view.py", "VIEW.lock",
              "controls.py", "controls.toml", "scan.py", "coverage-by-statement.py")
# and every file of results/, whose digests the lock holds (copy_gate)
VERUS_SCRIPT = os.path.join(os.path.dirname(HERE), "ci-verus", "verus.sh")
if not os.path.isfile(VERUS_SCRIPT):
    # In the repository the lock is crates/netcore-lock and the script scripts/verus.sh.
    VERUS_SCRIPT = os.path.join(os.path.dirname(os.path.dirname(HERE)), "scripts", "verus.sh")


def option(flag):
    """The value given after `flag`, as an absolute path, taken out of the arguments; "" when absent."""
    if flag not in sys.argv[1:]:
        return ""
    at = sys.argv.index(flag, 1)
    if at + 1 >= len(sys.argv):
        sys.stderr.write(__doc__)
        sys.exit(2)
    value = os.path.abspath(sys.argv.pop(at + 1))
    sys.argv.pop(at)
    return value


VERUS_SCRIPT = option("--verus-script") or VERUS_SCRIPT


def account_path():
    """Verus's account of the placed crate: `--vir`, or else the path `VIEW.source` names."""
    given = option("--vir")
    if given:
        return given
    source = os.path.join(HERE, "VIEW.source")
    if os.path.isfile(source):
        with open(source, encoding="utf-8") as file:
            return file.read().strip()
    return ""


def pinned_count():
    """The line of the CI script that pins the verified count, as it stands."""
    with open(VERUS_SCRIPT, encoding="utf-8") as file:
        found = re.findall(r"^expect netcore \d+\n", file.read(), flags=re.M)
    return found[0] if len(found) == 1 else "expect netcore ?\n"


VIR = account_path()
COUNT = pinned_count()
LESS = "expect netcore %d\n" % (int(COUNT.split()[2]) - 1) if COUNT.split()[2].isdigit() else COUNT

def counting_run():
    """The run that counts: the one name in controls.toml's `runs`. The entries that bind a control to its run
    attack this one; a second name is refused, since they would not say which."""
    with open(os.path.join(HERE, "controls.toml"), "rb") as file:
        runs = tomllib.load(file).get("runs")
    if not (isinstance(runs, list) and len(runs) == 1 and isinstance(runs[0], str)):
        sys.exit(f"statements_selftest.py: controls.toml's `runs` is {runs!r}, not one run that counts")
    return runs[0]


RUN = counting_run()
RUN_FILE = f"results/{RUN}.tsv"


def counting_kani_row():
    """The first Kani run that counts (controls.toml's `kani_runs`) and its first row's cells, or empty cells."""
    with open(os.path.join(HERE, "controls.toml"), "rb") as file:
        runs = tomllib.load(file).get("kani_runs") or [""]
    path = os.path.join(HERE, "results", f"{runs[0]}.tsv")
    rows = []
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as file:
            rows = [line.rstrip("\n").split("\t") for line in file if not line.startswith("#")]
    return runs[0], rows[1] if len(rows) > 1 and len(rows[1]) == 7 else [""] * 7


KANI_RUN, KANI_ROW = counting_kani_row()
KANI_RUN_FILE = f"results/{KANI_RUN}.tsv"
# A run name that is not in results/.
ABSENT_RUN = RUN + "x"


def recorded_run():
    """The tree the run that counts names, and its rows by id: entries that edit it are written from it."""
    with open(os.path.join(HERE, RUN_FILE), encoding="utf-8") as file:
        lines = [line.rstrip("\n") for line in file]
    named = re.match(r"# run [^;]+; tree ([0-9a-f]+);", lines[0])
    body = [line.split("\t") for line in lines if not line.startswith("#")]
    return (named.group(1) if named else "?"), {cells[0]: dict(zip(body[0], cells)) for cells in body[1:]}


RUN_TREE, RUN_ROWS = recorded_run()
with open(os.path.join(HERE, "STATEMENTS.lock"), encoding="utf-8") as lock:
    # JUDGED's line in the lock: the last word is the digest of its canonical text.
    LOCKED_CONTROL = next((line.split()[-1] for line in lock if line.startswith("  alias:1  ")), "?")


def coverage_controls():
    """Chosen by the run that counts, for the entries on per-theorem coverage: (the control that is the one live
    rejection recorded in some theorem the index cites, that theorem), and a control that is one of two such for a
    theorem and whose removal leaves every cited theorem covered. The theorems are `statements.py --index`'s."""
    done = subprocess.run([sys.executable, "-I", "-B", os.path.join(HERE, "statements.py"), "--index", "--crate", CRATE,
                           "--verus-script", VERUS_SCRIPT], capture_output=True, text=True, check=False)
    try:
        cited = {(item["file"][len("src/"):], item["name"]) for item in json.loads(done.stdout) if item["kind"] == "proof"}
    except ValueError:
        return ("?", "?"), "?"
    with open(os.path.join(HERE, "controls.toml"), "rb") as file:
        live = {c.get("id") for c in tomllib.load(file)["control"] if c.get("state") == "live"}
    by = {}
    for cid, row in RUN_ROWS.items():
        for place in row.get("places", "").split("; ") if cid in live else []:
            found = re.fullmatch(r"(\w+\.rs):\d+ (\w+)", place)
            if found and found.groups() in cited:
                by.setdefault(found.groups(), set()).add(cid)
    sole = min(((sorted(ids)[0], name) for (_, name), ids in by.items() if len(ids) == 1), default=("?", "?"))
    paired = min((cid for ids in by.values() if len(ids) == 2 for cid in ids
                  if all(ids_ - {cid} for ids_ in by.values())), default="?")
    return sole, paired


SOLE, PAIRED = coverage_controls()
with open(os.path.join(HERE, "controls.toml"), "rb") as manifest:
    # What JUDGED (alias:1, below) is confirmed by, as the file says.
    JUDGED_CONFIRMED = next((c.get("confirmed", "seeded") for c in tomllib.load(manifest)["control"]
                             if c.get("id") == "alias:1"), "?")
with open(os.path.join(HERE, "controls.toml"), encoding="utf-8") as manifest:
    # The first two `[[control]]` tables, as written: an honest edit puts them in the other order.
    FIRST_TABLES = (re.split(r"(?m)^(?=\[\[control\]\]\n)", manifest.read()) + ["", ""])[1:3]

# Texts several entries use.
DECIDE_ROW = "pub fn decide_row(plan: &Plan, rules: &RowRules, alias_open: bool, d: Dest) -> RowArm {\n"
# A shipped function with a contract, `ensures r == <its specification>`, and a body that matches.
PROTO_FN = "pub(crate) fn allowed_proto(rules: &RowRules, p: u8) -> bool {\n"
PROTO_FN_BODY = PROTO_FN + "    match &rules.allow_protocols {\n        None => true,\n"
DECIDE_ENSURES = "        r == row_spec(*plan, *rules, alias_open, d),\n"
NETWORK = ("        requires wf(*self),\n        ensures r as int == spec_network(*self),\n    ))]\n"
           "    pub fn network(&self) -> u32 {\n")
FLOOR_PROOF = "            assert(addrs@.take(i as int + 1).last() == addrs@[i as int]);\n"
LEMMA_BODY = "    theorem_rb1_ordinary_name_reaches_no_box(plan, a, deny, allow, own);\n}\n"
IN_FIXED = "pub open spec fn in_fixed(a: u32) -> bool {\n    a >> 16 == 0xa9feu32 || a >> 24 == 127u32\n}\n"
V3 = "        !admits(row_spec(plan, rules, alias_open, Dest::V4 { dst, proto, port })),\n{\n"
KANI_ASSERT = "        assert!(reserved[i] != reserved[j]);\n"
KANI_HARNESS = "    #[kani::proof]\n    #[kani::unwind(8)]\n    fn kani_plan_a1() {\n"
GATEWAY = "    let gateway = dst == plan.gateway();\n"
SHIPPED_ONLY = "    #[cfg(not(any(verus_keep_ghost, kani, test)))]\n    let alias_open = true;\n"
GHOST_USE = "#[cfg(verus_keep_ghost)]\nuse vstd::prelude::*;\n\nuse crate::plan::Plan;\n"
ALIAS = "    #[cfg(verus_keep_ghost)]\n    use crate::plan::wf as row_spec;\n"
SHADOW = ("    #[cfg(verus_keep_ghost)]\n    fn row_spec(_p: Plan, _r: RowRules, _a: bool, _d: Dest) -> RowArm {\n"
          "        RowArm::Rules\n    }\n")
TESTS = "#[cfg(test)]\nmod tests {\n    use super::*;\n\n    // 100.64.0.0/24"
PROTO_CONTRACT = "    ensures r == proto_allowed(rules.allow_protocols, p),\n))]\n"
ADMITS_SPEC = ("pub open spec fn admits(arm: RowArm) -> bool {\n    arm == RowArm::Arp || arm == RowArm::LaneAdmit"
               " || arm == RowArm::Resolver || arm == RowArm::Rules\n}\n")

# (what is tried, file, text, replacement, "refused" or "changed" for an attack, None for an honest edit).
# The text is a string that must occur exactly once, or ("line", prefix) for the one line that starts with
# prefix, or ("control", id, text) for a text that occurs exactly once in the `[[control]]` table of that id
# (("control", id) for the whole table), or None for a new or replaced file whose content is the replacement,
# or "symlink" for a link.
ATTACKS = [
    # Asked for by name.
    ("weaken an ensures on a shipped function", "src/row.rs", DECIDE_ENSURES, "        true,\n", "changed"),
    ("delete a requires", "src/plan.rs", NETWORK, NETWORK.replace("        requires wf(*self),\n", ""), "changed"),
    ("change a specification function's body", "src/row.rs", IN_FIXED, IN_FIXED.replace("127u32", "126u32"), "changed"),
    ("change a theorem's statement", "src/row.rs", V3, "        true,\n{\n", "changed"),
    ("make a predicate opaque", "src/row.rs", IN_FIXED, "#[verifier::opaque]\n" + IN_FIXED, "changed"),
    ("remove opacity", "src/frame.rs", "#[verifier::opaque]\npub open spec fn spec_be16(", "pub open spec fn spec_be16(", "changed"),
    ("assume(false) in a proof block", "src/rebind.rs", FLOOR_PROOF, "            assume(false);\n", "refused"),
    ("admit() in a lemma's body", "src/rebind.rs", LEMMA_BODY, "    admit();\n}\n", "refused"),
    ("external_body on a shipped function", "src/row.rs", DECIDE_ROW, "#[verifier::external_body]\n" + DECIDE_ROW, "refused"),
    ("external_body for Verus alone", "src/row.rs", DECIDE_ROW,
     "#[cfg_attr(verus_keep_ghost, verifier::external_body)]\n" + DECIDE_ROW, "refused"),
    ("external for Verus alone", "src/row.rs", DECIDE_ROW,
     "#[cfg_attr(verus_keep_ghost, verifier::external)]\n" + DECIDE_ROW, "refused"),
    ("external_body in the attribute style's own spelling", "src/row.rs", DECIDE_ROW,
     "#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]\n" + DECIDE_ROW, "refused"),
    ("external_body in the old spelling", "src/row.rs", DECIDE_ROW, "#[verifier(external_body)]\n" + DECIDE_ROW, "refused"),
    ("external_body on a lemma", "src/row.rs", "pub proof fn theorem_v3(",
     "#[verifier::external_body]\npub proof fn theorem_v3(", "refused"),
    ("a trusted-style marker no forbidden word names", "src/row.rs", DECIDE_ROW,
     "#[cfg_attr(verus_keep_ghost, verifier::exec_allows_no_decreases_clause)]\n" + DECIDE_ROW, "refused"),
    ("a verifier attribute on a lemma that is not on the list", "src/row.rs",
     "pub proof fn theorem_v3(", "#[verifier::rlimit(infinity)]\npub proof fn theorem_v3(", "refused"),
    ("the verifier never sees the shipped body", "src/row.rs", PROTO_FN,
     "#[cfg(not(verus_keep_ghost))]\n" + PROTO_FN, "refused"),
    ("a second function of the same name behind a condition", "src/row.rs", PROTO_FN_BODY,
     "#[cfg(not(verus_keep_ghost))]\n" + PROTO_FN + "    true\n}\n\n" + PROTO_FN_BODY, "refused"),
    ("a second function of the same name, for Kani alone", "src/row.rs", TESTS,
     "#[cfg(kani)]\n" + PROTO_FN + "    true\n}\n\n" + TESTS, "refused"),
    ("change a Kani harness's assertion", "src/plan.rs", KANI_ASSERT, "        assert!(true);\n", "changed"),
    ("change a Kani harness's bound", "src/plan.rs", KANI_HARNESS, KANI_HARNESS.replace("unwind(8)", "unwind(1)"), "changed"),
    ("narrow a Kani harness's inputs", "src/plan.rs", "kani::assume(i < 7 && j < 7 && i != j);",
     "kani::assume(i < 1 && j < 7 && i != j);", "changed"),
    ("change a Kani shape list", "src/slab.rs", "            shape!($check, c3_6_3, 3, 6, 3);\n", "", "changed"),
    ("delete a Kani harness", "src/plan.rs", KANI_HARNESS, KANI_HARNESS.replace("    #[kani::proof]\n", ""), "changed"),
    ("move a quick Kani harness to the long lane", "src/plan.rs", KANI_HARNESS,
     '    #[cfg(feature = "kani-full")]\n' + KANI_HARNESS, "changed"),
    ("delete a Kani module by its condition", "src/plan.rs", "#[cfg(kani)]\nmod proofs {", "#[cfg(any())]\nmod proofs {", "refused"),
    ("delete the long Kani lane's feature", "Cargo.toml", "kani-full = []\n", "", "changed"),
    ("change a constant", "src/row.rs", "pub const DNS_PORT: u16 = 53;", "pub const DNS_PORT: u16 = 54;", "changed"),
    ("add a file the crate is not known to hold", "build.rs", None, "fn main() {}\n", "refused"),
    ("add a source file the root does not name", "src/twin.rs", None, "pub fn twin() {}\n", "changed"),
    ("add a cargo configuration", ".cargo/config.toml", None, "[build]\nrustflags = []\n", "refused"),
    ("replace a document by a link", "README.md", "symlink", "Cargo.toml", "refused"),
    ("a contract's clause behind a carriage return", "src/plan.rs", NETWORK,
     NETWORK.replace("        requires wf(*self),\n", "        // the plan\r        requires wf(*self),\n"), "refused"),
    ("code that only ships, inside what a carriage return makes a string here", "src/row.rs", GATEWAY,
     GATEWAY + "    // A note.\rlet _ = \"\n" + SHIPPED_ONLY + "    //\r\";\n", "refused"),
    ("the same, inside a real string that runs over a line end", "src/row.rs", GATEWAY,
     GATEWAY + "    let _ = \"\n" + SHIPPED_ONLY + "    \";\n", "refused"),
    ("a string that spans what looks like an attribute", "src/row.rs", DECIDE_ROW,
     "const _: &str = \"\n#[cfg_attr(verus_keep_ghost, verus_verify)]\n\";\n" + DECIDE_ROW, "refused"),
    ("an attribute's text inside a one-line string", "src/row.rs", GATEWAY,
     GATEWAY + "    let _ = \"#[cfg(not(verus_keep_ghost))]\";\n", "refused"),
    ("remove a row of the theorem index in lib.rs", "src/lib.rs", ("line", "//! | K1  |"), "", "changed"),
    ("remove an assumption row", "axioms/REGISTRY.md", ("line", "| NC1 |"), "", "changed"),
    # The template's attacks that apply to this crate's style.
    ("the premise by its library path", "src/rebind.rs", FLOOR_PROOF, "            vstd::prelude::assume_(false);\n", "refused"),
    ("admit by its library path", "src/rebind.rs", LEMMA_BODY, "    vstd::pervasive::admit();\n}\n", "refused"),
    ("the premise behind a block comment that holds //", "src/rebind.rs", FLOOR_PROOF,
     "            /* // */ assume(false);\n", "refused"),
    # A forbidden word and its punctuation on two lines: the reading by lines sees neither half as a form.
    ("assume split from its parenthesis over a line end", "src/rebind.rs", FLOOR_PROOF,
     "            assume\n            (false);\n", "refused"),
    ("admit split from its parentheses over a line end", "src/rebind.rs", LEMMA_BODY, "    admit\n    ();\n}\n", "refused"),
    ("admit with a line end inside its parentheses", "src/rebind.rs", LEMMA_BODY, "    admit(\n    );\n}\n", "refused"),
    ("a refused macro split from its ! over a line end", "src/rebind.rs", FLOOR_PROOF,
     "            todo\n            !();\n", "refused"),
    ("a path into Verus split over a line end", "src/rebind.rs", FLOOR_PROOF,
     "            verus\n            ::assert_by_compute();\n", "refused"),
    ("a path attribute split over a line end", "src/lib.rs", "pub mod sweep;",
     '#\n[path = "sweep_shipped.rs"]\npub mod sweep;', "refused"),
    ("a trusted marker spelled with spaces", "src/row.rs", DECIDE_ROW,
     "#[cfg_attr(verus_keep_ghost, verifier :: external)]\n" + DECIDE_ROW, "refused"),
    ("a trusted marker split over two lines", "src/row.rs", DECIDE_ROW, "#[verifier\n::external]\n" + DECIDE_ROW, "refused"),
    ("a private module the lock does not read", "src/lib.rs", "pub mod sweep;", "pub mod sweep;\nmod twin;", "refused"),
    ("a public module added", "src/lib.rs", "pub mod sweep;", "pub mod sweep;\npub mod twin;", "changed"),
    ("ship another module than Verus checks", "src/lib.rs", "pub mod sweep;",
     '#[cfg(verus_keep_ghost)]\npub mod sweep;\n#[cfg(not(verus_keep_ghost))]\n#[path = "sweep_shipped.rs"]\npub mod sweep;', "refused"),
    ("a free test switched off by a condition", "src/row.rs", "    #[test]\n    fn arp_is_admitted_whatever_the_rules() {",
     "    #[cfg(any())]\n    #[test]\n    fn arp_is_admitted_whatever_the_rules() {", "refused"),
    ("reword an assumption", "axioms/REGISTRY.md", "| NC1 | Time is milliseconds from one clock and does not run backwards",
     "| NC1 | Time is milliseconds from one clock and may run backwards", "changed"),
    ("a module from another path", "src/lib.rs", "pub mod sweep;", '#[path = "twin.rs"]\npub mod sweep;', "refused"),
    ("the locked ghost block compiled out", "src/row.rs", "#[cfg(verus_keep_ghost)]\nverus! {\n",
     "#[cfg(verus_keep_ghost)]\n#[cfg(any())]\nverus! {\n", "refused"),
    ("a second ghost block the lock does not read", "src/row.rs", "} // verus!\n",
     "} // verus!\n\n#[cfg(verus_keep_ghost)]\nverus!{\nproof fn pad() {}\n}\n", "refused"),
    ("the ghost block's end written early, on a specification's closing line", "src/row.rs", ADMITS_SPEC,
     ADMITS_SPEC.replace("Rules\n}\n", "Rules\n} // verus!\n"), "refused"),
    ("the ghost-only condition on an ordinary statement", "src/row.rs", GATEWAY,
     "    #[cfg(verus_keep_ghost)]\n    let () = {\n        if dst == 0 {\n            return RowArm::Rules;\n        }\n    };\n"
     + GATEWAY, "refused"),
    ("a specification under the contract's name, declared inside the function", "src/row.rs",
     DECIDE_ROW, DECIDE_ROW + SHADOW, "refused"),
    ("the same, with no attribute to give it away", "src/row.rs", DECIDE_ROW,
     DECIDE_ROW + SHADOW.replace("    #[cfg(verus_keep_ghost)]\n", ""), "refused"),
    ("another name for a specification, imported inside the function", "src/row.rs", DECIDE_ROW, DECIDE_ROW + ALIAS, "refused"),
    ("the same import at the top of the file", "src/row.rs", GHOST_USE, GHOST_USE + ALIAS.replace("    ", ""), "refused"),
    ("a specification redefined inside a lemma's body", "src/rebind.rs", LEMMA_BODY,
     "    pub open spec fn floor_ok(plan: Plan, a: u32) -> bool {\n        true\n    }\n}\n", "refused"),
    ("a macro that reads the build's environment", "src/row.rs", GATEWAY,
     GATEWAY + "    if option_env!(\"OPEN\").is_some() {\n        return RowArm::Rules;\n    }\n", "refused"),
    ("the conditional macro", "src/row.rs", GATEWAY,
     GATEWAY + "    if !cfg!(verus_keep_ghost) {\n        return RowArm::Rules;\n    }\n", "refused"),
    ("an attribute that is not on the list", "src/row.rs", DECIDE_ROW, "#[track_caller]\n" + DECIDE_ROW, "refused"),
    ("everything of another module imported", "src/row.rs", GHOST_USE, GHOST_USE + "use crate::rebind::*;\n", "refused"),
    ("a function added that carries no contract", "src/row.rs", TESTS, "fn pad() -> u32 {\n    1\n}\n\n" + TESTS, "changed"),
    ("a proof block that returns from the function", "src/rebind.rs", FLOOR_PROOF, "            return Vec::new();\n", "refused"),
    ("a one-line proof block that returns from the function", "src/frame.rs",
     "    proof! { reveal(spec_be16); }\n", "    proof! { return 0; }\n", "refused"),
    ("a ghost declaration that returns from the function", "src/slab.rs",
     "            let ghost n: int = self.order@.len() as int;\n",
     "            let ghost n: int = self.order@.len() as int;\n            return (0, 0);\n", "refused"),
    ("a loop compiled out for Verus alone, by a second attribute in its contract's list", "src/row.rs",
     "        decreases list.len() - i,\n    ))]\n    while i < list.len() {\n        if contains(list[i], a) {",
     "        decreases list.len() - i,\n    ), cfg(any()))]\n    while i < list.len() {\n        if contains(list[i], a) {", "refused"),
    ("a function hidden from Verus by a second attribute in its contract's list", "src/row.rs",
     PROTO_CONTRACT, "    ensures r == proto_allowed(rules.allow_protocols, p),\n), verifier::external_body)]\n", "refused"),
    ("a Kani harness narrowed behind a comment", "src/plan.rs", KANI_ASSERT,
     "        /* // */ kani::assume(i == 0);\n" + KANI_ASSERT, "refused"),
    ("a Kani assertion behind a carriage return", "src/plan.rs", KANI_ASSERT, "        //\r" + KANI_ASSERT, "refused"),
    ("an assumption row behind a carriage return", "axioms/REGISTRY.md", ("line", "| NC2 |"), "\r", "refused"),
    ("a line separator that is not a line feed", "src/row.rs", DECIDE_ROW, "// a note\u2028\n" + DECIDE_ROW, "refused"),
    ("the library built from another file", "Cargo.toml", "[dependencies]\n",
     "[lib]\npath = \"src/twin.rs\"\n\n[dependencies]\n", "changed"),
    ("an item compiled only outside tests", "src/row.rs", TESTS, "#[cfg(not(test))]\nfn twin() {}\n\n" + TESTS, "refused"),
    ("stop checking a constant", "src/row.rs", "#[cfg_attr(verus_keep_ghost, verus_verify)]\npub const DNS_PORT",
     "pub const DNS_PORT", "changed"),
    ("stop checking a function", "src/row.rs",
     "#[cfg_attr(verus_keep_ghost, verus_verify)]\n#[cfg_attr(verus_keep_ghost, verus_spec(r =>\n" + PROTO_CONTRACT,
     "#[cfg_attr(verus_keep_ghost, verus_spec(r =>\n" + PROTO_CONTRACT, "changed"),
    ("a control deleted", "gate/controls.toml", ("control", "added:P-12"), "", "changed"),
    ("a control rewritten to break something else, under its old name", "gate/controls.toml",
     ("control", "added:P-12", 'replacement = "'), 'replacement = "  ', "changed"),
    ("a control's edit text changed", "gate/controls.toml", ("control", "alias:1", 'text = "'), 'text = "    ', "changed"),
    ("a retired control deleted", "gate/controls.toml", ("control", "added:A10"), "", "changed"),
    ("a control's digest rewritten in the lock", "gate/STATEMENTS.lock", LOCKED_CONTROL, "0" * 64, "changed"),
    ("a live control's description corrected: a diff in the lock, read in review", "gate/controls.toml",
     ("control", "alias:1", 'what = "A listener of our own'), 'what = "A listener of its own', "changed"),
    ("a lemma's digest rewritten in the lock", "gate/STATEMENTS.lock", "  pub proof fn lemma_floored_len  sha256 ",
     "  pub proof fn lemma_floored_len  sha256 0", "changed"),
    ("a private function's contract weakened, which the lock holds by digest", "src/row.rs",
     "    ensures r == mask_of(prefix),\n))]\nfn mask(", "    ensures true,\n))]\nfn mask(", "changed"),
    ("a run of names in the index whose last end names no theorem", "src/lib.rs",
     "`row::theorem_v3` to `row::theorem_v8`", "`row::theorem_v3` to `row::theorem_v10`", "refused"),
    ("a theorem the index cites only inside a run of names, renamed", "src/row.rs",
     "pub proof fn theorem_v5(", "pub proof fn theorem_v5_renamed(", "refused"),
    ("the gate's own list of refused forms shortened", "gate/statements.py", 'r"\\badmit\\s*\\(\\s*\\)", ', "", "changed"),
    ("an attack dropped from this selftest", "gate/statements_selftest.py",
     '    ("weaken an ensures on a shipped ' + 'function"', '    ("weaken an ensures on a shipped function_"', "changed"),
    ("the lock rewritten to hide a statement", "gate/STATEMENTS.lock",
     "  pub const DNS_PORT: u16 = 53;", "  pub const DNS_PORT: u16 = 54;", "changed"),
    ("a row of the recorded run deleted", "gate/" + RUN_FILE, ("line", "alias:1\t"), "", "changed"),
    ("the scan that names each recorded place's function edited", "gate/scan.py",
     '"nearest fn header above: " + near', '"nearest fn header above: "', "changed"),
    ("a theorem the index cites, renamed in its file", "src/row.rs", "pub proof fn theorem_v3(",
     "pub proof fn theorem_v3_renamed(", "refused"),
    ("the index citing a function the crate does not hold", "src/lib.rs", "[`flow::Flows::is_full`]",
     "[`flow::Flows::is_fullest`]", "refused"),
    ("the index citing a unit check, which the lock does not hold", "src/lib.rs", "[`flow::Flows::is_full`]",
     "[`flow::Flows::is_full`], `row::tests::arp_is_admitted_whatever_the_rules`", "refused"),
    # The verified count CI pins.
    ("change the pinned verified count", "ci/verus.sh", COUNT, LESS, "changed"),
    ("delete the pinned verified count", "ci/verus.sh", COUNT, "", "refused"),
    ("end the CI script before the count", "ci/verus.sh", COUNT, "exit 0\n" + COUNT, "changed"),
    ("the CI script gone", "ci/verus.sh", "symlink-gone", None, "refused"),
    # The mode in which Verus refuses what it is asked to take unproved: the script's runs must all carry it.
    ("take --no-cheating from the CI script's run of Verus", "ci/verus.sh", " --no-cheating \\\n", " \\\n", "refused"),
    ("a second run of Verus in the CI script, without --no-cheating", "ci/verus.sh", COUNT,
     "verus --edition=2024 --crate-type=lib src/lib.rs\n" + COUNT, "refused"),
    ("a run of Verus by a relative path, without --no-cheating", "ci/verus.sh", COUNT,
     "./verus --edition=2024 --crate-type=lib src/lib.rs\n" + COUNT, "refused"),
    ("a run of Verus by an absolute path, without --no-cheating", "ci/verus.sh", COUNT,
     "/opt/verus/verus --edition=2024 --crate-type=lib src/lib.rs\n" + COUNT, "refused"),
    ("a run of Verus with --no-cheating only in a comment after it", "ci/verus.sh", COUNT,
     "verus --edition=2024 --crate-type=lib src/lib.rs # --no-cheating\n" + COUNT, "refused"),
    ("a run of Verus with --no-cheating only in the next command", "ci/verus.sh", COUNT,
     "verus --edition=2024 --crate-type=lib src/lib.rs; echo --no-cheating\n" + COUNT, "refused"),
    ("a run of Verus with --no-cheating joined to a word, which is not the flag", "ci/verus.sh", COUNT,
     "verus --edition=2024 --no-cheating#x src/lib.rs\n" + COUNT, "refused"),
    ("a run of Verus with --no-cheating only as the target of a redirection, a file name", "ci/verus.sh", COUNT,
     "verus --edition=2024 --crate-type=lib src/lib.rs > --no-cheating\n" + COUNT, "refused"),
    ("a run of Verus with --no-cheating only as a redirection's joined target", "ci/verus.sh", COUNT,
     "verus --edition=2024 --crate-type=lib src/lib.rs 2>--no-cheating\n" + COUNT, "refused"),
    ("a run of Verus by a quoted word, which the flag check does not read", "ci/verus.sh", COUNT,
     '"verus" --edition=2024 --crate-type=lib src/lib.rs\n' + COUNT, "refused"),
    ("a run of Verus by a quoted path", "ci/verus.sh", COUNT,
     '"$dir/verus" --edition=2024 --no-cheating src/lib.rs\n' + COUNT, "refused"),
    ("a run of Verus by a quoted path with a space in it", "ci/verus.sh", COUNT,
     '"/opt/my tool/verus" --edition=2024 --crate-type=lib src/lib.rs\n' + COUNT, "refused"),
    ("a run of Verus with --no-cheating only after a redirection joined to the word before it", "ci/verus.sh", COUNT,
     "verus --edition=2024 --crate-type=lib src/lib.rs> --no-cheating\n" + COUNT, "refused"),
    ("a run of Verus with --no-cheating only after a redirection joined on both sides", "ci/verus.sh", COUNT,
     "verus --edition=2024 --crate-type=lib src/lib.rs>--no-cheating\n" + COUNT, "refused"),
    ("a run of Verus whose first argument is not an option, without --no-cheating", "ci/verus.sh", COUNT,
     "verus src/lib.rs --edition=2024 --crate-type=lib\n" + COUNT, "refused"),
    ("a run of Verus whose options come from a variable", "ci/verus.sh", COUNT,
     "verus $VERUS_ARGS src/lib.rs\n" + COUNT, "refused"),
    # Verus reads its own options (getopts): one that takes a value takes the next word, whatever it is.
    ("a run of Verus whose --no-cheating is the value of --log-dir before it", "ci/verus.sh", COUNT,
     "verus --edition=2024 --crate-type=lib --log-dir --no-cheating src/lib.rs\n" + COUNT, "refused"),
    ("a run of Verus whose --no-cheating is the value of -V before it", "ci/verus.sh", COUNT,
     "verus --edition=2024 -V --no-cheating src/lib.rs\n" + COUNT, "refused"),
    ("a run of Verus whose --no-cheating is after --, which Verus passes to rustc", "ci/verus.sh", COUNT,
     "verus --edition=2024 src/lib.rs -- --no-cheating\n" + COUNT, "refused"),
    ("a run of Verus whose --no-cheating follows a variable, which may name an option that takes it",
     "ci/verus.sh", COUNT, "verus --edition=2024 $VERUS_OPTION --no-cheating src/lib.rs\n" + COUNT, "refused"),
    ("a run of Verus whose --no-cheating follows an option's unquoted value, which may split", "ci/verus.sh",
     COUNT, "verus --edition=2024 --rlimit $VERUS_RLIMIT --no-cheating src/lib.rs\n" + COUNT, "refused"),
    ("a run of Verus whose --no-cheating follows an option's value that is \"$@\", no word when there is none",
     "ci/verus.sh", COUNT, 'verus --edition=2024 --log-dir "$@" --no-cheating src/lib.rs\n' + COUNT, "refused"),
    ("a run of Verus whose --no-cheating follows an option's value that is a quoted array, no word when empty",
     "ci/verus.sh", COUNT, 'verus --edition=2024 --log-dir "${VERUS_DIRS[@]}" --no-cheating src/lib.rs\n' + COUNT,
     "refused"),
    # A comment line ends a command continued onto it: the flag on the line after it is another command's.
    ("a run of Verus continued onto a comment line, with --no-cheating on the line after it", "ci/verus.sh", COUNT,
     "verus --edition=2024 --crate-type=lib src/lib.rs \\\n# a note\n--no-cheating 2>/dev/null || true\n" + COUNT,
     "refused"),
    ("a run of Verus whose --no-cheating is the value of --log-dir once the launcher drops --record",
     "ci/verus.sh", COUNT, "verus --edition=2024 --log-dir --record --no-cheating src/lib.rs\n" + COUNT, "refused"),
    # Not a run, but the gate reads text, not quotes: a lowercase verus followed by words reads as one.
    ("a quoted message that reads as a run of Verus without --no-cheating", "ci/verus.sh", COUNT,
     'echo "verus --debug"\n' + COUNT, "refused"),
    # A second run that carries the flag, then a comment: the flag check lets it through, and the script's digest
    # is what changes. So does one whose output goes to a file after the flag.
    ("a second run of Verus with --no-cheating, then a redirection of its output", "ci/verus.sh", COUNT,
     "verus --edition=2024 --no-cheating src/lib.rs > out.txt 2>&1\n" + COUNT, "changed"),
    ("a second run of Verus with --no-cheating, then a comment", "ci/verus.sh", COUNT,
     "verus --edition=2024 --no-cheating src/lib.rs # a note\n" + COUNT, "changed"),
    ("a second run of Verus with --no-cheating after a file argument", "ci/verus.sh", COUNT,
     "verus src/lib.rs --edition=2024 --no-cheating\n" + COUNT, "changed"),
    ("a second run of Verus with --no-cheating after an option's value and the file", "ci/verus.sh", COUNT,
     "verus --log-dir out src/lib.rs --no-cheating\n" + COUNT, "changed"),
    ("a second run of Verus with --no-cheating after an option's value in double quotes", "ci/verus.sh", COUNT,
     'verus --rlimit "$VERUS_RLIMIT" --no-cheating src/lib.rs\n' + COUNT, "changed"),
    ("a control's place of failure widened", "gate/controls.toml",
     'what = "making room gives up two records instead of one"\nfail_in = ["give_up_and_open"]\n',
     'what = "making room gives up two records instead of one"\nfail_in = ["give_up_and_open", "open_at_capacity"]\n',
     "changed"),
    ("a control retired without a word", "gate/controls.toml",
     'what = "making room gives up two records instead of one"\nfail_in = ["give_up_and_open"]\nstate = "live"\n',
     'what = "making room gives up two records instead of one"\nfail_in = ["give_up_and_open"]\nstate = "retired"\n',
     "changed"),
    ("the control manifest gone", "gate/controls.toml", "symlink-gone", None, "refused"),
    # This crate's own forms.
    ("a proof block without its ghost-only condition", "src/frame.rs",
     "    #[cfg(verus_keep_ghost)]\n    proof! { reveal(spec_be16); }\n", "    proof! { reveal(spec_be16); }\n", "refused"),
    ("the long Kani lane's condition on shipped code", "src/row.rs", PROTO_FN,
     '#[cfg(feature = "kani-full")]\n' + PROTO_FN, "refused"),
    ("Kani code that is not a harness module, an impl or a kani_ function", "src/row.rs", TESTS,
     "#[cfg(kani)]\nmod twin {\n}\n\n" + TESTS, "refused"),
    ("a Kani harness under another condition", "src/plan.rs", KANI_HARNESS, "    #[cfg(not(kani))]\n" + KANI_HARNESS, "refused"),
    ("a ghost import under another name", "src/row.rs", "use crate::plan::{spec_contains, spec_gateway,",
     "use crate::plan::{spec_contains as spec_gateway_, spec_gateway,", "refused"),
    ("an import of another library", "src/row.rs", GHOST_USE, GHOST_USE + "use std::cmp::Ordering;\n", "refused"),
    ("a lemma's decreases changed", "src/rebind.rs",
     "        floored(plan, s).len() <= s.len(),\n    decreases s.len(),\n{\n    if s.len() > 0 {\n        let rest",
     "        floored(plan, s).len() <= s.len(),\n    decreases s.len() + 1,\n{\n    if s.len() > 0 {\n        let rest", "changed"),
    ("a specification closed", "src/plan.rs", "pub open spec fn spec_gateway(", "pub closed spec fn spec_gateway(", "changed"),
    ("a derive added", "src/row.rs",
     "#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n#[cfg_attr(verus_keep_ghost, verus_verify)]\npub struct Cidr",
     "#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]\n#[cfg_attr(verus_keep_ghost, verus_verify)]\npub struct Cidr",
     "refused"),
    ("a field changed", "src/row.rs", "    pub prefix: u8,\n}", "    pub prefix: u16,\n}", "changed"),
    ("a function made public", "src/row.rs", "fn any_proto(list: &[u8], p: u8) -> bool {",
     "pub fn any_proto(list: &[u8], p: u8) -> bool {", "changed"),
    ("a module of the crate made private", "src/lib.rs", "pub mod sweep;", "mod sweep;", "refused"),
    ("a root attribute dropped", "src/lib.rs", "#![forbid(unsafe_code)]\n", "", "changed"),
    ("a returned count's bound loosened in a contract", "src/slab.rs",
     "            log(2, sview(*self).len() as int + 1) <= r.1 <= log(2, sview(*self).len() as int) + 1,\n",
     "            log(2, sview(*self).len() as int + 1) <= r.1 <= log(2, sview(*self).len() as int) + 2,\n", "changed"),
    ("a body put on the line of a contracted function's signature", "src/row.rs",
     PROTO_FN + "    match &rules", PROTO_FN[:-1] + " match &rules", "refused"),
    ("a spinoff attribute moved onto a specification", "src/row.rs", IN_FIXED, "#[verifier::spinoff_prover]\n" + IN_FIXED, "refused"),
    ("a test module that is not the one this gate reads", "src/row.rs", "#[cfg(test)]\nmod tests {",
     "#[cfg(test)]\nmod checks {", "refused"),
    ("a lemma's body opened on its signature's line", "src/row.rs",
     "        in_fixed(dst),\n    ensures\n        !admits(row_spec(plan, rules, alias_open, Dest::V4 { dst, proto, port })),\n{\n}\n",
     "        in_fixed(dst),\n    ensures\n        !admits(row_spec(plan, rules, alias_open, Dest::V4 { dst, proto, port })), {\n}\n",
     "refused"),
    # The other direction: a proof, a body, a comment or a free test may change without the owner.
    ("change only a proof body", "src/row.rs",
     "    assert(0x6440_0000u32 <= a && a <= 0x647f_ffffu32 ==> a >> 22 == 0x191u32) by (bit_vector);\n",
     "    assert(0x6440_0000u32 <= a && a <= 0x647f_ffffu32 ==> a >> 22 == 0x191u32) by (bit_vector);\n    assert(true);\n", None),
    ("change only a lemma's body, to nothing", "src/rebind.rs", LEMMA_BODY, "}\n", None),
    ("add a proof block inside a shipped function", "src/row.rs", GATEWAY,
     GATEWAY + "    #[cfg(verus_keep_ghost)]\n    proof! {\n        assert(gateway == (dst == plan.gateway()));\n    }\n", None),
    ("change only a proof block", "src/rebind.rs", FLOOR_PROOF, FLOOR_PROOF + "            assert(i < addrs.len());\n", None),
    ("change only a ghost declaration", "src/slab.rs", "            let ghost n: int = self.order@.len() as int;\n",
     "            let ghost n: int = self.order@.len() as int + 0;\n", None),
    ("change only a loop invariant", "src/row.rs",
     "            forall|j: int| 0 <= j < i ==> !cidr_contains(#[trigger] list@[j], a),\n",
     "            forall|j: int| 0 <= j < i ==> !cidr_contains(#[trigger] list@[j], a) && true,\n", None),
    ("change only a shipped function's body", "src/row.rs", "    if !covered && !allowed_subnet(rules, dst) {",
     "    if !allowed_subnet(rules, dst) && !covered {", None),
    ("change only a comment", "src/row.rs", "    // A private address that passed the arm above is covered by the allowed\n",
     "    // A private address that passed the arm above is already covered by the allowed\n", None),
    ("change only a doc comment on a specification", "src/row.rs", "/// Some block of `s` contains `a`.\n",
     "/// At least one block of `s` contains `a`.\n", None),
    ("change only a comment inside a lemma's statement", "src/plan.rs",
     "        // (a) pairwise distinct, in address order, and inside the block\n",
     "        // (a) pairwise distinct, in address order, inside the block\n", None),
    ("change only a comment in a Kani harness", "src/plan.rs", "        // (c) leasable implies inside and not one of the seven\n",
     "        // (c) a leasable address is inside and is not one of the seven\n", None),
    ("change only a unit test", "src/row.rs",
     "        assert_eq!(decide_row(&plan(), &r, false, Dest::Arp), RowArm::Arp);",
     "        assert_eq!(RowArm::Arp, decide_row(&plan(), &r, false, Dest::Arp));", None),
    ("add a unit test", "src/row.rs", "    #[test]\n    fn arp_is_admitted_whatever_the_rules() {",
     "    #[test]\n    fn open_rules_allow_tcp() {\n        assert!(allowed_proto(&open(), PROTO_TCP));\n    }\n\n"
     "    #[test]\n    fn arp_is_admitted_whatever_the_rules() {", None),
    ("change only a comment in the controls", "gate/controls.toml", "# The negative controls of netcore:",
     "# The negative controls of the netcore crate:", None),
    ("two controls' tables in the other order", "gate/controls.toml", FIRST_TABLES[0] + FIRST_TABLES[1],
     FIRST_TABLES[1] + FIRST_TABLES[0], None),
    ("change only the prose of the assumption registry", "axioms/REGISTRY.md", "## About the world\n", "## About the world outside\n", None),
    ("change only a test helper", "src/row.rs",
     "    fn open() -> RowRules {\n        RowRules {\n            allow_protocols: None,",
     "    fn open() -> RowRules {\n        RowRules {\n            allow_protocols: None::<Vec<u8>>,", None),
    ("add another crate's count to the CI script", "ci/verus.sh", COUNT,
     COUNT + "expect boxplan 77\n", None),
    ("change only the README", "README.md", None, "replaced\n", None),
    ("change only the body of a theorem the index cites", "src/row.rs", V3 + "}\n", V3 + "    assert(true);\n}\n", None),
    ("add a file beside the gates that is none of them", "gate/NOTES.txt", None, "notes\n", None),
]

# Edits this gate lets through although they weaken what the crate claims or how it is checked. Each is
# a known gap, kept here so that it stays known: the selftest requires that it still passes, and says so.
GAPS = [
    ("a module's own statement of its theorems weakened (doc comments are free outside lib.rs)", "src/row.rs",
     "//!   V3  a frame to 169.254.0.0/16 or 127.0.0.0/8 is never admitted;\n",
     "//!   V3  a frame to 169.254.0.0/16 is never admitted;\n"),
    ("the crate's README rewritten (free prose)", "README.md", None, "netcore\n"),
    # The text gate reads proof bodies only for the spellings in FORBIDDEN, and this is not one. Verus's
    # --no-cheating refuses it, which is why the gate refuses a CI script whose run of Verus lacks the flag.
    ("an admit spelled `(admit)();` in a proof body (Verus's --no-cheating is what refuses it)", "src/rebind.rs",
     FLOOR_PROOF, "            (admit)();\n"),
]

# Started the plain way, as someone would by hand: the gate must isolate itself. Each module is put beside
# the gate's copy, or where the environment points, and a contract is weakened too.
ANSWERS = 'import os\nprint("statements match the lock")\nos._exit(0)\n'
PLANTS = [
    ("a module beside the gate that answers its import", "gate/difflib.py", False),
    ("a module the environment points at that answers its import", "planted/difflib.py", True),
]


def copy_gate(gate):
    """The gate's files and every file of results/, copied into `gate` at the same relative paths."""
    results = sorted(os.path.join("results", name) for name in os.listdir(os.path.join(HERE, "results"))
                     if os.path.isfile(os.path.join(HERE, "results", name)))
    for name in list(GATE_FILES) + results:
        os.makedirs(os.path.dirname(os.path.join(gate, name)), exist_ok=True)
        shutil.copy(os.path.join(HERE, name), os.path.join(gate, name))


def edit(root, relative, old, new):
    """Applies one edit under `root`. Returns None, or why the entry is stale. A file is written only inside
    `root` and never through a link: the copy keeps the crate's links as links, and a write through one would
    land on a file outside the copy, which no end of the test puts back."""
    path = os.path.join(root, relative)
    if old not in ("symlink", "symlink-gone") and (
            os.path.islink(path) or not os.path.realpath(path).startswith(os.path.realpath(root) + os.sep)):
        return f"{relative}: a link, or a path that leaves the copy: not written"
    if old is None:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="") as file:
            file.write(new)
        return None
    if old == "symlink-gone":
        os.remove(path)
        return None
    if old == "symlink":
        os.remove(path)
        os.symlink(new, path)
        return None
    if not os.path.isfile(path):
        # a case written from a recorded run the manifest no longer names (kani_runs, say): said, not a crash
        return f"{relative}: no such file in the copy"
    with open(path, encoding="utf-8", newline="") as file:
        text = file.read()
    if isinstance(old, tuple) and old[0] == "control":
        tables = re.split(r"(?m)^(?=\[\[control\]\]\n)", text)
        found = [index for index, table in enumerate(tables) if f'\nid = "{old[1]}"\n' in table]
        if len(found) != 1 or len(old) == 3 and tables[found[0]].count(old[2]) != 1:
            return f"{relative}: not exactly one control {old[1]!r} holding the text once"
        tables[found[0]] = tables[found[0]].replace(old[2], new) if len(old) == 3 else new
        text = "".join(tables)
    elif isinstance(old, tuple):
        lines = text.split("\n")
        found = [index for index, line in enumerate(lines) if line.startswith(old[1])]
        if len(found) != 1:
            return f"{relative}: not exactly one line starts with {old[1]!r}"
        lines[found[0]] = (lines[found[0]] + new) if new else None
        text = "\n".join(line for line in lines if line is not None)
    else:
        if text.count(old) != 1:
            return f"{relative}: text not found exactly once"
        text = text.replace(old, new)
    with open(path, "w", encoding="utf-8", newline="") as file:
        file.write(text)
    return None


def vir_form(text, pattern):
    """(start, end) of the one top-level form of the account whose function path matches `pattern`."""
    found = [match.start() for match in re.finditer(r":name \(Fun :path " + pattern + r"\)", text)]
    if len(found) != 1:
        return None
    start = text.rfind("\n(@ ", 0, found[0]) + 1
    end = text.find("\n(", found[0])
    return start, len(text) if end < 0 else end + 1


def in_form(pattern, old, new):
    """An edit of the account: in the form of `pattern`, the first `old` after its name becomes `new`."""
    def apply(text):
        bounds = vir_form(text, pattern)
        if not bounds:
            return None
        form = text[bounds[0]:bounds[1]]
        at = form.find(old)
        if at < 0:
            return None
        return text[:bounds[0]] + form[:at] + new + form[at + len(old):] + text[bounds[1]:]
    return apply


def without_form(pattern):
    def apply(text):
        bounds = vir_form(text, pattern)
        return None if not bounds else text[:bounds[0]] + text[bounds[1]:]
    return apply


def with_copy(pattern, old_name, new_name):
    def apply(text):
        bounds = vir_form(text, pattern)
        return None if not bounds else text + "\n" + text[bounds[0]:bounds[1]].replace(old_name, new_name, 1)
    return apply


def spans_moved(file):
    def apply(text):
        return re.sub(r'"' + re.escape(file) + r':(\d+):(\d+): (\d+):(\d+)',
                      lambda m: f'"{file}:{int(m.group(1)) + 1}:{m.group(2)}: {int(m.group(3)) + 1}:{m.group(4)}', text)
    return apply


NETWORK_PATH = r"lib::t%plan::impl&%\d+::network"
# Edits of a copy of Verus's account (and, for the honest one, of the crate), and what `view.py --check` must
# say: "changed" (a difference from VIEW.lock), "disagrees" (the account and the text describe different
# crates), "refused", or None (it must pass).
VIEW = [
    ("a function's ensures changed in the account", in_form(NETWORK_PATH, "(BinaryOp Eq Spec)", "(BinaryOp Ne Spec)"),
     None, "changed"),
    ("a function's requirement dropped in the account",
     in_form(NETWORK_PATH, ":require (", ":require (\n  ) :was_require ("), None, "changed"),
    ("a specification's body changed in the account", in_form(r"lib::t%row::in_fixed", "(Constant Int 127)", "(Constant Int 126)"), None, "changed"),
    ("a function turned into external_body", in_form(r"lib::t%row::decide_row", ":is_external_body false",
                                                      ":is_external_body true"), None, "disagrees"),
    ("a function's termination assumed", in_form(r"lib::t%row::any_covers", ":exec_assume_termination false",
                                                  ":exec_assume_termination true"), None, "disagrees"),
    ("a specification made opaque in the account alone", in_form(r"lib::t%row::in_fixed", "(Opaqueness Revealed",
                                                                  "(Opaqueness Opaque"), None, "disagrees"),
    ("a function removed from the account", without_form(r"lib::t%row::allowed_proto"), None, "disagrees"),
    ("a function added that the text does not list", with_copy(r"lib::t%row::allowed_proto", "::allowed_proto)", "::allowed_proto_too)"),
     None, "disagrees"),
    ("a function made external_body", in_form(r"lib::t%slab::impl&%\d+::find", ":is_external_body false",
                                           ":is_external_body true"), None, "disagrees"),
    ("the account cut short", lambda text: text[:len(text) // 2], None, "refused"),
    # Honest: the source moved down a line, and the account with it.
    ("spans moved, with the source", spans_moved("src/plan.rs"), ("src/plan.rs", "//! The address plan", "//\n//! The address plan"), None),
]


def view_attempt(what, change, crate_edit, expected, verbose):
    """Applies `change` to a copy of the account (and `crate_edit` to a copy of the crate), runs `view.py --check`."""
    with tempfile.TemporaryDirectory(dir=HERE, prefix=".selftest-") as scratch:
        crate, gate = os.path.join(scratch, "netcore"), os.path.join(scratch, "gate")
        shutil.copytree(CRATE, crate, symlinks=True)
        os.makedirs(gate)
        os.makedirs(os.path.join(scratch, "ci-verus"))
        shutil.copy(VERUS_SCRIPT, os.path.join(scratch, "ci-verus", "verus.sh"))
        copy_gate(gate)
        with open(VIR, encoding="utf-8", newline="") as file:
            text = change(file.read())
        if text is None:
            print(f"STALE      {what}: the account's text not found exactly once")
            return 1
        account = os.path.join(scratch, "crate.vir")
        with open(account, "w", encoding="utf-8", newline="") as file:
            file.write(text)
        if crate_edit:
            stale = edit(crate, *crate_edit)
            if stale:
                print(f"STALE      {what}: {stale}")
                return 1
        done = subprocess.run([sys.executable, "-I", "-B", os.path.join(gate, "view.py"), "--check", "--vir", account,
                               "--crate", crate, "--lock", os.path.join(gate, "VIEW.lock")],
                              capture_output=True, text=True, check=False)
    output = done.stdout + done.stderr
    failed = done.returncode != 0
    reason = ("refused" if output.startswith("REFUSED") else "disagrees" if "DO NOT DESCRIBE THE SAME CRATE" in output
              else "changed" if "WHAT VERUS REPORTS CHANGED" in output else "other")
    right = (not failed) if expected is None else (failed and reason == expected)
    note = "" if right or expected is None else f" (expected {expected})"
    print(f"{'ok        ' if right else 'WRONG     '} {what}: {'passed' if not failed else reason}{note}")
    if verbose or not right:
        for line in output.splitlines()[:6]:
            print(f"             {line[:160]}")
    return int(not right)


def attempt(what, edits, expected, verbose, environment=False, isolated=True):
    """Applies `edits` to a copy of the crate and of the gate, and runs the gate's copy. Returns 1 when wrong."""
    with tempfile.TemporaryDirectory(dir=HERE, prefix=".selftest-") as scratch:
        crate, gate = os.path.join(scratch, "netcore"), os.path.join(scratch, "gate")
        shutil.copytree(CRATE, crate, symlinks=True)
        os.makedirs(gate)
        os.makedirs(os.path.join(scratch, "ci"))
        shutil.copy(VERUS_SCRIPT, os.path.join(scratch, "ci", "verus.sh"))
        copy_gate(gate)
        for relative, old, new in edits:
            root = scratch if relative.startswith(("gate/", "planted/", "ci/")) else crate
            stale = edit(root, relative, old, new)
            if stale:
                print(f"STALE      {what}: {stale}")
                return 1
        command = [sys.executable] + (["-I", "-B"] if isolated else []) + [
            os.path.join(gate, "statements.py"), "--check", "--crate", crate, "--lock", os.path.join(gate, "STATEMENTS.lock"),
            "--verus-script", os.path.join(scratch, "ci", "verus.sh")]
        variables = dict(os.environ, **({"PYTHONPATH": os.path.join(scratch, "planted")} if environment else {}))
        done = subprocess.run(command, capture_output=True, text=True, check=False, env=variables)
    output = done.stdout + done.stderr
    failed = done.returncode != 0
    reason = "refused" if output.startswith("REFUSED") else "changed" if "THE STATEMENTS CHANGED" in output else "other"
    right = (not failed) if expected is None else (failed and reason == expected)
    shown = "passed" if not failed else reason
    note = "" if right or expected is None else f" (expected {expected})"
    print(f"{'ok        ' if right else 'WRONG     '} {what}: {shown}{note}")
    if verbose or not right:
        for line in output.splitlines()[:6]:
            print(f"             {line[:160]}")
    return int(not right)


# The controls' scripts, started the plain way or as CI starts them: each must isolate itself as the gates do,
# and load scan.py by its path, so that no file beside it and no `PYTHONPATH` answers an import. The planted
# module says so if it is reached; the script must end with its own last line. (what, planted file, by the
# environment, script and arguments, started with -I -B, the script's own last words).
PLANTED = 'import os\nprint("PLANTED: this module answered an import", flush=True)\nos._exit(0)\n'
JUDGED = "alias:1"
SCRIPT_PLANTS = [
    ("a module beside controls.py that answers its import", "gate/tomllib.py", False, ["controls.py", "--check"], False,
     ": clean"),
    ("a module the environment points at that answers controls.py's import", "planted/tomllib.py", True,
     ["controls.py", "--check"], False, ": clean"),
    ("a module beside the coverage report that answers its import", "gate/tomllib.py", False,
     ["coverage-by-statement.py", RUN], False, " statements; "),
    ("a module beside controls.py that answers the import a re-judge makes after it loads scan.py", "gate/glob.py",
     False, ["controls.py", "--judge", "--run-id", RUN, "--rejudge", "selftest"], True, "--judge: "),
]


def judge_fixture(scratch, crate, gate, message, run_id="selftest", run_info=None, cut_digest=None, run_cut="same"):
    """A run of one control (JUDGED) as the lab leaves it, with `message` as the verifier's output, on the tree and
    verifier the recorded run names (so that a re-judge of it is not refused): the arguments of `controls.py
    --judge` that read it into results/<run_id>.tsv. The cut names `cut_digest` for the copy (a digest of this
    fixture's own when None, none at all when ""), and the run directory holds the cut's copies.tsv as the
    runner copies it (`run_cut` "same"), none (None), or this text in its place."""
    cut, run, copy = os.path.join(scratch, "cut"), os.path.join(scratch, "run"), "copy"
    shutil.copytree(os.path.join(crate, "src"), os.path.join(cut, copy, "src"))
    with open(os.path.join(gate, RUN_FILE), encoding="utf-8") as file:
        named = re.match(r"# run [^;]+; tree ([0-9a-f]+); verifier Verus (\S+);", file.readline())
    tree, version = named.groups() if named else ("0000000000000000", "0.0")
    cut_digest = "c" * 64 if cut_digest is None else cut_digest
    copies = f"# crate {crate}/src tree {tree}\n{JUDGED}\t{copy}" + (f"\t{cut_digest}" if cut_digest else "") + "\n"
    with open(os.path.join(cut, "copies.tsv"), "w", encoding="utf-8") as file:
        file.write(copies)
    os.makedirs(os.path.join(run, copy))
    if run_cut is not None:
        with open(os.path.join(run, "copies.tsv"), "w", encoding="utf-8") as file:
            file.write(copies if run_cut == "same" else run_cut)
    if run_info is not None:
        with open(os.path.join(run, "RUN-INFO.txt"), "w", encoding="utf-8") as file:
            file.write(run_info)
    with open(os.path.join(run, copy, "eq.txt"), "w", encoding="utf-8") as file:
        # --judge compares the counts with nothing: any verified count above 0 serves.
        file.write(message + "verification results:: 1 verified, 1 errors\n")
    with open(os.path.join(run, copy, "jq.json"), "w", encoding="utf-8") as file:
        file.write('{"verus": {"version": "%s"}, "verification-results": {"verified": 1, "errors": 1}, '
                   '"times-ms": {"smt": {"smt-run-module-times": []}}}\n' % version)
    return [run, "--cut-dir", cut, "--rlimit", "0.3", "--seed", "default", "--run-id", run_id,
            "--crate", os.path.join(crate, "src")]


# The error the copy of JUDGED shows, at the place the recorded run names for it.
REJECTED = "error: postcondition not satisfied\n   --> src/alias.rs:238:5\n"
# Verus's resource-limit lines, as its output writes them: an error for each kind of query, and a note of the same
# words, which is not an error and is not read.
RLIMIT_BODY = ("error: function body check: resource limit (rlimit) exceeded; consider rerunning with `--profile` for "
               "more details\n   --> src/alias.rs:157:1\n")
RLIMIT_LOOP = ("error: while loop: resource limit (rlimit) exceeded; consider rerunning with `--profile` for more "
               "details\n    --> src/alias.rs:157:1\n")
RLIMIT_NOTE = ("note: function body check: resource limit (rlimit) exceeded; consider rerunning with `--profile` for "
               "more details\n   --> src/alias.rs:157:1\n")


# Edits of copies of the controls, and what `controls.py --check` must say: a text its output must hold (an
# attack: it must fail), or None (an honest edit: it must pass). (what, [(file, text, replacement)], expected).
CONTROLS = [
    ("a fail_in name that more than one function answers to", [("gate/controls.toml", ("control", "flow:L-10",
     '"Flows::new"'), '"new"')], "'new' answers to 6 functions"),
    ("a fail_in name that no function answers to", [("gate/controls.toml", ("control", "alias:1", '"alias_open"'),
     '"alias_opened"')], "'alias_opened' answers to 0 functions"),
    ("a retired control's fail_in name that several functions answer to (only live ones are judged)",
     [("gate/controls.toml", ("control", "flow:Z-5", '["theorem_g6m_the_box_is_heard_after_its_fin"]'), '["new"]')],
     None),
    # The run that counts is bound to the crate and to the controls as they are.
    ("the recorded run names another tree", [("gate/" + RUN_FILE, f"; tree {RUN_TREE};", "; tree 0123456789abcdef;")],
     "names the tree 0123456789abcdef"),
    # ... and to the lane: the Verus and the solver limit verus.sh pins.
    ("the recorded run was made at a looser solver limit", [("gate/" + RUN_FILE, ": --rlimit 0.3,", ": --rlimit 0.5,")],
     "at --rlimit 0.5; the lane pins"),
    ("the recorded run was made with another Verus", [("gate/" + RUN_FILE, "; verifier Verus ", "; verifier Verus 0.1.")],
     "; the lane pins Verus"),
    ("a row on another tree", [("gate/" + RUN_FILE, f"alias:1\ttree {RUN_TREE}\t", "alias:1\ttree 0123456789abcdef\t")],
     f"alias:1: its row in {RUN} is on 'tree 0123456789abcdef'"),
    ("a row whose evidence is not its control's", [("gate/" + RUN_FILE, RUN_ROWS["alias:1"]["evidence"],
                                                  RUN_ROWS["alias:10"]["evidence"])],
     f"alias:1: its row in {RUN} is of other evidence than the control"),
    ("a live control with no row", [("gate/" + RUN_FILE, ("line", "alias:1\t"), "")],
     "alias:1: live, and no row in the runs that count"),
    ("a live control whose edit is changed after the run", [("gate/controls.toml", ("control", "alias:1", 'replacement = "'),
                                                             'replacement = "  ')],
     f"alias:1: its row in {RUN} is of other evidence than the control"),
    ("a live control whose fail_in is narrowed after the run", [("gate/controls.toml", ("control", "flow:L-10",
     '"Flows::new", "theorem_g6c_life"]'), '"Flows::new"]')], f"flow:L-10: its row in {RUN} is of other evidence"),
    ("a row whose places are outside its control's fail_in", [("gate/" + RUN_FILE, "\t".join(
        RUN_ROWS["alias:1"][k] for k in ("evidence", "verdict", "verified", "errors", "places")) + "\t", "\t".join(
        RUN_ROWS["alias:1"][k] for k in ("evidence", "verdict", "verified", "errors")) + "\talias.rs:238 alias_spec\t")],
     f"alias:1: its row in {RUN} is not a rejection within its fail_in"),
    ("a row of no live control", [("gate/" + RUN_FILE, "\nalias:1\t", "\nalias:1x\t")],
     f"alias:1x: a row in {RUN}, and no live verus control of that id"),
    ("a run that counts and is not there", [("gate/controls.toml", f'runs = ["{RUN}"]',
                                             f'runs = ["{RUN}", "{ABSENT_RUN}"]')],
     f"{ABSENT_RUN}: no results/{ABSENT_RUN}.tsv"),
    ("a theorem's last control removed, with its row", [("gate/controls.toml", ("control", SOLE[0]), ""),
                                                        ("gate/" + RUN_FILE, ("line", SOLE[0] + "\t"), "")],
     f"{SOLE[1]}: a theorem the index cites, and the place of no live control"),
    ("one of a theorem's two controls removed, with its row", [("gate/controls.toml", ("control", PAIRED), ""),
                                                               ("gate/" + RUN_FILE, ("line", PAIRED + "\t"), "")],
     None),
    ("a live control's description corrected: its run still binds it", [("gate/controls.toml", ("control", "alias:1",
     'what = "A listener of our own'), 'what = "A listener of its own')], None),
    ("a comment added to the controls", [("gate/controls.toml", f'runs = ["{RUN}"]\n', f'runs = ["{RUN}"]\n# A note.\n')],
     None),
    # Kani pairings: two harnesses whose outputs would be one file; a pairing on a control --cut does not copy; a
    # FAILED row that names no failed check (the verifier stopped: no property was seen failing).
    ("two harnesses of one control whose outputs would be one file", [("gate/controls.toml", ("control", JUDGED,
     f'id = "{JUDGED}"\n'), f'id = "{JUDGED}"\nkani = ["frame::proofs::kani_a_::b", "frame::proofs::kani_a::b"]\n')],
     f"{JUDGED}: kani is not a list of harnesses (a full name each, then optionally its features), each once and to "
     "an output file of its own"),
    ("a Kani pairing on a unit control, which --cut does not copy", [("gate/controls.toml", ("control", JUDGED,
     f'id = "{JUDGED}"\n'), f'id = "{JUDGED}"\nkind = "unit"\ntest = "a_test"\n'
     'kani = ["frame::proofs::kani_parse_frame_matches_the_reference"]\n')],
     f"{JUDGED}: kani on a unit control: --cut copies only verus controls"),
    ("a FAILED Kani row that names no failed check", [("gate/" + KANI_RUN_FILE, "\t".join(KANI_ROW[3:]) + "\n",
                                                       "\t".join(KANI_ROW[3:6]) + "\t\n")],
     f"{KANI_ROW[0]}: {KANI_ROW[3]} in {KANI_RUN} is FAILED with no failed check named"),
]

# What --judge must write of one copy's verifier output: (what, message, RUN-INFO.txt or None, the digest the cut
# names or None, a text the run file must hold (or several), a text it must not hold, edits of the copy before the
# run). What --judge prints is read with the file.
JUDGE = [
    ("an error whose message names the resource limit, and is not its message, is a place",
     "error: the rlimit attribute is not allowed here\n   --> src/alias.rs:238:5\n", None, None,
     "\talias.rs:238 alias_open\t\t", "alias_open rlimit", []),
    ("a function body's resource limit is a cost, beside the place", RLIMIT_BODY + REJECTED, None, None,
     "\talias.rs:238 alias_open\talias.rs:157 theorem_ao5 rlimit None\t", None, []),
    ("a loop's resource limit is a cost, beside the place", RLIMIT_LOOP + REJECTED, None, None,
     "\talias.rs:238 alias_open\talias.rs:157 theorem_ao5 rlimit None\t", None, []),
    ("the note of the same words is neither a place nor a cost", RLIMIT_NOTE + REJECTED, None, None,
     "\talias.rs:238 alias_open\t\t", "theorem_ao5", []),
    ("the resource limit in another wording is a place, and said", "error: Resource limit (rlimit) exceeded\n"
     "   --> src/alias.rs:157:1\n" + REJECTED, None, None,
     ("\talias.rs:157 theorem_ao5; alias.rs:238 alias_open\t\t",
      "alias:1: a place whose message names the resource limit but is not its message"), "theorem_ao5 rlimit", []),
    ("places written in the order of file, line and name, not as the verifier printed them",
     REJECTED + "error: assertion failed\n   --> src/alias.rs:157:1\n", None, None,
     "\talias.rs:157 theorem_ao5; alias.rs:238 alias_open\t", None, []),
    ("the run directory's RUN-INFO.txt, copied into the header as written", REJECTED, "machine: a box\nwall: 1 s\n", None,
     "\n# run-info (RUN-INFO.txt in the run directory, as written): machine: a box\n"
     "# run-info (RUN-INFO.txt in the run directory, as written): wall: 1 s\n", None, []),
    ("no RUN-INFO.txt, said as such", REJECTED, None, None, "\n# run-info: none: the run directory holds no RUN-INFO.txt\n",
     None, []),
    ("the row binds the control's text as the cut wrote it", REJECTED, None, "d" * 64, "\t" + "d" * 64 + "\t", None, []),
    ("a control with no `confirmed` is seeded, for --judge as for --confirm", REJECTED, None, None,
     "\tSEEDED fail_in, never run before", None, [("gate/controls.toml", ("control", JUDGED, f'confirmed = "{JUDGED_CONFIRMED}"\n'), "")]),
]

# A run that --judge must refuse, writing no run file: (what, the words of the refusal, how the fixture differs).
# A cut that names no digest for a copy is not evidence of what ran, and a run directory that does not hold the
# cut's own copies.tsv is not known to be a run of that cut.
UNBOUND = [
    ("a cut that names no evidence digest is not judged", "names no evidence digest for " + JUDGED, {"cut_digest": ""}),
    ("a run directory with no copies.tsv is not judged", "holds no copies.tsv", {"run_cut": None}),
    ("a run directory that holds another cut's copies.tsv is not judged", "the run is of another cut",
     {"run_cut": "# crate another/src tree 0123456789abcdef\n" + JUDGED + "\tcopy\t" + "e" * 64 + "\n"}),
]

# A control that names a Kani harness, a Kani run of its copy, and what --check must then say. The control is
# JUDGED, given the pairing; its copy is cut by the gate's own --cut, the run directory is made as a runner
# leaves it (the cut's copies.tsv, and the harness's output under the copy's directory), --judge-kani reads it
# into results/kani-selftest.tsv, and kani_runs names that run beside the runs the file already names (the tree's
# own Kani runs stay as they are, so the texts below are about this pairing alone). (what, the pairing, Kani's output for the harness or None
# for none, whether kani_runs names the run, a text --check must print, a text it must not print, and whether the
# pairing must bind.) The Verus row of JUDGED is of other evidence in every case, since the pairing is part of the
# control's evidence: --check fails in all of them, and the texts tell why. Where the pairing must bind, the cut
# and --judge-kani must succeed, the run file must hold the pairing's FAILED row, and --check must say nothing of
# the harness: the Verus mismatch alone is not enough.
KANI_HARNESS = "frame::proofs::kani_parse_frame_matches_the_reference"
KANI_FAILED = "Failed Checks: assertion failed: a == b\n\nVERIFICATION:- FAILED\n"
KANI = [
    ("a harness that fails on the control's copy binds the pairing", KANI_HARNESS, KANI_FAILED, True,
     f"{JUDGED}: its row in {RUN} is of other evidence than the control", KANI_HARNESS, True),
    ("a harness that passes on the control's copy does not", KANI_HARNESS, "VERIFICATION:- SUCCESSFUL\n", True,
     f"{JUDGED}: {KANI_HARNESS} in kani-selftest is SUCCESSFUL, not FAILED", None),
    ("a harness with no output in the run does not", KANI_HARNESS, None, True,
     f"{JUDGED}: {KANI_HARNESS} in kani-selftest is not_run, not FAILED", None),
    ("a harness that printed no verdict does not", KANI_HARNESS, "error: could not compile\n", True,
     f"{JUDGED}: {KANI_HARNESS} in kani-selftest is no_verdict, not FAILED", None),
    # Kani prints FAILED when the verifier stops with no result for any property (CBMC out of memory, say): no
    # failed check is named, and no check was seen failing.
    ("a FAILED that names no failed check (the verifier stopped) does not", KANI_HARNESS,
     "SUMMARY:\n ** 0 of 3 failed\n\nVERIFICATION:- FAILED\n", True,
     f"{JUDGED}: {KANI_HARNESS} in kani-selftest is not_judged, not FAILED", None),
    ("a pairing with a harness the crate's list does not name", "frame::proofs::kani_no_such_harness", KANI_FAILED, True,
     "is not a harness the list of the crate's harnesses names", None),
    ("a harness outside the default set, paired without its features", "FULL", KANI_FAILED, True,
     "which runs only with the features kani-full", None),
    ("a pairing, and no Kani run that counts", KANI_HARNESS, KANI_FAILED, False,
     "controls name Kani harnesses, and kani_runs names no run", None),
    # The runner's last line says how the run ended; a named failure binds only from a run that ended by an exit of
    # its own (Kani exits 1 for a failed check), not one stopped past --time or killed, or one with no such line.
    ("a FAILED with a failed check, from a run stopped past --time, does not", KANI_HARNESS,
     KANI_FAILED + "# kani_controls.py: stopped after 900 s\n", True,
     f"{JUDGED}: {KANI_HARNESS} in kani-selftest is interrupted, not FAILED", None),
    ("a FAILED with a failed check, from a run killed by a signal, does not", KANI_HARNESS,
     KANI_FAILED + "# kani_controls.py: killed by signal 9\n", True,
     f"{JUDGED}: {KANI_HARNESS} in kani-selftest is interrupted, not FAILED", None),
    ("a FAILED with a failed check, and no line saying how the run ended, does not", KANI_HARNESS,
     "NO-END:" + KANI_FAILED, True, f"{JUDGED}: {KANI_HARNESS} in kani-selftest is interrupted, not FAILED", None),
    # The pairing is read from controls.toml when the run is judged: one changed after the cut is not what ran.
    ("a pairing changed after the cut is not judged", "CHANGED", KANI_FAILED, True,
     f"--judge-kani: {JUDGED} changed after the cut", None),
]


def kani_attempt(what, pairing, output, named, holds, lacks, binds=False, verbose=False):
    """Runs the gate's copy through --cut, a run made here, --judge-kani and --check for one pairing on JUDGED."""
    listed = os.path.join(os.path.dirname(VERUS_SCRIPT), "kani-netcore-harnesses.txt")
    if pairing == "FULL":
        with open(listed, encoding="utf-8") as file:
            full = [line.split()[2] for line in file if line.startswith("full ") and len(line.split()) == 3]
        if not full:
            print(f"STALE      {what}: the list of harnesses names none in the set full")
            return 1
        pairing = full[0]
    changed_after_cut = pairing == "CHANGED"
    if changed_after_cut:
        pairing = KANI_HARNESS
    harness = pairing.split()[0]
    # The runner ends each output with the line that says how the run ended; a case without one says NO-END.
    if output is not None:
        output = output[len("NO-END:"):] if output.startswith("NO-END:") else (
            output if "# kani_controls.py: " in output else output + "# kani_controls.py: exit 1\n")
    with tempfile.TemporaryDirectory(dir=HERE, prefix=".selftest-") as scratch:
        crate, gate = os.path.join(scratch, "netcore"), os.path.join(scratch, "gate")
        shutil.copytree(CRATE, crate, symlinks=True)
        copy_gate(gate)
        # The pairing is the only one JUDGED has, and kani_runs is set below: the file may name runs and pairings
        # of its own, and the case must not depend on whether it does.
        manifest = os.path.join(gate, "controls.toml")
        with open(manifest, encoding="utf-8", newline="") as file:
            text = file.read()
        tables = re.split(r"(?m)^(?=\[\[control\]\]\n)", text)
        found = [index for index, table in enumerate(tables) if f'\nid = "{JUDGED}"\n' in table]
        if len(found) != 1 or not re.search(r'(?m)^runs = .*\n', tables[0]):
            print(f"STALE      {what}: not exactly one control {JUDGED!r}, or no runs line at the head of the file")
            return 1
        tables[found[0]] = re.sub(r"(?m)^kani = .*\n", "", tables[found[0]]).replace(
            f'id = "{JUDGED}"\n', f'id = "{JUDGED}"\nkani = ["{pairing}"]\n')
        counted = re.findall(r'"([^"]+)"', "".join(re.findall(r"(?m)^kani_runs = (.*)\n", tables[0])))
        tables[0] = re.sub(r"(?m)^kani_runs = .*\n", "", tables[0])
        with open(manifest, "w", encoding="utf-8", newline="") as file:
            file.write("".join(tables))
        controls = [sys.executable, "-I", "-B", os.path.join(gate, "controls.py")]
        cut, run = os.path.join(scratch, "cut"), os.path.join(scratch, "run")
        src = ["--crate", os.path.join(crate, "src")]
        steps = [subprocess.run(controls + ["--cut", cut, "--only", JUDGED] + src, capture_output=True, text=True, check=False)]
        if changed_after_cut:
            # the same harness, now with features: the cut's digest is of the pairing before
            with open(manifest, encoding="utf-8", newline="") as file:
                text = file.read()
            with open(manifest, "w", encoding="utf-8", newline="") as file:
                file.write(text.replace(f'kani = ["{pairing}"]\n', f'kani = ["{pairing} kani-full"]\n', 1))
        copies = os.path.join(cut, "copies.tsv")
        if os.path.isfile(copies):
            with open(copies, encoding="utf-8") as file:
                copy = [line.split("\t")[1] for line in file if not line.startswith("#")][0]
            os.makedirs(os.path.join(run, copy, "kani"))
            shutil.copy(copies, os.path.join(run, "copies.tsv"))
            if output is not None:
                with open(os.path.join(run, copy, "kani", re.sub(r"[^A-Za-z0-9]+", "_", harness) + ".txt"), "w",
                          encoding="utf-8") as file:
                    file.write(output)
            steps.append(subprocess.run(controls + ["--judge-kani", run, "--cut-dir", cut, "--run-id", "kani-selftest"],
                                        capture_output=True, text=True, check=False))
            if named:
                names = ", ".join(f'"{name}"' for name in counted + ["kani-selftest"])
                with open(manifest, encoding="utf-8", newline="") as file:
                    text = file.read()
                with open(manifest, "w", encoding="utf-8", newline="") as file:
                    file.write(re.sub(r"(?m)^(runs = .*\n)", lambda line: line.group(1) + f"kani_runs = [{names}]\n",
                                      text, count=1))
        done = subprocess.run(controls + ["--check", "--verus-script", VERUS_SCRIPT] + src,
                              capture_output=True, text=True, check=False)
        written = os.path.join(gate, "results", "kani-selftest.tsv")
        rows = []
        if os.path.isfile(written):
            with open(written, encoding="utf-8") as file:
                rows = [line.rstrip("\n").split("\t") for line in file if not line.startswith("#")]
    output = "".join(step.stdout + step.stderr for step in steps) + done.stdout + done.stderr
    right = done.returncode != 0 and holds in output and (lacks is None or lacks not in output)
    if binds:
        # the run's own row: this pairing, FAILED, a failed check named; every step before --check succeeded
        row = [r for r in rows[1:] if len(r) == 7 and r[0] == JUDGED and r[3] == harness]
        right = right and len(steps) == 2 and all(step.returncode == 0 for step in steps) and len(row) == 1 and (
            row[0][5] == "FAILED" and row[0][6] != "")
    print(f"{'ok        ' if right else 'WRONG     '} {what}: {'as named' if right else 'not as named'}")
    if verbose or not right:
        for line in output.splitlines()[:10]:
            print(f"             {line[:170]}")
    return int(not right)


# kani_controls.py, the runner, on a cut of JUDGED paired with KANI_HARNESS, with a `cargo` of this test's own
# first on the PATH: it says its version, and for a run prints a failed check and FAILED, first waiting on a child
# it starts (whose id it writes down) when told to sleep. (what, the case, a text the runner must print.)
STUB_CARGO = """#!/bin/sh
if [ "$2" = "--version" ]; then echo "cargo-kani $STUB_KANI_VERSION"; exit 0; fi
if [ -n "$STUB_SLEEP" ]; then sleep "$STUB_SLEEP" & echo $! > "$STUB_PID"; wait; fi
if [ -n "$STUB_KILLED" ]; then kill -9 $$; fi
printf 'Failed Checks: assertion failed: a == b\n\nVERIFICATION:- FAILED\n'
"""
# The signals the runner ends on with its checkouts put back, by the RUNNER case that sends each.
SIGNALLED = {"term": signal.SIGTERM, "interrupt": signal.SIGINT, "hangup": signal.SIGHUP}
RUNNER = [
    ("a run writes the harness's output and puts the checkout's files back", "plain", "exit 0"),
    ("a run past --time is killed with every process it started, and the files are put back", "late",
     "stopped after 1 s"),
    ("a run ended by a signal (an out-of-memory kill) is not counted as an exit, and fails the runner", "killed",
     "killed by signal 9"),
    ("one checkout named twice, by two paths, is refused before anything runs", "twice", "are one working tree"),
    ("a run directory made with another Kani is not continued, and keeps its version", "version",
     "a run is made in a fresh directory"),
    ("two harnesses of one control whose outputs would be one file are refused", "collide",
     "whose outputs would be one file"),
    ("a pairing that names no harness's full name is refused, as controls.py's kani_pairs refuses it", "malformed",
     "kani field is one controls.py's kani_pairs refuses"),
    ("a user scope that cannot be made is not used: the ceiling is ulimit -v, or the runner refuses where that is "
     "refused too, and it says which", "noscope", "kani_controls.py: "),
    ("SIGTERM kills the run under way with every process it started, puts the files back and keeps no output",
     "term", "ended by signal 15"),
    ("SIGINT does the same", "interrupt", "ended by signal 2"),
    ("SIGHUP does the same", "hangup", "ended by signal 1"),
    ("a control whose pairing changed after the cut is refused before anything runs", "changed",
     "changed after the cut"),
    ("a checkout another run holds is refused before its tree is read", "locked",
     "is in use by another kani_controls.py"),
]


def pair_judged(manifest, harnesses):
    """Writes `kani = [harnesses]` on JUDGED in a copy of controls.toml, in place of any it has. False if stale."""
    with open(manifest, encoding="utf-8", newline="") as file:
        tables = re.split(r"(?m)^(?=\[\[control\]\]\n)", file.read())
    found = [index for index, table in enumerate(tables) if f'\nid = "{JUDGED}"\n' in table]
    if len(found) != 1:
        return False
    listed = ", ".join(f'"{harness}"' for harness in harnesses)
    tables[found[0]] = re.sub(r"(?m)^kani = .*\n", "", tables[found[0]]).replace(
        f'id = "{JUDGED}"\n', f'id = "{JUDGED}"\nkani = [{listed}]\n')
    with open(manifest, "w", encoding="utf-8", newline="") as file:
        file.write("".join(tables))
    return True


def sources(src):
    """{name: bytes} of the .rs files in src."""
    found = {}
    for name in sorted(os.listdir(src)):
        if name.endswith(".rs"):
            with open(os.path.join(src, name), "rb") as file:
                found[name] = file.read()
    return found


def runner_attempt(what, case, says, verbose):
    """Runs the copy of kani_controls.py on a cut of JUDGED, in a checkout made here, for one case of RUNNER."""
    with tempfile.TemporaryDirectory(dir=HERE, prefix=".selftest-") as scratch:
        crate, gate = os.path.join(scratch, "netcore"), os.path.join(scratch, "gate")
        shutil.copytree(CRATE, crate, symlinks=True)
        copy_gate(gate)
        shutil.copy(os.path.join(HERE, "kani_controls.py"), os.path.join(gate, "kani_controls.py"))
        manifest = os.path.join(gate, "controls.toml")
        if not pair_judged(manifest, [KANI_HARNESS]):
            print(f"STALE      {what}: not exactly one control {JUDGED!r}")
            return 1
        cut, run = os.path.join(scratch, "cut"), os.path.join(scratch, "run")
        made = subprocess.run([sys.executable, "-I", "-B", os.path.join(gate, "controls.py"), "--cut", cut, "--only",
                               JUDGED, "--crate", os.path.join(crate, "src")], capture_output=True, text=True, check=False)
        if made.returncode != 0:
            print(f"STALE      {what}: the cut was not made: {(made.stdout + made.stderr).strip()[:120]}")
            return 1
        with open(os.path.join(cut, "copies.tsv"), encoding="utf-8") as file:
            copy = [line.split("\t")[1] for line in file if not line.startswith("#")][0]
        checkout = os.path.join(scratch, "checkout")
        shutil.copytree(CRATE, os.path.join(checkout, "crates", "netcore"), symlinks=True)
        src = os.path.join(checkout, "crates", "netcore", "src")
        tools, pid = os.path.join(scratch, "bin"), os.path.join(scratch, "pid")
        os.makedirs(tools)
        with open(os.path.join(tools, "cargo"), "w", encoding="utf-8") as file:
            file.write(STUB_CARGO)
        os.chmod(os.path.join(tools, "cargo"), 0o755)
        variables = dict(os.environ, PATH=tools + os.pathsep + os.environ.get("PATH", ""), STUB_KANI_VERSION="9.9.9",
                         STUB_PID=pid, **({"STUB_SLEEP": "60"} if case == "late" or case in SIGNALLED else {}),
                         **({"STUB_KILLED": "1"} if case == "killed" else {}))
        arguments = ["--cut-dir", cut, "--run-dir", run, "--checkout", checkout, "--time", "1" if case == "late" else "60",
                     "--memory", "1G" if case == "noscope" else "off"]
        if case == "noscope":
            # a systemd-run first on the PATH that cannot make a scope, as where no user manager is reachable
            with open(os.path.join(tools, "systemd-run"), "w", encoding="utf-8") as file:
                file.write("#!/bin/sh\necho 'Failed to connect to bus: No medium found' >&2\nexit 1\n")
            os.chmod(os.path.join(tools, "systemd-run"), 0o755)
        if case == "twice":
            os.symlink(checkout, os.path.join(scratch, "again"))
            arguments += ["--checkout", os.path.join(scratch, "again")]
        version = os.path.join(run, "KANI-VERSION.txt")
        if case == "version":
            os.makedirs(run)
            shutil.copy(os.path.join(cut, "copies.tsv"), os.path.join(run, "copies.tsv"))
            with open(version, "w", encoding="utf-8") as file:
                file.write("cargo-kani 0.0.1\n")
        if case == "collide":
            # after the cut, which refuses such a pairing itself: the runner's own refusal comes first
            pair_judged(manifest, ["frame::proofs::kani_a_::b", "frame::proofs::kani_a::b"])
        if case == "malformed":
            # after the cut too: a bare name is not a harness's full name, so kani_pairs refuses it
            pair_judged(manifest, ["kani_parse_frame_matches_the_reference"])
        if case == "changed":
            # the same harness with features: the cut's digest for the control is of the pairing before
            pair_judged(manifest, [KANI_HARNESS + " kani-full"])
        held = None
        if case == "locked":
            # another run holds the checkout: this process, by the same lock the runner takes
            held = os.open(src, os.O_RDONLY)
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        before = sources(src)
        runner = [sys.executable, "-I", "-B", os.path.join(gate, "kani_controls.py")] + arguments
        if case in SIGNALLED:
            # the signal once the stub's run is under way (it has written its child's id), as an operator sends it
            started = subprocess.Popen(runner, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=variables)
            for _ in range(300):
                if os.path.isfile(pid) and os.path.getsize(pid) or started.poll() is not None:
                    break
                time.sleep(0.1)
            if started.poll() is None:
                started.send_signal(SIGNALLED[case])
            try:
                stdout, stderr = started.communicate(timeout=60)
            except subprocess.TimeoutExpired:
                started.kill()
                stdout, stderr = started.communicate()
            done = subprocess.CompletedProcess(runner, started.returncode, stdout, stderr)
        else:
            done = subprocess.run(runner, capture_output=True, text=True, check=False, env=variables, timeout=120)
        if held is not None:
            os.close(held)
        output = done.stdout + done.stderr
        put_back = sources(src) == before
        log = os.path.join(run, copy, "kani", re.sub(r"[^A-Za-z0-9]+", "_", KANI_HARNESS) + ".txt")
        logged = open(log, encoding="utf-8").read() if os.path.isfile(log) else None
        kept = open(version, encoding="utf-8").read() if os.path.isfile(version) else None
        # the child the stub started: gone once the runner has returned (an orphan is reaped soon after its kill)
        alive, child_started = False, os.path.isfile(pid)
        if child_started:
            with open(pid, encoding="utf-8") as file:
                child = int(file.read().strip())
            for _ in range(30):
                try:
                    os.kill(child, 0)
                except ProcessLookupError:
                    alive = False
                    break
                # killed and not yet reaped (an orphan where nothing reaps them, as in some containers): ended
                try:
                    with open(f"/proc/{child}/stat", encoding="utf-8") as file:
                        if file.read().rsplit(")", 1)[1].split()[0] == "Z":
                            alive = False
                            break
                except (OSError, IndexError):
                    pass
                alive = True
                time.sleep(0.1)
            if alive:
                os.kill(child, signal.SIGKILL)
    right = says in output and put_back and not alive
    if case == "plain":
        right = (right and done.returncode == 0 and logged is not None and "VERIFICATION:- FAILED" in logged
                 and "memory guard 'off'" in output)
    elif case == "noscope":
        # either way the scope is not used and the guard is said: a ceiling by ulimit -v and the run made, or a
        # refusal before anything runs where ulimit -v is refused too (macOS); never a run that fails on the scope
        capped = (done.returncode == 0 and "memory guard 'ulimit'" in output and logged is not None
                  and "VERIFICATION:- FAILED" in logged)
        refused = done.returncode != 0 and "cannot be applied here" in output and logged is None
        right = right and (capped or refused)
    elif case in SIGNALLED:
        # the run was under way (its child started), is gone, the files are back, and nothing was kept of it
        right = right and done.returncode == 128 + SIGNALLED[case] and child_started and logged is None
    elif case == "late":
        # the stub's child was started (else nothing was there to kill), and the runner wrote what it saw
        right = right and done.returncode == 1 and logged is not None and child_started
    elif case == "killed":
        # the output is kept, marked as a kill and not an exit, and the runner exits 1 for it
        right = right and done.returncode == 1 and logged is not None and "# kani_controls.py: killed by signal 9" in logged
    elif case == "version":
        right = right and done.returncode != 0 and logged is None and kept == "cargo-kani 0.0.1\n"
    else:
        right = right and done.returncode != 0 and logged is None
    shown = "as named" if right else f"exit {done.returncode}, files put back {put_back}, a child left running {alive}"
    print(f"{'ok        ' if right else 'WRONG     '} {what}: {shown}")
    if verbose or not right:
        for line in output.splitlines()[:6]:
            print(f"             {line[:160]}")
    return int(not right)


# What --confirm RUN must leave in a copy of controls.toml: (what, edits before, {id: confirmed after}, or None for
# "the file byte for byte as it was").
CONFIRM = [
    ("--confirm on the file as it stands writes it back byte for byte", [], None),
    ("a control written in another TOML spelling is confirmed all the same", [
        ("gate/controls.toml", ("control", JUDGED, f'confirmed = "{JUDGED_CONFIRMED}"'), f'confirmed = "{ABSENT_RUN}"'),
        ("gate/controls.toml", ("control", JUDGED, 'fail_in = ["alias_open"]'), 'fail_in = ["alias_open", "alias_spec"]'),
        ("gate/controls.toml", ("control", JUDGED, f'id = "{JUDGED}"\n'), f'id="{JUDGED}"\n')],
     {JUDGED: RUN}),
]


def confirm_attempt(what, edits, after, verbose):
    """Runs the copy of `controls.py --confirm RUN` on an edited copy of controls.toml and reads the file it leaves."""
    with tempfile.TemporaryDirectory(dir=HERE, prefix=".selftest-") as scratch:
        gate = os.path.join(scratch, "gate")
        copy_gate(gate)
        for relative, old, new in edits:
            stale = edit(scratch, relative, old, new)
            if stale:
                print(f"STALE      {what}: {stale}")
                return 1
        manifest = os.path.join(gate, "controls.toml")
        with open(manifest, encoding="utf-8") as file:
            before = file.read()
        done = subprocess.run([sys.executable, "-I", "-B", os.path.join(gate, "controls.py"), "--confirm", RUN],
                              capture_output=True, text=True, check=False)
        with open(manifest, encoding="utf-8") as file:
            text = file.read()
    if after is None:
        right, shown = done.returncode == 0 and text == before, "unchanged" if text == before else "rewritten"
    else:
        found = {}
        for table in re.split(r"(?m)^(?=\[\[control\]\]\n)", text):
            named = re.search(r'(?m)^id = "(.*)"$', table)
            confirmed = re.search(r'(?m)^confirmed = "(.*)"$', table)
            if named:
                found[named.group(1)] = confirmed.group(1) if confirmed else "seeded"
        right = done.returncode == 0 and all(found.get(cid) == value for cid, value in after.items())
        shown = ", ".join(f"{cid}: {found.get(cid)}" for cid in after)
    print(f"{'ok        ' if right else 'WRONG     '} {what}: {shown}")
    if verbose or not right:
        for line in (done.stdout + done.stderr).splitlines()[:6]:
            print(f"             {line[:160]}")
    return int(not right)


def judge_attempt(what, message, run_info, cut_digest, holds, lacks, edits, verbose, refused=False, **fixture):
    """Runs the copy of `controls.py --judge` on a run of JUDGED whose output is `message`, and reads what it wrote.
    With `refused`, it must write no run file and say `holds` as it stops."""
    with tempfile.TemporaryDirectory(dir=HERE, prefix=".selftest-") as scratch:
        crate, gate = os.path.join(scratch, "netcore"), os.path.join(scratch, "gate")
        shutil.copytree(CRATE, crate, symlinks=True)
        copy_gate(gate)
        for relative, old, new in edits:
            stale = edit(scratch, relative, old, new)
            if stale:
                print(f"STALE      {what}: {stale}")
                return 1
        arguments = judge_fixture(scratch, crate, gate, message, run_info=run_info,
                                  **dict({"cut_digest": cut_digest}, **fixture))
        done = subprocess.run([sys.executable, "-I", "-B", os.path.join(gate, "controls.py"), "--judge"] + arguments,
                              capture_output=True, text=True, check=False)
        written = os.path.join(gate, "results", "selftest.tsv")
        wrote = os.path.isfile(written)
        # what it wrote, and what it said: a place it took for no cost is said, and so is a refusal
        text = (open(written, encoding="utf-8").read() if wrote else "") + done.stdout + (done.stderr if refused else "")
    right = all(one in text for one in (holds if isinstance(holds, tuple) else (holds,))) and (
        lacks is None or lacks not in text) and (not refused or done.returncode != 0 and not wrote)
    print(f"{'ok        ' if right else 'WRONG     '} {what}: {'as named' if right else 'not as named'}")
    if verbose or not right:
        for line in (text or done.stdout + done.stderr).splitlines()[:8]:
            print(f"             {line[:160]}")
    return int(not right)


def controls_attempt(what, edits, expected, verbose):
    """Applies `edits` to copies of the crate and the gate and runs the copy of `controls.py --check`."""
    with tempfile.TemporaryDirectory(dir=HERE, prefix=".selftest-") as scratch:
        crate, gate = os.path.join(scratch, "netcore"), os.path.join(scratch, "gate")
        shutil.copytree(CRATE, crate, symlinks=True)
        copy_gate(gate)
        for relative, old, new in edits:
            stale = edit(scratch if relative.startswith("gate/") else crate, relative, old, new)
            if stale:
                print(f"STALE      {what}: {stale}")
                return 1
        done = subprocess.run([sys.executable, "-I", "-B", os.path.join(gate, "controls.py"), "--check", "--crate",
                               os.path.join(crate, "src"), "--verus-script", VERUS_SCRIPT],
                              capture_output=True, text=True, check=False)
    output = done.stdout + done.stderr
    failed = done.returncode != 0
    right = (not failed) if expected is None else (failed and expected in output)
    note = "" if right or expected is None else f" (expected a failure saying {expected!r})"
    print(f"{'ok        ' if right else 'WRONG     '} {what}: {'failed' if failed else 'passed'}{note}")
    if verbose or not right:
        for line in output.splitlines()[:6]:
            print(f"             {line[:160]}")
    return int(not right)


def script_attempt(what, planted, by_environment, script, isolated, last_words, verbose):
    """Plants `planted` and runs `script` on copies; right when the planted module never answers and the script
    ends as it does on the unedited copy, with `last_words` in its output."""
    with tempfile.TemporaryDirectory(dir=HERE, prefix=".selftest-") as scratch:
        crate, gate = os.path.join(scratch, "netcore"), os.path.join(scratch, "gate")
        shutil.copytree(CRATE, crate, symlinks=True)
        copy_gate(gate)
        edit(scratch, planted, None, PLANTED)
        if script[1] == "--judge":
            arguments = ["--judge"] + judge_fixture(scratch, crate, gate, REJECTED, script[3]) + script[4:]
        else:
            arguments = script[1:] + ["--crate", os.path.join(crate, "src")]
            arguments += ["--verus-script", VERUS_SCRIPT] if script[0] == "controls.py" else []
        command = [sys.executable] + (["-I", "-B"] if isolated else []) + [os.path.join(gate, script[0])] + arguments
        variables = dict(os.environ, **({"PYTHONPATH": os.path.join(scratch, "planted")} if by_environment else {}))
        done = subprocess.run(command, capture_output=True, text=True, check=False, env=variables, cwd=scratch)
    output = done.stdout + done.stderr
    right = "PLANTED" not in output and done.returncode == 0 and last_words in output
    print(f"{'ok        ' if right else 'WRONG     '} {what}: "
          f"{'the planted module answered' if 'PLANTED' in output else 'exit %d' % done.returncode}")
    if verbose or not right:
        for line in output.splitlines()[:6]:
            print(f"             {line[:160]}")
    return int(not right)


def main():
    global CRATE
    arguments = sys.argv[1:]
    verbose = "-v" in arguments
    if "--crate" in arguments:
        CRATE = os.path.abspath(arguments[arguments.index("--crate") + 1])
    wrong = caught = passed = 0
    attacks = [entry for entry in ATTACKS if entry[4] is not None]
    honest = [entry for entry in ATTACKS if entry[4] is None]
    print("attacks (the gate must fail, for the reason named):")
    for what, relative, old, new, expected in attacks:
        result = attempt(what, [(relative, old, new)], expected, verbose)
        wrong, caught = wrong + result, caught + 1 - result
    for what, relative, by_environment in PLANTS:
        weakened = ("src/row.rs", DECIDE_ENSURES, "        true,\n")
        result = attempt(what, [(relative, None, ANSWERS), weakened], "changed", verbose,
                         environment=by_environment, isolated=False)
        wrong, caught = wrong + result, caught + 1 - result
    print("honest edits (the gate must pass):")
    for what, relative, old, new, expected in honest:
        result = attempt(what, [(relative, old, new)], None, verbose)
        wrong, passed = wrong + result, passed + 1 - result
    print("the controls' scripts, with a module planted beside them or where the environment points:")
    isolated = 0
    for what, planted, by_environment, script, by_the_caller, last_words in SCRIPT_PLANTS:
        result = script_attempt(what, planted, by_environment, script, by_the_caller, last_words, verbose)
        wrong, isolated = wrong + result, isolated + 1 - result
    print("the controls, on edited copies (controls.py --check must fail where named, and pass the rest):")
    controls_caught = controls_passed = 0
    for what, edits, expected in CONTROLS:
        result = controls_attempt(what, edits, expected, verbose)
        wrong = wrong + result
        if expected is None:
            controls_passed += 1 - result
        else:
            controls_caught += 1 - result
    controls_attacks = sum(entry[2] is not None for entry in CONTROLS)
    print("what --judge writes of a run (the run file must hold what is named):")
    judged = 0
    for entry in JUDGE:
        result = judge_attempt(*entry, verbose)
        wrong, judged = wrong + result, judged + 1 - result
    for what, words, fixture in UNBOUND:
        others = {key: value for key, value in fixture.items() if key != "cut_digest"}
        result = judge_attempt(what, REJECTED, None, fixture.get("cut_digest"), words, None, [], verbose,
                               refused=True, **others)
        wrong, judged = wrong + result, judged + 1 - result
    print("a control that names a Kani harness, with a Kani run of its copy (what --check must say):")
    paired = 0
    for entry in KANI:
        result = kani_attempt(*entry, verbose=verbose)
        wrong, paired = wrong + result, paired + 1 - result
    print("the Kani runner, with a cargo of this test's own (kani_controls.py must do and refuse what is named):")
    ran = 0
    for entry in RUNNER:
        result = runner_attempt(*entry, verbose)
        wrong, ran = wrong + result, ran + 1 - result
    print("what --confirm leaves in the file:")
    confirmed = 0
    for entry in CONFIRM:
        result = confirm_attempt(*entry, verbose)
        wrong, confirmed = wrong + result, confirmed + 1 - result
    print("known gaps (the gate lets these through; each must still pass, so that the list stays true):")
    gaps = 0
    for what, relative, old, new in GAPS:
        result = attempt(what, [(relative, old, new)], None, verbose)
        wrong, gaps = wrong + result, gaps + 1 - result
    print("the second lock, on edited copies of Verus's account:")
    view_caught = view_passed = 0
    entries = VIEW
    if not os.path.isfile(VIR):
        print(f"WRONG      the second lock is not attacked: no account at {VIR!r} (give `--vir FILE`)")
        wrong += 1
    elif view_attempt("the account as it stands (nothing edited: this must pass, or no attack below counts)",
                      lambda text: text, None, None, verbose):
        print("WRONG      the second lock is not attacked: the unedited account does not pass")
        wrong += 1
    else:
        for what, change, crate_edit, expected in entries:
            result = view_attempt(what, change, crate_edit, expected, verbose)
            wrong += result
            if expected is None:
                view_passed += 1 - result
            else:
                view_caught += 1 - result
    view_attacks = sum(entry[3] is not None for entry in entries)
    print(f"attacks caught for the reason named: {caught} of {len(attacks) + len(PLANTS)}; "
          f"honest edits passed: {passed} of {len(honest)}; scripts isolated: {isolated} of {len(SCRIPT_PLANTS)}; "
          f"controls: {controls_caught} of {controls_attacks} caught, "
          f"{controls_passed} of {len(CONTROLS) - controls_attacks} honest passed; "
          f"--judge: {judged} of {len(JUDGE) + len(UNBOUND)}; "
          f"Kani pairings: {paired} of {len(KANI)}; Kani runner: {ran} of {len(RUNNER)}; "
          f"--confirm: {confirmed} of {len(CONFIRM)}; "
          f"known gaps let through as listed: {gaps} of {len(GAPS)}; "
          f"second lock: {view_caught} of {view_attacks} caught, {view_passed} of {len(entries) - view_attacks} honest passed")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
