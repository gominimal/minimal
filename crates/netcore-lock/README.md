# netcore-lock

The gates that keep `crates/netcore`'s claims fixed. A proof checker says a proof matches its statement. It does not say the statement is the one that was reviewed. These scripts hold every statement the crate makes, apart from how it is proved, so a change to what is claimed shows as a diff in a file that is read on purpose. They hold the negative controls that show each proof can fail, too.

| File | What it is |
|---|---|
| `statements.py` | The text lock's extractor and gate: `--check`, `--write`, `--counts`, `--items`, `--index` |
| `STATEMENTS.lock` | The text lock: every specification, public contract, theorem statement and registry row in full, every lemma statement, private contract and Kani function by digest, and each control by one line, extracted from the source |
| `view.py` | The second lock: the verifier's own account of the crate (the `crate.vir` that `verus --log vir` writes), digested per function, compared with the text lock's items |
| `VIEW.lock` | The second lock, as written from that account |
| `statements_selftest.py` | Attacks both locks must catch, honest edits they must pass, and the known gaps they let through, each run on a copy |
| `controls.toml` | The negative controls: for each, the edit to the crate, what it breaks, where the verifier must reject it, and the run that showed it |
| `controls.py`, `scan.py` | The controls' tool: `--check` (every live control applies to the crate exactly once, and is bound to its recorded run), `--cut` (one changed copy per control), `--judge` (reads the verifier's output for each copy, naming each place's function by `scan.py`), `--confirm`, `--format`, `--lists` |
| `coverage-by-statement.py` | For every statement in the lock, how many controls the runs rejected inside it |
| `headers/`, `results/` | The paragraph at the top of each list `controls.py --lists` writes, and the recorded runs |

## How to run

```
python3 statements.py --check                  # the gate: exit 1 on any difference, with the diff
python3 statements.py --write                  # after reading the diff
python3 view.py --check --vir CRATE.VIR        # the second lock, against a dump of the same source
python3 statements_selftest.py --vir CRATE.VIR # every attack, honest edit and gap, on copies
python3 controls.py --check                    # every live control applies to the crate and is bound to its run
python3 controls.py --lists OUT                # the controls by module, as Markdown, from the file and the runs
```

The scripts need Python 3.11 or later.

The crate defaults to `../netcore`. The CI script whose pinned count the lock holds defaults to `../../scripts/verus.sh`; `--verus-script PATH` names another. Each script restarts itself in Python's isolated mode before its first import, so no file beside it and no `PYTHONPATH` can answer an import; `scan.py` is a module, which `controls.py` and `coverage-by-statement.py` load by its path, without adding their directory to the search path. `scripts/verus.sh` runs the verifier with the dump and then `statements.py --check`, `view.py --check`, `controls.py --check` and the self-test on the same dump, and fails on any of them.

## What is locked, and what is free

Locked: the manifest; every specification function whole; every `requires`, `ensures`, `recommends` and `decreases` of a function; the statement of every lemma and theorem; every Kani harness and its helpers; the rows of `axioms/REGISTRY.md`; each control of `controls.toml` and the runs that count; the theorem index in `src/lib.rs`, every path it cites naming an item of the crate; the count the CI script pins; a digest of each file of `results/`; and a digest of each script here, `scan.py` and `coverage-by-statement.py` included.

The lock holds in full what states a claim to the outside: `src/lib.rs`, the items, every specification function, the statement of every proof function the index in `src/lib.rs` cites by `module::name` (a theorem: the tier is set by the index, not by a name; a run written on one row by its ends, `` `m::x3` to `m::x8` ``, cites `m::xk` for every number k from the first to the last, by number and not by the order of the source, and each must name an item, or the source is refused), every contract on a public function (under the function's name; its signature is in the items) and the lines of the Kani code outside its functions. It holds by digest, the sha256 of exactly the text it would hold in full, keyed by name: the statement of every other proof function (a lemma), every contract on a private function with its signature, and each Kani function with the attributes above it. A change to either shows as a changed line, and `--check` prints the current text of each item held by digest whose digest changed. Each control is one line: its id, state, `fail_in` and `confirmed` in clear, and its canonical digest (below), in the order of the ids.

Free: proof bodies, `proof!` blocks, loop invariants, function bodies, comments outside `src/lib.rs`, unit tests, and prose files. No unit check is locked, so the index may not cite one: a path into a test module in a row of the index is refused.

Each source file is read by lines and as tokens, and where both readings see the same thing they must agree, or the file is refused. A line ends at a line feed only, as it does for the compiler. Every attribute and macro in use is on a list, and anything else is refused.

## The second lock

The text lock reads what is written. `view.py` reads what the verifier resolved: each function's kind, its marks (for example an external body or an assumed specification), and a digest of its statement as the verifier saw it, with source positions left out. The two must describe the same functions. This catches what a reading of the text cannot: a name that resolves somewhere else than it reads, or an attribute spelled in a way the text scan does not know.

## Negative controls

A control is a deliberate defect in a copy of the crate, which the verifier must reject inside the functions the control names. Each name of a live control's `fail_in` is `fn`, `Impl::fn` or `module::fn`, and exactly one function of the verified part of the crate answers to it; `controls.py --check` refuses a name that none, or more than one, answers to. `controls.toml` is the file of record. `controls.py --lists OUT` writes a list of the controls of each module from it and from `results/`, for reading; the lists are not kept in the tree, and `scripts/verus.sh` checks that they can be written. A control is live (run on every text), accepted with a reason (the verifier accepts it, and why that is fine), retired or not cuttable (with a reason), or caught by the compiler. An error whose first line is the verifier's resource-limit message is recorded as a cost, never as a place: `error: <kind>: resource limit (rlimit) exceeded`, `<kind>` being the kind of query in one or more words (`function body check`, `while loop`), optionally followed by `; ` and Verus's advice (`controls.py`'s `RLIMIT`). A `note:` line of the same words is not an error and is not read. Any other error is a place, whatever its message says, and `--judge` names each one whose message mentions the resource limit. A cost is the function's `rlimit` in the verifier's per-function breakdown of that run: its total over its queries, not the count at which the solver gave up.

`controls.toml` holds one `[[control]]` table per control, each field on a line of its own and each edit table inline on a line of its own, with no blank lines. A field left out has its default, the same for every reader (`controls.py`'s `DEFAULTS`: `clause` and `what` empty, `kind` verus, `confirmed` seeded), and the layout leaves out every field at its default. `--confirm` and `--format` write the file from its parsed tables in that layout, and write nothing unless the text reads back as the same tables; `--format` also refuses a change to any control's digest.

The runs that count are named by `runs` at the head of `controls.toml`. `controls.py --check` binds them to the crate and to the controls: each run file names the crate's tree as it is (the sha256 over `src/*.rs` that `tree_hash` computes); every live control has exactly one row, on that tree, whose `evidence` cell is the control's evidence digest as it is and whose places are a rejection within its `fail_in`; no row is of another control; and every theorem that the index in `src/lib.rs` cites (`statements.py --index`) is the place of at least one live control's recorded rejection. A control's evidence text is what determines its run and how the run is judged: its edits (file, text, replacement, in order), its `fail_in` and its `kind`, and for a kani or unit control its harness or test, written as JSON with sorted keys, no spaces and no escapes but JSON's own; its prose (`clause`, `what`, `reason`), its state and `confirmed` are not in it. Its canonical text, whose digest the lock's line for it holds, is its whole table as `tomllib` parses it, but `confirmed` (which names a run, so is written after it), with each field at its default (`kind` verus, `clause` and `what` empty) left out, written the same way. Each digest is the sha256 of its text in UTF-8. So a corrected description changes the lock, a diff read in review, and the run still binds the control; an edit or `fail_in` changed after the run changes both. `--cut` writes each copy's evidence digest beside it (`copies.tsv`) and `--judge` records it; `--judge` refuses a cut that names none, and refuses a run directory that does not hold that cut's `copies.tsv` byte for byte, which the runner copies there before it runs, since the verifier's output names no source and nothing else says which cut a run is of. That copy is the runner's word: a `copies.tsv` put into an older run directory by hand is not told apart. So a control whose evidence changes after its run, or a run on another text of the crate, fails `--check` until the controls are run again on purpose and the new results committed with the change, as the locks are rewritten on purpose. `--judge` writes places and costs sorted by file, line and name, and copies each line of a `RUN-INFO.txt` in the run directory into the run file's header as it is given (it is meant to name the machine, the verifier's and solver's versions, the command and the wall time; `--judge` does not check what it says), or says the directory holds none; only the flags it is given are stated, not read from a file.

What the binding detects, and what it does not. `--check` reads only the runs `runs` names, and binds them by what the run file says: its tree hash and each row's evidence digest. It cannot tell a run file written by `--judge` from one edited by hand, so a run whose tree line is relabelled to the crate as it is passes `--check`. What catches that is the lock: `STATEMENTS.lock` holds the sha256 of every file in `results/`, so any change to a run file, a relabelling included, is a difference `statements.py --check` refuses until the lock is rewritten, and the rewrite is a diff a reviewer reads. A run the `runs` list does not name (`run-1`, `run-2` and `run-3` now; `runs` names `run-4`) is never read: a control's `confirmed` names the run that first rejected it, as a record, and binds nothing. A run that does count must also have been made the way the lane runs: `--check` reads the Verus version and the `--rlimit` from the first line of its header, and refuses the run unless both are the same text as `VERUS_VERSION` and the default of `VERUS_RLIMIT` in `scripts/verus.sh` (or the script `--verus-script` names), and refuses every run when it cannot read those two from the script (`controls.py`'s `run_verifier` and `lane_pins`). So a run made with another Verus, or at any other limit, tighter or looser, does not stand for the lane. The version in the header is what each copy's own output named; the limit is what `--judge` was told, so this check is only as true as the flags given to `--judge`. The seed is not compared.

## Changing a statement

1. Change the source, and run `statements.py --check`. The diff names each changed statement and where it is.
2. A weaker or different claim is reviewed as such. If it is meant, `statements.py --write`, and the lock's diff goes in the same change.
3. A change to a contract or a theorem comes with its controls: rerun the ones it touches, and add one for anything new.
4. `view.py --write` after a dump of the changed source, and the self-test.

## Known gaps

The self-test lists what these gates let through, and checks that each still passes, so the list stays true:

- a module's own statement of its theorems in a doc comment outside `src/lib.rs` (comments are free there; the index in `src/lib.rs` is locked);
- the crate's README (free prose).

One more the self-test lists as a known gap. The text gate's forbidden forms (`statements.py`'s `FORBIDDEN` and `FORBIDDEN_TOKENS`) match `admit` only when an opening parenthesis follows it, so a proof body that calls it as `(admit)();` passes `statements.py --check` (and `(assume)(e);` likewise, for the same reason), and the second lock does not read proof bodies. What refuses it is Verus's `--no-cheating` mode, which `scripts/verus.sh` always passes and offers no way to turn off, and `statements.py` refuses a script in which a run of Verus lacks the flag: Verus resolves the call to `admit` whatever its spelling, and that mode rejects every `assume` and `admit`. The text gate's list only catches the usual spellings early, in review.
