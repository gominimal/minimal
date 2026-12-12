# boxplan-lock

The files that keep `crates/boxplan`'s claims fixed. A proof checker says a proof matches its statement. It does not say the statement is the one that was reviewed. The locks here hold every statement the crate makes, apart from how it is proved, so a change to what is claimed shows as a diff in a file that is read on purpose. The controls show that each proof can fail.

| File | What it is | Who writes it |
|---|---|---|
| `fv.toml` | The plan: which files are held and how, what a held source file may contain, the verifier's version and flags, the test and Kani lanes and the lines they must print | By hand |
| `STATEMENTS.fv.lock` | The text lock: every specification, contract, harness, expected result, control and axiom of the crate, and a digest of each file the plan names | `cargo fv lock write` |
| `VIEW.fv.lock` | The second lock: Verus's own account of the crate (the `crate.vir` that `verus --log vir` writes), one digest a function | `cargo fv view write` |
| `controls.toml` | The negative controls: for each, an edit to the crate, the theorem it breaks, the functions Verus must then reject, and the run that showed it | By hand; `runs` names the recorded run |
| `results/` | The recorded run of the controls: one row a control, with the verdict and where Verus rejected the edit | `cargo fv judge` |
| `refusals.toml` | Edits that the two locks must refuse (a weakened contract, a moved expected result, a file taken off a list), and edits they must let pass. A self-test of the gate, not a claim about the product | By hand |
| `unnoticed.tsv` | The generated changes to the crate that Verus does not notice, and for each why it is let stand | By hand |

## The tool is not published yet

`cargo fv` reads these files. It is not published, so no CI lane of this repository runs it and a contributor cannot run it. What CI runs today:

- `scripts/verus.sh` (the Verus lane): Verus on `crates/boxplan`, and the number of functions verified, which must be the number the script expects.
- `scripts/kani.sh` (the Kani lane): the harnesses of `boxplan` and `boxplan-model` that `scripts/kani-harnesses.txt` names, the model's recorded invariants and their controls among them.
- The workspace's tests, which include `boxplan`, the model's table (`fv-boxplan`) and the certificate checkers (`fv-cert`, `fv-certfile`).

The locks, the controls and the self-test are run by a maintainer before a change to these crates merges.

## If your change touches a held file

Do not edit `STATEMENTS.fv.lock`, `VIEW.fv.lock` or `results/` by hand. Say in the pull request which held file the change touches and why. A maintainer runs the tool, reads the difference it reports and writes the locks again. A change to `crates/boxplan/src` also needs the controls run again, because a recorded run is bound to the source it ran on.

## What the plan holds

In `crates/boxplan`: every statement of `src/*.rs` (specifications, contracts, harnesses, the items outside the tests, and the test modules a theorem rests on), and whole: `Cargo.toml`, `axioms/AXIOMS.md`, `axioms/proto/launch_proto.c` with its recorded traces, the C sources under `axioms/spawn`, and the tables of `model/`.

Outside it:

- this directory's `controls.toml` (one entry a control), `results/`, `refusals.toml` and `unnoticed.tsv`;
- the sources and manifests of `boxplan-model`, `boxplan-probe`, `fv-model`, `fv-explore`, `fv-cert`, `fv-certfile`, `fv-recheck` and `fv-boxplan`, and `fv-boxplan`'s tests; none of them may gain a `build.rs`;
- in the workspace's `Cargo.toml`: the member rows of these crates, the `proptest` and `libc` dependencies, and the tables that change how every crate is built (profiles, patches);
- `rust-toolchain.toml`, and that there is no `.cargo/config.toml`;
- `.github/workflows/ci-kani.yml`, `scripts/kani.sh`, and the rows of `scripts/kani-harnesses.txt` for `boxplan`, `boxplan-model` and `boxplan-model-found`;
- `.github/workflows/ci-verus.yml` and `scripts/verus.sh`, whole: another crate's count in the script is a line of this lock too.

The plan's `[notes]` say who owns the plan and, for each held file, why it is held; the tool prints the reason beside a change it reports.

A change to any of these moves a line of `STATEMENTS.fv.lock`.

## Beside netcore's gate

`crates/netcore-lock` holds `crates/netcore` the same way: a text lock, a second lock from the verifier's account, controls with recorded runs, and a self-test. Its tool is a set of Python scripts kept in that directory, which `scripts/verus.sh` runs in CI. `cargo fv` is the same gate written as one Rust program that reads a plan, so that a second crate does not need a second copy of the scripts. boxplan is the first crate held by it. Until the tool is published the two gates differ in one way that matters to a reader: netcore's locks are checked in CI, and boxplan's are checked by a maintainer.

## With the tool

From the repository's root, with `crate.vir` from `verus --log vir`:

```
cargo fv lock check crates/boxplan crates/boxplan-lock/fv.toml             # the text lock: exit 1 on any difference, with the diff
cargo fv view check crates/boxplan CRATE.VIR crates/boxplan-lock/fv.toml   # the second lock
cargo fv controls crates/boxplan crates/boxplan-lock/fv.toml               # every control applies and is bound to its recorded run
cargo fv selftest crates/boxplan crates/boxplan-lock/refusals.toml CRATE.VIR crates/boxplan-lock/fv.toml
cargo fv gate crates/boxplan OUT SECONDS crates/boxplan-lock/fv.toml       # all of it, with the proofs, the controls and the lanes run again
```
