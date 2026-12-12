# boxplan

The planning kernel of a box launch: who a box is in kernel terms, the order its mounts are made in, the order its credentials are dropped in, what the daemon owes a launch, and how the daemon reads a launch's progress. It does no I/O and has no dependency. The code that makes the system calls is a separate crate and is not proved.

`src/lib.rs` lists the theorems, by module, and says how each is checked. `axioms/AXIOMS.md` lists the facts about Linux they stand on, and where each was probed.

## The crates around it

| Crate | What it is |
|---|---|
| `boxplan-model` | The protocol between the daemon, the launcher and the box, as a model built on this crate's own transitions |
| `fv-boxplan` | Runs the model against `model/expected.tsv`, a table of results written beforehand, and against runs recorded from real code |
| `fv-model`, `fv-explore`, `fv-cert`, `fv-certfile`, `fv-recheck` | The model checker: a search of a model's states, a checker that accepts the search's graph only if it is exactly the reachable set, and a second checker of the first one's answers |
| `boxplan-probe` | Asks the running kernel whether each axiom holds |
| `boxplan-lock` | The locks on this crate's statements, and its negative controls (`../boxplan-lock/README.md`) |

## Checking it

```
cargo test -p boxplan
cargo test --release -p boxplan-model -p fv-boxplan -p fv-cert -p fv-certfile
just kani                                  # every crate's Kani harnesses; boxplan's and the model's among them
./scripts/verus.sh                         # Verus on netcore and on boxplan
```

Verus on this crate alone, from this directory, with the Verus release `scripts/verus.sh` pins:

```
verus --edition=2024 --crate-type=lib --rlimit 10 --no-cheating src/lib.rs
```

It ends `verification results:: 193 verified, 0 errors`.

The probe is for Linux. Run it as root for the full set. It writes no system setting but one of a network namespace it makes for itself:

```
cargo run -p boxplan-probe
```

## What CI checks

The Verus lane runs the proofs and compares the count. The Kani lane runs the harnesses `scripts/kani-harnesses.txt` names for `boxplan` and `boxplan-model`. The test jobs run the same tests, in the dev profile. The two locks and the controls are held by a tool that is not published yet, and are checked by a maintainer: `../boxplan-lock/README.md`.
