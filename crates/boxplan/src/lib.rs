//! The planning kernel of a box launch.
//!
//! A launch has two halves. The **shell** makes system calls: it clones a
//! process into new namespaces, writes id maps, builds mounts, drops
//! credentials and execs. The **kernel**, this crate, decides what the shell
//! does and in which order, and reads back what the shell reports. The kernel
//! does no I/O, holds no state between calls, and has no panic of its own:
//! outside the tests the crate denies `unwrap`, `expect` and `panic!`, and in
//! the functions Verus checks no arithmetic overflows and no index is out of
//! bounds. Every function here is a total function over owned data, so a
//! bounded model checker (Kani, in CI) or a proof assistant can consume it
//! whole.
//!
//! Each module states its intended theorems beside the code they are about.
//! In one place:
//!
//! * [`ids`] — **I1** no id of a box maps onto kernel id 0: no map line
//!   holds the id of the daemon's namespace that is the kernel's id 0,
//!   whatever its number there. **I2** the box user
//!   is mapped, onto exactly the kernel id the plan names, and each map is
//!   the one line its identity asks for: a self-mapped box's single id, or
//!   the whole of its range and nothing beside it. **I3** no arithmetic
//!   in a plan overflows, and no line names 4294967295, which the kernel
//!   reads as no id. **I4** the mount id map of a plan, when it has one, is
//!   the one line that shows the daemon's own on-disk id, whatever its
//!   number, as the box user's kernel id. What a mount made with that map
//!   shows is the kernel's. **I5** a box is given a range of ids only where
//!   the kernel lets its daemon write one and the box can clear its groups:
//!   the daemon holds both capabilities, the range lies inside one extent of
//!   each of its own maps, and `setgroups` is allowed. The range holds
//!   neither of the daemon's own ids, so no id of the box is its daemon's.
//!   The daemon's uid decides nothing else.
//!   **I6** a box is mapped onto its daemon's uid 0 only where the daemon
//!   holds `CAP_SETFCAP`, which the kernel asks of that line.
//!   **I7** the ranges of two slots share no id, none holds id 0 and none
//!   reaches 4294967295: a daemon that keeps each live box in a slot of
//!   its own gives no two of them an id in common. **I8** the slot given a
//!   new box is the lowest that no live box holds, and none is given only
//!   when every slot is held.
//! * [`path`] — **P1** an accepted path is absolute and every component is a
//!   plain name, so joining it under a root names nothing outside that root,
//!   and its bytes are no more than the kernel takes as one path.
//!   A name is not a file: where a component is a symbolic link the kernel
//!   follows it, and that the shell opens a path without following one is
//!   the shell's. **P2**
//!   accepted byte strings and [`path::BoxPath`] values correspond one to one.
//!   **P3** a path sorts before every path strictly below it. **P4** the
//!   type's order is the lexicographic order on components that P3 and M2
//!   are stated over.
//! * [`mounts`] — **M1** a plan holds exactly the requested mounts. **M2** a
//!   mount comes before every mount strictly below it. **M3** no two mounts
//!   share a target. **M4** the plan does not depend on the order of the
//!   requests. **M5** an idmapped bind is planned only for an identity that
//!   has a mount id map. **M6** a link of a box's root is a name directly in
//!   the root, a link of its device directory is one of six fixed names in
//!   it, and no mount is at or below either, so attaching a mount never
//!   walks a link. **M7** a box given a terminal has it at `/dev/console`
//!   in its device directory, with no mount at or above it but that
//!   directory, or the box is not launched. **M8** nothing is created below
//!   a mount the launch did not make: a missing component of a target is
//!   made only in the root, a tmpfs or the device directory, and a target
//!   that lies in a bind must be there already.
//! * [`creds`] — **C1** the drop plan for either starting identity ends in an
//!   exec, of the program as the box's first process or under an init. **C2** whatever steps are run, in whatever order, an exec is
//!   accepted only from the fully dropped state: every credential dropped
//!   but the supplementary groups C6 names. **C3** in that state the
//!   parent-death signal is armed, and a step that changes an id leaves it
//!   unarmed. The second is proved of one step; that the arming follows the
//!   last change of id is not stated over runs. **C4**
//!   an exec is accepted only once the launch has taken each step that
//!   replaces one of the things it was born with that the model follows:
//!   limits, file-creation mask, signal mask and actions, session, session
//!   keyring (made as the box user), working directory, and every
//!   descriptor but the standard streams marked to close. The model follows
//!   no more: the daemon's out-of-memory score adjustment, nice value,
//!   scheduling policy, CPU affinity and I/O priority pass to the program.
//!   Nor does it follow whether a later step undoes one; the plan has none
//!   that does. **C5** no step is
//!   accepted after the box's filter but the exec. **C6** a launch execs
//!   holding the supplementary groups its start fixes: none from outside the
//!   box for a box with an id range, which is planned only where they can
//!   be cleared (I5), and exactly its daemon's for a self-mapped box, whose
//!   namespace denies clearing them (A38). **C7** a launch whose capability
//!   sets were cleared is not dumpable, up to its exec: a process of the box
//!   with its id does not open its descriptors through `/proc` (A53). **C8**
//!   a launch stays in the box as its program's init only by the exec under
//!   one, which is accepted where the exec is and nowhere else: the init is
//!   a copy of the fully dropped state.
//! * [`fds`] — **D1** one order of opens, clones and closes, which the shell
//!   is not made to follow, leaves
//!   the program with its standard streams and nothing else, the supervisor
//!   with its lifeline, the pipe the launch looked at and the box's first
//!   process, and the daemon with its own ends, its own streams and the
//!   master of the box's terminal, when it has one. The
//!   shell's tests compare the tables a real launch ends with against this
//!   one. **D2**
//!   whatever steps are run, in whatever order, nothing that is the daemon's
//!   own is in the box's first process, whatever the daemon had open. **D3**
//!   two closes are the signals they are read as: a look is accepted only
//!   while the write end is the supervisor's alone, and a waiting
//!   supervisor's lifeline is the daemon's alone. That the status pipe
//!   closes only on an exec or a death is S2 with A10, and D1 gives who
//!   holds its ends. **D4** the program holds no descriptor
//!   of the launch. **D5** a clone of a bind, which the daemon of a box with
//!   a range of ids makes and
//!   sends, is held by the daemon and by the launch and never by the
//!   supervisor, and the launch gets one only by that send. **D6** a
//!   program's standard streams are the box's and never the daemon's own:
//!   the three the daemon gave the box, or the terminal a box with one of
//!   its own puts in their place. The box's first process never holds the
//!   daemon's, and an exec is accepted only from a launch that holds the
//!   box's. **D7** the
//!   master of a box's terminal is the launch's until it is sent and the
//!   daemon's alone from then on: the supervisor never holds it, and a
//!   launch that still does is not exec'd. **D8** the lock of a box's id
//!   slot, where the daemon holds one, is its supervisor's for as long as
//!   the supervisor exists, and never the program's. D2 to D8 are about the
//!   processes of one launch: "alone" and "never" are said of its daemon,
//!   its supervisor and its first process. What a launch born meanwhile
//!   holds of this one is the shell's to close, and is not proved here.
//! * [`streams`] — **R1** a box run on a caller's own three streams has a
//!   terminal of its own exactly when the caller's input is a terminal. No
//!   terminal of the caller's is then a stream of the box, a stream of the
//!   caller's that is no terminal is the box's as it is, and what the box's
//!   terminal writes is shown on a terminal of the caller's.
//! * [`duty`] — **G1** whatever the daemon reads and does, in whatever
//!   order, the gate is open only for a launch that has reported every stage
//!   before its gate, and for a box with a tap only once the daemon is
//!   attached to the tap, and for a box with a terminal no earlier than the
//!   step that owes the daemon its master: the shell takes the master first
//!   and opens the gate second, in one step; binds are sent only to a launch
//!   that has
//!   reported its network. **G2** nothing owed is left unordered: for a
//!   launch waiting for its maps the step that writes them was given, for a
//!   launch past its network stage the steps that take its tap and send its
//!   binds were given, for a launch past its pivot the step that takes its
//!   terminal's master was given, and a launch at its gate with nothing in
//!   the way has the step that opens it. That the shell carries out a step
//!   it is given is tested, not proved. **G3** the maps, the tap, the binds,
//!   the terminal's master and the gate are each owed once. **G4** a gate the
//!   daemon holds opens only on the daemon's word: the gate is not owed
//!   until the release, no step holds a gate that was not held, and a gate
//!   that was released is not held again. That the program is not started
//!   before its gate opens is the shell's.
//! * [`net`] — **N1** the plan for every mode ends in the report. **N2**
//!   whatever steps are run, in whatever order, a network is reported only
//!   when it is what the plan asked for, and a tap reported for a box that
//!   is to have no IPv6 was made after IPv6 was turned off. Of a box that
//!   is to have IPv6 the theorem says nothing about IPv6. **N3** in the
//!   host's network namespace the launch does nothing. **N4** a tap that
//!   exists is held by a descriptor, and how it was born never changes.
//! * [`status`] — **S1** a status record and its eight bytes correspond one
//!   to one. **S2** a launch is read as started only after every stage
//!   reported success, in order, and the channel then closed. **S3** a failed
//!   or malformed launch is never read as started afterwards. **S4** a box
//!   that ended is read as its program's exit, or as a signal that ended its
//!   program, only when its launch was read as started and its supervisor
//!   recorded that end.
//!
//! How each is checked. `ids`, `creds`, `duty`, `fds` (D2 to D8), `net` (N2, N3, N4), `status`, `streams`, the
//! parser and the order of `path` (P1, P3, P4) and the planners of `mounts`
//! (M2, M3, M5, M6, M7, M8) carry
//! their theorems as Verus contracts on the functions themselves, checked
//! against this source for every input, for runs of any length and for
//! every plan that is made: a planner refuses more requests than its limit (`scripts/verus.sh` in CI; `README.md` has the command). S1 is Kani's, bit for bit. C1,
//! D1 and N1 are proved by Verus by computation over the plans themselves,
//! and Kani checks them again. Kani checks `ids`, `creds`, `duty`, `fds`, `net` and `status` in CI. M1 is a Verus
//! contract too, and M4 follows from it for every plan that is made. So is
//! the half of P2 that keeps an accepted string from being read as another
//! path: what is parsed is the one spelling of its path, and what is
//! rendered is that spelling. That every spelling is accepted (the rest of
//! P2), and which rule a refused set of requests is refused by (the rest of
//! M4), are property-tested here, which is a sample and not a proof. No checker bounds an allocation, so the statement gate
//! refuses a vector of a computed length. Every Verus proof has controls that break its
//! subject and must be rejected, and a proof that no control has made fail
//! fails the check (`../boxplan-lock/controls.toml`).
//!
//! What is proved is this crate: the plans, the rules that accept or refuse
//! a step, and the bookkeeping. The code that makes the system calls (the
//! shell, a separate crate, `boxlaunch`) is not proved and is not held by
//! this crate's lock. It takes its orders from here (the id maps, the drop
//! plan, the network plan, the mount plan, what the daemon owes) and its own
//! tests, run in a virtual machine, compare what it did with what was planned. A theorem
//! here says what a launch that follows the plan does; that the shell
//! follows it is tested, not proved. Each theorem is about one plan. That
//! the id plan, the drop plan, the network plan and what the daemon owes
//! are made from the same request is the shell's, in one function, and is
//! tested.
//!
//! The two-sided protocol is `crates/boxplan-model`: a model whose state
//! holds this crate's credential and status machines, changed, outside the
//! broken designs, only by this crate's own transitions; the daemon's
//! duties and the descriptors are written again in the model, and a row
//! that names a `duty` theorem checks the same property on that second
//! writing. `crates/fv-boxplan` runs it
//! against a table of results written beforehand (`model/expected.tsv`): the
//! supervisor outside the box's pid namespace, as the product's design requires,
//! with its neighbours; all eight combinations of three design switches (a
//! supervisor or none, a re-armed signal or not, a lifeline or a signal);
//! a broken design for each property; and a witness that every action is
//! taken. A run that explores another number
//! of states than the one pinned fails. Recorded runs of the model are
//! replayed through `status::observe` by a test, and runs of a broken model
//! must be refused, so the model and the code cannot drift apart unseen. In
//! the other direction, `crates/fv-boxplan` asks the model whether it can
//! produce runs recorded from real code (`axioms/proto`, a prototype of the
//! process tree in C): the design must accept them, and a
//! drifted model or a neighbouring design must refuse the runs that tell
//! them apart.
//!
//! What stops a proof from only looking done: two locks, each with an
//! owner, kept in `../boxplan-lock` and held by `cargo fv check`, a
//! tool that is not published yet (`../boxplan-lock/README.md` says what a
//! change to a held file needs).
//! `STATEMENTS.fv.lock` is the text of every specification,
//! contract, harness, expected result, control and axiom, of every item of
//! this source outside the tests, of every function Verus is not told to
//! check, and of the test modules a theorem rests on together with every
//! function of their files (a test samples its inputs, so there the code
//! is locked with it), with the model whole and what the plan names beside
//! the crate. The check fails when any of them changes without the
//! lock, and refuses whatever is not on a list of the plan: an attribute, a macro, an
//! item inside a function, a file, a character. `VIEW.fv.lock` is what Verus itself reports
//! having checked, each statement as the compiler resolved it;
//! the check fails when that changes, or when Verus and the
//! text do not describe the same functions.
//! Under plain rustc the Verus specifications vanish, so the crate has no
//! dependency.
//!
//! What is not here, and is never verified: the system calls themselves. The
//! shell stays thin, executes a plan step by step, and reports each stage.

#![forbid(unsafe_code)]
// Verus attaches a loop invariant as an attribute on the loop, which needs this
// gate; it is on only when Verus compiles the crate.
#![cfg_attr(verus_keep_ghost, feature(proc_macro_hygiene))]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

pub mod creds;
pub mod duty;
pub mod fds;
pub mod ids;
pub mod mounts;
pub mod net;
pub mod path;
pub mod status;
pub mod streams;
