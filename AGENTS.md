# AGENTS.md

Instructions for coding agents and contributors in this repository. `CLAUDE.md` includes this file.

## What this repository is

- Minimal is a declarative, content-addressed package and build system, plus sandboxed development environments
  called boxes. `min` is the CLI for boxes, `mip` is the CLI for packages and builds, and `minimald` hosts the boxes.
- The domain model lives in [gominimal/arch](https://github.com/gominimal/arch). Read it before you change how boxes,
  sessions, builds or the network behave.
- `just crates` prints every crate with its `Cargo.toml` description. [docs/architecture.md](docs/architecture.md)
  groups the crates by layer. Use them to find where a change belongs.
- Published user documents live in `docs/guide`, `docs/how-to`, `docs/concepts` and `docs/reference`. Specs live in
  `docs/specs` and follow the format that gominimal/foundry sets. A new spec starts from
  [docs/specs/TEMPLATE.md](docs/specs/TEMPLATE.md).

## Design is living

- The code is what is true. A document that disagrees with the code should be fixed in the same change, or deleted
  when nothing it says still holds. A stale document steers the next reader wrong.
- When code, a module or an earlier design is in the way, rewrite it. A workaround leaves two designs for every later
  reader to understand.
- Don't add exception lists, allow-lists or special cases to get around a rule. If a rule needs an exception, change
  the rule or delete it.
- Breaking changes are allowed. Change an interface and all its callers together rather than keeping the old path
  beside the new one, because each kept path is more code to read and test.
- Code and comments carry no history and no requirement, task, issue or pull request IDs. They describe the code as it
  is, and the history is in git.

## Commands

Build and test through `just`, not hand-written `cargo` lines. The recipes carry the per-OS crate scope, the pinned
flags and the order of steps that `cargo` alone drops.

- `just --list` prints every recipe for this host with a one-line summary. Bare `just` prints the same list.
- `just preflight` checks this host for the tools the recipes need and prints the fix for each one that is missing.
- `just hooks` installs the `commit-msg` hook that runs the commitlint check locally. Run it once per clone.
- `just fix` then `just test` is the edit loop. `just fix` runs fmt, `clippy --fix` and fmt again, and works on a
  dirty tree.
- `just test-one <substring>` runs the tests whose name contains the substring, with their output shown.
- `just ci` is the gate to run before a pull request. Among other checks it runs fmt, clippy, cargo-deny, the tests,
  the doctests and `just clippy-strict`, and on Linux also `just test-ignored`.
- `just clippy-strict` applies a stricter lint set to the lines your branch changed. No CI lane runs it, so its hits
  never fail a pull request. Fix the hits on lines your change introduced.
- On macOS, `just ci` covers only `minvmd`, `boxes` and `bep`. Run `just test-cross` too when your change touches
  any other crate. It cross-compiles in Docker, and its first run can take an hour.
- When your change touches the VM or daemon path, also run `just e2e` (the session proof) or `just test-vm` (the VM
  integration harnesses).
- `just reap` kills this checkout's stranded VM processes. Run it when a boot fails after an earlier boot was
  interrupted, because a leaked VM holds its sockets.

[CONTRIBUTING.md](CONTRIBUTING.md) has the platform support, the system packages and where each kind of test goes.

## Where the code misleads

- The CLI crate is `minimal`, and its binary is `min`. Build it with `just minimal-cli` and run `target/debug/min`.
  A `target/debug/minimal` left from an old build is stale. Don't run it.
- A box is the thing itself: its record, id, state, lifecycle and processes. A Box Type names a kind of box, such as
  session or task. A sandbox is the operating-system isolation every box runs in, which the `sandbox` crate provides.
- Code about the box should say box, as `BoxId` and `BoxRecord` do, never session or task. Some wire, on-disk and
  environment names still say session. Those keep their serialised name, and the Rust name says box with a serde
  `rename` or `alias`.
- `box` is a reserved word in Rust. A module about boxes is `boxes` or `box_<noun>`, and a type is `Box<Noun>`. A
  bare `Box` shadows `std::boxed::Box`.
- A box's behaviour should follow the settings in its spec, such as lifetime, PTY, timeout and network mode, not the
  Box Type name. Don't add new branching on session versus task where a setting can carry the difference.
- A rename of code that says session for the box should be its own pull request. Mixed into a move or a feature, it
  hides the real change from review.
- The doc comments on clap derive types are the `--help` text. Changing them changes what the user sees.
- `mip update` re-resolves the upstream pins and rewrites `locked_commit` in `minimal.toml`. Run it only when you mean
  to move the pins.
- The recipes export 150-second VM boot timeouts, because a cold guest kernel can spend 40 to 70 seconds before pid 1
  starts. Set `MINVMD_READY_TIMEOUT_SECS`, `MINIMAL_SPAWN_TIMEOUT_SECS` and `MINVMD_LIFECYCLE_BOOT_TIMEOUT_SECS` the
  same way when you boot a VM outside `just`.
- `.scratch/` is shared between recipes. Each recipe removes only its own files there, so never delete the directory
  as a whole.
- The workflows under `.github/workflows/` only schedule work. The logic is in the `justfile` and `scripts/`, and a
  new test needs no workflow change. [docs/ci-strategy.md](docs/ci-strategy.md) lists what each workflow runs.

## Rust

- Follow [docs/rust-coding-standards.md](docs/rust-coding-standards.md). Each item there is a goal with its reason.
- A public item of a library crate gets a doc comment with a one-sentence summary, and `# Errors`, `# Panics` and
  `# Safety` sections where they apply. A caller should not need to read the body to use the item.
- When you change what a crate is for, update the `description` in its `Cargo.toml`. `just crates` prints it, and
  [docs/architecture.md](docs/architecture.md) repeats it.
- Before you write a helper, search for an existing one. Put shared code in the crate that owns the concept.

## Comments

- Write few comments. A comment explains what the code cannot say: a non-obvious reason, an operating-system quirk
  or an invariant.
- A comment states a fact about the code as it is now. It never says what was decided, considered or changed, because
  that is true only until the next change and git already records it.
- Don't cite a document section from code. State the fact the comment needs, so it survives the document changing.
- Don't comment out code or keep it for later. Delete it.

## Documents

- An internal document states what is true now, in the fewest words. Don't add design history, decision records or
  session logs.
- Keep each inventory in one place. [docs/architecture.md](docs/architecture.md) owns the list of crates,
  [docs/ci-strategy.md](docs/ci-strategy.md) owns the list of workflows, and the `justfile` owns the recipes. Anywhere
  else, link that file or give the command that prints the list (`just crates`, `just --list`). A copied count or
  list goes wrong as soon as one item changes.
- Write plain, literal prose: whole sentences, present tense, one name for one thing across code, docs and logs.

## User-facing text

Everything `min`, `mip`, the daemons and the installer scripts print for a person is part of the product.
[docs/internal/cli-output.md](docs/internal/cli-output.md) gives the shape of that text.

- Every message states the current situation in plain words, or tells the user one action to take. Rewrite or remove
  a message that does neither.
- Use the words the user types and sees: commands, flags and file paths. Don't name internal components, crate names,
  RPC names or requirement IDs.
- An instruction names a command the user can run as written. If no such command exists, state the situation and stop.
- A command that takes an argument shows it. Fill in the value when the message knows it, and use a placeholder in
  angle brackets when it does not or when the value is a secret. A secret prints only where the command itself just
  issued it for the user to keep.
- Say only what the code can prove. Leave out a remedy you did not check against the code path that prints it.
- A refusal says what was refused, why, and the next step.
- A logged warning is not a message for the user. Write the message for the user by hand.
- Nothing new prints before the box shell on a healthy start. On an interactive attach the shell's first paint
  replaces it, so nobody can read it. Put the information where it stays, such as `min ls` or `min box spec`.
- A line before the shell is allowed only as a prompt that waits for a decision the command cannot continue without.
  Without a terminal, or with `--no-input`, that prompt is an immediate error that names the flag that answers it.
- An error that ends the command is not covered by the rule above. It exits non-zero and the text stays on screen.

## Commits and pull requests

- Work on a branch, never on `main`. Name it with a `feat/`, `fix/`, `docs/`, `chore/` or `refactor/` prefix.
- Commit messages follow Conventional Commits, as [docs/commit-conventions.md](docs/commit-conventions.md) describes.
  CI checks each commit and the pull request title.
- Make small commits that each build, with a subject that says what changed.
- Every change needs a code-owner review, `.github/` included.
  [docs/internal/release-pipeline.md](docs/internal/release-pipeline.md) covers releases and promotion.

## Working as a sub-agent

- Do the task you were given. If the task is wrong, or a bad design blocks it, stop and say so with a concrete
  proposal.
- Your report says what you did, what you did not do, and what you could not verify. Keep it short, and don't paste
  code or long logs into it.
