# Contributing to Minimal (https://github.com/gominimal/minimal)

Thank you for your interest in contributing! This project is developed by **Minimal.dev Software Inc.** and released under the [Apache License 2.0](./LICENSE).

We welcome contributions of all kinds — bug reports, documentation improvements, features, and feedback. This document explains how to contribute and what you need to know about our Contributor License Agreement (CLA).

## TL;DR

1. Fork the "main" branch and commit your changes to your fork
2. Submit your PR as normal
3. Before we can accept your pull request, you'll need to sign our **Contributor License Agreement (CLA)**.
4. This happens automatically on your first PR — a bot will comment with a link. It takes about 30 seconds.

## Commit messages

This repository uses [Conventional Commits v1.0.0](https://www.conventionalcommits.org/en/v1.0.0/),
enforced in CI by **commitlint**. See [docs/commit-conventions.md](docs/commit-conventions.md)
for the full standard, types, scopes, and examples.
Run `just hooks` once per clone. It installs the local twin of that gate as the
`commit-msg` hook, which refuses an over-long line before the commit exists.

The most common trip-up: a commit has **one type**, and multiple scopes go
*inside* the parentheses — `type(scope-a,scope-b): summary`, **not**
`type(scope-a),scope-b:` (the latter makes commitlint read an empty type and
fails the check).


## Building and testing

Minimal is a Cargo workspace. Build and test it with the `just` recipes. Each
recipe selects the crates that build on your operating system. The full
workspace does not build on macOS, because the sandbox stack of `minimald` is
Linux-only. On macOS the recipes build `minvmd`, `boxes` and `bep`, and
`just test-cross` covers the Linux-only crates.

```shell
just ci      # the full pre-PR gate: fmt, clippy, cargo-deny, tests, doctests
just test    # run the test suite
just clippy  # lint
just minimal-cli  # build the min CLI
just minvmd-build # build minvmd
```

`just --list` prints every recipe. `just preflight` checks the host for the
tools a build needs. On Linux, install
`build-essential openssl pkg-config libssl-dev git protobuf-compiler`.
A debug build writes the binaries to
`target/debug/{min,mip,minimald,minvmd}`. On Linux, `just minvmd-build` writes
`minvmd` to `target/<arch>-unknown-linux-musl/debug/` instead, where `<arch>`
is `x86_64` or `aarch64`. A release build writes them to `target/release/`. Building the whole package registry needs 8 cores and at
least 16 GB of RAM.

On Linux amd64 and arm64, `just ci` builds, lints and tests the whole
workspace. On macOS arm64, `just test-cross` cross-compiles the Linux-only
crates to musl in Docker and tests them. Its first run compiles under
emulation and can take an hour. It needs a running Docker daemon and the
x86_64 Linux toolchain, which rustup installs on an arm64 Mac only with
`--force-non-host`. `just preflight` checks for both.

### Ubuntu 24.04 and later

A box on the `local` provider runs in an unprivileged user namespace. Ubuntu
24.04 blocks those by default
(`kernel.apparmor_restrict_unprivileged_userns=1`), so every box fails at
`uid_map` with `Operation not permitted`. Install the AppArmor profile that
grants `minimald` the `userns` permission:

```shell
sudo scripts/install-apparmor-profile.sh              # installed binary
sudo scripts/install-apparmor-profile.sh --path "$PWD/target/debug/minimald"   # dev build
```

`--path` replaces the paths that an earlier run attached. When you attached the
profile to another binary before, such as `mip`, give every `--path` in the same
command, with the development `minimald` path among them.

The install script offers to do this step. To do it later, run
`min finalize-install`.
`min finalize-install --show` names what it changes. See
[Linux host setup](docs/reference/linux-host-setup.md).

### What Minimal is built from

The client, the daemon and the VM manager are written in Rust.
[libkrun](https://github.com/libkrun/libkrun) runs the VM, which boots a
custom Linux kernel image and an Alpine Linux root file system.
[Packages](https://github.com/gominimal/pkgs/) are glibc-based. Minimal's
build servers build them from their canonical sources.

### Before you open a pull request

Run the full gate:

```shell
just ci
```

It runs the same gates as the PR lanes: fmt, clippy, cargo-deny, the test
suite and the doctests. On Linux it also runs the `#[ignore]` tests that can
run locally, through `just test-ignored`. Some of those tests need extra setup
and return early without it. The own-IP tap test, for example, runs its body
only when `MINIMALD_NETNS_TEST` is set. The native CI lane sets that variable and
runs the tests that need it. The
gate also runs `just clippy-strict`, which applies a stricter lint set to the
lines your branch changed. Run that recipe on its own to see only those
findings.
On macOS, `just ci` tests only the crates that build on macOS. Also run
`just test-cross` there. It tests the Linux-only crates, such as `minimald`,
through `cross`. If your change touches the VM or daemon path,
also run `just e2e` (the session proof), `just test-vm` (the VM integration
harnesses) or both.

## Documentation

User docs live in `docs/guide`, `docs/how-to`, `docs/concepts` and
`docs/reference`. The site at [minimal.dev/docs](https://minimal.dev/docs)
copies them at each promote, so a change reaches the site with the next
promoted release. Tests in `crates/minimal/src/tests.rs` and
`crates/mfile/src/lib.rs` read some pages by path and check their text. When
you rename a page or change a heading, search those two files for the path of
the page.

## Coding standards

Rust coding standards are documented in [docs/rust-coding-standards.md](docs/rust-coding-standards.md).

## CI and the test-extension contract

The CI layer is **frozen**: do not edit `.github/workflows/`. It is a thin
scheduler over the tests, `scripts/`, and the `justfile` — all reviewed like any
other code. The `.github/` tree is CODEOWNER-gated (the minimalists team owns the
repo), so workflow edits need an owner review no matter who authored them.
[docs/ci-strategy.md](docs/ci-strategy.md) lists the required checks and what each workflow runs.

**Adding a test never requires a CI change** — the matching lane discovers it by
where it lives and what it is named:

| Test kind | Where it goes | How CI runs it | Local command |
|---|---|---|---|
| Unit | `#[cfg(test)]` next to the code | every lane's core-tests suite | `just test` (macOS: `just test-cross` adds the Linux-only crates) |
| In-process integration | `crates/<crate>/tests/*.rs` | same core-tests suite | `just test` (macOS: `just test-cross` adds the Linux-only crates) |
| Doctest | `///` examples in lib code | `cargo test --workspace --doc` | `just doctest` |
| **Integration harness** — needs a real VM / kernel / netns | `crates/<crate>/tests/*_integration.rs` (add `_root` → `*_root_integration.rs` if it needs `CAP_NET_ADMIN`) | the KVM / macOS / native lanes **auto-discover it by suffix**, no CI edit: the non-root step runs `binary(/_integration$/) and not binary(/_root_integration$/)` and the `sudo` step runs `binary(/_root_integration$/)` (the `and not` matters — `_root_integration` also ends in `_integration`) | `just test-vm` (root proofs: `just test-root-integration`) — running a harness binary by hand needs `MINVMD_E2E=1`, the `MINVMD_*` artifact paths, and `--include-ignored`, or every test self-skips green |
| **End-to-end** — drives the `minimal` CLI through the whole system | a script under `scripts/` (e.g. `session-e2e.sh`) | native / KVM / macOS lanes call the script | `just e2e` (VM-backed; wraps `scripts/session-e2e.sh`) or `just e2e-native` (Linux, no VM) |

The line between the last two rows: **does the test drive the `minimal` CLI
through a full user workflow across the whole system?** If yes it is an
*end-to-end* proof and lives as a script; otherwise — even if it boots a VM — it
is an *integration* harness and lives as a `*_integration.rs` file. A new
`*_integration.rs` is picked up by every matching lane with zero workflow edit,
and a per-crate naming guard (a normal unit test) fails CI if a harness is
misnamed, so it can never silently drop out of a lane.

When a genuinely new *kind* of check is needed, add it to `scripts/` or the
`justfile` (reviewed code) and let the lane call it — never by growing the YAML.

## Why do we require a CLA?

A CLA is a standard instrument in many large open source projects (the Apache Software Foundation, Google, Microsoft, the CNCF, and many others all require one). It clearly defines the terms under which intellectual property has been contributed. By having these instruments in place, it supports the growth and  sustainability of this open source project.

Full text: [ICLA](./legal/ICLA.md) · [CCLA](./legal/CCLA.md)

## Individual vs. Corporate

- **Contributing as yourself, on your own time, with code you own?** Sign the **Individual CLA (ICLA)**. The bot will walk you through it.
- **Contributing as part of your job, or with code your employer might own?** Your employer needs to sign the **Corporate CLA (CCLA)** and list you as an authorized contributor. Then you'll also sign the ICLA. If you're unsure whether your employer has rights to your contribution, it's worth a conversation with them before contributing. Email **security@minimal.dev** if you need help getting a CCLA in place.

## How signing works

We use [CLA Assistant](https://cla-assistant.io/). When you open your first pull request:

1. A bot will comment with a link to the CLA.
2. Click the link, review the document, and click "I Agree" after signing in with your GitHub account.
3. The bot will re-check your PR and mark the CLA status as satisfied.
4. Once signed, you're covered for all future contributions to any of our repositories.

Your signature record (GitHub username, email, timestamp, CLA version) is stored and available for your records.

## Development workflow

1. Fork the repository.
2. Create a feature branch: `git checkout -b your-feature-name`.
3. Make your changes. Add tests where appropriate.
4. Ensure the existing tests still pass.
5. Commit following [Conventional Commits](#commit-messages) (enforced in CI by commitlint); "why" is more useful than "what."
6. Push to your fork and open a pull request against `main`.
7. Sign the CLA if prompted.

## What we look for in contributions

- **Small, focused PRs.** Easier to review, faster to merge.
- **Tests.** New behavior needs tests. Bug fixes should include a regression test.
- **Discuss before large changes.** For anything substantial, please open an issue first so we can align on design.

## Reporting security issues

Please do **not** file security issues as public GitHub issues. Email **security@minimal.dev** instead. We'll respond within 5 business days.

## Code of Conduct

This project follows the [Contributor Covenant](https://www.contributor-covenant.org/). By participating, you agree to uphold it.

## Questions?

Open a discussion, file an issue, or email **security@minimal.dev**.
