# CI: what runs where

The workflows under `.github/workflows/` schedule work. The logic they run
lives in the `justfile` and `scripts/`, which are reviewed like other code. A
new test needs no workflow change: the lanes find it by its path and name, as
the test-extension section of [CONTRIBUTING.md](../CONTRIBUTING.md) describes.

## Required checks

A pull request to `main` needs these seven checks to pass: `ci-success`,
`ci-linux-native-success`, `ci-linux-kvm-success`, `ci-macos-success`,
`ci-shell-installer-success`, `pr-title` and `license/cla`. Each `-success`
check is the last job of its workflow. It passes when every job of the
workflow passed or was skipped by the path filter.

## Pull request lanes

Each lane runs on a pull request, a push and a merge queue entry for `main`
and `release/**`, unless the table says otherwise. On a pull request, a lane
runs its jobs only when the pull request changes a path in its filter.

| Workflow | Runs | Path filter | Runner |
|---|---|---|---|
| `ci.yml` | `cargo fmt --check`, `cargo clippy -D warnings`, `cargo-deny`, the dogfood `build-smoke` task, `gominimal/check`, `scripts/check-conflict-markers.sh`, and actionlint with zizmor when `.github/` changes | everything except Markdown, `docs/` and `LICENSE` | `ubuntu-latest` |
| `ci-linux-native.yml` | the workspace tests and doctests, a glibc build and the `boxinit` and `boxlaunch` tests on arm64, `scripts/session-e2e.sh` against a native `minimald`, the `minimald` `*_root_integration` tests, `scripts/bep-tpm-integration.sh` | `crates/`, `scripts/`, `.minimal/`, `vendor/gvproxy`, Cargo and toolchain files | `ubuntu-latest`, and `ubuntu-26.04-arm` for the arm64 job |
| `ci-linux-kvm.yml` | builds the static musl binaries and the initramfs, then runs the `minvmd` `*_integration` tests, `scripts/minvmd-lifecycle.sh` and `scripts/session-e2e.sh` in a KVM microVM | `crates/minvmd`, `crates/minimald`, `scripts/`, `vendor/libkrun` | `ubuntu-latest` |
| `ci-macos.yml` | `just test`, `just doctest` and clippy on `minvmd`, `scripts/zoned-macos-e2e.sh`, and the VM tests with `scripts/session-e2e.sh` on Hypervisor.framework | `crates/`, `scripts/`, `justfile`, `.minimal/minimal.toml`, `vendor/libkrun`, and not run in the merge queue | `macos-latest`, and the self-hosted Apple Silicon runners for the VM tests, for same-repository branches only |
| `ci-shell-installer.yml` | shellcheck and `scripts/install_test.sh` under sh and dash, and the AppArmor profile check | `scripts/install.sh`, `scripts/install_test.sh`, `scripts/install-apparmor-profile.sh`, `packaging/apparmor` | `ubuntu-latest`, `macos-latest` |
| `ci-kani.yml` | `scripts/kani.sh` proofs, not required | the crates with Kani harnesses, for `main` only and not in the merge queue | `ubuntu-latest` |
| `ci-verus.yml` | `scripts/verus.sh` proofs, not required | `crates/netcore`, `crates/netcore-lock`, `crates/boxplan` and `crates/boxplan-lock`, for `main` only and not in the merge queue | `ubuntu-latest` |
| `pr-title.yml` | checks the title against Conventional Commits | none, and runs on pull requests and the merge queue only | `ubuntu-latest` |
| `commitlint.yml` | commitlint on each commit, not required | pull requests to `main` only | `ubuntu-latest` |
| `spec-lint.yml` | the gominimal/foundry spec linter on changed specs, not required | `docs/specs/`, pull requests only | `ubuntu-latest` |
| `cancel-closed-pr-runs.yml` | `scripts/cancel-closed-pr-runs.sh`, which cancels the unfinished `pull_request` runs of a merged or closed pull request, not required | none, and runs on `pull_request_target: closed` only | `ubuntu-latest` |

## Scheduled

| Workflow | When | Runs |
|---|---|---|
| `nightly-tests.yml` | 06:00 UTC | advisories with `cargo-deny`, a 10-run soak on KVM with `scripts/soak-session-e2e.sh`, a stress run of 6 parallel sessions with `scripts/stress-session-e2e.sh` that is known to fail and does not block, the installer and macOS lanes, `cargo hack` for the MSRV, miri on `switch`, Kani on the newest release, the workspace tests on beta, nightly and updated dependencies, cargo-machete with zizmor, and `metrics.yml`. It releases nothing. |
| `nightly.yml` | 10:00 UTC | `release.yml` for the newest `main` commit, then moves the `nightly` channel to it |
| `prune-releases.yml` | 04:17 UTC, Monday and Friday | `scripts/prune-releases.sh` |

## Manual and release

| Workflow | Runs |
|---|---|
| `release.yml` | builds, signs and stages the release binaries for Linux amd64 and arm64 and macOS arm64, then smoke-tests them with `scripts/session-e2e.sh` on Linux amd64, natively and under KVM, and on macOS |
| `stage-release.yml`, `cut-minor.yml`, `promote.yml`, `merge-back.yml`, `backport.yml`, `docs-hotfix.yml` | release lines, channels and the public docs, as [release-pipeline.md](internal/release-pipeline.md) describes |
| `metrics.yml` | `just metrics full`, and publishes the snapshot from `main` |
