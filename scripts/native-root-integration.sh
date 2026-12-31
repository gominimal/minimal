#!/usr/bin/env bash
# Run the tests that make real namespaces, interfaces and boxes on this
# Linux host, with no VM:
#   - minimald's *_root_integration.rs binaries, found by name;
#   - minimald's nsenter proofs, the two that need root under sudo;
#   - the box launcher's tests, in boxlaunch, minimald and sandbox.
#
# They are #[ignore]d, or skip on a host that cannot run them, so a plain
# `cargo nextest run` passes without their bodies. Here a launcher test that
# would skip fails (BOXLAUNCH_NO_SKIP).
#
# Needs unprivileged user namespaces, sudo without a prompt, util-linux, and
# the pinned gvproxy at GVPROXY_BIN (scripts/fetch-gvproxy.sh). Run it as an
# ordinary user. As root it runs only what root can, and says so: root cannot
# map a box onto its own ids.
#
# The CI lane ci-linux-native runs this script; `just test-root-integration`
# runs it here.
set -euo pipefail

cd "$(dirname "$0")/.."

if [[ "$(uname -s)" != Linux ]]; then
    echo "error: these tests need Linux" >&2
    exit 1
fi
if [[ ! -x "${GVPROXY_BIN:-}" ]]; then
    echo "error: GVPROXY_BIN names no executable; fetch it with scripts/fetch-gvproxy.sh" >&2
    exit 1
fi

# --no-tests=fail: a filter that matches nothing is broken, not green.
run() {
    echo "== $1"
    shift
    cargo nextest run --locked --profile ci --no-tests=fail "$@"
}

# A test only an ordinary user can run.
run_as_user() {
    if ((EUID == 0)); then
        echo "== NOT RUN as root, run this script as an ordinary user for it: $1"
        return
    fi
    run "$@"
}

# The test binary runs under sudo; cargo and its target directory stay the
# user's. The variables are named on the command line so that a sudo policy
# that drops the environment cannot turn a test into a skip.
host="$(rustc -vV | sed -n 's/^host: //p')"
runner="CARGO_TARGET_$(tr 'a-z-' 'A-Z_' <<<"$host")_RUNNER"
run_as_root() {
    (
        export "$runner=sudo -E env MINIMALD_NSENTER_TEST=1 BOXLAUNCH_NO_SKIP=1"
        run "$@"
    )
}

export BOXLAUNCH_NO_SKIP=1

MINIMALD_NETNS_TEST=1 run "minimald root integration proofs" \
    -p minimald --run-ignored all -E 'binary(/_root_integration$/)'

# The two proofs that need root give their box a range of ids.
MINIMALD_NSENTER_TEST=1 run_as_user "minimald nsenter proofs" \
    -p minimald --run-ignored all \
    -E 'binary(=nsenter_integration) - test(/with_an_id_range/)'
run_as_root "minimald nsenter proofs that need root" \
    -p minimald --run-ignored all \
    -E 'binary(=nsenter_integration) & test(/with_an_id_range/)'

run_as_user "minimald tests that launch a box" \
    -p minimald --lib \
    -E 'test(/a_named_(program_under_its_init|first_process)_/) + test(/::an_ended_boxs_processes_are_not/)'

# Left out: the tests that need a cgroup this user may write below, and the
# ones that need clone3's auto-kill flag. A hosted runner has neither.
run_as_user "box launcher tests" \
    -p boxlaunch -E 'binary(launch) - test(/cgroup/) - test(/auto_kill/)'
run_as_root "box launcher tests that need root" \
    -p sandbox \
    -E 'test(=launch_plan::tests::a_box_whose_tap_is_moved_in_starts_with_it)'
