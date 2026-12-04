#!/usr/bin/env bash
# Lint every shell script under scripts/ with shellcheck.
#
# WHY THIS EXISTS
# ---------------
# The frozen `ci-shell-installer.yml` shellcheck job only lints
# `scripts/install.sh` and `scripts/install_test.sh`; every other script in
# this directory was unchecked, so a PR touching them reported a misleading
# "skipping" shellcheck context (issue #899). Widening that job means editing
# `.github/workflows/`, which is CODEOWNER-gated and frozen. Instead this
# harness lints the whole directory and is picked up by CI through a
# convention-discovered workspace test (crates/common/tests/shell_lint.rs) and
# the `just lint-shell` recipe — the reviewed-code extension point CI schedules
# over (docs/ci-strategy.md §10).
#
# Dialect is taken from each script's own shebang (shellcheck auto-detects it),
# matching the `apparmor` job's shebang-based `shellcheck` call. install.sh and
# install_test.sh carry `#!/bin/sh`, so they are still linted as strict POSIX
# sh here, in addition to the dedicated frozen gate.
#
# When shellcheck is not installed this skips with a clear message and exits 0,
# so local runs on machines without it (and CI lanes that lack it) do not hard
# fail. Pass --strict, or set LINT_SHELL_STRICT=1, to make a missing shellcheck
# an error instead. The primary Linux CI lane (ubuntu-latest) ships shellcheck,
# so the gate runs for real there and fails on findings.
set -euo pipefail

strict="${LINT_SHELL_STRICT:-0}"
case "${1:-}" in
    --strict) strict=1 ;;
    "") ;;
    *) echo "usage: $0 [--strict]" >&2; exit 2 ;;
esac

# Resolve the repo's scripts/ directory relative to this file, so the harness
# works regardless of the caller's working directory.
here="$(cd "$(dirname "$0")" && pwd)"

if ! command -v shellcheck >/dev/null 2>&1; then
    msg="shellcheck not installed"
    if [ "$strict" = "1" ]; then
        echo "lint-shell: $msg (strict mode)" >&2
        exit 1
    fi
    echo "lint-shell: $msg — skipping static check" >&2
    exit 0
fi

# Recurse: scripts/metrics/ and scripts/lib/ hold shell too, and a script
# nobody lints is the one that breaks in the nightly.
files=()
while IFS= read -r f; do
    [ -e "$f" ] || continue
    # Only lint files that actually declare a shell interpreter.
    read -r shebang <"$f" || true
    case "$shebang" in
        '#!'*sh*) files+=("$f") ;;
    esac
done < <(find "$here" -name '*.sh' -type f | sort)
checked=${#files[@]}

# The linter is single-threaded and one script (session-e2e.sh) takes most of
# the time, so run the files side by side: the lint takes as long as the
# slowest file rather than the sum. Each file's output goes to its own file and
# is printed in order afterwards, so the report does not interleave.
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
jobs_max="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)"
i=0
# The pid of job N is pids[N]. At the limit, wait for the oldest job that has
# not been waited for yet. `wait -n` would free a slot sooner, but it needs
# Bash 4.3 and macOS ships 3.2, where it fails at once and would spin here.
pids=()
waited=0
for f in "${files[@]}"; do
    # SC2336/SC2337 are checks newer shellcheck releases added (cp -r, and
    # grep -q at the end of a pipe under pipefail). They flag long-standing
    # idioms across the scripts, so they are excluded to keep the gate stable
    # across shellcheck versions.
    (
        if shellcheck --exclude=SC2336,SC2337 "$f" >"$out/$i.log" 2>&1; then
            : >"$out/$i.ok"
        fi
    ) &
    pids[i]=$!
    i=$((i + 1))
    if [ $((i - waited)) -ge "$jobs_max" ]; then
        # A job's own status is always 0; its result is the .ok marker.
        wait "${pids[waited]}" || true
        waited=$((waited + 1))
    fi
done
wait

failed=0
for ((i = 0; i < checked; i++)); do
    cat "$out/$i.log"
    [ -e "$out/$i.ok" ] || failed=$((failed + 1))
done

if [ "$checked" -eq 0 ]; then
    # Discovery broke (moved scripts, wrong $here) — never pass green having
    # linted nothing; that is the exact false-signal this harness exists to end.
    echo "lint-shell: found no scripts to check under $here" >&2
    exit 1
fi
if [ "$failed" -gt 0 ]; then
    echo "lint-shell: $failed of $checked script(s) failed shellcheck" >&2
    exit 1
fi
echo "lint-shell: $checked script(s) passed shellcheck"
