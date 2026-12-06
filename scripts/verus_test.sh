#!/usr/bin/env bash
#
# verus_test.sh — test harness for the guards in scripts/verus.sh and for
# scripts/verus-seeds.sh.
#
# The Verus lane runs with VERUS_SEED and VERUS_Z3_PATH unset, so it never
# reaches either guard. This runs the real verus.sh against a stub `verus` on
# PATH that prints the pinned version and records the arguments of each run:
# a refusal must exit 1 with its message and never run Verus; an acceptance
# must reach the run, with the seed, when one is set, passed as
# `--smt-option smt.random_seed=N`. The stub's run always reports a count that
# is not the pinned one, so verus.sh fails after it and never reaches the
# locks: "reached the run" is the acceptance. A stub `uname` makes verus.sh take
# its not-x86-64-Linux path, so the release's file digests, which no stub can
# match, are not checked here; the guards come before that check. No Verus, no
# cargo. Run directly or via `just test-shell`.

set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
script="$here/verus.sh"
version="$(sed -n 's/^VERUS_VERSION="\(.*\)"$/\1/p' "$script")"
[ -n "$version" ] || { echo "FAIL - cannot read VERUS_VERSION from $script"; exit 1; }

root="$(mktemp -d 2>/dev/null || mktemp -d -t minimal-verustest)"
root="$(cd "$root" && pwd -P)"
trap 'rm -rf "$root"' EXIT

pass=0 fail=0
ok()  { pass=$((pass + 1)); printf 'ok   - %s\n' "$*"; }
bad() { fail=$((fail + 1)); printf 'FAIL - %s\n' "$*"; }

# The release as it unpacks: verus and its z3 side by side. PATH reaches verus
# through a symlink in another directory, as an install that links the
# launcher into ~/.local/bin does, and that directory holds a z3 of its own:
# "beside verus" means beside the file the link resolves to.
mkdir -p "$root/release" "$root/bin" "$root/other"
cat >"$root/release/verus" <<EOF
#!/bin/sh
if [ "\$1" = --version ]; then
    echo "Verus"
    echo "  Version: $version"
    exit 0
fi
{ echo "run"; for a in "\$@"; do echo "\$a"; done; } >>"\$VERUS_STUB_LOG"
echo "verification results:: 0 verified, 1 errors"
EOF
chmod +x "$root/release/verus"
printf 'the z3 of the release\n' >"$root/release/z3"
ln -s ../release/verus "$root/bin/verus"
printf 'another z3\n' >"$root/bin/z3"
printf 'another z3\n' >"$root/other/z3"
ln -s "$root/release/z3" "$root/z3-link"
printf '#!/bin/sh\necho Stub\n' >"$root/bin/uname"
chmod +x "$root/bin/uname"

# run <stub log> [VAR=value ...]: verus.sh with only the variables named set.
run() {
    local log="$1"
    shift
    : >"$log"
    env -u VERUS_SEED -u VERUS_Z3_PATH -u VERUS_RLIMIT PATH="$root/bin:$PATH" \
        VERUS_STUB_LOG="$log" "$@" "$script" >"$root/out" 2>&1
}

# refused <description> <words> VAR=value...: exit 1, the words, and no run of Verus.
refused() {
    local what="$1" words="$2" got=0
    shift 2
    run "$root/argv" "$@" || got=$?
    if [ "$got" != 1 ]; then
        bad "$what: exit $got, want 1: $(cat "$root/out")"
    elif ! grep -qF -- "$words" "$root/out"; then
        bad "$what: exit 1, but not with '$words': $(cat "$root/out")"
    elif [ -s "$root/argv" ]; then
        bad "$what: refused, but only after Verus ran"
    else
        ok "$what"
    fi
}

# reached <description> <seed or -> VAR=value...: verus.sh ran Verus once, with
# that seed (- for none), and failed only on the stub's count.
reached() {
    local what="$1" seed="$2" got=0 runs args
    shift 2
    run "$root/argv" "$@" || got=$?
    runs="$(grep -c '^run$' "$root/argv" || true)"
    args="$(tr '\n' ' ' <"$root/argv")"
    if [ "$runs" != 1 ]; then
        bad "$what: Verus ran $runs times, want 1: $(cat "$root/out")"
    elif ! grep -qF 'FAILED (exit 0): verification results:: 0 verified, 1 errors' "$root/out"; then
        bad "$what: did not fail on the stub's count: $(cat "$root/out")"
    elif [ "$seed" = - ] && grep -q 'smt' "$root/argv"; then
        bad "$what: no seed was set, and Verus was given one: $args"
    elif [ "$seed" != - ] && ! grep -A1 -x -- '--smt-option' "$root/argv" | grep -qx "smt.random_seed=$seed"; then
        bad "$what: Verus was not given --smt-option smt.random_seed=$seed: $args"
    elif ! grep -qx -- '--no-cheating' "$root/argv"; then
        bad "$what: Verus ran without --no-cheating: $args"
    else
        ok "$what"
    fi
}

seed_words='a seed is one to nine digits'
reached "both unset: Verus runs, at z3's default seed" -
reached "an empty VERUS_SEED is no seed" - VERUS_SEED=
reached "VERUS_SEED=7 reaches Verus as --smt-option smt.random_seed=7" 7 VERUS_SEED=7
reached "a nine-digit seed is accepted" 123456789 VERUS_SEED=123456789
refused "VERUS_SEED=abc is refused" "$seed_words" VERUS_SEED=abc
refused "a ten-digit seed is refused" "$seed_words" VERUS_SEED=1234567890
refused "VERUS_SEED='1;x' is refused" "$seed_words" 'VERUS_SEED=1;x'
refused "VERUS_SEED='1 --x' is refused" "$seed_words" 'VERUS_SEED=1 --x'
refused "a negative seed is refused" "$seed_words" VERUS_SEED=-1

z3_words='is not the z3 beside Verus'
reached "VERUS_Z3_PATH naming the release's z3 by absolute path is let through" - \
    VERUS_Z3_PATH="$root/release/z3"
reached "VERUS_Z3_PATH naming it through a symlink is let through" - VERUS_Z3_PATH="$root/z3-link"
refused "the z3 beside the link on PATH, not beside verus itself, is refused" "$z3_words" \
    VERUS_Z3_PATH="$root/bin/z3"
refused "another z3 is refused" "$z3_words" VERUS_Z3_PATH="$root/other/z3"
refused "a z3 that does not exist is refused" "$z3_words" VERUS_Z3_PATH="$root/none/z3"
refused "a set but empty VERUS_Z3_PATH is refused" "$z3_words" VERUS_Z3_PATH=
# A relative path, run from the directory where it does name the release's z3:
# refused all the same, since verus runs in the crate's directory and would
# resolve it there.
got=0
(cd "$root" && run "$root/argv" VERUS_Z3_PATH=release/z3) || got=$?
if [ "$got" = 1 ] && grep -qF "$z3_words" "$root/out" && [ ! -s "$root/argv" ]; then
    ok "a relative VERUS_Z3_PATH is refused from the directory it resolves in"
else
    bad "a relative VERUS_Z3_PATH run from $root: exit $got: $(cat "$root/out")"
fi

# verus-seeds.sh through the real verus.sh: six runs, at rlimit 0.2, seeds 1 to
# 6 in order, and a failure (the stub's count fails each) names every seed.
got=0
env -u VERUS_SEED -u VERUS_Z3_PATH -u VERUS_RLIMIT PATH="$root/bin:$PATH" VERUS_STUB_LOG="$root/seeds" \
    "$here/verus-seeds.sh" >"$root/out" 2>&1 || got=$?
seen="$(grep -A1 -x -- '--smt-option' "$root/seeds" | grep '^smt.random_seed=' | tr '\n' ' ' || true)"
limits="$(grep -A1 -x -- '--rlimit' "$root/seeds" | grep -vx -- '--rlimit' | grep -v '^--$' | sort -u | tr '\n' ' ' || true)"
if [ "$seen" != "smt.random_seed=1 smt.random_seed=2 smt.random_seed=3 smt.random_seed=4 smt.random_seed=5 smt.random_seed=6 " ]; then
    bad "verus-seeds.sh: Verus saw seeds '$seen', want 1 to 6 in order"
elif [ "$limits" != "0.2 " ]; then
    bad "verus-seeds.sh: Verus ran at rlimit '$limits', want only 0.2"
elif [ "$got" != 1 ] || ! grep -qF 'FAILED at rlimit 0.2 with seed(s): 1 2 3 4 5 6' "$root/out"; then
    bad "verus-seeds.sh: exit $got, want 1 naming every seed: $(cat "$root/out")"
else
    ok "verus-seeds.sh runs verus.sh at rlimit 0.2 with seeds 1 to 6 and fails naming each failed seed"
fi

# verus-seeds.sh against a verus.sh of its own (a copy beside a stub): it
# passes only when every seed passes, and names exactly the seeds that fail.
mkdir -p "$root/tree/scripts"
cp "$here/verus-seeds.sh" "$root/tree/scripts/verus-seeds.sh"
cat >"$root/tree/scripts/verus.sh" <<'EOF'
#!/bin/sh
echo "$VERUS_RLIMIT $VERUS_SEED" >>"$SEEDS_LOG"
case " $SEEDS_FAIL " in *" $VERUS_SEED "*) exit 1 ;; esac
EOF
chmod +x "$root/tree/scripts/verus.sh" "$root/tree/scripts/verus-seeds.sh"
seeds() { # <seeds that fail> <exit> <words> <description>
    local got=0
    : >"$root/seeds-log"
    SEEDS_FAIL="$1" SEEDS_LOG="$root/seeds-log" "$root/tree/scripts/verus-seeds.sh" >"$root/out" 2>&1 || got=$?
    if [ "$got" != "$2" ] || ! grep -qF -- "$3" "$root/out"; then
        bad "$4: exit $got, want $2 with '$3': $(cat "$root/out")"
    elif [ "$(tr '\n' ' ' <"$root/seeds-log")" != "0.2 1 0.2 2 0.2 3 0.2 4 0.2 5 0.2 6 " ]; then
        bad "$4: not every seed was run, at 0.2: $(tr '\n' ' ' <"$root/seeds-log")"
    else
        ok "$4"
    fi
}
seeds "" 0 'every seed passed at rlimit 0.2' "verus-seeds.sh passes when every seed passes"
seeds "4" 1 'with seed(s): 4' "verus-seeds.sh fails on one failed seed, and still runs the rest"
seeds "1 6" 1 'with seed(s): 1 6' "verus-seeds.sh names each failed seed"

printf '%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
