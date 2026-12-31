#!/usr/bin/env bash
#
# check-minvmd-libkrun_test.sh — test harness for scripts/check-minvmd-libkrun.sh.
#
# Fixtures are text files: `strings` prints every line of one, so a fixture
# holds exactly the paths a real binary would. Each negative asserts the
# check fails and names what is missing. Run directly or via
# `just test-shell`.

set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
script="$here/check-minvmd-libkrun.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

fails=0
krun='/home/ci/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libkrun-2.0.0/src/vmm.rs'
kvmio='/home/ci/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/kvm-ioctls-0.25.1/src/ioctls/vm.rs'

fixture() {
    local name="$1"
    shift
    printf '%s\n' "$@" >"$work/$name"
    printf '%s\n' "$work/$name"
}

# expect <label> <want-rc> <want-text|-> <args...>
expect() {
    local label="$1" want_rc="$2" want_text="$3" rc=0 out
    shift 3
    out="$("$script" "$@" 2>&1)" || rc=$?
    if [ "$rc" != "$want_rc" ]; then
        echo "FAIL: $label: rc=$rc, want $want_rc; output: $out"
        fails=$((fails + 1))
    elif [ "$want_text" != - ] && ! grep -qF -- "$want_text" <<<"$out"; then
        echo "FAIL: $label: output lacks '$want_text': $out"
        fails=$((fails + 1))
    else
        echo "ok: $label"
    fi
}

both="$(fixture both "$krun" "$kvmio" 'some other string')"
only_krun="$(fixture only-krun "$krun")"
only_kvm="$(fixture only-kvm "$kvmio")"
stub="$(fixture stub 'minvmd was built without libkrun' '/src/libkrun/src/lib.rs' 'libkrun-2.0.0 without a slash')"

expect "libkrun present" 0 "carries libkrun" "$only_krun"
expect "libkrun and KVM present, --kvm" 0 "and its KVM backend" --kvm "$both"
expect "stub" 1 "carries no libkrun" "$stub"
expect "stub, --kvm" 1 "carries no libkrun and kvm-ioctls" --kvm "$stub"
expect "KVM backend missing, --kvm" 1 "carries no kvm-ioctls" --kvm "$only_krun"
expect "libkrun missing, --kvm" 1 "carries no libkrun source" --kvm "$only_kvm"
expect "no such file" 1 "no such file" "$work/absent"
expect "no argument" 2 "usage:"
expect "two arguments" 2 "usage:" "$both" "$both"

if [ "$fails" -gt 0 ]; then
    echo "$fails case(s) failed"
    exit 1
fi
echo "all cases passed"
