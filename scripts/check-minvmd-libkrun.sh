#!/usr/bin/env bash
#
# check-minvmd-libkrun.sh — a minvmd binary must carry the libkrun VMM.
#
# WHY: minvmd compiles libkrun (the crates.io `libkrun` crate) only when its
# `libkrun` feature is on and the target is one libkrun runs on; anywhere
# else build.rs selects a stub that builds, links, and then refuses every VM
# boot. A stub passes every check that does not boot a VM, so the jobs that
# ship minvmd run this on the binary they ship.
#
# The evidence is libkrun's own source paths, which Rust keeps in the
# binary's read-only data for panic locations, stripped release builds
# included: `libkrun-<version>/` for the VMM and, with --kvm, also
# `kvm-ioctls-<version>/` for the Linux KVM backend. A stub compiles
# neither crate, so it carries neither path.
#
# awk reads the whole `strings` stream: a `strings | grep -q` pipe would
# SIGPIPE strings at the first match, and under pipefail a passing check
# would read as a failure.
#
# Usage: scripts/check-minvmd-libkrun.sh [--kvm] <minvmd-binary>

set -euo pipefail

usage="usage: check-minvmd-libkrun.sh [--kvm] <minvmd-binary>"
kvm=0
if [ "${1:-}" = --kvm ]; then
    kvm=1
    shift
fi
[ "$#" -eq 1 ] || { echo "$usage" >&2; exit 2; }
bin="$1"
[ -f "$bin" ] || { echo "::error::$bin: no such file" >&2; exit 1; }

counts="$(strings -a "$bin" | awk '
    /(^|\/)libkrun-[0-9]+\.[0-9]+\.[0-9]+\// { k++ }
    /(^|\/)kvm-ioctls-[0-9]+\.[0-9]+\.[0-9]+\// { v++ }
    END { print k + 0, v + 0 }')"
read -r krun kvmio <<<"$counts"

missing=""
[ "$krun" -gt 0 ] || missing="libkrun"
if [ "$kvm" = 1 ] && [ "$kvmio" -eq 0 ]; then
    missing="${missing:+$missing and }kvm-ioctls"
fi
if [ -n "$missing" ]; then
    echo "::error::$bin carries no $missing source paths: a stub minvmd, which refuses every VM boot" >&2
    exit 1
fi
if [ "$kvm" = 1 ]; then
    echo "minvmd OK: $bin carries libkrun and its KVM backend"
else
    echo "minvmd OK: $bin carries libkrun"
fi
