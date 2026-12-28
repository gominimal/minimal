#!/usr/bin/env sh
# Run Verus over the verified crates and compare each result with the count
# pinned below.
#
# Verus proves that functions meet the specifications written beside them
# (crates/netcore/README.md, crates/boxplan/README.md). After netcore's proofs
# the same run's account of the crate is checked against its two locks
# (crates/netcore-lock/README.md): a changed claim fails here, not only a
# failed proof. boxplan's locks and controls are held by a tool that is not
# published yet (crates/boxplan-lock/README.md), so for boxplan this script
# checks the proofs and the count and nothing else. The specification and
# proof code is under
# `cfg(verus_keep_ghost)`, which only Verus sets, so no other lane compiles it:
# without this script a change can break a proof and every other check passes.
#
# Install: a release from https://github.com/verus-lang/verus/releases at
# EXACTLY the version below, unpacked with `verus` on PATH, and the Rust
# toolchain that release names (`verus --version` prints it; rustup installs
# it). Pin exactly: the verified count and the proofs' resource use both move
# between releases.
#
# The rule (the same as scripts/kani.sh): a crate with Verus contracts has an
# `expect` line here and a path in .github/workflows/ci-verus.yml's filter, in
# the same change that adds the contracts.
#
# A count is pinned after a green run. It says how many items were checked and
# is not a measure of what the contracts say. A change that adds or removes a
# verified function changes the count on purpose, in the same commit.
#
# Verus runs with --no-cheating, the mode its guide recommends: Verus itself
# refuses assume and admit, external_body, assume_specification and
# assume_termination, in any spelling of the source. What that mode does not
# see (a function made external, an attribute or a contract dropped or
# weakened) a crate's locks catch where this script checks them, which today
# is for netcore: the account's list of checked functions and the statements'
# text.
#
# Fails closed: a missing tool, another version, no summary line, any error,
# or any other count is a failure.

set -eu

# Not read from the environment: the workflow installs the release it names,
# and a pin that differs from this one fails here.
VERUS_VERSION="0.2026.11.02.8bf68ee"
# The default resource limit is 10. The lane runs at 0.3: the proofs are kept
# passing there, and each change is also checked at 0.2 with six solver seeds
# before it lands, so a proof that has drifted fails here long before it
# would at the default.
#
# The solver matters as much as Verus: every result so far was produced with
# z3 4.16.0, the solver the packaged Verus is pointed at. Another z3 can change
# both what passes and the margin.
VERUS_RLIMIT="${VERUS_RLIMIT:-0.3}"
# A tighter limit may be asked for (the seeds check runs 0.2); a looser one may
# not, so a run cannot pass by giving the solver more room than the lane does.
if ! awk -v r="$VERUS_RLIMIT" 'BEGIN { exit !(r + 0 > 0 && r + 0 <= 0.3) }'; then
    echo "verus.sh: VERUS_RLIMIT=$VERUS_RLIMIT: the lane allows 0.3 or less, and more than 0" >&2
    exit 1
fi

root="$(cd "$(dirname "$0")/.." && pwd)"
failed=0

if ! command -v verus >/dev/null 2>&1; then
    echo "verus.sh: verus is not on PATH (want $VERUS_VERSION)" >&2
    exit 1
fi
have="$(verus --version 2>&1 | sed -n 's/^ *Version: *//p' | head -n 1)"
if [ "$have" != "$VERUS_VERSION" ]; then
    echo "verus.sh: found Verus '$have', want exactly '$VERUS_VERSION'" >&2
    exit 1
fi
# A version string says what a build calls itself. On x86-64 Linux, where the
# lane runs, every file of the release is also held to its digest: verus,
# rust_verify, the libraries, vstd and the z3 it ships, so a patched or rebuilt
# copy that keeps the name fails here. The digests are of the files in
# verus-$VERUS_VERSION-x86-linux.zip, whose own digest ci-verus.yml checks.
VERUS_FILES_SHA256='c2a647bc0376f9de2d1598c387ab75ffc26c9862e0d19ba295a3954fce47d5dd  cargo-verus
d56f6390294f8fc8555b9925e987901ab97640df099f8acbd1f3827eb7e87ab5  libverus_builtin_macros.so
ee983b2ec154ab2f3f6647d338a30b883666e84e51eabc8cb70289344e0b6eea  libverus_builtin.rlib
bc4564c0d3e0bbfce61b32e4da55abbefd2087317ebb54701d05da16744189e2  libverus_state_machines_macros.so
944ce074363c908c78065c2d30071c07199de5201433e3e08735d7de18f677de  libvstd.rlib
30d4325219c3d84b8d7512087a9068939687f740409d2bcf25cdc3174adb19c6  rust_verify
bb4c4ccde2d4e8f3828f9a64ad0834908c0416e3fe54292faff2f8bbf7669705  version.json
1208c995c8e5244577693eba311d34bc2050c4acf984e10c4c7baf2003abff14  verus
d1cb177bedae2c0b7a4f1a296682fce0d159390e276fcfb0fb8b96235760cb9b  vstd.vir
e583c4186a45e72411fa2cb2048401eed03f0f8e5f24694676a8f6271a50b765  z3'
if [ "$(uname -s)-$(uname -m)" = Linux-x86_64 ]; then
    verus_dir="$(dirname "$(readlink -f "$(command -v verus)")")"
    if ! (cd "$verus_dir" && printf '%s\n' "$VERUS_FILES_SHA256" | sha256sum --check --quiet --strict); then
        echo "verus.sh: the Verus files in $verus_dir are not those of the pinned release $VERUS_VERSION" >&2
        exit 1
    fi
else
    echo "verus.sh: not x86-64 Linux: the version is checked, the release's file digests are not" >&2
fi

# limit <crate>: the resource limit the crate's proofs run at. netcore's are
# kept passing at the lane's limit. boxplan runs at Verus's default, 10: it
# does not pass at 0.3. Measured 2026-12-10, it passes at 0.5 and not at
# 0.45: its two dearest proofs are a one-step lemma of `creds` (C3) and
# `fds::apply`, each under a twentieth of the limit.
limit() {
    case "$1" in
    boxplan) echo 10 ;;
    *) echo "$VERUS_RLIMIT" ;;
    esac
}

# expect <crate> <verified>
expect() {
    crate="$1"
    want="$2"
    rlimit="$(limit "$crate")"
    out="$(mktemp)"
    echo "verus.sh: $crate (want $want verified, 0 errors, rlimit $rlimit)"
    status=0
    log="$(mktemp -d)"
    (cd "$root/crates/$crate" &&
        verus --edition=2024 --crate-type=lib --rlimit "$rlimit" --no-cheating \
            --log vir --log-dir "$log" src/lib.rs) >"$out" 2>&1 || status=$?
    line="$(grep 'verification results::' "$out" | tail -n 1 || true)"
    if [ "$status" -ne 0 ] || [ "$line" != "verification results:: $want verified, 0 errors" ]; then
        echo "verus.sh: $crate FAILED (exit $status): ${line:-no summary line}" >&2
        grep -E '^(error|warning: unused)' "$out" | head -n 40 >&2 || true
        tail -n 20 "$out" >&2
        failed=1
    else
        echo "verus.sh: $crate ok: $line"
        locks "$crate" "$log/crate.vir"
    fi
    rm -f "$out"
    rm -rf "$log"
}

# locks <crate> <dump>: the source against the statement lock, the
# verifier's own account against the second lock and against the text, the
# controls against the crate and their recorded run, and the self-test, whose
# attacks on edited copies the gates must catch. A crate without a lock
# directory has no locks to check. boxplan's lock directory is held by
# `cargo fv` and has no `statements.py`: this lane does not check it, and
# says so. Any other lock directory is checked, and one without its checker
# fails the lane.
locks() {
    dir="$root/crates/$1-lock"
    if [ ! -d "$dir" ]; then
        return 0
    fi
    if [ "$1" = boxplan ] && [ -f "$dir/fv.toml" ] && [ ! -f "$dir/statements.py" ]; then
        echo "verus.sh: $1: its locks and controls are not checked by this lane (crates/$1-lock/README.md)"
        return 0
    fi
    if [ ! -s "$2" ]; then
        echo "verus.sh: $1 FAILED: the run wrote no account of the crate" >&2
        failed=1
        return 0
    fi
    if ! python3 -I -B "$dir/statements.py" --check \
        --crate "$root/crates/$1" --verus-script "$root/scripts/verus.sh"; then
        echo "verus.sh: $1 FAILED: the statements differ from STATEMENTS.lock" >&2
        failed=1
    fi
    if ! python3 -I -B "$dir/view.py" --check --vir "$2" --crate "$root/crates/$1" \
        --verus-script "$root/scripts/verus.sh"; then
        echo "verus.sh: $1 FAILED: the verifier's account differs from VIEW.lock" >&2
        failed=1
    fi
    if [ -f "$dir/controls.py" ] &&
        ! python3 -I -B "$dir/controls.py" --check --crate "$root/crates/$1/src" \
            --verus-script "$root/scripts/verus.sh"; then
        echo "verus.sh: $1 FAILED: the controls do not apply to the crate, or not as their run records" >&2
        failed=1
    fi
    # The lists of the controls by module are written from controls.toml and
    # the runs on demand, and not kept; that they can be written is checked.
    lists="$(mktemp -d)"
    if [ -f "$dir/controls.py" ] &&
        ! python3 -I -B "$dir/controls.py" --lists "$lists" --crate "$root/crates/$1/src" >/dev/null; then
        echo "verus.sh: $1 FAILED: controls.py --lists does not write the lists of the controls" >&2
        failed=1
    fi
    rm -rf "$lists"
    if [ -f "$dir/statements_selftest.py" ] &&
        ! python3 -I -B "$dir/statements_selftest.py" --vir "$2" --crate "$root/crates/$1" \
            --verus-script "$root/scripts/verus.sh"; then
        echo "verus.sh: $1 FAILED: the self-test of the locks did not pass" >&2
        failed=1
    fi
}

expect netcore 717
expect boxplan 213

exit "$failed"
