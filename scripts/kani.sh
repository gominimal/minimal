#!/usr/bin/env sh
# Run the Kani bounded-verification harnesses (#1109) over the proved
# crates: rcache (index_file untrusted-bytes parse path), boxtypes
# (PathDecision combination lattice), boxes (the egress frame verdict's
# admit-iff-declared property, and the publish-verb decision's
# applied-iff-table-admits property, a box record held in exactly one of
# five states, and a restart that reaps only unfinished records), mlog
# (the telemetry switches and the spool's clean-up plan), and minvmd (the guest boot line: the token
# alphabet both its readers agree on and the budget that leaves libkrun
# its reserve), and bep (the redemption decision: a value that does not
# decrypt, a misattributed source, a member without bounds, an authority
# outside either host set, an off-port connection, an expired or revoked
# value, an authority outside the box's declared egress and a request
# whose Host differs from its connection are refused, a store handle
# that does not verify or disagrees with its current rule is refused, and
# the decision admits exactly when every check passes; and the audit
# chain: an edit or removal of a record with a successor fails
# verification), and boxplan (the launch planning kernel: the id maps, the
# credential drop, the descriptor tables, the network plan, what the daemon
# owes a launch, and the status record) and boxplan-model (the launch
# protocol: a strengthening that is inductive and gives the drop and the
# kernel's exec gate, five broken designs that must be caught, and the
# recorded invariants of its
# `kani-found` feature, each with its start, its step, its goal and a
# control that must fail).
#
# `scripts/kani.sh netcore` runs the network kernel's harnesses instead,
# in a job of their own: its default feature set, four harnesses at a
# time. `scripts/kani.sh netcore-heavy <harness>` runs one of the three
# behind the crate's `kani-full` feature that need most of a runner's
# memory, alone (see "Measured cost" below). The rest of `kani-full` is
# not run here. `scripts/kani.sh only "<crate> ..."` runs the first lane
# for the named crates alone, so that CI can give its crates to jobs side
# by side.
#
# Install: cargo install --locked kani-verifier --version 0.68.0
#          && cargo kani setup
# Pin EXACTLY 0.68.0+, for two reasons. Releases older than 0.67.0 give
# spurious verification failures on arrays >64 elements
# (kani#2416/#4408) — one wire record is 68 bytes. And 0.68.0 is the
# first release whose bundled toolchain (nightly-2026-08-21, rustc
# 1.100.0-nightly) sits above the workspace's declared rust-version
# floor: cargo hard-errors on that floor and cargo-kani exposes no
# --ignore-rust-version, so 0.67.0's 1.93-nightly needed the floor
# patched down before it would build this tree at all.
#
# Why the scratch copy exists: the backtrace workaround below rewrites
# Cargo.toml to add a [patch.crates-io] entry, and that must not touch
# the real tree. It is an rsync of the working tree rather than a clean
# checkout, so uncommitted changes are proved too and local iteration
# works.
#
# Sequential on purpose: -j once OOMed CBMC running four byte-level
# harnesses at once; the whole suite solves in seconds sequentially.
# netcore is the exception: none of its default set's harnesses is above
# 2.3 GB, so it runs with --jobs 4; its three heavy harnesses (8 to 8.7 GB
# each) run one to a job, since one of them beside three others reached a
# 14 GB ceiling.
#
# Measured cost (2026-10-07, Kani 0.68.0 / CBMC 6.11.0, on the lab box: a
# Dell R730, 2x Xeon E5-2680 v3, 48 threads, 377 GB). Each run sat in a
# systemd scope with swap off (MemorySwapMax=0); peak is the scope's
# cgroup memory.peak, page cache included. Per crate, run alone with a
# warm Kani target dir:
#   sessions  10/10 harnesses  1060 s  11.87 GB peak
#   rcache     3/3               31 s   0.99 GB peak
#   mlog       9/9               47 s   0.56 GB peak
#   minvmd     5/5               42 s   1.67 GB peak (122 s, 5.55 GB cold)
# The whole script, 27 harnesses on that date (scripts/kani-harnesses.txt
# is the set now), verified 27/27 in 1157 s at a 12.33 GB peak under the
# default ceiling below (the ulimit path), and in 1260 s at 12.32 GB in a
# 16 GB scope; no OOM event in any run. sessions sets the peak. On
# GitHub-hosted CI (run 37364930742, "CI (Kani proofs)", 2026-10-05,
# ubuntu-24.04) all 27 harnesses passed, minvmd in about 66 s.
# netcore (2026-11-27, Kani 0.68.0, a 4-CPU machine, a 14 GB scope
# with swap off): the default set, 112/112 at --jobs 4 (the set had 112
# harnesses then; scripts/kani-netcore-harnesses.txt is the set now), in 933 s at a
# 9.1 GB peak; each heavy harness alone in 1130 s, 472 s and 379 s at
# 8.1, 8.6 and 8.8 GB. With a heavy one among four at once the scope
# reached 14 GB and was stopped.
# boxplan and boxplan-model (2026-12-10, Kani 0.68.0, a 32-thread machine
# shared with other work, the default 14 GB scope): boxplan 12/12 in 160 s
# and boxplan-model's 17 of that date (15 verified, its 2 recorded controls
# failed as their rows say) in 477 s, each with its build and its list check. Most
# of the second is one harness, the_strengthening_is_inductive, at about
# 220 s; alone in a scope of its own it peaked at 9.2 GB, and no other
# harness of the two crates was above 3.4 GB.
# On GitHub-hosted CI (run 49680272014, 2026-12-16, one job, 82 harnesses)
# the lane's step took 37.4 min: boxes 13.2, rcache 0.9, mlog 0.7, minvmd
# 1.3, bep 7.2, boxplan 3.5 and boxplan-model 10.6, each with its build.
#
# Memory guard: a box that runs the lane as one job has nothing else
# between one harness's CBMC and the machine. On 2026-10-05 an uncapped
# run on the lab box, with swap on, reached 302 GB of RAM and 365 GB of
# swap in the minvmd lane before systemd stopped the runner under memory
# pressure, and its log went with it. Its cause, re-measured on that tree
# (series v10 before patch 0092), each harness alone in a 16 GB scope
# with swap off and a 15-minute limit: the minvmd harnesses then built
# Strings of symbolic length under #[kani::unwind(32)] (a token of
# symbolic length push_str'd onto the 1779-byte base line; a value pushed
# char by char from symbolic bytes), and CBMC models every byte of such a
# String. a_filter_at_the_budget_is_forwarded_or_skipped_whole reached
# 16 GB in 14 minutes, every_rejected_value_has_a_reason_and_no_token and
# every_accepted_token_is_in_the_alphabet in 11.5 minutes each, and
# guest_env_tokens_cross_all_or_none ran 15 minutes at 3.9 GB without a
# verdict. Kani checks a crate's harnesses in reverse source order, so the
# uncapped run met guest_env_tokens_cross_all_or_none first and
# a_filter_at_the_budget_is_forwarded_or_skipped_whole next; which one held
# the 302 GB is not recorded. The fifth, the_budget_leaves_libkrun_its_reserve,
# had no unwind bound at all but verifies in 8 s at 0.62 GB. KANI_MEM_MAX
# did not exist then. The same day those proofs were rewritten over
# lengths and bytes, the five measured above.
#
# KANI_MEM_MAX is the ceiling (systemd's size syntax: bytes, or K/M/G/T
# for 1024-based units, e.g. KANI_MEM_MAX=64G). Unset, it is 14G, which
# leaves a 16 GB runner its OS: CI sets nothing, so CI runs under it.
# KANI_MEM_MAX=off runs with no ceiling. Each crate's `cargo kani` runs
# under the ceiling, so a harness that outgrows it dies alone and the log
# says which: in a transient systemd scope with MemoryMax and swap denied
# to the scope (MemorySwapMax=0; a cgroup at its MemoryMax swaps rather
# than dies, which is the incident's shape) when systemd-run can reach a
# user manager; else under `ulimit -v` in a subshell, which caps each
# process's address space (CBMC is one process). The 1157 s run above
# took the ulimit path, with no user manager reachable.
set -eu

# Which lane: the proved crates above (no argument) or some of them
# (`only`), netcore's default set, or one of netcore's heavy harnesses by
# name.
CRATES="boxtypes boxes boxinit rcache mlog minvmd bep boxplan boxplan-model"
NETCORE_HEAVY="dnsq::proofs::heavy::kani_too_short_refuses
dnsq::proofs::heavy::kani_a_bad_header_refuses
dnsq::proofs::heavy::kani_one_shortest_question_agrees"
lane="${1:-}"
harness="${2:-}"
case "$lane" in
    "" | netcore) ;;
    only)
        [ -n "$harness" ] || {
            echo "FATAL: only takes one or more of: $CRATES" >&2
            exit 2
        }
        named=0
        for crate in $harness; do
            named=$((named + 1))
            case " $CRATES " in
                *" $crate "*) ;;
                *)
                    echo "FATAL: only takes one or more of: $CRATES (not '$crate')" >&2
                    exit 2
                    ;;
            esac
        done
        # A list of blanks names no crate and would prove nothing.
        [ "$named" -gt 0 ] || {
            echo "FATAL: only takes one or more of: $CRATES" >&2
            exit 2
        }
        CRATES="$harness"
        ;;
    netcore-heavy)
        if ! printf '%s\n' "$NETCORE_HEAVY" | grep -qx -- "$harness"; then
            echo "FATAL: netcore-heavy takes one of:" >&2
            printf '%s\n' "$NETCORE_HEAVY" | sed 's/^/  /' >&2
            exit 2
        fi
        ;;
    *)
        echo "usage: scripts/kani.sh [only \"<crate> ...\" | netcore | netcore-heavy <harness>]" >&2
        exit 2
        ;;
esac

# Build artifacts land in the REAL workspace's target dir (not the
# scratch copy): CI's rust-cache persists ./target across runs and
# local runs stay incremental — without this, every invocation
# recompiles the whole dep tree from scratch.
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/kani}"
# Absolute, always: the vendored-backtrace [patch] below writes this path into
# the SCRATCH copy's Cargo.toml, and cargo resolves a patch path against that
# manifest's directory — a relative override would resolve inside $ws, where
# nothing was ever created, and fail the lane as "vacuous" instead.
case "$CARGO_TARGET_DIR" in
    /*) ;;
    *) CARGO_TARGET_DIR="$PWD/$CARGO_TARGET_DIR" ;;
esac
export CARGO_TARGET_DIR

ws="$(mktemp -d "${TMPDIR:-/tmp}/kani-ws.XXXXXX")"
cleanup() { rm -rf "$ws"; }
trap cleanup EXIT INT TERM

rsync -a --exclude target --exclude .git --exclude .claude --exclude .scratch \
    --exclude 'crates/*/fuzz/corpus' ./ "$ws/"

# Kani builds every crate against its own `std` shim (passed as
# `--extern std=$KANI/lib/libstd.rlib`), which `#[macro_export]`s Kani's
# `assert!`/`panic!`/`unreachable!`. A `#![no_std]` dependency that does BOTH
# `#[macro_use] extern crate std;` and `use std::prelude::v1::*;` therefore
# resolves two DIFFERENT `unreachable!` — the shim's via the macro_use
# prelude, real std's via the glob — and dies with E0659. `backtrace` (in the
# graph via nickel-lang-core -> topiary-core -> miette[fancy]) is exactly that
# shape. This bites from Kani 0.68.0, whose shim grew a `prelude` module that
# forwards to real std's; 0.67.0 had none, so the glob imported no macro and
# there was no second candidate. Kani's own escape hatch,
# --no-assert-overrides, does NOT help: it suppresses the compiler's injection
# into local crates, not the shim crate's exports
# (model-checking/kani#4665/#4666/#4687). 0.3.76 is the newest release and
# upstream master is still unqualified, so there is no version to bump to.
# Qualify the one call site in a vendored copy: `core::unreachable!` is the
# same macro, so neither lane's proofs change meaning. The copy lives in the
# persisted target dir keyed by version, so it is built once rather than
# re-fingerprinted (and its dependents rebuilt) on every run. When a fixed
# backtrace ships, the `grep` stops matching and this block self-disables —
# delete it then.
# Fetch FIRST: the vendored copy is cut from the registry's UNPACKED source,
# but nothing has run cargo at this point (the first build is the `cargo kani`
# below), so a registry holding only the `.crate` archive leaves the glob empty
# and this whole block no-ops — the lane then dies with the very E0659 it
# exists to prevent. CI's cache is exactly that shape: rust-cache deletes
# registry/src before saving (everything but `-sys` crates) and restores only
# registry/cache. `cargo fetch` extracts, and settles Cargo.lock before the
# version is read out of it.
(cd "$ws" && cargo fetch)
btver="$(sed -n '/^name = "backtrace"$/{n;s/^version = "\(.*\)"$/\1/p;}' "$ws/Cargo.lock")"
btsrc=""
for d in "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/backtrace-"$btver"; do
    if [ -d "$d" ]; then
        btsrc="$d"
        break
    fi
done
if [ -n "$btver" ] && [ -n "$btsrc" ] &&
    grep -q '^        unreachable!()$' "$btsrc/src/types.rs"; then
    vendor="$CARGO_TARGET_DIR/kani-vendor/backtrace-$btver"
    if [ ! -d "$vendor" ]; then
        mkdir -p "$CARGO_TARGET_DIR/kani-vendor"
        rm -rf "$vendor.tmp"
        cp -R "$btsrc" "$vendor.tmp"
        chmod -R u+w "$vendor.tmp"
        sed -i.kani-bak 's/^        unreachable!()$/        core::unreachable!()/' \
            "$vendor.tmp/src/types.rs"
        rm -f "$vendor.tmp/src/types.rs.kani-bak"
        mv "$vendor.tmp" "$vendor"
    fi
    # awk, not sed: appending under the existing [patch.crates-io] needs a
    # newline in the replacement, which BSD sed does not honour.
    awk -v p="$vendor" '
        { print }
        /^\[patch\.crates-io\]$/ && !done { print "backtrace = { path = \"" p "\" }"; done = 1 }
    ' "$ws/Cargo.toml" >"$ws/Cargo.toml.kani"
    mv "$ws/Cargo.toml.kani" "$ws/Cargo.toml"
    grep -q '^backtrace = { path = ' "$ws/Cargo.toml" || {
        echo "FATAL: no [patch.crates-io] table to carry the backtrace E0659 workaround" >&2
        exit 1
    }
elif [ -n "$btver" ] && [ -z "$btsrc" ]; then
    # Unreachable after the fetch above, so say so out loud rather than
    # skipping mutely: a lane that then fails on E0659 is one read from
    # diagnosed instead of three nights of guessing.
    echo "WARNING: backtrace-$btver not unpacked in the cargo registry — E0659 workaround SKIPPED" >&2
elif [ -n "$btver" ]; then
    # Source present, call site no longer matching. Two futures reach here
    # and the log cannot tell them apart: backtrace fixed the call (delete
    # this block) or merely reformatted it (the pattern needs widening, and
    # the build is about to say E0659). Name both rather than pass over it.
    echo "NOTE: backtrace-$btver no longer matches the patched call site — E0659 workaround not applied; delete this block if upstream fixed it, widen the pattern if the proof build now fails on E0659" >&2
fi

cd "$ws"

# The memory guard, decided once (see the header). Unset means the
# default ceiling, 14G, which leaves a 16 GB runner its OS; `off` means
# no guard. `kani_guard` is "scope", "ulimit" or empty; `kani_mem_kib` is
# the ulimit figure.
KANI_MEM_MAX="${KANI_MEM_MAX:-14G}"
kani_guard=""
kani_mem_kib=""
if [ "$KANI_MEM_MAX" = off ]; then
    echo "kani.sh: memory guard off (KANI_MEM_MAX=off)" >&2
else
    digits="${KANI_MEM_MAX%[KMGT]}"
    case "$digits" in
        "" | *[!0-9]*)
            echo "FATAL: KANI_MEM_MAX='$KANI_MEM_MAX' is not a size: digits, optionally K, M, G or T" >&2
            exit 1
            ;;
        # Plain decimal only: a leading zero would make the arithmetic
        # below read the figure as octal (08G is an error, 010G is 8G).
        0?*)
            echo "FATAL: KANI_MEM_MAX='$KANI_MEM_MAX' has a leading zero; write the size in plain decimal" >&2
            exit 1
            ;;
    esac
    # Probe the scope path on `true`: no user manager (no session bus, a
    # box without systemd) fails here, not on the real run, and the lane
    # falls back to ulimit rather than on its face.
    if command -v systemd-run >/dev/null 2>&1 &&
        systemd-run --user --scope -q -p MemoryMax="$KANI_MEM_MAX" -p MemorySwapMax=0 \
            true >/dev/null 2>&1; then
        kani_guard="scope"
    else
        case "$KANI_MEM_MAX" in
            *K) kani_mem_kib="$digits" ;;
            *M) kani_mem_kib=$((digits * 1024)) ;;
            *G) kani_mem_kib=$((digits * 1024 * 1024)) ;;
            *T) kani_mem_kib=$((digits * 1024 * 1024 * 1024)) ;;
            *) kani_mem_kib=$((digits / 1024)) ;;
        esac
        kani_guard="ulimit"
    fi
    echo "kani.sh: memory guard '$kani_guard' at KANI_MEM_MAX=$KANI_MEM_MAX" >&2
fi

# `cargo kani` on one crate, under the memory guard when one is set.
# `--scope` runs the command in the caller's foreground and returns its
# status, so no --wait (systemd-run refuses --wait with --scope). Not -q:
# the "Running scope as unit: run-….scope" line names the unit to watch
# (`systemctl --user status run-….scope` shows its memory while it runs).
kani_crate() { # crate [cargo kani arguments]
    case "$kani_guard" in
        scope)
            systemd-run --user --scope -p MemoryMax="$KANI_MEM_MAX" -p MemorySwapMax=0 \
                cargo kani -p "$@" --output-format=terse
            ;;
        ulimit)
            # shellcheck disable=SC3045 # ulimit -v is not POSIX; dash, bash and busybox sh have it
            (ulimit -v "$kani_mem_kib" && exec cargo kani -p "$@" --output-format=terse)
            ;;
        *) cargo kani -p "$@" --output-format=terse ;;
    esac
}

# Assert the harness COUNT, not just exit status: `cargo kani` exits 0
# on a crate with zero harnesses, so if the #[cfg(kani)] modules ever
# stop compiling in, the lane would go green having proved nothing.
# Streams output while running (a silent 8-minute compile is
# undiagnosable in CI); avoids pipe-to-tee, which swallows exit status
# in POSIX sh. The log file lives in the scratch ws, cleaned by trap.
# `failing` is how many of the crate's harnesses are controls Kani must
# report failed (`controls` below says which, and by what): 0 for a crate
# without one.
expect() { # crate expected_count failing [cargo kani arguments]
    crate="$1"
    want="$2"
    failing="$3"
    shift 3
    log="$ws/kani-$crate.log"
    kani_crate "$crate" "$@" 2>&1 | tee "$log"
    # tee masks cargo's status (no pipefail in sh): the count grep below
    # is the gate, and a run with any other count cannot print this line.
    grep -q "Complete - $want successfully verified harnesses, $failing failures" "$log" || {
        # Say which kind of failure this is: a dependency that will not
        # build is not a proof regression, though the count message reads
        # like one (three canary nights were read that way). A log with no
        # rustc error — `cargo kani` missing, or dead before compiling —
        # falls through to the count message, which fits that case.
        # Match the bare phrase, not an `error:` prefix: the lane runs under
        # CARGO_TERM_COLOR=always, where cargo writes the summary as
        # `\033[1m\033[91merror\033[0m: could not compile ...` and an escape
        # sits between `error` and the colon, so neither an anchored nor an
        # unanchored `error: could not compile` can match.
        if grep -q 'could not compile' "$log"; then
            echo "FATAL: $crate proof build failed to COMPILE — not a proof result; see the rustc error above" >&2
        else
            echo "FATAL: expected $want verified harnesses and $failing failed in $crate — vacuous or failing lane" >&2
        fi
        exit 1
    }
}
# netcore's harnesses are named in scripts/kani-netcore-harnesses.txt, one to
# a line: its set (default: the CI lane; heavy: one to a job; full: only with
# --features kani-full), whether it carries a cover (cover or -), and its
# name. The lane fails unless Kani's own list of the crate (`cargo kani list`)
# names exactly the harnesses the file names, for the default build and for
# the kani-full build; so a harness that stops compiling in, or a new one, is
# a difference here, not a silently shorter or longer run.
HARNESSES="$ws/scripts/kani-netcore-harnesses.txt"
listed() { # set... : the names of the file's harnesses in these sets, sorted
    awk -v sets=" $* " '!/^#/ && NF == 3 && index(sets, " " $1 " ") { print $3 }' "$HARNESSES" | LC_ALL=C sort
}
covered() { # set... : how many of the file's harnesses in these sets carry a cover
    awk -v sets=" $* " '!/^#/ && NF == 3 && index(sets, " " $1 " ") && $2 == "cover" { n++ } END { print n + 0 }' "$HARNESSES"
}
kani_names() { # crate [cargo kani arguments]: the harnesses Kani lists for the crate, sorted
    # Kani 0.68's `list` takes no -p of its own (and a -p before it takes the
    # word `list` as a package), so it runs in the crate's directory, where
    # it writes kani-list.json.
    dir="$ws/crates/$1"
    shift
    rm -f "$dir/kani-list.json"
    (cd "$dir" && cargo kani "$@" list --format json >/dev/null)
    python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
names = [n for key in ("standard-harnesses", "contract-harnesses") for f in doc.get(key, {}).values() for n in f]
if not names: sys.exit("kani list named no harness")
print("\n".join(names))' "$dir/kani-list.json" | LC_ALL=C sort
}
check_list() { # crate, label, want-file, list file, [cargo kani arguments]
    crate="$1"
    label="$2"
    want="$3"
    file="$4"
    shift 4
    kani_names "$crate" "$@" >"$ws/kani-have.txt"
    if ! cmp -s "$want" "$ws/kani-have.txt"; then
        echo "FATAL: $crate's $label harnesses differ from $file (< the file, > Kani):" >&2
        diff "$want" "$ws/kani-have.txt" | sed -n '1,40p' >&2 || true
        exit 1
    fi
}
# The default lane's crates (boxtypes, boxes, boxinit, rcache, mlog, minvmd, bep, boxplan, boxplan-model) are named the
# same way in scripts/kani-harnesses.txt, one to a line: the crate, what the
# harness's report must show (cover, fails, panics or -), and the harness's
# name. Each crate's list is checked against Kani's, and its counts are read
# from the file, not written here. A crate's harnesses behind a feature are
# listed under a name of their own (boxplan-model-found).
OTHERS="$ws/scripts/kani-harnesses.txt"
others() { # name...: the file's harnesses under these names, sorted
    awk -v names=" $* " '!/^#/ && NF == 3 && index(names, " " $1 " ") { print $3 }' "$OTHERS" | LC_ALL=C sort
}
others_marked() { # mark, name...: how many of the harnesses under these names are marked so
    mark="$1"
    shift
    awk -v mark="$mark" -v names=" $* " '!/^#/ && NF == 3 && index(names, " " $1 " ") && $2 == mark { n++ } END { print n + 0 }' "$OTHERS"
}
# A harness whose assumptions no input meets passes having checked nothing.
# A harness that carries `kani::cover!` checks (one at the end of a shape
# harness, or one in each guarded branch) makes Kani print "a of b cover
# properties satisfied" for it: the lane fails unless every such line has
# a = b and as many lines appear as the file marks `cover` in this run.
covers() { # log, expected count, crate
    awk -v want="$2" '
        / cover properties satisfied/ {
            for (i = 1; i < NF; i++) if ($i == "of") { a = $(i - 1); b = $(i + 1) }
            lines++
            if (a != b) { bad++; print "  not every cover satisfied: " $0 }
        }
        END {
            if (lines != want) { print "  " lines + 0 " cover summaries, expected " want; bad++ }
            exit bad > 0
        }' "$1" >&2 || {
        echo "FATAL: a $3 harness may be vacuous: its cover properties are not all satisfied (above)" >&2
        exit 1
    }
}
# A control is a harness that must fail, so that the proof beside it is seen
# to be able to: `fails` where Kani is to report it failed, `panics` where it
# is marked `should_panic` and Kani reports it verified. Either must fail by
# exactly one check, the one named "the property": a control that fails by
# another check, or by that one and another, shows something else than it is
# for. No other harness may have a failed check at all.
controls() { # log, crate, name...: every harness under these names fails as the file says, or not at all
    log="$1"
    crate="$2"
    shift 2
    awk -v names=" $* " '
        FNR == NR {
            if (!/^#/ && NF == 3 && index(names, " " $1 " ")) mark[$3] = $2
            next
        }
        /^Checking harness / { h = $3; sub(/\.\.\.$/, "", h); next }
        /^Failed Checks: / {
            failed[h]++
            if ($0 != "Failed Checks: \"the property\"") other[h] = 1
            next
        }
        /^VERIFICATION:- / { said[h] = $0 }
        END {
            for (h in mark) {
                control = (mark[h] == "fails" || mark[h] == "panics")
                if (!control && failed[h]) { print "  " h ": a failed check"; bad++ }
                if (control && (failed[h] != 1 || other[h])) {
                    print "  " h ": not failed by the one check \"the property\""
                    bad++
                }
                if (mark[h] == "fails" && said[h] != "VERIFICATION:- FAILED") {
                    print "  " h ": not reported failed"
                    bad++
                }
                if (mark[h] == "panics" && said[h] != "VERIFICATION:- SUCCESSFUL (encountered one or more panics as expected)") {
                    print "  " h ": not reported as panicking as expected"
                    bad++
                }
            }
            exit bad > 0
        }' "$OTHERS" "$log" >&2 || {
        echo "FATAL: a $crate harness did not fail as scripts/kani-harnesses.txt says (above)" >&2
        exit 1
    }
}
case "$lane" in
    "" | only)
        for crate in $CRATES; do
            # boxplan-model's recorded invariants are behind a feature and
            # listed under a name of their own; they run with its proofs.
            # The positional parameters carry the feature to `cargo kani`:
            # `lane` and `harness` were read from them above.
            names="$crate"
            set --
            if [ "$crate" = boxplan-model ]; then
                names="$crate boxplan-model-found"
                set -- --features kani-found
            fi
            others "$names" >"$ws/kani-want-$crate.txt"
            check_list "$crate" default "$ws/kani-want-$crate.txt" scripts/kani-harnesses.txt "$@"
            failing="$(others_marked fails "$names")"
            expect "$crate" "$(($(wc -l <"$ws/kani-want-$crate.txt") - failing))" "$failing" "$@"
            covers "$ws/kani-$crate.log" "$(others_marked cover "$names")" "$crate"
            controls "$ws/kani-$crate.log" "$crate" "$names"
        done
        ;;
    netcore)
        listed default >"$ws/kani-want-default.txt"
        check_list netcore default "$ws/kani-want-default.txt" scripts/kani-netcore-harnesses.txt
        expect netcore "$(listed default | wc -l | tr -d ' ')" 0 --jobs 4
        covers "$ws/kani-netcore.log" "$(covered default)" netcore
        ;;
    netcore-heavy)
        # The full list is checked here, not in the default lane: listing it
        # compiles every kani-full harness module, which this lane's build
        # does anyway and the default lane's does not.
        listed default heavy full >"$ws/kani-want-all.txt"
        check_list netcore kani-full "$ws/kani-want-all.txt" scripts/kani-netcore-harnesses.txt --features kani-full
        expect netcore 1 0 --features kani-full --exact --harness "$harness"
        covers "$ws/kani-netcore.log" "$(awk -v h="$harness" '!/^#/ && NF == 3 && $3 == h { print ($2 == "cover") }' "$HARNESSES")" netcore
        ;;
esac
