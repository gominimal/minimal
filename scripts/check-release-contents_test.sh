#!/usr/bin/env bash
#
# check-release-contents_test.sh: tests for scripts/check-release-contents.sh
# and for the call to it in scripts/stage-release.sh.
#
# Usage: bash scripts/check-release-contents_test.sh [CASE]
#
# With no CASE it runs every case. Run directly or via `just test-shell`.

set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
script="$here/check-release-contents.sh"
stage="$here/stage-release.sh"
[ -f "$script" ] || { echo "cannot find check-release-contents.sh next to test" >&2; exit 1; }

pass=0 fail=0
ok()  { pass=$((pass + 1)); printf 'ok   - %s\n' "$*"; }
bad() { fail=$((fail + 1)); printf 'FAIL - %s\n' "$*"; }

# expect <want_rc> <want_substring> <description> -- <command...>
#   Asserts the command's exit code and that its combined output holds the
#   substring.
expect() {
    local want_rc="$1" want_msg="$2" desc="$3"; shift 3
    [ "${1:-}" = "--" ] || { bad "$desc (test bug: missing -- separator)"; return; }
    shift
    local out rc=0
    out="$("$@" 2>&1)" || rc=$?
    if [ "$rc" -eq "$want_rc" ] && [[ "$out" == *"$want_msg"* ]]; then
        ok "$desc"
    else
        bad "$desc (want rc=$want_rc and '$want_msg'; got rc=$rc, out: $out)"
    fi
}

root="$(mktemp -d 2>/dev/null || mktemp -d -t minimal-release-contents)"
trap 'rm -rf "$root"' EXIT

# sample <path> <text>: write a small program-like file: an ELF header, binary
# padding, the text, and more padding.
sample() {
    {
        printf '\177ELF\002\001\001\000'
        head -c 4096 /dev/zero
        printf '%s' "$2"
        head -c 4096 /dev/zero
    } >"$1"
}

released_programs_hold_no_comparison() {
    local d="$root/programs"
    mkdir -p "$d"
    sample "$d/clean" 'minimald::network::decide'
    sample "$d/symbol" '_ZN8minimald19decision_comparison4diff17h0123456789abcdefE'
    sample "$d/path" 'crates/minimald/src/decision_comparison.rs'
    sample "$d/zipped-raw" 'crates/minimald/src/decision_comparison.rs'
    gzip -c "$d/zipped-raw" >"$d/zipped.gz"
    rm "$d/zipped-raw"
    # Enough data after the marker that gzip is still writing when grep stops.
    { head -c 2000000 /dev/urandom; cat "$d/symbol"; head -c 4000000 /dev/urandom; } | gzip -c >"$d/large.gz"

    expect 0 "1 file(s) checked, no test code found" "a program without the comparison passes" \
        -- "$script" "$d/clean"
    expect 1 "$d/symbol contains test code: decision_comparison" "a program with the comparison's symbol is refused" \
        -- "$script" "$d/symbol"
    expect 1 "$d/path contains test code: decision_comparison" "a stripped program with the comparison's source path is refused" \
        -- "$script" "$d/path"
    expect 1 "$d/zipped.gz contains test code: decision_comparison" "a gzip file with the comparison inside is refused" \
        -- "$script" "$d/zipped.gz"
    expect 1 "$d/large.gz contains test code: decision_comparison" "a large gzip file with the comparison early is refused" \
        -- "$script" "$d/large.gz"
    expect 1 "$d/path contains test code" "every offending file is named when clean ones are beside them" \
        -- "$script" "$d/clean" "$d/symbol" "$d/path"
    expect 2 "usage:" "no file is a usage error" \
        -- "$script"
    expect 2 "cannot read $d/absent" "a missing file is an error, not a pass" \
        -- "$script" "$d/absent"

    local out rc=0
    out="$("$script" "$d/clean" "$d/symbol" 2>&1)" || rc=$?
    if [[ "$out" == *"$d/clean contains"* ]]; then
        bad "a clean file beside an offending one is not named (out: $out)"
    else
        ok "a clean file beside an offending one is not named"
    fi

    # Staging stops before the upload step. A dry run reaches the same check,
    # so it proves the order without a bucket.
    local a="$root/artifacts"
    mkdir -p "$a"
    cp "$d/clean" "$a/mip-linux-amd64"
    cp "$d/symbol" "$a/minimald-linux-amd64"
    expect 1 "$a/minimald-linux-amd64 contains test code: decision_comparison" \
        "staging a release with the comparison stops before any upload" \
        -- "$stage" --artifacts-dir "$a" --version test --allow-missing --dry-run
    out="$("$stage" --artifacts-dir "$a" --version test --allow-missing --dry-run 2>&1)" || true
    if [[ "$out" == *"artifact(s) ->"* ]] || [[ "$out" == *"dry run, nothing uploaded"* ]]; then
        bad "staging lists no upload after the refusal (out: $out)"
    else
        ok "staging lists no upload after the refusal"
    fi

    rm "$a/minimald-linux-amd64"
    expect 0 "dry run, nothing uploaded" "staging a release without the comparison goes on" \
        -- "$stage" --artifacts-dir "$a" --version test --allow-missing --dry-run
}

released_programs_hold_no_test_hook() {
    local d="$root/hooks"
    mkdir -p "$d"
    sample "$d/clean" 'MINVMD_BEP_BIN crates/minvmd/src/cmd/run.rs minvmd::cmd::run::start_bep_proxy'
    sample "$d/symbol" '_ZN6minvmd3net8bep_stub5spawn17h0123456789abcdefE'
    sample "$d/path" 'crates/minvmd/src/net/bep_stub.rs'
    sample "$d/variable" 'MINVMD_BEP_STUB'
    sample "$d/zipped-raw" 'crates/minvmd/src/net/bep_stub.rs'
    gzip -c "$d/zipped-raw" >"$d/zipped.gz"
    rm "$d/zipped-raw"

    expect 0 "1 file(s) checked, no test code found" "a program without a test hook passes" \
        -- "$script" "$d/clean"
    expect 1 "$d/symbol contains test code: bep_stub" "a program with the stand-in's symbol is refused" \
        -- "$script" "$d/symbol"
    expect 1 "$d/path contains test code: bep_stub" "a stripped program with the stand-in's source path is refused" \
        -- "$script" "$d/path"
    expect 1 "$d/variable contains test code: MINVMD_BEP_STUB" "a program that names the stand-in's variable is refused" \
        -- "$script" "$d/variable"
    expect 1 "$d/zipped.gz contains test code: bep_stub" "a gzip file with the stand-in inside is refused" \
        -- "$script" "$d/zipped.gz"
    expect 1 "$d/variable contains test code" "every program with a test hook is named when clean ones are beside them" \
        -- "$script" "$d/clean" "$d/path" "$d/variable"

    local a="$root/hook-artifacts"
    mkdir -p "$a"
    cp "$d/clean" "$a/mip-linux-amd64"
    cp "$d/variable" "$a/minvmd-linux-amd64"
    expect 1 "$a/minvmd-linux-amd64 contains test code: MINVMD_BEP_STUB" \
        "staging a release with a test hook stops before any upload" \
        -- "$stage" --artifacts-dir "$a" --version test --allow-missing --dry-run
    rm "$a/minvmd-linux-amd64"
    expect 0 "dry run, nothing uploaded" "staging a release without a test hook goes on" \
        -- "$stage" --artifacts-dir "$a" --version test --allow-missing --dry-run
}

# sample_release <dir>: write one clean Linux amd64 release under the names
# stage-release.sh looks for, with a gzip initramfs beside the programs.
sample_release() {
    mkdir -p "$1"
    sample "$1/minimald-linux-amd64" 'minimald::network::decide crates/minimald/src/network/mod.rs'
    sample "$1/mip-linux-amd64" 'mip::build::run crates/mip/src/main.rs'
    sample "$1/minimal-linux-amd64" 'minimal::cmd::shell crates/minimal/src/main.rs'
    sample "$1/minzoned-linux-amd64" 'minzoned::answer crates/minzoned/src/main.rs'
    sample "$1/gvproxy-linux-amd64" 'gvisor.dev/gvisor/pkg/tcpip'
    sample "$1/minvmd-linux-amd64" 'MINVMD_BEP_BIN crates/minvmd/src/cmd/run.rs minvmd::cmd::run::start_bep_proxy'
    sample "$1/bep-linux-amd64" 'bep::proxy::serve crates/bep/src/main.rs'
    sample "$1/initramfs-raw" 'init crates/minvmd/src/guest/init.rs'
    gzip -c "$1/initramfs-raw" >"$1/initramfs-amd64.cpio"
    rm "$1/initramfs-raw"
}

whole_release_passes_every_check() {
    local a="$root/release"
    sample_release "$a"
    local programs=("$a"/*)

    expect 0 "${#programs[@]} file(s) checked, no test code found" \
        "every program of a clean release passes the contents check" \
        -- "$script" "${programs[@]}"

    expect 0 "dry run, nothing uploaded" "staging a clean release goes on to the upload list" \
        -- "$stage" --artifacts-dir "$a" --version test --allow-missing --dry-run
    local out rc=0 missing=()
    out="$("$stage" --artifacts-dir "$a" --version test --allow-missing --dry-run 2>&1)" || rc=$?
    for p in "${programs[@]}"; do
        [[ "$out" == *"$p"* ]] || missing+=("$p")
    done
    if [ "$rc" -eq 0 ] && [ "${#missing[@]}" -eq 0 ]; then
        ok "staging lists every program of the release it checked"
    else
        bad "staging lists every program of the release it checked (rc=$rc, not listed: ${missing[*]:-none}, out: $out)"
    fi

    expect 0 "no crate offers a mesh build option" "no crate of the release offers a mesh build option" \
        -- bash "$here/metrics_test.sh" no_mesh_build_option

    # Each marker, put into one program, refuses the whole release and names
    # only that program.
    local marker target dirty
    for marker in decision_comparison bep_stub MINVMD_BEP_STUB; do
        dirty="$root/release-$marker"
        rm -rf "$dirty"
        cp -R "$a" "$dirty"
        target="$dirty/minvmd-linux-amd64"
        sample "$target" "crates/minvmd/src/$marker.rs"
        expect 1 "$target contains test code: $marker" \
            "a release with $marker in one program is refused before any upload" \
            -- "$stage" --artifacts-dir "$dirty" --version test --allow-missing --dry-run
        rc=0
        out="$("$script" "$dirty"/* 2>&1)" || rc=$?
        if [ "$rc" -eq 1 ] && [ "$(grep -c 'contains test code' <<<"$out")" -eq 1 ]; then
            ok "a release with $marker names only the program that holds it"
        else
            bad "a release with $marker names only the program that holds it (rc=$rc, out: $out)"
        fi
    done
}

cases=(released_programs_hold_no_comparison released_programs_hold_no_test_hook whole_release_passes_every_check)
if [ $# -gt 0 ]; then
    cases=("$@")
fi
for c in "${cases[@]}"; do
    if [ "$(type -t "$c" 2>/dev/null)" != function ]; then
        printf 'unknown case: %s\n' "$c" >&2
        exit 2
    fi
    "$c"
done

printf '%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
