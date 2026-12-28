#!/usr/bin/env bash
#
# test-packages_test.sh — test harness for test-packages.sh.
#
# Builds a throwaway repo with two packages and checks which `-p` words a
# filter gives. Run directly or via `just test-shell`.

set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
script="$here/test-packages.sh"

root="$(mktemp -d 2>/dev/null || mktemp -d -t minimal-pkgtest)"
trap 'rm -rf "$root"' EXIT

export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

pass=0 fail=0
ok()  { pass=$((pass + 1)); printf 'ok   - %s\n' "$*"; }
bad() { fail=$((fail + 1)); printf 'FAIL - %s\n' "$*"; }

repo="$root/repo"
git init -q -b main "$repo"
mkdir -p "$repo/crates/alpha/src" "$repo/crates/beta/src" "$repo/crates/beta/tests" "$repo/crates/alpha/src/deep" \
    "$repo/crates/alpha/fuzz/fuzz_targets"
printf '[workspace]\nmembers = ["crates/*"]\nresolver = "2"\n' >"$repo/Cargo.toml"
: >"$repo/crates/beta/src/lib.rs"
# A fuzz crate keeps a workspace of its own, so `-p` cannot select it.
printf '[package]\nname = "alpha-fuzz"\nversion = "0.1.0"\n[workspace]\n[[bin]]\nname = "t"\npath = "fuzz_targets/t.rs"\n' >"$repo/crates/alpha/fuzz/Cargo.toml"
printf 'fn main() {}\nfn upol_in_fuzz() {}\nfn only_in_fuzz() {}\n' >"$repo/crates/alpha/fuzz/fuzz_targets/t.rs"
printf '*.log\n' >"$repo/.gitignore"
printf '[package]\nname = "alpha-pkg"\nversion = "0.1.0"\n' >"$repo/crates/alpha/Cargo.toml"
printf '[package]\nname = "beta"\nversion = "0.1.0"\n' >"$repo/crates/beta/Cargo.toml"
printf '#[test]\nfn upol_reads_config() {}\n' >"$repo/crates/alpha/src/lib.rs"
printf '#[test]\nfn upol_second() {}\n#[test]\nfn only_deep() {}\n' >"$repo/crates/alpha/src/deep/mod.rs"
printf '#[test]\nasync fn upol_in_beta() {}\n' >"$repo/crates/beta/tests/it.rs"
git -C "$repo" add -A && git -C "$repo" commit -q -m init

# check <filter> <want> <description>
check() {
    local got
    got="$(cd "$repo" && "$script" "$1" | sed 's/ *$//')"
    if [ "$got" = "$2" ]; then ok "$3"; else bad "$3: got '$got', want '$2'"; fi
}

check upol_reads_config "-p alpha-pkg" "a test in a package's source gives that package"
check only_deep "-p alpha-pkg" "a test in a nested module gives the package above it"
check upol_in_beta "-p beta" "an async test in an integration test gives its package"
check upol_ "-p alpha-pkg -p beta" "a substring in two packages gives both, once each, and not a fuzz crate"
check only_in_fuzz "" "a match only in a standalone fuzz crate gives nothing, so the caller keeps its scope"

# An untracked test in another package is found beside a tracked match.
printf '#[test]\nfn upol_new_one() {}\n' >"$repo/crates/beta/src/new_file.rs"
check upol_ "-p alpha-pkg -p beta" "an untracked test is searched too"
check upol_new_one "-p beta" "a filter only an untracked file defines gives that package"

check nothing_like_it "" "a filter no package defines gives nothing, so the caller keeps its scope"
check "a b" "" "a filter that is not an identifier gives nothing"

status=0
(cd "$repo" && "$script" >/dev/null 2>&1) || status=$?
if [ "$status" = 2 ]; then ok "no filter is a usage error"; else bad "no filter exited $status, want 2"; fi

printf '%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
