#!/usr/bin/env bash
#
# test-packages.sh — print `-p <package>` for each package that defines a test
# whose name contains the filter, so `just test-one` builds one crate and not
# the workspace.
#
# A spec's `verify:` line names a test and no crate, and the workspace's test
# binaries are far more than a 19G disk holds after a cold build.
#
# It looks for `fn <anything><filter>` in the Rust files under crates/, tracked
# or not, and maps each file to the package of the nearest Cargo.toml above it.
# A package that is not a member of this workspace, such as a fuzz crate with a
# workspace of its own, is left out, because `-p` cannot select it. Prints
# nothing, and exits 0, when no member defines a match, or when the members
# cannot be listed, so the caller falls back to the whole workspace.
#
# Usage: scripts/test-packages.sh <filter>
#
# Run it from the root of a checkout.

set -euo pipefail

[ "$#" -eq 1 ] && [ -n "$1" ] || { echo "usage: $0 <filter>" >&2; exit 2; }

# The filter is a literal substring, as it is for nextest. A name is an
# identifier, so a filter holding anything else matches no test here.
case "$1" in
    *[!A-Za-z0-9_]*) exit 0 ;;
esac

# git grep exits 1 on no match, and above 1 on an error. Untracked files are
# searched too: a new test in one package must not hide behind a tracked match
# in another.
status=0
files="$(git grep --untracked -lE "fn [A-Za-z0-9_]*$1" -- 'crates/*.rs' 'crates/**/*.rs')" || status=$?
[ "$status" -le 1 ] || exit "$status"
[ -n "$files" ] || exit 0

# The manifests of this workspace's members, as absolute paths.
members="$(cargo metadata --no-deps --format-version 1 --offline 2>/dev/null \
    | grep -o '"manifest_path":"[^"]*"' | sed 's/^"manifest_path":"//; s/"$//')" || true
[ -n "$members" ] || exit 0
root="$(pwd -P)"

names=""
while IFS= read -r file; do
    dir="$(dirname "$file")"
    while [ "$dir" != "." ] && [ ! -f "$dir/Cargo.toml" ]; do dir="$(dirname "$dir")"; done
    [ -f "$dir/Cargo.toml" ] || continue
    grep -Fxq -- "$root/$dir/Cargo.toml" <<<"$members" || continue
    # The first `name` of the manifest is the package's, since [package] leads.
    name="$(sed -n 's/^name *= *"\(.*\)"/\1/p' "$dir/Cargo.toml" | head -n 1)"
    [ -n "$name" ] || continue
    names="$names$name"$'\n'
done <<<"$files"

[ -n "$names" ] || exit 0
printf '%s' "$names" | sort -u | sed 's/^/-p /' | tr '\n' ' '
echo
