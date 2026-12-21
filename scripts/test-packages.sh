#!/usr/bin/env bash
#
# test-packages.sh — print `-p <package>` for each package that defines a test
# whose name contains the filter, so `just test-one` builds one crate and not
# the workspace.
#
# A spec's `verify:` line names a test and no crate, and the workspace's test
# binaries are far more than a 19G disk holds after a cold build.
#
# It looks for `fn <anything><filter>` in the Rust files under crates/, and maps
# each file to the package of the nearest Cargo.toml above it. Prints nothing,
# and exits 0, when no file matches, or when a match is outside a package of
# this workspace, so the caller falls back to the whole workspace.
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

# git grep exits 1 on no match, and above 1 on an error.
status=0
files="$(git grep -lE "fn [A-Za-z0-9_]*$1" -- 'crates/*.rs' 'crates/**/*.rs')" || status=$?
[ "$status" -le 1 ] || exit "$status"
[ -n "$files" ] || exit 0

names=""
while IFS= read -r file; do
    dir="$(dirname "$file")"
    while [ "$dir" != "." ] && [ ! -f "$dir/Cargo.toml" ]; do dir="$(dirname "$dir")"; done
    [ -f "$dir/Cargo.toml" ] || exit 0
    # The first `name` of the manifest is the package's, since [package] leads.
    name="$(sed -n 's/^name *= *"\(.*\)"/\1/p' "$dir/Cargo.toml" | head -n 1)"
    [ -n "$name" ] || exit 0
    names="$names$name"$'\n'
done <<<"$files"

printf '%s' "$names" | sort -u | sed 's/^/-p /' | tr '\n' ' '
echo
