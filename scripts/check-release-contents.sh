#!/usr/bin/env bash
#
# check-release-contents.sh: refuse release files that carry test code.
#
# Usage: scripts/check-release-contents.sh FILE...
#
# Reads the bytes of each FILE, and of its decompressed stream when the file
# is gzip, and looks for each marker in MARKERS. Exits 0 when no file holds a
# marker. Exits 1 after it prints every file and the marker found in it.
# Exits 2 on a usage error or a file it cannot read.
#
# The markers are names that only test code defines. The network decision
# comparison lives in a `decision_comparison` module of minimald and is built
# only for tests. A release binary that holds it carries the name in its
# symbols and in the source paths its panic locations embed, and stripping
# the symbols leaves the paths.
#
# The test hooks are the other markers. The stand-in for the box egress
# proxy lives in a `bep_stub` module of minvmd and is built only for tests.
# No release program may hold the module's name or the name of the
# variable `MINVMD_BEP_STUB`, which only a test hook would read.
#
# Requires: bash, grep, gzip.

set -euo pipefail

MARKERS=(
    decision_comparison
    bep_stub
    MINVMD_BEP_STUB
)

prog="check-release-contents"

[ $# -gt 0 ] || { printf 'usage: %s FILE...\n' "$0" >&2; exit 2; }

# is_gzip <file>: whether the file starts with the gzip magic bytes.
is_gzip() {
    [ "$(head -c 2 "$1" | od -An -tx1 | tr -d ' \n')" = "1f8b" ]
}

# holds <file> <marker>: whether the file, or its gzip stream, holds the marker.
holds() {
    if grep -aqF -- "$2" "$1"; then
        return 0
    fi
    if is_gzip "$1"; then
        # grep -q stops reading at the first match and gzip then dies of
        # SIGPIPE, so gzip feeds grep from a process substitution and only
        # grep's status answers.
        grep -aqF -- "$2" < <(gzip -dc -- "$1" 2>/dev/null)
        return
    fi
    return 1
}

found=0
for file in "$@"; do
    if [ ! -f "$file" ] || [ ! -r "$file" ]; then
        printf '%s: cannot read %s\n' "$prog" "$file" >&2
        exit 2
    fi
    for marker in "${MARKERS[@]}"; do
        if holds "$file" "$marker"; then
            printf '%s: %s contains test code: %s\n' "$prog" "$file" "$marker" >&2
            found=1
        fi
    done
done

if [ "$found" -eq 1 ]; then
    printf '%s: refused: a release must not contain test code.\n' "$prog" >&2
    exit 1
fi
printf '%s: %d file(s) checked, no test code found\n' "$prog" "$#"
