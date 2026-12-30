#!/usr/bin/env bash
#
# latest-badge.sh says whether a final release being published takes the
# Latest badge on GitHub.
#
# stable and preview carry different minor lines, so a patch on the older
# line must not take the badge from the newer one. The release takes the
# badge when its version is at least the current Latest's. A nightly
# release-<sha> can hold the badge, and then the release is compared with the
# highest published final release instead. The release takes the badge when
# there is no final release to compare with. Only a 404 means no Latest
# release; any other read failure stops the publish.
#
# Usage: scripts/latest-badge.sh --version X.Y.Z --repo OWNER/REPO
# Prints `true` or `false` on stdout. Exit 1 when the Latest release or the
# release list cannot be read.
#
# Requires: gh authenticated for --repo.

set -euo pipefail

die() {
    printf 'latest-badge: %s\n' "$1" >&2
    exit 1
}

usage() {
    sed -n '2,/^set -euo/{/^set -euo/!p;}' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

VERSION="" REPO=""
while [ $# -gt 0 ]; do
    case "$1" in
        --version) [ -n "${2:-}" ] || die "--version needs a version"; VERSION="$2"; shift 2 ;;
        --repo)    [ -n "${2:-}" ] || die "--repo needs OWNER/REPO"; REPO="$2"; shift 2 ;;
        -h|--help) usage 0 ;;
        *)         die "unknown argument: $1 (try --help)" ;;
    esac
done
if [ -z "$VERSION" ] || [ -z "$REPO" ]; then die "--version and --repo are required"; fi

err="$(mktemp)"
trap 'rm -f "$err"' EXIT
# gh can warn on stderr when the call succeeds, so only stdout is the tag.
if latest="$(gh api "repos/$REPO/releases/latest" --jq .tag_name 2>"$err")"; then
    if [[ ! "$latest" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo "::notice::$latest is not a final release; comparing with the highest one" >&2
        if ! tags="$(gh api "repos/$REPO/releases" --paginate \
            --jq '.[] | select(.draft or .prerelease | not) | .tag_name' 2>"$err")"; then
            echo "::error::could not list the releases: $(cat "$err")" >&2
            exit 1
        fi
        latest="$(grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' <<<"$tags" | sort -V | tail -n 1)" || true
        if [ -z "$latest" ]; then
            echo true
            exit 0
        fi
    fi
    newest="$(printf '%s\n%s\n' "${latest#v}" "$VERSION" | sort -V | tail -n 1)"
    if [ "$newest" != "$VERSION" ]; then
        echo "::notice::$latest is newer than v$VERSION, which does not take the Latest badge" >&2
        echo false
        exit 0
    fi
elif ! grep -q "HTTP 404" "$err"; then
    echo "::error::could not read the Latest release: $(cat "$err")" >&2
    exit 1
fi
echo true
