#!/usr/bin/env bash
#
# latest-badge_test.sh tests scripts/latest-badge.sh.
#
# `gh` is stubbed by prepending a temp dir to PATH. For the Latest release the
# fake prints the tag in GH_STUB_TAG, or fails with GH_STUB_ERROR.
# GH_STUB_WARN is written to stderr before a tag. For the release list it
# prints the tags in GH_STUB_RELEASES, or fails with GH_STUB_LIST_ERROR. Run
# directly or via `just test-shell`.

set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
script="$here/latest-badge.sh"

root="$(mktemp -d 2>/dev/null || mktemp -d -t minimal-latestbadgetest)"
trap 'rm -rf "$root"' EXIT

mkdir -p "$root/bin"
cat >"$root/bin/gh" <<'EOF'
#!/usr/bin/env bash
if [[ "$2" == */releases ]]; then
    if [ -n "${GH_STUB_LIST_ERROR:-}" ]; then
        echo "$GH_STUB_LIST_ERROR" >&2
        exit 1
    fi
    printf '%s' "${GH_STUB_RELEASES:-}"
    exit 0
fi
if [ -n "${GH_STUB_ERROR:-}" ]; then
    echo "$GH_STUB_ERROR" >&2
    exit 1
fi
if [ -n "${GH_STUB_WARN:-}" ]; then
    echo "$GH_STUB_WARN" >&2
fi
echo "${GH_STUB_TAG:?}"
EOF
chmod +x "$root/bin/gh"
export PATH="$root/bin:$PATH"

pass=0 fail=0
ok() { pass=$((pass + 1)); printf 'ok   - %s\n' "$*"; }
bad() { fail=$((fail + 1)); printf 'FAIL - %s\n' "$*"; }

# badge <want_rc> <want_stdout> <description> <version> <latest tag or error>
#       [published release tags, one per line]
badge() {
    local want_rc="$1" want_out="$2" desc="$3" version="$4" latest="$5" releases="${6:-}"
    local out rc=0
    if [[ "$latest" != *"HTTP "* ]]; then
        out="$(GH_STUB_TAG="$latest" GH_STUB_RELEASES="$releases" "$script" --version "$version" --repo o/r 2>/dev/null)" || rc=$?
    else
        out="$(GH_STUB_ERROR="$latest" "$script" --version "$version" --repo o/r 2>/dev/null)" || rc=$?
    fi
    if [ "$rc" -eq "$want_rc" ] && [ "$out" = "$want_out" ]; then
        ok "$desc"
    else
        bad "$desc (want rc=$want_rc and '$want_out'; got rc=$rc and '$out')"
    fi
}

badge 0 false "an older patch keeps the badge off" 0.7.5 v0.8.0
badge 0 true "a newer minor takes the badge" 0.8.0 v0.7.4
badge 0 true "a newer patch takes the badge" 0.8.1 v0.8.0
badge 0 true "a two-digit minor sorts above a one-digit one" 0.10.0 v0.9.3
badge 0 false "a one-digit minor stays below a two-digit one" 0.9.4 v0.10.0
badge 0 true "publishing the Latest version again keeps the badge" 0.8.0 v0.8.0
badge 0 true "no Latest release yet takes the badge" 0.8.0 "gh: Not Found (HTTP 404)"
nightly_releases=$'release-abcdef12\nv0.8.0\nv0.8.1-rc1\nv0.7.4\nv0.10.0-rc1\n'
badge 0 true "a nightly holding the badge gives it up" 0.8.0 release-abcdef12 "$nightly_releases"
badge 0 false "a nightly holding the badge keeps it from an older patch" 0.7.5 release-abcdef12 \
    "$nightly_releases"
badge 0 true "a nightly holding the badge with no final release gives it up" 0.7.5 \
    release-abcdef12 $'release-abcdef12\nv0.8.0-rc1\n'
badge 1 "" "a read error stops the publish" 0.8.0 "gh: Server Error (HTTP 502)"

out="$(GH_STUB_ERROR="gh: Server Error (HTTP 502)" "$script" --version 0.8.0 --repo o/r 2>&1)" || true
if [[ "$out" == *"could not read the Latest release"* ]]; then
    ok "a read error says why"
else
    bad "a read error says why (got '$out')"
fi
rc=0
out="$(GH_STUB_TAG=release-abcdef12 GH_STUB_LIST_ERROR="gh: Server Error (HTTP 502)" \
    "$script" --version 0.8.0 --repo o/r 2>&1)" || rc=$?
if [ "$rc" -eq 1 ] && [[ "$out" == *"could not list the releases"* ]]; then
    ok "a failed release list stops the publish"
else
    bad "a failed release list stops the publish (want rc=1; got rc=$rc and '$out')"
fi
out="$(GH_STUB_TAG=v0.8.0 "$script" --version 0.7.5 --repo o/r 2>&1 >/dev/null)"
if [[ "$out" == *"v0.8.0 is newer than v0.7.5"* ]]; then
    ok "an older patch says which release keeps the badge"
else
    bad "an older patch says which release keeps the badge (got '$out')"
fi

rc=0
out="$(GH_STUB_TAG=v0.8.0 GH_STUB_WARN="A new release of gh is available: 9.9.9" \
    "$script" --version 0.7.5 --repo o/r 2>/dev/null)" || rc=$?
if [ "$rc" -eq 0 ] && [ "$out" = false ]; then
    ok "a warning from gh does not join the tag"
else
    bad "a warning from gh does not join the tag (want rc=0 and 'false'; got rc=$rc and '$out')"
fi

rc=0
"$script" --version 0.8.0 >/dev/null 2>&1 || rc=$?
if [ "$rc" -eq 1 ]; then ok "a missing --repo is refused"; else bad "a missing --repo is refused (rc=$rc)"; fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
