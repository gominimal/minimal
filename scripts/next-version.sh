#!/usr/bin/env bash
#
# next-version.sh — the next release version, its bump level, and the release
# notes, all derived from the Conventional Commits since the last release.
#
# ONE walk of `<last release tag>..<rev>` reading FULL commit bodies
# (`git log --format=%B`), so a `BREAKING CHANGE:` footer under a plain
# `feat:` subject is seen — the exact entry a subject-line filter drops (the
# 0.5.4 range's detach-chord change had one). Both consumers read that one
# walk rather than each growing its own parser:
#
#   * the bump level: `feat:` -> minor; a breaking change under ANY type
#     (`!` or a `BREAKING CHANGE:`/`BREAKING-CHANGE:` footer) -> minor;
#     `fix:`/`perf:` (and a range with nothing release-worthy) -> patch.
#     Commitlint enforces the format, so the range determines the level.
#     Breaking changes are DETECTED and rendered first in the notes, and while
#     the project is 0.x/alpha they are a MINOR rather than a major: no major
#     increment is cut until the team decides on GA, so this lint never
#     demands 1.0.0, but a breaking change is never allowed to ship as a mere
#     patch either. ALLOW_MAJOR below is the one-line switch for that day (an
#     explicit item on the GA checklist).
#   * the notes: markdown grouped as breaking changes / features / fixes /
#     other changes, each entry keeping its scope, PR reference, and short sha.
#     Breaking entries carry their footer text.
#
# The declared version lives in Cargo.toml `package.version`: the base of
# every `-dev.N.g<sha>` build and the version a release build is given as
# MINIMAL_RELEASE_VERSION (crates/version/src/scheme.rs). --check is the lint
# that keeps it honest — checked on every PR through the workspace
# `package_version` test (crates/common/tests/package_version.rs) and `just
# check-version`, so drift fails the PR that introduces it, not the release:
#
#   1. strictly greater than the newest v* tag on its own X.Y line, the line
#      of package.version's core (pre-release tags included: after
#      `v0.6.0-rc1` is cut, `0.6.0-rc1` must become `0.6.0-rc2` or `0.6.0`).
#      A line with no tag yet compares against the newest tag overall. "Newest"
#      is git's version order, so package.version must also equal no tag on
#      its line;
#   2. when any tag is on a line above package.version's, the rev must be on
#      package.version's line: the newest tag it reaches (pre-release tags
#      included) is on that line, and its history shared with the newest tag
#      ends at or before that tag;
#   3. at least the version the commits since the last release require,
#      comparing cores, so a declared `0.6.0-rc1` satisfies a required `0.6.0`.
#      Declaring MORE than required (a deliberate minor over a fix-only range)
#      is allowed; declaring less is the drift this catches.
#
# The range base is the newest RELEASED tag reachable from the rev (plain
# vX.Y.Z; `v0.6.0-rc1` is skipped over), so the notes and the level for a
# final release cover everything since the previous final, not just the last
# rc.
#
# Usage:
#   scripts/next-version.sh [options] [MODE]
#
# Modes (default: --next):
#   --next                print the derived next version (X.Y.Z) on stdout
#   --bump                print the bump level: minor | patch (major only with ALLOW_MAJOR=1)
#   --notes [FILE]        write release-notes markdown to FILE (stdout if omitted)
#   --check               assert Cargo.toml package.version against the derivation
#
# Options:
#   --repo DIR            repository to walk (default: this script's checkout)
#   --rev REV             the release commit (default: HEAD)
#   --cargo-toml FILE     Cargo.toml carrying package.version (default:
#                         <repo>/Cargo.toml). Required by --check; --notes
#                         titles the notes with it when readable, else with
#                         the derived next version.
#   -h, --help            show this help
#
# Exit codes: 0 ok; 1 lint failure or hard error (no git, no released v* tag
# reachable, unreadable Cargo.toml for --check).
#
# Requires: git with the tags fetched (actions/checkout needs fetch-depth: 0;
# the workspace test self-skips on a shallow or tagless clone).

set -euo pipefail

# The GA switch. 0: a breaking change is detected and reported but bumps only
# a minor under any type (0.x/alpha rule). 1: breaking -> major.
ALLOW_MAJOR="${NEXT_VERSION_ALLOW_MAJOR:-0}"

# die <message> — print it with the script prefix on stderr and exit 1.
die() {
    printf 'next-version: %s\n' "$1" >&2
    exit 1
}

# usage [code] — print the header comment block as help and exit.
usage() {
    sed -n '2,/^set -euo/{/^set -euo/!p;}' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

REPO=""
REV="HEAD"
CARGO_TOML=""
MODE="next"
NOTES_FILE=""
while [ $# -gt 0 ]; do
    case "$1" in
        --repo)       [ -n "${2:-}" ] || die "--repo needs a directory"; REPO="$2"; shift 2 ;;
        --rev)        [ -n "${2:-}" ] || die "--rev needs a revision"; REV="$2"; shift 2 ;;
        --cargo-toml) [ -n "${2:-}" ] || die "--cargo-toml needs a file"; CARGO_TOML="$2"; shift 2 ;;
        --next)       MODE="next"; shift ;;
        --bump)       MODE="bump"; shift ;;
        --check)      MODE="check"; shift ;;
        --notes)
            MODE="notes"; shift
            if [ $# -gt 0 ] && [ "${1#-}" = "$1" ]; then
                NOTES_FILE="$1"; shift
            fi
            ;;
        -h|--help)    usage 0 ;;
        *)            die "unknown argument: $1 (try --help)" ;;
    esac
done

[ -n "$REPO" ] || REPO="$(cd "$(dirname "$0")/.." && pwd)"
[ -n "$CARGO_TOML" ] || CARGO_TOML="$REPO/Cargo.toml"

command -v git >/dev/null 2>&1 || die "git not found"
git -C "$REPO" rev-parse --verify --quiet "${REV}^{commit}" >/dev/null 2>&1 \
    || die "git cannot resolve $REV in $REPO (bad rev, or a checkout without history)"

# --- SemVer precedence -------------------------------------------------------

# semver_cmp A B — prints lt | eq | gt under SemVer 2.0 precedence (build
# metadata ignored; a version without a pre-release ranks above one with).
# `sort -V` gets pre-releases backwards (0.6.0 < 0.6.0-rc1), hence this.
semver_cmp() {
    local a="${1%%+*}" b="${2%%+*}"
    local acore="${a%%-*}" bcore="${b%%-*}" apre="" bpre=""
    [ "$a" = "$acore" ] || apre="${a#*-}"
    [ "$b" = "$bcore" ] || bpre="${b#*-}"
    local -a ac bc ap bp
    IFS=. read -r -a ac <<<"$acore"
    IFS=. read -r -a bc <<<"$bcore"
    local i
    for i in 0 1 2; do
        if [ "${ac[i]:-0}" -lt "${bc[i]:-0}" ]; then echo lt; return; fi
        if [ "${ac[i]:-0}" -gt "${bc[i]:-0}" ]; then echo gt; return; fi
    done
    if [ -z "$apre" ] && [ -z "$bpre" ]; then echo eq; return; fi
    if [ -z "$apre" ]; then echo gt; return; fi
    if [ -z "$bpre" ]; then echo lt; return; fi
    IFS=. read -r -a ap <<<"$apre"
    IFS=. read -r -a bp <<<"$bpre"
    local n="${#ap[@]}" x y
    [ "${#bp[@]}" -gt "$n" ] && n="${#bp[@]}"
    for (( i = 0; i < n; i++ )); do
        x="${ap[i]:-}"; y="${bp[i]:-}"
        [ -n "$x" ] || { echo lt; return; }   # fewer identifiers ranks lower
        [ -n "$y" ] || { echo gt; return; }
        if [[ "$x" =~ ^[0-9]+$ && "$y" =~ ^[0-9]+$ ]]; then
            if [ "$x" -lt "$y" ]; then echo lt; return; fi
            if [ "$x" -gt "$y" ]; then echo gt; return; fi
        elif [[ "$x" =~ ^[0-9]+$ ]]; then echo lt; return   # numeric < alphanumeric
        elif [[ "$y" =~ ^[0-9]+$ ]]; then echo gt; return
        elif [[ "$x" < "$y" ]]; then echo lt; return
        elif [[ "$x" > "$y" ]]; then echo gt; return
        fi
    done
    echo eq
}

# is_semver <version> — SemVer 2.0 shape: X.Y.Z with optional -pre and +build tails.
is_semver() {
    [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]]
}

# --- The tags ----------------------------------------------------------------

# Only tags that are SemVer (`vX.Y.Z[-pre][+build]`) count: `v[0-9]*` alone
# would also match a `v999-backup` or `v999backup`, and either would win a
# version sort. Newest first — git's version sort ranks `v0.6.0-rc1` ABOVE
# `v0.6.0` unless told a `-` suffix is a pre-release.
semver_tags() {
    git -C "$REPO" -c versionsort.suffix=- tag -l 'v[0-9]*' --sort=-version:refname "$@" \
        | while IFS= read -r t; do is_semver "${t#v}" && printf '%s\n' "$t"; done
}

# Newest RELEASED tag reachable from the rev: the range base. Pre-release
# tags are skipped so a final's notes and level cover everything since the
# previous final.
# (`|| true`: under pipefail an empty selection is grep's exit 1, which must
# reach the die below as "no tag", not abort the substitution silently.)
base_tag="$(semver_tags --merged "$REV" | grep -v -- '-' | sed -n '1p' || true)"
[ -n "$base_tag" ] || die "no released v* tag (vX.Y.Z) reachable from $REV in $REPO — nothing to derive from (shallow clone? actions/checkout needs fetch-depth: 0)"
base_version="${base_tag#v}"

# Newest SemVer tag overall, pre-releases included. Not scoped to tags
# reachable from the rev (unlike the range base above): tags are one namespace
# for the whole repository, so a tag on an unmerged branch still counts.
newest_tag="$(semver_tags | sed -n '1p' || true)"

# line_of <version> — the X.Y of a version's core.
line_of() {
    local c="${1%%[-+]*}"
    printf '%s\n' "${c%.*}"
}

# --- The walk ----------------------------------------------------------------
#
# One record per commit: sha, subject, body, separated by \x1f (unit) and
# terminated by \x1e (record), so multi-line bodies survive. Merges carry no
# change of their own (main is squash-merged; a merge commit's subject is
# not a Conventional Commit).

level="patch"
n_commits=0 n_feat=0 n_fix=0 n_breaking=0
breaking_entries=() feat_entries=() fix_entries=() other_entries=()
feat_drivers=() breaking_drivers=()

# entry <sha> <scope> <desc> — one markdown bullet.
entry() {
    local sha="$1" scope="$2" desc="$3"
    if [ -n "$scope" ]; then
        printf -- '- **%s**: %s (%s)' "$scope" "$desc" "$sha"
    else
        printf -- '- %s (%s)' "$desc" "$sha"
    fi
}

# breaking_footer <body> — the BREAKING CHANGE footer paragraph(s), each from
# its footer line to the next blank line or the end of the body.
breaking_footer() {
    printf '%s\n' "$1" | awk '
        /^BREAKING[ -]CHANGE: / { on = 1 }
        /^[[:space:]]*$/       { on = 0 }
        on                     { print }
    '
}

# `type(scope)!: description` — parentheses in a regex literal do not parse
# inside [[ ]], so it lives in a variable.
subject_re='^([a-z]+)(\(([^)]*)\))?(!)?:[[:space:]]+(.+)$'

while IFS=$'\x1f' read -r -d $'\x1e' sha subject body; do
    sha="${sha#"${sha%%[![:space:]]*}"}"   # a leading newline precedes every record but the first
    [ -n "$sha" ] || continue
    n_commits=$((n_commits + 1))
    short="${sha:0:8}"

    type="" scope="" bang="" desc="$subject"
    if [[ "$subject" =~ $subject_re ]]; then
        type="${BASH_REMATCH[1]}"
        scope="${BASH_REMATCH[3]}"
        bang="${BASH_REMATCH[4]}"
        desc="${BASH_REMATCH[5]}"
    fi

    footer="$(breaking_footer "$body")"
    if [ -n "$bang" ] || [ -n "$footer" ]; then
        n_breaking=$((n_breaking + 1))
        breaking_drivers+=("$short $subject")
        e="$(entry "$short" "$scope" "$desc")"
        if [ -n "$footer" ]; then
            e="$e"$'\n\n'"$(printf '%s\n' "$footer" | sed 's/^/  /')"
        fi
        breaking_entries+=("$e")
        # A breaking change is a breaking change whatever its type: while
        # 0.x/alpha it is a MINOR, not a patch, so a `fix!:` cannot ship as a
        # patch. (The GA switch turns the same commit into the major instead.)
        if [ "$ALLOW_MAJOR" = 1 ]; then
            level=major
        elif [ "$level" != major ]; then
            level=minor
        fi
    fi

    case "$type" in
        feat)
            n_feat=$((n_feat + 1))
            feat_drivers+=("$short $subject")
            [ "$level" = major ] || level=minor
            [ -n "$bang" ] || [ -n "$footer" ] || feat_entries+=("$(entry "$short" "$scope" "$desc")")
            ;;
        fix|perf)
            n_fix=$((n_fix + 1))
            [ -n "$bang" ] || [ -n "$footer" ] || fix_entries+=("$(entry "$short" "$scope" "$desc")")
            ;;
        *)
            [ -n "$bang" ] || [ -n "$footer" ] || other_entries+=("$(entry "$short" "$scope" "$desc")")
            ;;
    esac
done < <(git -C "$REPO" log --no-merges --reverse --format=$'%H\x1f%s\x1f%b\x1e' "$base_tag..$REV")

# --- The next version --------------------------------------------------------

IFS=. read -r major minor patch <<<"${base_version%%+*}"
case "$level" in
    major) next="$((major + 1)).0.0" ;;
    minor) next="$major.$((minor + 1)).0" ;;
    patch) next="$major.$minor.$((patch + 1))" ;;
esac

# --- Cargo.toml package.version ---------------------------------------------

# The workspace `package.version` line. `head -n 1`: the first match is the
# [package] table's own key (later tables never repeat it, but a comment or a
# dependency table must not win either). Same extraction as
# scripts/assert-release-version.sh.
package_version=""
if [ -f "$CARGO_TOML" ]; then
    package_version="$(sed -n 's/^package\.version[[:space:]]*=[[:space:]]*"\([^"]*\)"[[:space:]]*$/\1/p' "$CARGO_TOML" | head -n 1)"
fi

# --- Output ------------------------------------------------------------------

emit_notes() {
    local title="${package_version:-$next}"
    printf '## %s\n\n' "$title"
    printf '%d commit(s) since %s.\n' "$n_commits" "$base_tag"
    if [ "${#breaking_entries[@]}" -gt 0 ]; then
        printf '\n### Breaking changes\n\n'
        printf '%s\n' "${breaking_entries[@]}"
    fi
    if [ "${#feat_entries[@]}" -gt 0 ]; then
        printf '\n### Features\n\n'
        printf '%s\n' "${feat_entries[@]}"
    fi
    if [ "${#fix_entries[@]}" -gt 0 ]; then
        printf '\n### Fixes\n\n'
        printf '%s\n' "${fix_entries[@]}"
    fi
    if [ "${#other_entries[@]}" -gt 0 ]; then
        printf '\n### Other changes\n\n'
        printf '%s\n' "${other_entries[@]}"
    fi
}

case "$MODE" in
    next)
        printf '%s\n' "$next"
        ;;
    bump)
        printf '%s\n' "$level"
        ;;
    notes)
        if [ -n "$NOTES_FILE" ]; then
            emit_notes >"$NOTES_FILE"
            printf 'next-version: wrote release notes for %s (%d commits since %s) to %s\n' \
                "${package_version:-$next}" "$n_commits" "$base_tag" "$NOTES_FILE" >&2
        else
            emit_notes
        fi
        ;;
    check)
        [ -f "$CARGO_TOML" ] || die "no such Cargo.toml: $CARGO_TOML"
        [ -n "$package_version" ] || die "could not extract package.version from $CARGO_TOML"
        is_semver "$package_version" || die "package.version '$package_version' in $CARGO_TOML is not SemVer"

        line="$(line_of "$package_version")"
        # The newest is git's first, which can rank below package.version
        # under SemVer while an older tag equals it (`-rc10` sorts above
        # `-rc2`), so every tag on the line is also checked for equality.
        line_tag="" equal_tag=""
        while IFS= read -r t; do
            [ "$(line_of "${t#v}")" = "$line" ] || continue
            [ -n "$line_tag" ] || line_tag="$t"
            if [ "$(semver_cmp "$package_version" "${t#v}")" = eq ]; then equal_tag="$t"; fi
        done < <(semver_tags)
        if [ -n "$line_tag" ]; then
            against="the newest tag $line_tag on line $line"
        else
            against="the newest tag $newest_tag (no tag on line $line yet)"
        fi
        cmp_tag="${line_tag:-$newest_tag}"
        if [ "$(semver_cmp "$package_version" "${cmp_tag#v}")" != gt ]; then
            die "package.version $package_version is not strictly greater than $against — $CARGO_TOML must declare the NEXT release (the commits since $base_tag require at least $next)"
        fi
        if [ -n "$equal_tag" ]; then
            die "package.version $package_version equals the existing tag $equal_tag — $CARGO_TOML must declare the NEXT release (the commits since $base_tag require at least $next)"
        fi
        reach_tag="$(semver_tags --merged "$REV" | sed -n '1p' || true)"
        # A branch that forked from the newer line's history after this line's
        # tag (main before a merge-back) can reach only this line's tags too.
        # After criss-cross merges the shared history has several best merge
        # bases, and plain merge-base names only one of them, so every base
        # must be in this line's tag.
        forks="$(git -C "$REPO" merge-base --all "$REV" "$newest_tag" || true)"
        shared_on_line=""
        if [ -n "$forks" ]; then
            shared_on_line=yes
            for fork in $forks; do
                git -C "$REPO" merge-base --is-ancestor "$fork" "$reach_tag" || shared_on_line=""
            done
        fi
        if [ "$(semver_cmp "$(line_of "${newest_tag#v}").0" "$line.0")" = gt ] \
            && { [ "$(line_of "${reach_tag#v}")" != "$line" ] \
                || [ -z "$shared_on_line" ]; }; then
            die "package.version $package_version is not strictly greater than the newest tag $newest_tag, and $REV is not on the $line release line — $CARGO_TOML must declare the NEXT release (the commits since $base_tag require at least $next)"
        fi
        declared_core="${package_version%%-*}"
        declared_core="${declared_core%%+*}"
        if [ "$(semver_cmp "$declared_core" "$next")" = lt ]; then
            # Name what drives the level, since that is the only thing a
            # contributor with a stale package.version reads. Minor is driven
            # by a feat and/or a breaking change under any type.
            case "$level" in
                major) reason="$n_breaking breaking change(s)" ;;
                minor)
                    if [ "$n_feat" -gt 0 ]; then
                        reason="$n_feat feat commit(s): $(printf '%s; ' "${feat_drivers[@]}" | sed 's/; $//')"
                        [ "$n_breaking" -gt 0 ] && reason="$reason; $n_breaking breaking change(s)"
                    else
                        reason="$n_breaking breaking change(s): $(printf '%s; ' "${breaking_drivers[@]}" | sed 's/; $//')"
                    fi
                    ;;
                *) reason="$n_fix fix/perf commit(s)" ;;
            esac
            die "package.version $package_version is behind the commits since $base_tag, which require a $level bump to at least $next ($reason) — bump $CARGO_TOML"
        fi
        printf 'next-version: package.version %s satisfies the %d commit(s) since %s (%s bump, at least %s) and is greater than %s\n' \
            "$package_version" "$n_commits" "$base_tag" "$level" "$next" "$against"
        ;;
esac
