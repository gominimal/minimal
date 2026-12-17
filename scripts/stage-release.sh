#!/usr/bin/env bash
#
# stage-release.sh — publish a release into the distribution GCS bucket in the
# layout the curl|bash installer expects (docs/specs/07-spec-installer).
#
# Given a directory of built release artifacts (the flattened output of the
# release workflow's download-artifact step), this script:
#
#   1. Computes the SHA-256 of every artifact that applies to some platform.
#   2. Writes a `components` manifest — a flat, whitespace-delimited table with
#      one row per (component, os, arch) variant — describing what the installer
#      must download and where to place it.
#   3. Uploads the artifacts and the manifest under `versions/<VERSION>/` with
#      immutable cache headers.
#
# Staging is inert: it never changes which version users get. Publishing a
# version to a channel (making `stable`/`unstable` point at it) is a separate,
# reversible step — see `scripts/set-channel.sh`. The installer resolves
# <channel> -> <version> -> versions/<version>/components and, for each row
# matching the host os/arch, downloads `src`, checksum-checks it against
# `sha256`, and installs it at `dest`. `src` is bucket-root-relative; here every
# artifact lives at `versions/<VERSION>/<basename>`.
#
# Usage:
#   scripts/stage-release.sh [options]
#
# Options (env var in parens overrides the default; flags win over env):
#   --artifacts-dir DIR   Directory of built artifacts   (ARTIFACTS_DIR, default: artifacts)
#   --version VER         Release version / folder name   (VERSION, default: git short sha)
#   --bucket URL          gs:// bucket URL                 (BUCKET, default: gs://minimal-one)
#   --allow-missing       Warn and omit rows whose artifact is absent (default: hard error)
#   --extra FILE          Also upload FILE into versions/<V>/ under its basename
#                         (repeatable): the version-pinned install.sh, the
#                         release notes. Not manifest rows; same guard and
#                         cache header as everything else in the row.
#   --restage             Overwrite an already-staged version (RESTAGE). Staged
#                         versions are write-once; without this, a version whose
#                         `components` manifest already exists fails before any
#                         upload, and every upload refuses to replace an object.
#   --dry-run             Print the manifest and planned uploads; touch nothing
#   -h, --help            Show this help
#
# Requires: bash, sha256sum, and (unless --dry-run) an authenticated `gcloud`.

set -euo pipefail

# die <message> — print it with the script prefix on stderr and exit 1.
die() {
    printf 'stage-release: %s\n' "$1" >&2
    exit 1
}

# usage [code] — print the header comment block as help and exit.
usage() {
    sed -n '2,/^set -euo/{/^set -euo/!p;}' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

# --- Configuration ---------------------------------------------------------

ARTIFACTS_DIR="${ARTIFACTS_DIR:-artifacts}"
BUCKET="${BUCKET:-gs://minimal-one}"
VERSION="${VERSION:-}"
ALLOW_MISSING=0
RESTAGE="${RESTAGE:-0}"
EXTRA_FILES=()
DRY_RUN=0

# Manifest format version. Bump only on a breaking change to the column layout;
# the installer reads the `# format:` header (spec R2.4) and refuses an
# unsupported value rather than misparsing.
FORMAT_VERSION=1

# Immutable version artifacts: cache aggressively. Content is addressed by the
# version segment, so a given URL never changes payload.
IMMUTABLE_CACHE="public, max-age=31536000, immutable"

while [ $# -gt 0 ]; do
    case "$1" in
        --artifacts-dir) ARTIFACTS_DIR="$2"; shift 2 ;;
        --version)       VERSION="$2"; shift 2 ;;
        --bucket)        BUCKET="$2"; shift 2 ;;
        --allow-missing) ALLOW_MISSING=1; shift ;;
        --restage)       RESTAGE=1; shift ;;
        --extra)         [ -f "${2:-}" ] || die "--extra needs an existing file (got '${2:-}')"; EXTRA_FILES+=("$2"); shift 2 ;;
        --dry-run)       DRY_RUN=1; shift ;;
        -h|--help)       usage 0 ;;
        *)               die "unknown argument: $1 (try --help)" ;;
    esac
done

if [ -z "$VERSION" ]; then
    VERSION="$(git rev-parse --short=8 HEAD)" \
        || die "no --version given and 'git rev-parse' failed"
fi
# The version becomes a bucket path segment and the pointer-file contents; keep
# it to the same safe charset the installer validates (spec R2.2).
case "$VERSION" in
    *[!A-Za-z0-9._-]*) die "version '$VERSION' contains characters outside [A-Za-z0-9._-]" ;;
esac

# --- Write-once ------------------------------------------------------------
#
# A staged version is immutable: the docs say so, every object is served with
# a one-year immutable cache header, and the promotion gate reasons about the
# bytes that were smoked — none of which survives a silent re-upload (the
# 0.5.4 tag push rewrote the nightly-smoked row exactly that way). So every
# upload carries `--if-generation-match=0`: the object must not exist yet, or
# gcloud fails instead of overwriting. The row's `components` manifest is
# additionally probed BEFORE the first upload, so a complete row fails before
# any of its objects is touched rather than partway through. --restage is the
# explicit, logged opt-in for a deliberate rewrite.
cp_flags=(--cache-control="$IMMUTABLE_CACHE")
if [ "$RESTAGE" -eq 1 ]; then
    printf 'stage-release: --restage: overwriting whatever already exists under versions/%s (write-once guard OFF)\n' "$VERSION" >&2
else
    cp_flags+=(--if-generation-match=0)
fi

# A restage invalidates the row's smoke provenance BEFORE it touches anything:
# versions/<V>/smoked (scripts/record-smoked.sh) digests only the components
# manifest, and a restage can replace install.sh or the notes without moving
# that digest. Deleting the marker first means a restage whose smoke then
# fails leaves an unpromotable row, not a stale blessing; the restage's own
# run re-records once its smoke passes. Called once, before the first upload.
# Only a confirmed not-found is tolerated: any other failure (auth, permission,
# a transient storage error) would leave the stale marker in place under the
# new bytes, so it stops the restage before the first upload.
smoked_invalidated=0
invalidate_smoked() {
    [ "$RESTAGE" -eq 1 ] || return 0
    [ "$smoked_invalidated" -eq 0 ] || return 0
    smoked_invalidated=1
    local marker="$BUCKET/versions/$VERSION/smoked" err
    if err="$(gcloud storage rm "$marker" 2>&1 >/dev/null)"; then
        printf 'stage-release: --restage: removed versions/%s/smoked — the row must be smoked again before it can be promoted\n' "$VERSION" >&2
        return 0
    fi
    case "$err" in
        *"matched no objects"*|*NotFound*|*"404"*|*"does not exist"*)
            printf 'stage-release: --restage: versions/%s/smoked was not present (nothing to invalidate)\n' "$VERSION" >&2 ;;
        *)
            die "--restage could not remove $marker, so its stale smoke provenance would survive the overwrite — nothing was uploaded. gcloud said: $err" ;;
    esac
}

[ -d "$ARTIFACTS_DIR" ] || die "artifacts dir not found: $ARTIFACTS_DIR"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum not found"
if [ "$DRY_RUN" -eq 0 ]; then
    command -v gcloud >/dev/null 2>&1 || die "gcloud not found (use --dry-run to skip uploads)"
fi

# --- Component table -------------------------------------------------------

# One entry per (component, os, arch) variant the installer should place, as
# `component|os|arch|kind|dest|artifact-basename`:
#   - os/arch use the installer's normalized names (linux|darwin, amd64|arm64).
#   - dest is `<prefix-token>/<subpath>`; the installer maps `bin`  -> ~/.local/bin,
#     `lib` -> ~/.local/lib (a bin sibling, for @rpath/../lib), and `data` ->
#     ~/.local/share/minimal, and marks anything under `bin` +x.
#   - artifact-basename is the file's name inside ARTIFACTS_DIR (the release
#     workflow's merge-multiple flattens every upload to its basename). For
#     kind `symlink` rows it is instead the LINK TARGET, relative to dest's own
#     directory: no artifact is hashed or uploaded, and the manifest's sha256
#     column carries the `-` placeholder (spec R5.6).
#   - the `minimal` CLI installs as `bin/min`: the user-facing command is `min`
#     (the installer's completion generation runs `<bin>/min`, spec R9.3), while
#     the component and artifact names keep the crate name.
#
# Every host installs self-contained musl binaries, the switch binary that
# `minimald` spawns for own-IP sessions, and — where it can boot a microVM —
# minvmd plus the guest payload (kernel, rootfs, initramfs). macOS is arm64-only
# here and its guest is arm64, so it consumes the arm64 guest artifacts; Linux
# ships both arches.
#
# minvmd carries NO lib/ component on Linux, unlike darwin's libkrun.1.dylib:
# it links libkrun statically (scripts/build-libkrun-linux.sh) and dlopens
# nothing, so there is no sibling library to place, no RUNPATH to rewrite, and
# no glibc floor. See gominimal/minimal#1065.
#
# The switch installs as `bin/gvproxy-min`, NOT `bin/gvproxy`: the bin prefix is
# `~/.local/bin`, which is on PATH, and podman/crc ship their own `gvproxy`
# there. The bytes are stock gvproxy (pinned and SHA-256-verified by
# scripts/fetch-gvproxy.sh); only the installed name is ours, and
# `switch::GVPROXY_FILE` is the resolver's matching definition.
#
# minzoned stages as `bin/minzoned` beside `min` on every Linux platform
# that stages `min` — exactly where the session advisory's `answerer_source`
# looks for it (beside the running `min` first, then PATH). The staged copy is
# only the COPY SOURCE for NET-122's one privileged step: the advisory's
# command copies it to a root-owned path (`answerer` in the minimal crate's
# resolver) and installs the service from that; no service unit or launchd
# plist references the user-prefix path, and neither does this table. It
# carries no lib/ component on any platform: the Linux builds are static musl
# and the macOS build links only system libraries (the rule
# scripts/check-zoned-links.sh gates before the binary can leave the build).
#
# On macOS minzoned stages inside an app bundle, `bin/Minimal.app`, still
# beside `min`: macOS lists a launchd job under an app's name and icon only
# when the job's program belongs to an app bundle signed with the vendor's
# Developer ID. A release carries flat files, so the signed, stapled bundle
# stages as one row per file, each under the flat name
# scripts/build-app-bundle.sh gives it (`build-app-bundle.sh table` prints
# the mapping, and stage-release_test.sh fails when these rows disagree with
# it). The signature seals the bundle's files, not their modes, so the
# installer's +x on every `bin` row changes nothing the signature covers.
#
# minzoned is OPTIONAL, with a warning, where every other binary is
# required: see OPTIONAL_COMPONENTS below. The macOS bundle's files are
# optional only together: a bundle missing one of its files does not verify
# against its signature, so a stage that has some of them and not all fails.
# --allow-missing still stages what is there: a backfill of a release from
# before the bundle has the program alone, which installs the service
# listed without the app's name and icon.
COMPONENTS=(
    # Linux amd64
    "minimald|linux|amd64|file|bin/minimald|minimald-linux-amd64"
    "mip|linux|amd64|file|bin/mip|mip-linux-amd64"
    "minimal|linux|amd64|file|bin/min|minimal-linux-amd64"
    "minzoned|linux|amd64|file|bin/minzoned|minzoned-linux-amd64"
    "git-remote-min|linux|amd64|symlink|bin/git-remote-min|min"
    "gvproxy-min|linux|amd64|file|bin/gvproxy-min|gvproxy-linux-amd64"
    "minvmd|linux|amd64|file|bin/minvmd|minvmd-linux-amd64"
    "bep|linux|amd64|file|bin/bep|bep-linux-amd64"
    "initramfs|linux|amd64|file|data/initramfs.cpio|initramfs-amd64.cpio"
    "rootfs|linux|amd64|file|data/rootfs.img|rootfs-amd64.img"
    "vmlinuz|linux|amd64|file|data/vmlinuz|vmlinuz-amd64"
    # Linux arm64
    "minimald|linux|arm64|file|bin/minimald|minimald-linux-arm64"
    "mip|linux|arm64|file|bin/mip|mip-linux-arm64"
    "minimal|linux|arm64|file|bin/min|minimal-linux-arm64"
    "minzoned|linux|arm64|file|bin/minzoned|minzoned-linux-arm64"
    "git-remote-min|linux|arm64|symlink|bin/git-remote-min|min"
    "gvproxy-min|linux|arm64|file|bin/gvproxy-min|gvproxy-linux-arm64"
    "minvmd|linux|arm64|file|bin/minvmd|minvmd-linux-arm64"
    "bep|linux|arm64|file|bin/bep|bep-linux-arm64"
    "initramfs|linux|arm64|file|data/initramfs.cpio|initramfs-arm64.cpio"
    "rootfs|linux|arm64|file|data/rootfs.img|rootfs-arm64.img"
    "vmlinuz|linux|arm64|file|data/vmlinuz|vmlinuz-arm64"
    # macOS arm64 (darwin)
    "minimal|darwin|arm64|file|bin/min|minimal-macos-arm64"
    "minzoned|darwin|arm64|file|bin/Minimal.app/Contents/MacOS/minzoned|minzoned-macos-arm64"
    "minzoned-info|darwin|arm64|file|bin/Minimal.app/Contents/Info.plist|minzoned-macos-arm64-Info.plist"
    "minzoned-icon|darwin|arm64|file|bin/Minimal.app/Contents/Resources/AppIcon.icns|minzoned-macos-arm64-AppIcon.icns"
    "minzoned-seal|darwin|arm64|file|bin/Minimal.app/Contents/_CodeSignature/CodeResources|minzoned-macos-arm64-CodeSignature"
    "minzoned-ticket|darwin|arm64|file|bin/Minimal.app/Contents/CodeResources|minzoned-macos-arm64-ticket"
    "git-remote-min|darwin|arm64|symlink|bin/git-remote-min|min"
    "minvmd|darwin|arm64|file|bin/minvmd|minvmd-macos-arm64"
    # The Box Egress Proxy minvmd starts beside gvproxy at boot. minvmd looks
    # for it beside its own binary (resolve_bep_binary in
    # crates/minvmd/src/cmd/run.rs), so bin/bep is a link to the program in
    # bin/bep.app. The program ships inside bep.app because its keychain
    # entitlement holds only in a bundle with a provisioning profile
    # (scripts/build-bep-bundle.sh, #2812). Each bundle file stages under the
    # flat name `build-bep-bundle.sh table` gives it, and
    # stage-release_test.sh fails when these rows disagree with it. Every
    # row is required, so a release with part of the bundle fails the stage.
    # The installer works through the rows in order, so the link comes last:
    # an earlier plain bin/bep stays in place until the whole bundle is down.
    # Linux ships bep as a plain file beside minvmd (the rows above): its
    # keys live in the TPM or Secret Service, which need no bundle.
    "bep-program|darwin|arm64|file|bin/bep.app/Contents/MacOS/bep|bep-macos-arm64"
    "bep-info|darwin|arm64|file|bin/bep.app/Contents/Info.plist|bep-macos-arm64-Info.plist"
    "bep-profile|darwin|arm64|file|bin/bep.app/Contents/embedded.provisionprofile|bep-macos-arm64-profile"
    "bep-seal|darwin|arm64|file|bin/bep.app/Contents/_CodeSignature/CodeResources|bep-macos-arm64-CodeSignature"
    "bep-ticket|darwin|arm64|file|bin/bep.app/Contents/CodeResources|bep-macos-arm64-ticket"
    "bep|darwin|arm64|symlink|bin/bep|bep.app/Contents/MacOS/bep"
    # The trimmed libkrun minvmd links against (built by the release workflow's
    # build-libkrun-macos-arm64 job), staged into lib/ (ie: minvmd/../lib).
    # Basename MUST be libkrun.1.dylib: minvmd's load command is @rpath/libkrun.1.dylib
    # and the release job adds a @loader_path/../lib rpath.
    "libkrun|darwin|arm64|file|lib/libkrun.1.dylib|libkrun-macos-arm64.dylib"
    "gvproxy-min|darwin|arm64|file|bin/gvproxy-min|gvproxy-darwin-arm64"
    "initramfs|darwin|arm64|file|data/initramfs.cpio|initramfs-arm64.cpio"
    "rootfs|darwin|arm64|file|data/rootfs.img|rootfs-arm64.img"
    "vmlinuz|darwin|arm64|file|data/vmlinuz|vmlinuz-arm64"
    # AppArmor profile, its tunable, and the privileged loader that installs it,
    # for Ubuntu 24.04+ hosts (docs/reference/linux-host-setup). These are repo
    # files, not build outputs — staged into ARTIFACTS_DIR below — and ship to
    # every Linux host as ordinary `data`-prefix components. noarch text, but the
    # manifest keys on arch, so one row per Linux arch; the uploader dedups by
    # basename to a single upload. The loader lands non-+x under data/ and is run
    # as `sudo bash <path>`; the installer prints that hint when a host needs it.
    "apparmor-profile|linux|amd64|file|data/apparmor/minimald|minimald.apparmor"
    "apparmor-profile|linux|arm64|file|data/apparmor/minimald|minimald.apparmor"
    "apparmor-tunable|linux|amd64|file|data/apparmor/tunables/minimald|minimald.apparmor-tunable"
    "apparmor-tunable|linux|arm64|file|data/apparmor/tunables/minimald|minimald.apparmor-tunable"
    "apparmor-installer|linux|amd64|file|data/apparmor/install-apparmor-profile.sh|install-apparmor-profile.sh"
    "apparmor-installer|linux|arm64|file|data/apparmor/install-apparmor-profile.sh|install-apparmor-profile.sh"
)

# Components whose missing artifact warns and is omitted instead of failing
# the stage. TEMPORARY (gominimal/inbox#899): .github/workflows/release.yml now
# builds, signs and uploads minzoned on every platform, but a release cut before
# that change ships no minzoned, and the session advisory names that state
# ("this release ships no minzoned; the DNS service install is unavailable")
# instead of offering the step. Once releases with the artifact are the norm,
# empty this list so a missing answerer fails the stage like any other binary.
OPTIONAL_COMPONENTS=(minzoned minzoned-info minzoned-icon minzoned-seal minzoned-ticket)

# is_optional <component> — whether a missing artifact for it only warns.
is_optional() {
    local c
    for c in "${OPTIONAL_COMPONENTS[@]}"; do
        [ "$c" = "$1" ] && return 0
    done
    return 1
}

# Stage the AppArmor components from the checkout this script runs in. They are
# repo files rather than release-workflow artifacts, so copy them into the
# ephemeral workdir — never into ARTIFACTS_DIR, which the caller owns and
# --dry-run promises not to touch (it may even be read-only) — under the
# stable basenames the component table references. The manifest loop prefers
# a staged file over an ARTIFACTS_DIR one of the same basename, so a stale
# copy left in the artifacts dir cannot shadow the checkout's current file.

# --- Build the manifest ----------------------------------------------------

workdir="$(mktemp -d 2>/dev/null || mktemp -d -t minimal-stage)"
trap 'rm -rf "$workdir"' EXIT
manifest="$workdir/components"

staged_dir="$workdir/staged"
mkdir -p "$staged_dir"
repo_root="$(cd "$(dirname "$0")/.." && pwd)"
# stage_repo_file <repo-path> <basename> — copy a checkout file into the staging dir under that name.
stage_repo_file() {
    [ -f "$repo_root/$1" ] || die "missing repo file for staging: $1"
    cp "$repo_root/$1" "$staged_dir/$2" || die "failed to stage $1 into $staged_dir"
}
stage_repo_file packaging/apparmor/minimald          minimald.apparmor
stage_repo_file packaging/apparmor/tunables/minimald minimald.apparmor-tunable
stage_repo_file scripts/install-apparmor-profile.sh  install-apparmor-profile.sh

{
    printf '# format: %s\n' "$FORMAT_VERSION"
    printf '# component   os      arch    version   sha256%*s   kind   dest                 src\n' 58 ''
} >"$manifest"

# The macOS bundle stages whole or not at all: with any of its files present,
# a missing one fails the stage. --allow-missing keeps its meaning, so the
# rows that are there stage and the loop below warns about the rest.
bundle_have=()
bundle_lack=()
for entry in "${COMPONENTS[@]}"; do
    IFS='|' read -r comp os _ _ _ basename <<<"$entry"
    [ "$os" = darwin ] || continue
    case "$comp" in minzoned|minzoned-*) ;; *) continue ;; esac
    if [ -f "$ARTIFACTS_DIR/$basename" ]; then
        bundle_have+=("$basename")
    else
        bundle_lack+=("$basename")
    fi
done
if [ "$ALLOW_MISSING" -eq 0 ] && [ "${#bundle_have[@]}" -gt 0 ] && [ "${#bundle_lack[@]}" -gt 0 ]; then
    die "incomplete macOS app bundle in $ARTIFACTS_DIR: missing ${bundle_lack[*]} (found ${bundle_have[*]}); its files stage together or not at all"
fi

# Files to upload, deduped (a basename may back more than one row).
declare -A upload_seen=()
upload_list=()

for entry in "${COMPONENTS[@]}"; do
    IFS='|' read -r comp os arch kind dest basename <<<"$entry"

    # `git push min://<session>` resolves the min:// scheme to a
    # `git-remote-min` helper on PATH; the min binary detects that basename
    # (argv[0]) and enters remote-helper mode, so a symlink is all it takes.
    # A symlink row ships no artifact: the last field is the link target and
    # the sha256 column is the `-` placeholder the installer expects (R5.6).
    if [ "$kind" = symlink ]; then
        # A link to a file another row installs stages only with that file.
        # With --allow-missing and the file's artifact absent, the link would
        # replace a working file with a dangling link, so it is omitted too.
        link_target="${dest%/*}/$basename"
        target_missing=""
        for target in "${COMPONENTS[@]}"; do
            IFS='|' read -r tcomp tos tarch tkind tdest tbasename <<<"$target"
            if [ "$tos|$tarch|$tkind|$tdest" = "$os|$arch|file|$link_target" ] \
                && [ ! -f "$staged_dir/$tbasename" ] && [ ! -f "$ARTIFACTS_DIR/$tbasename" ]; then
                target_missing="$tcomp"
            fi
        done
        if [ -n "$target_missing" ]; then
            printf 'stage-release: warning: omitting link %s/%s/%s: the %s artifact it points to is missing\n' \
                "$comp" "$os" "$arch" "$target_missing" >&2
            continue
        fi
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            "$comp" "$os" "$arch" "$VERSION" "-" "$kind" "$dest" "$basename" >>"$manifest"
        continue
    fi

    file="$staged_dir/$basename"
    [ -f "$file" ] || file="$ARTIFACTS_DIR/$basename"

    if [ ! -f "$file" ]; then
        if is_optional "$comp"; then
            printf 'stage-release: warning: optional artifact missing, omitting %s/%s/%s: %s (temporary, gominimal/inbox#899)\n' \
                "$comp" "$os" "$arch" "$file" >&2
            continue
        fi
        if [ "$ALLOW_MISSING" -eq 1 ]; then
            printf 'stage-release: warning: missing artifact, omitting %s/%s/%s: %s\n' \
                "$comp" "$os" "$arch" "$file" >&2
            continue
        fi
        die "missing artifact for $comp/$os/$arch: $file (use --allow-missing to skip)"
    fi

    sha="$(sha256sum "$file" | cut -d' ' -f1)"
    src="versions/$VERSION/$basename"

    printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
        "$comp" "$os" "$arch" "$VERSION" "$sha" "$kind" "$dest" "$src" >>"$manifest"

    if [ -z "${upload_seen[$basename]:-}" ]; then
        upload_seen[$basename]=1
        upload_list+=("$file")
    fi
done

[ "${#upload_list[@]}" -gt 0 ] || die "no artifacts matched the component table in $ARTIFACTS_DIR"

# Test code must not ship. The check runs here, before the dry-run exit and
# the first upload, so it covers every artifact this run stages, the macOS
# programs that dist-build.sh never sees included.
"$repo_root/scripts/check-release-contents.sh" "${upload_list[@]}" \
    || die "an artifact contains test code, so nothing was uploaded"

# --- Report / upload -------------------------------------------------------

version_prefix="$BUCKET/versions/$VERSION"

printf '=== components manifest (%s/components) ===\n' "$version_prefix" >&2
cat "$manifest" >&2
printf '=== %d artifact(s) -> %s/ ===\n' "${#upload_list[@]}" "$version_prefix" >&2
printf '  %s\n' "${upload_list[@]}" >&2
if [ "${#EXTRA_FILES[@]}" -gt 0 ]; then
    printf '=== %d extra file(s) -> %s/ ===\n' "${#EXTRA_FILES[@]}" "$version_prefix" >&2
    printf '  %s\n' "${EXTRA_FILES[@]}" >&2
fi

if [ "$DRY_RUN" -eq 1 ]; then
    printf 'stage-release: dry run, nothing uploaded\n' >&2
    exit 0
fi

# The manifest is the last object a staging run writes, so its presence means
# a complete row. Probe it before touching anything (see Write-once above).
if [ "$RESTAGE" -eq 0 ] && gcloud storage objects describe "$version_prefix/components" >/dev/null 2>&1; then
    die "versions/$VERSION is already staged ($version_prefix/components exists) and staged versions are immutable — nothing was uploaded. Stage under a new version, or pass --restage to overwrite it deliberately."
fi
invalidate_smoked

gcloud storage cp \
    "${cp_flags[@]}" \
    "${upload_list[@]}" "$version_prefix/"

if [ "${#EXTRA_FILES[@]}" -gt 0 ]; then
    gcloud storage cp \
        "${cp_flags[@]}" \
        "${EXTRA_FILES[@]}" "$version_prefix/"
fi

# LAST: its presence means a complete row (see Write-once above), so nothing
# — not the extras — may be uploaded after it.
gcloud storage cp \
    "${cp_flags[@]}" \
    "$manifest" "$version_prefix/components"

printf 'stage-release: staged %s at %s (no channel updated; see set-channel.sh)\n' \
    "$VERSION" "$version_prefix" >&2
