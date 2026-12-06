#!/usr/bin/env bash
#
# build-pkg.sh — build the macOS system install: a component package that
# installs minimal machine-wide under /usr/local and does the privileged
# setup in its postinstall (gominimal/inbox#1179).
#
# The payload is a released artifact set, the same files the curl installer
# downloads, placed where a system install keeps them:
#
#   manifest prefix   package path                  what
#   bin/              /usr/local/bin/               min, minvmd, gvproxy-min,
#                                                   git-remote-min -> min,
#                                                   bep.app and bep -> into it
#   bin/Minimal.app   /Library/PrivilegedHelperTools/Minimal.app
#                                                   the box-name service's
#                                                   program, which root's
#                                                   launchd jobs run: where
#                                                   only root writes, never
#                                                   under /usr/local
#   lib/              /usr/local/lib/               libkrun.1.dylib (minvmd's rpath
#                                                   finds it beside bin/)
#   data/             /usr/local/share/minimal/     vmlinuz, rootfs.img, initramfs.cpio
#                                                   (minvmd looks here after the
#                                                   user's own data dir)
#                     /usr/local/share/minimal/     pkg-info (what this build
#                                                   is, for a person to read;
#                                                   no script reads it)
#                     /usr/local/share/zsh/site-functions/_min, and the bash and
#                     fish completions, printed by the payload's own min
#
# Scripts (packaging/macos/pkg/scripts/): preinstall stops the privileged
# services of an earlier install, postinstall does what `min finalize-install`
# does for a user, with nobody logged in, and the box-name service under the
# role account `_minimal`; uninstall.sh undoes all of it and removes the
# receipt. uninstall-postinstall is the one script of the uninstaller
# package, minimal-uninstall-<version>.pkg, written beside the installer:
# no payload, it runs uninstall.sh from the package itself. The postinstall installs uninstall.sh, and the list of the
# payload's files, under /Library/Application Support/minimal. What the
# postinstall requires of the service program's signature is written into
# it here, when the package is built.
#
# Usage:
#   packaging/macos/pkg/build-pkg.sh (--version V | --channel stable|unstable)
#                                    [--with <manifest dest>=<path>]...
#                                    [--sign "<Developer ID Installer identity>"]
#                                    [--notarize PROFILE [--notary-keychain PATH]]
#                                    [--dmg [--sign-dmg "<Developer ID Application identity>"]]
#                                    [--out DIR]
#
#   --version V      The staged release to package (versions/V/ in the bucket).
#                    The channel the package names (in pkg-info, and in the
#                    curl uninstall line the postinstall prints) is stable
#                    for a release version X.Y.Z, and unstable for any
#                    other, such as a nightly's.
#   --channel C      Resolve V from a channel pointer (stable, unstable).
#   --with D=P       Replace the artifact at manifest dest D (bin/min,
#                    bin/minvmd, bin/bep, bin/Minimal.app for the whole bundle)
#                    with the local file or directory P: a build of this
#                    tree, for testing before it is released. bin/bep is a
#                    link into the release's bep.app; a replacement is a
#                    plain program there, and the bundle stays. A package with
#                    replacements is a test build: pkg-info says so, and the
#                    postinstall accepts any valid signature on the bundle
#                    instead of requiring minimal's Developer ID.
#   --sign IDENTITY  Sign the product archive with a Developer ID Installer
#                    identity (productbuild --sign, timestamped). Without it
#                    the package is unsigned and named
#                    minimal-<version>-unsigned.pkg: Gatekeeper refuses it on
#                    a double-click, `installer -pkg` as root takes it. Refused
#                    on a test build: a signed package carries released code
#                    or nothing.
#   --notarize PROF  After signing, submit the package to Apple's notary
#                    service with the notarytool keychain profile PROF
#                    (`xcrun notarytool store-credentials PROF`), wait for the
#                    verdict, staple the ticket, and assess the result as
#                    Gatekeeper would (`spctl --assess --type install`). Needs
#                    --sign.
#   --notary-keychain PATH
#                    The keychain file that holds the profile, when it is
#                    not the default one (the release runner keeps it in its
#                    signing keychain). Needs --notarize.
#   --dmg            Also write a disk image beside the package, for a
#                    download page: a read-only compressed volume named
#                    "Minimal" with the package alone at its top. A person
#                    opens the image and double-clicks the package; an MDM
#                    takes the package itself. With --notarize the image is
#                    notarized and stapled too, so a Mac offline at first
#                    open still sees the ticket.
#   --sign-dmg ID    Sign the disk image with a Developer ID Application
#                    identity (the one the binaries carry; a disk image is
#                    not an installer package, so the Installer identity
#                    does not apply). Optional: Gatekeeper judges the
#                    package inside on a double-click. Needs --dmg and
#                    --sign; refused on a test build as --sign is.
#   --min-os VER     The oldest macOS the package installs on (default 15.0,
#                    the first with the hypervisor minvmd needs on Apple
#                    Silicon). Installer refuses an older Mac before any
#                    script runs.
#   --out DIR        Where the package is written (default: target/pkg).
#
# The product archive carries its own Distribution: Apple Silicon only (the
# payload is darwin/arm64), the minimum macOS, the local-system domain only
# (never a home-directory install), and the two app bundles pinned in place
# (a component plist with BundleIsRelocatable false), so Installer never
# moves them to an older copy elsewhere on the disk.
#
# Requires: curl, shasum, file, pkgbuild, productbuild, codesign (Xcode CLT);
# hdiutil for --dmg; xcrun notarytool and stapler for --notarize.
# Env: MINIMAL_OVERRIDE_INSTALLER_BUCKET overrides the bucket, as for the
# installer.
#
set -euo pipefail

die() {
    printf 'build-pkg: %s\n' "$1" >&2
    exit 1
}
usage() {
    sed -n '2,/^set -euo/{/^set -euo/!p;}' "$0" | sed 's/^# \{0,1\}//'
    exit "${1:-0}"
}

ROOT="$(cd "$(dirname "$0")/../../.." && pwd)"
SCRIPTS_SRC="$ROOT/packaging/macos/pkg/scripts"
BUCKET="${MINIMAL_OVERRIDE_INSTALLER_BUCKET:-https://storage.googleapis.com/minimal-one}"
ID=dev.minimal.min
VERSION=""
CHANNEL=""
OUT="$ROOT/target/pkg"
SIGN=""
NOTARIZE=""
NOTARY_KEYCHAIN=""
MIN_OS="15.0"
DMG=0
SIGN_DMG=""
declare -a WITH=()

while [ $# -gt 0 ]; do
    case "$1" in
        --version) VERSION="${2:?--version needs a value}"; shift 2 ;;
        --channel) CHANNEL="${2:?--channel needs a value}"; shift 2 ;;
        --with) WITH+=("${2:?--with needs dest=path}"); shift 2 ;;
        --sign) SIGN="${2:?--sign needs an identity}"; shift 2 ;;
        --notarize) NOTARIZE="${2:?--notarize needs a notarytool keychain profile}"; shift 2 ;;
        --notary-keychain) NOTARY_KEYCHAIN="${2:?--notary-keychain needs a keychain file}"; shift 2 ;;
        --dmg) DMG=1; shift ;;
        --sign-dmg) SIGN_DMG="${2:?--sign-dmg needs an identity}"; shift 2 ;;
        --min-os) MIN_OS="${2:?--min-os needs a version}"; shift 2 ;;
        --out) OUT="${2:?--out needs a directory}"; shift 2 ;;
        -h|--help) usage 0 ;;
        *) die "unknown argument $1 (see --help)" ;;
    esac
done
[ "$(uname -s)" = Darwin ] || die "this builds a macOS package; run it on macOS"
[ "$(uname -m)" = arm64 ] || die "the package carries the darwin/arm64 artifact set; build it on Apple Silicon"
for tool in curl shasum file pkgbuild productbuild codesign xattr; do
    command -v "$tool" >/dev/null || die "$tool is not on PATH"
done
case "$MIN_OS" in
    [0-9]*.[0-9]*) ;;
    *) die "--min-os takes a version such as 15.0" ;;
esac
[ -z "$NOTARIZE" ] || [ -n "$SIGN" ] || die "--notarize needs --sign: Apple notarizes signed packages only"
[ -z "$NOTARY_KEYCHAIN" ] || [ -n "$NOTARIZE" ] || die "--notary-keychain needs --notarize"
[ -z "$NOTARY_KEYCHAIN" ] || [ -f "$NOTARY_KEYCHAIN" ] || die "--notary-keychain: $NOTARY_KEYCHAIN is not a file"
declare -a NOTARY_ARGS=()
if [ -n "$NOTARIZE" ]; then
    NOTARY_ARGS=(--keychain-profile "$NOTARIZE")
    [ -z "$NOTARY_KEYCHAIN" ] || NOTARY_ARGS+=(--keychain "$NOTARY_KEYCHAIN")
fi
[ -z "$SIGN_DMG" ] || [ "$DMG" -eq 1 ] || die "--sign-dmg needs --dmg"
[ -z "$SIGN_DMG" ] || [ -n "$SIGN" ] || die "--sign-dmg needs --sign: a signed image around an unsigned package would say more than is true"
[ "$DMG" -eq 0 ] || command -v hdiutil >/dev/null || die "hdiutil is not on PATH"
if [ -n "$CHANNEL" ]; then
    [ -z "$VERSION" ] || die "give --version or --channel, not both"
    case "$CHANNEL" in stable|unstable) ;; *) die "--channel takes stable or unstable" ;; esac
    VERSION="$(curl --proto '=https' --tlsv1.2 -fsSL "$BUCKET/$CHANNEL")" \
        || die "could not read the $CHANNEL pointer from $BUCKET"
    VERSION="${VERSION//[[:space:]]/}"
fi
[ -n "$VERSION" ] || die "give --version V or --channel stable|unstable (see --help)"
case "$VERSION" in
    *[!A-Za-z0-9._-]*|'') die "version '$VERSION' has characters a bucket path cannot carry" ;;
esac
# A version given by itself comes from the channel its kind is published
# on: a release X.Y.Z from stable, anything else (a nightly's commit, a
# prerelease) from unstable.
if [ -z "$CHANNEL" ]; then
    if [[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then CHANNEL=stable; else CHANNEL=unstable; fi
fi

# The bill of materials records the staging tree's modes, and the installer
# applies them, to /usr/local/bin and the other directories that exist
# already: the builder's umask must not reach a Mac.
umask 022
work="$(mktemp -d "${TMPDIR:-/tmp}/minimal-pkg.XXXXXX")"
trap 'rm -rf "$work"' EXIT
root="$work/root"
scripts="$work/scripts"
mkdir -p "$root/usr/local/bin" "$root/usr/local/lib" "$root/usr/local/share/minimal" "$scripts"

# --- 1. The artifact set, from the components manifest ---------------------
# Rows: component os arch version sha256 kind dest src. The prefix token in
# dest is the installer's (bin, lib, data); a system install maps it to
# /usr/local. Every file is checksum-checked against the manifest, as the
# installer does.
manifest="$work/components"
curl --proto '=https' --tlsv1.2 -fsSL "$BUCKET/versions/$VERSION/components" -o "$manifest" \
    || die "no components manifest at $BUCKET/versions/$VERSION/components (is $VERSION staged?)"
prefix_dir() {
    case "$1" in
        bin) printf '%s\n' "$root/usr/local/bin" ;;
        lib) printf '%s\n' "$root/usr/local/lib" ;;
        data) printf '%s\n' "$root/usr/local/share/minimal" ;;
        *) die "component with an unknown dest prefix '$1'" ;;
    esac
}
rows=0
links=""
while read -r comp os arch _ want kind dest src; do
    [ -n "$comp" ] || continue
    [ "$os" = darwin ] && [ "$arch" = arm64 ] || continue
    prefix="${dest%%/*}"
    subpath="${dest#*/}"
    case "$subpath" in ''|/*|..|../*|*/..|*/../*) die "component $comp has an unsafe dest '$dest'" ;; esac
    target="$(prefix_dir "$prefix")/$subpath"
    mkdir -p "$(dirname "$target")"
    case "$kind" in
        file)
            echo "==> $comp -> /usr/local/${target#"$root"/usr/local/}"
            curl --proto '=https' --tlsv1.2 -fsSL "$BUCKET/$src" -o "$target" || die "download of $src failed"
            got="$(shasum -a 256 "$target" | cut -d' ' -f1)"
            [ "$got" = "$want" ] || die "$comp: sha256 $got, the manifest says $want"
            # A program is executable, and nothing else is: inside an app
            # bundle only Contents/MacOS holds programs; Info.plist, the
            # icon, the profile and the seals are data.
            case "$dest" in
                bin/*.app/Contents/MacOS/*) chmod 0755 "$target" ;;
                bin/*.app/*) chmod 0644 "$target" ;;
                bin/*) chmod 0755 "$target" ;;
                *) chmod 0644 "$target" ;;
            esac
            ;;
        symlink)
            # A link's target is a path beside it in the payload, never one
            # that leaves it: the package would otherwise put a link to
            # anywhere on the Mac under /usr/local, on the manifest's word.
            case "$src" in
                ''|/*|..|../*|*/..|*/../*) die "component $comp is a symlink to '$src', which is not a path inside the payload" ;;
            esac
            echo "==> $comp -> /usr/local/${target#"$root"/usr/local/} (symlink to $src)"
            ln -sfn "$src" "$target"
            links="$links$comp	$target
"
            ;;
        *) die "component $comp has an unknown kind '$kind'" ;;
    esac
    rows=$((rows + 1))
done <"$manifest"
[ "$rows" -gt 0 ] || die "the manifest for $VERSION has no darwin/arm64 rows"
# Every link leads to a file the same manifest staged.
printf '%s' "$links" | while IFS='	' read -r comp target; do
    [ -n "$comp" ] || continue
    [ -f "$target" ] || die "component $comp is a symlink to '$(readlink "$target")', which the manifest stages no file at"
done || exit 1

# --- 2. Local replacements: a test build of this tree ----------------------
test_build=0
replaced=""
for pair in ${WITH[@]+"${WITH[@]}"}; do
    dest="${pair%%=*}"
    path="${pair#*=}"
    [ "$dest" != "$pair" ] && [ -n "$path" ] || die "--with takes dest=path, got '$pair'"
    [ -e "$path" ] || die "--with $dest: $path does not exist"
    case "$dest" in
        bin/min|bin/minvmd|bin/bep|bin/Minimal.app) ;;
        *) die "--with takes bin/min, bin/minvmd, bin/bep or bin/Minimal.app (the whole bundle), not $dest" ;;
    esac
    prefix="${dest%%/*}"
    subpath="${dest#*/}"
    target="$(prefix_dir "$prefix")/$subpath"
    echo "==> replacing $dest with $path"
    replaced="$replaced $dest"
    rm -rf "$target"
    if [ -d "$path" ]; then
        cp -R "$path" "$target"
        chmod -R u=rwX,go=rX "$target"
    else
        cp "$path" "$target"
        case "$dest" in bin/*) chmod 0755 "$target" ;; esac
    fi
    # A minvmd built here links libkrun by the build prefix; the shipped
    # layout is bin/minvmd beside lib/libkrun.1.dylib, which the release
    # rewrites to (release.yml) and signs after, as the rewrite drops the
    # signature. The same two steps here, with the hypervisor entitlement
    # and an ad-hoc identity.
    if [ "$dest" = bin/minvmd ]; then
        "$ROOT/scripts/rewrite-macos-linkage.sh" "$target"
        codesign --entitlements "$ROOT/crates/minvmd/minvmd.entitlements" --force -s - "$target"
    fi
    test_build=1
done

# --- 3. The signing team on every downloaded program -----------------------
# A downloaded file matched the manifest's checksum, but the manifest came
# from the same bucket: whoever could change one could change both. A
# Developer ID signature is what they could not make, so every program the
# manifest staged must carry minimal's before this script runs one or the
# package carries it. Under bin/ that is every file, whatever its type:
# step 1 makes a file there executable, and a shell script with a matching
# checksum would otherwise pass for min, which step 4 runs on this machine.
# A file inside an app bundle (bep.app, Minimal.app) is checked as the
# bundle, whose signature seals each file in it, Info.plist included. Under
# lib/ and data/ only the Mach-O files are code (libkrun); the guest's
# kernel and disk images are data that nothing on this machine runs. What
# --with put in place is the builder's own, and is not checked.
team_requirement='=anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "3G47C5HY64"'
verified="|"
while IFS= read -r -d '' f; do
    rel="${f#"$root"/usr/local/}"
    case "$rel" in
        share/minimal/*) dest="data/${rel#share/minimal/}" ;;
        *) dest="$rel" ;;
    esac
    mine=0
    for r in $replaced; do
        case "$dest" in "$r" | "$r"/*) mine=1 ;; esac
    done
    [ "$mine" -eq 0 ] || continue
    case "$dest" in
        bin/*) ;;
        *) case "$(file -b "$f")" in Mach-O*) ;; *) continue ;; esac ;;
    esac
    case "$f" in
        *.app/*) subject="${f%%.app/*}.app" ;;
        *) subject="$f" ;;
    esac
    case "$verified" in *"|$subject|"*) continue ;; esac
    codesign --verify --strict -R "$team_requirement" "$subject" 2>/dev/null \
        || die "the downloaded /usr/local/${subject#"$root"/usr/local/} does not carry minimal's Developer ID (team 3G47C5HY64); refusing to package it"
    echo "==> /usr/local/${subject#"$root"/usr/local/}: minimal's Developer ID"
    verified="$verified$subject|"
done < <(find "$root/usr/local" -type f -print0)

# A replaced bundle comes from build-app-bundle.sh, which never signs; the
# postinstall accepts only a signed bundle, so a test build's is ad-hoc signed
# here, with the identifier the release signs it under. So is a released
# bundle whose signature a replacement broke.
bundle="$root/usr/local/bin/Minimal.app"
if [ "$test_build" -eq 1 ] && ! codesign --verify --strict "$bundle" 2>/dev/null; then
    echo "==> ad-hoc signing the replaced bundle"
    codesign --force -s - --identifier dev.minimal.minzoned "$bundle"
fi
# The service's program leaves /usr/local for where only root writes: root's
# launchd jobs run it, and on a Mac where a user owns /usr/local/bin that
# user could otherwise change it before the postinstall looked.
mkdir -p "$root/Library/PrivilegedHelperTools"
mv "$bundle" "$root/Library/PrivilegedHelperTools/Minimal.app"
bundle="$root/Library/PrivilegedHelperTools/Minimal.app"

# --- 4. What the package adds: completions, pkg-info, the scripts ----------
min="$root/usr/local/bin/min"
[ -x "$min" ] || die "the payload has no executable at bin/min"
# This script runs the payload's min, on the machine that holds the signing
# identity: a downloaded one only after step 3 found minimal's Developer ID
# on it, a min given with --with as the builder's own.
version="$("$min" --version 2>/dev/null | sed -n 's/^min //p')"
[ -n "$version" ] || die "the payload's min --version said nothing (a build for another machine?)"
mkdir -p "$root/usr/local/share/zsh/site-functions" \
    "$root/usr/local/share/bash-completion/completions" \
    "$root/usr/local/share/fish/vendor_completions.d"
"$min" completions print zsh >"$root/usr/local/share/zsh/site-functions/_min"
"$min" completions print bash >"$root/usr/local/share/bash-completion/completions/min"
"$min" completions print fish >"$root/usr/local/share/fish/vendor_completions.d/min.fish"
install -m 0755 "$SCRIPTS_SRC/uninstall.sh" "$scripts/uninstall.sh"
install -m 0755 "$SCRIPTS_SRC/preinstall" "$scripts/preinstall"

# The bundle's signature decides what the postinstall requires of it: a
# released bundle carries minimal's Developer ID and the postinstall checks
# for exactly that before anything names it; a test build's bundle is ad-hoc
# signed, and the postinstall checks for a valid signature. The decision is
# written into the postinstall below, never read from the installed Mac.
requirement='=anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = "3G47C5HY64" and identifier "dev.minimal.minzoned"'
if codesign --verify --strict -R "$requirement" "$bundle" 2>/dev/null; then
    bundle_signing=developer-id
else
    codesign --verify --strict "$bundle" 2>/dev/null || die "the bundle at bin/Minimal.app has no valid signature"
    bundle_signing=ad-hoc
    [ "$test_build" -eq 1 ] || die "the released bundle does not carry minimal's Developer ID; refusing to package it"
    echo "==> test build: the bundle is ad-hoc signed; the postinstall will accept any valid signature"
fi
{
    echo "version=$version"
    echo "release=$VERSION"
    echo "channel=$CHANNEL"
    echo "bundle_signing=$bundle_signing"
    echo "test_build=$test_build"
    echo "built=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} >"$root/usr/local/share/minimal/pkg-info"
chmod 0644 "$root/usr/local/share/minimal/pkg-info"
# The postinstall, with this build's three facts in place of the released
# defaults it is written with.
for line in bundle_signing=developer-id channel=stable test_build=0; do
    grep -qx "$line" "$SCRIPTS_SRC/postinstall" \
        || die "scripts/postinstall has no line '$line' for this build's value to replace"
done
sed -e "s/^bundle_signing=developer-id\$/bundle_signing=$bundle_signing/" \
    -e "s/^channel=stable\$/channel=$CHANNEL/" \
    -e "s/^test_build=0\$/test_build=$test_build/" \
    "$SCRIPTS_SRC/postinstall" >"$scripts/postinstall"
chmod 0755 "$scripts/postinstall"
grep -qx "bundle_signing=$bundle_signing" "$scripts/postinstall" || die "the postinstall did not take bundle_signing=$bundle_signing"
grep -qx "channel=$CHANNEL" "$scripts/postinstall" || die "the postinstall did not take channel=$CHANNEL"

# macOS 27 stamps com.apple.provenance on every file written; cleared so the
# bill of materials carries no AppleDouble entries.
xattr -rc "$root" 2>/dev/null || true
# The payload's paths as `pkgutil --files` prints a receipt's: what the
# uninstaller removes when a failed first install left no receipt.
(cd "$root" && find . -mindepth 1 | sed 's|^\./||' | LC_ALL=C sort) >"$scripts/payload-files"

# seal DISTRIBUTION OUT: the product archive OUT from DISTRIBUTION and the
# components in $work, signed when --sign was given, then notarized,
# stapled and assessed when --notarize was. The installer and the
# uninstaller package go through the same steps.
seal() {
    if [ -n "$SIGN" ]; then
        echo "==> productbuild $(basename "$2"), signed by $SIGN"
        productbuild --quiet --distribution "$1" --package-path "$work" --timestamp --sign "$SIGN" "$2"
        echo "==> pkgutil --check-signature"
        pkgutil --check-signature "$2" || die "the signed package $(basename "$2") does not check out"
    else
        echo "==> productbuild $(basename "$2"), unsigned"
        productbuild --quiet --distribution "$1" --package-path "$work" "$2"
    fi
    if [ -n "$NOTARIZE" ]; then
        echo "==> notarytool submit $(basename "$2") (profile $NOTARIZE), waiting for Apple"
        xcrun notarytool submit "$2" "${NOTARY_ARGS[@]}" --wait \
            || die "notarization of $(basename "$2") did not succeed; xcrun notarytool log <id> ${NOTARY_ARGS[*]} says why"
        echo "==> stapler staple"
        xcrun stapler staple "$2" || die "stapling $(basename "$2") failed"
        echo "==> spctl --assess --type install"
        spctl --assess --type install -vv "$2" || die "Gatekeeper does not accept the notarized $(basename "$2")"
    fi
}

# --- 5. The package ---------------------------------------------------------
mkdir -p "$OUT"
component="$work/minimal-component.pkg"
pkg="$OUT/minimal-$version.pkg"
if [ "$test_build" -eq 1 ]; then
    # Never the name a release has: a test build signed and passed on
    # would otherwise be told apart from a release by nothing. And never
    # signed: a Developer ID on a package whose service program is ad-hoc
    # signed would say more than is true.
    pkg="$OUT/minimal-$version-test.pkg"
    [ -z "$SIGN" ] || die "refusing to sign a TEST BUILD (its service program is ad-hoc signed); sign a release build"
elif [ -z "$SIGN" ]; then
    # Nor does an unsigned build of a release take the release's name: only
    # the package Gatekeeper accepts is minimal-<version>.pkg.
    pkg="$OUT/minimal-$version-unsigned.pkg"
fi
# The bundles stay where the payload puts them. pkgbuild's own analysis
# marks every bundle relocatable, and Installer would then follow an older
# copy of the same bundle identifier elsewhere on the disk (a user's
# ~/.local/bin/Minimal.app from the curl installer) instead of writing
# the payload's path.
# The analysis is kept and the one key turned off, for each bundle found.
components="$work/components.plist"
pkgbuild --quiet --analyze --root "$root" "$components" 2> >(grep -v '^write: Permission denied$' >&2)
i=0
while /usr/libexec/PlistBuddy -c "Print :$i:RootRelativeBundlePath" "$components" >/dev/null 2>&1; do
    # The analysis writes the key only when it is false already; absent
    # means pkgbuild's default, true.
    /usr/libexec/PlistBuddy -c "Set :$i:BundleIsRelocatable false" "$components" 2>/dev/null \
        || /usr/libexec/PlistBuddy -c "Add :$i:BundleIsRelocatable bool false" "$components"
    i=$((i + 1))
done
[ "$i" -ge 1 ] || die "pkgbuild --analyze found no bundle in the payload (expected Library/PrivilegedHelperTools/Minimal.app)"
echo "==> pkgbuild $ID $version ($i bundle(s) pinned in place)"
# pkgbuild prints "write: Permission denied" lines on macOS 27 and still exits
# 0 with a good package (a one-file root reproduces it); dropped.
pkgbuild --quiet --root "$root" --identifier "$ID" --version "$version" --install-location / \
    --component-plist "$components" \
    --scripts "$scripts" "$component" 2> >(grep -v '^write: Permission denied$' >&2)
# The Distribution: synthesized from the component, then given what the
# synthesis leaves out. Apple Silicon only (the synthesis says
# x86_64,arm64 for any payload), the oldest macOS, the local system as the
# only install domain (no per-home install, which the scripts could not
# serve), a title for Installer's window.
distribution="$work/Distribution"
productbuild --quiet --synthesize --package "$component" "$distribution"
grep -q 'hostArchitectures="x86_64,arm64"' "$distribution" \
    || die "the synthesized Distribution has no hostArchitectures to narrow (productbuild changed?)"
sed -i '' \
    -e 's/hostArchitectures="x86_64,arm64"/hostArchitectures="arm64" rootVolumeOnly="true"/' \
    -e "s|<installer-gui-script minSpecVersion=\"1\">|&\\
    <title>Minimal</title>\\
    <domains enable_localSystem=\"true\"/>\\
    <volume-check><allowed-os-versions><os-version min=\"$MIN_OS\"/></allowed-os-versions></volume-check>|" \
    "$distribution"
seal "$distribution" "$pkg"
du -h "$pkg"

# --- 5b. The uninstaller package ---------------------------------------------
# macOS has no command that removes a package, and an MDM that can push a
# package cannot always push a script. So removal ships as a package too:
# no payload, one postinstall that runs this build's uninstall.sh from the
# package itself (the installed copy may be gone) with this build's file
# list beside it. Named and signed by the same rules as the installer.
un_pkg="$OUT/minimal-uninstall-${pkg#"$OUT/minimal-"}"
un_scripts="$work/uninstall-scripts"
mkdir -p "$un_scripts"
install -m 0755 "$SCRIPTS_SRC/uninstall-postinstall" "$un_scripts/postinstall"
install -m 0755 "$SCRIPTS_SRC/uninstall.sh" "$un_scripts/uninstall.sh"
install -m 0644 "$scripts/payload-files" "$un_scripts/payload-files"
xattr -rc "$un_scripts" 2>/dev/null || true
echo "==> pkgbuild $ID.uninstall $version (no payload)"
pkgbuild --quiet --nopayload --identifier "$ID.uninstall" --version "$version" \
    --scripts "$un_scripts" "$work/minimal-uninstall-component.pkg" 2> >(grep -v '^write: Permission denied$' >&2)
un_distribution="$work/Distribution-uninstall"
productbuild --quiet --synthesize --package "$work/minimal-uninstall-component.pkg" "$un_distribution"
grep -q 'hostArchitectures="x86_64,arm64"' "$un_distribution" \
    || die "the uninstaller's synthesized Distribution has no hostArchitectures to narrow (productbuild changed?)"
# The local system only, as the installer; no minimum macOS: a Mac that
# has the install can always be rid of it.
sed -i '' \
    -e 's/hostArchitectures="x86_64,arm64"/hostArchitectures="arm64" rootVolumeOnly="true"/' \
    -e "s|<installer-gui-script minSpecVersion=\"1\">|&\\
    <title>Remove Minimal</title>\\
    <domains enable_localSystem=\"true\"/>|" \
    "$un_distribution"
seal "$un_distribution" "$un_pkg"
du -h "$un_pkg"
# --- 6. The disk image, for a download page ---------------------------------
# One volume, one package at its top: nothing else for a person to
# double-click. Read-only and compressed (UDZO), checksummed on attach.
# The image is a wrapper: the package inside carries the signature and
# the ticket Gatekeeper judges on a double-click. It is signed and
# notarized itself when asked, so Finder shows no warning on the image
# either and a Mac offline at first open finds the ticket stapled.
dmg=""
if [ "$DMG" -eq 1 ]; then
    dmg="${pkg%.pkg}.dmg"
    stage="$work/dmg-root"
    mkdir -p "$stage"
    cp "$pkg" "$stage/"
    rm -f "$dmg"
    echo "==> hdiutil create $(basename "$dmg")"
    hdiutil create -quiet -volname "Minimal" -srcfolder "$stage" -fs HFS+ -format UDZO -ov "$dmg" \
        || die "hdiutil could not create the disk image"
    if [ -n "$SIGN_DMG" ]; then
        echo "==> codesign the disk image, $SIGN_DMG"
        codesign --force --timestamp --sign "$SIGN_DMG" "$dmg" || die "the disk image did not sign"
    fi
    if [ -n "$NOTARIZE" ]; then
        echo "==> notarytool submit (profile $NOTARIZE) for the disk image, waiting for Apple"
        xcrun notarytool submit "$dmg" "${NOTARY_ARGS[@]}" --wait \
            || die "the disk image's notarization did not succeed; xcrun notarytool log <id> ${NOTARY_ARGS[*]} says why"
        echo "==> stapler staple (disk image)"
        xcrun stapler staple "$dmg" || die "stapling the disk image failed"
    fi
    echo "==> hdiutil verify"
    hdiutil verify -quiet "$dmg" || die "the disk image does not verify"
    du -h "$dmg"
fi
echo "distribution: arm64 only, macOS $MIN_OS or later, local system, $i bundle(s) pinned"
echo "receipt $ID $version, release $VERSION, bundle $bundle_signing$( [ "$test_build" -eq 1 ] && echo ', TEST BUILD')$( [ -n "$NOTARIZE" ] && echo ', notarized and stapled')"
echo "install: sudo installer -pkg $pkg -target /"
[ -z "$dmg" ] || echo "download page: $dmg (open it, double-click $(basename "$pkg"))"
echo 'remove:  sudo "/Library/Application Support/minimal/uninstall.sh"'
echo "         or, pushed by an MDM: sudo installer -pkg $un_pkg -target /"
