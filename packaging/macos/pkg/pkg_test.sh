#!/bin/sh
#
# pkg_test.sh: tests of the macOS package's scripts that run on any machine,
# with no Mac and no root:
#
# - the postinstall's readers of launchctl and lsof output (the lines between
#   its "readers" markers), on output captured from macOS (testdata/README.md);
# - the uninstaller's removal of the payload (the lines between its "removal"
#   markers), on a tree where a user put a link on the way;
# - build-pkg.sh's signing-team check on what the manifest staged, run with
#   stand-ins for macOS's tools and a bucket on disk. The stand-in codesign
#   accepts only the paths named in SIGNED, as a real signature check would
#   accept only minimal's.
#
# crates/common/tests/macos_pkg_scripts.rs runs it as part of the workspace
# tests.
#
#   sh packaging/macos/pkg/pkg_test.sh
set -eu

here="$(cd "$(dirname "$0")" && pwd)"
testdata="$here/testdata"
build_pkg="$here/build-pkg.sh"
tmp="$(mktemp -d 2>/dev/null || mktemp -d -t minimal-pkgtest)"
trap 'rm -rf "$tmp"' EXIT

pass=0
fail=0
ok() { pass=$((pass + 1)); printf 'ok   - %s\n' "$*"; }
bad() { fail=$((fail + 1)); printf 'FAIL - %s\n' "$*"; }
check() { if [ "$1" = "$2" ]; then ok "$3"; else bad "$3 (want [$1] got [$2])"; fi; }
want_ok() { _m="$1"; shift; if "$@"; then ok "$_m"; else bad "$_m"; fi; }
want_err() { _m="$1"; shift; if "$@"; then bad "$_m"; else ok "$_m"; fi; }
nl='
'

# section FILE NAME: the lines of FILE between "# --- NAME: begin ---" and
# "# --- NAME: end ---".
section() {
    sed -n "/^# --- $2: begin ---\$/,/^# --- $2: end ---\$/p" "$1"
}

# --- the postinstall's readers ----------------------------------------------
readers="$(section "$here/scripts/postinstall" readers)"
case "$readers" in
    *job_pid_from*port_pids_from*holders_serve*foreign_holder_from*) ;;
    *) echo "pkg_test: scripts/postinstall has no readers section with the four readers" >&2; exit 1 ;;
esac
eval "$readers"

check 84344 "$(job_pid_from <"$testdata/launchctl-print-running.macos26.txt")" \
    "job_pid_from: a running job's pid (macOS 26)"
check "" "$(job_pid_from <"$testdata/launchctl-print-not-running.macos26.txt")" \
    "job_pid_from: no pid for a job that is not running (macOS 26)"
check 84344 "$(job_pid_from <"$testdata/launchctl-print-nested-first-running.constructed.txt")" \
    "job_pid_from: the job's own pid, not a nested section's printed before it"
check "" "$(job_pid_from <"$testdata/launchctl-print-nested-first-not-running.constructed.txt")" \
    "job_pid_from: a nested section's running state does not make the job running"

healthy="$(port_pids_from <"$testdata/lsof-healthy.txt")"
check "1${nl}812" "$healthy" "port_pids_from: launchd and the job hold 127.0.0.1:7656"
want_ok "holders_serve: the job beside launchd serves" holders_serve 812 "$healthy"
want_err "holders_serve: no job pid (the job is not running) is not serving" holders_serve "" "$healthy"
want_err "holders_serve: a pid that is not a number is not serving" holders_serve "8 12" "$healthy"

sender="$(port_pids_from <"$testdata/lsof-healthy-with-sender.txt")"
check "1${nl}812" "$sender" "port_pids_from: a socket that only sends to the port is not a holder"
want_ok "holders_serve: a sender beside the service does not stop it serving" holders_serve 812 "$sender"
check "" "$(foreign_holder_from 812 <"$testdata/lsof-healthy-with-sender.txt")" \
    "foreign_holder_from: a sender is not named as a holder"

foreign="$(port_pids_from <"$testdata/lsof-foreign-holder.txt")"
check "1${nl}44138" "$foreign" "port_pids_from: launchd and another program hold the port"
want_err "holders_serve: a short-lived job whose pid is not a holder is not serving" holders_serve 812 "$foreign"
want_err "holders_serve: the job beside another holder is not serving" holders_serve 812 "1${nl}812${nl}44138"
check "Python (pid 44138, user dev)" "$(foreign_holder_from 812 <"$testdata/lsof-foreign-holder.txt")" \
    "foreign_holder_from: names the other program on 127.0.0.1:7656"
check "" "$(foreign_holder_from 812 <"$testdata/lsof-healthy.txt")" \
    "foreign_holder_from: names neither launchd nor the job"

want_err "holders_serve: launchd alone holding the port is not serving" holders_serve 812 \
    "$(port_pids_from <"$testdata/lsof-launchd-only.txt")"

for v in ipv4 ipv6; do
    f="$testdata/lsof-wildcard-holder-$v.txt"
    check "" "$(port_pids_from <"$f")" "port_pids_from: a holder of *:7656 ($v) does not hold 127.0.0.1:7656"
    want_err "holders_serve: nothing serves when only *:7656 ($v) is held" holders_serve 812 "$(port_pids_from <"$f")"
    check "Python (pid 44138, user dev)" "$(foreign_holder_from 812 <"$f")" \
        "foreign_holder_from: names the holder of *:7656 ($v)"
done

# --- the uninstaller's removal ----------------------------------------------
removal="$(section "$here/scripts/uninstall.sh" removal)"
case "$removal" in
    *link_on_way*remove_files*remove_dirs*) ;;
    *) echo "pkg_test: scripts/uninstall.sh has no removal section with its three functions" >&2; exit 1 ;;
esac
eval "$removal"

payload_list='usr
usr/local
usr/local/bin
usr/local/bin/git-remote-min
usr/local/bin/min
usr/local/share
usr/local/share/minimal
usr/local/share/minimal/pkg-info
usr/local/share/minimal/vmlinuz'

# stage BASE: the payload under BASE, as the package places it.
stage() {
    mkdir -p "$1/usr/local/bin" "$1/usr/local/share/minimal"
    echo min >"$1/usr/local/bin/min"
    ln -s min "$1/usr/local/bin/git-remote-min"
    echo other >"$1/usr/local/bin/other-tool"
    echo info >"$1/usr/local/share/minimal/pkg-info"
    echo kernel >"$1/usr/local/share/minimal/vmlinuz"
}
# remove BASE: what the uninstaller does with the list, and what it leaves.
remove() {
    _left="$(printf '%s\n' "$payload_list" | remove_files "$1")"
    _dirs="$(printf '%s\n' "$payload_list" | sort -r | remove_dirs "$1")"
    printf '%s%s' "$_left" "${_dirs:+$nl$_dirs}"
}

base="$tmp/clean"
stage "$base"
left="$(remove "$base")"
check "" "$left" "removal: nothing is left when no link is on the way"
want_err "removal: bin/min goes" test -e "$base/usr/local/bin/min"
want_err "removal: the git-remote-min link goes" test -L "$base/usr/local/bin/git-remote-min"
want_err "removal: share/minimal goes once empty" test -d "$base/usr/local/share/minimal"
want_ok "removal: a file not in the list stays" test -f "$base/usr/local/bin/other-tool"
want_ok "removal: /usr/local/share stays" test -d "$base/usr/local/share"

# A user who owns /usr/local/share put a link to a directory of theirs in the
# place of share/minimal. Files of the payload's names are in it.
base="$tmp/linked"
stage "$base"
victim="$tmp/victim"
mkdir -p "$victim"
echo theirs >"$victim/vmlinuz"
echo theirs >"$victim/pkg-info"
rm -rf "$base/usr/local/share/minimal"
ln -s "$victim" "$base/usr/local/share/minimal"
left="$(remove "$base")"
want_ok "removal: a file with a link on its way stays (vmlinuz)" test -f "$victim/vmlinuz"
want_ok "removal: a file with a link on its way stays (pkg-info)" test -f "$victim/pkg-info"
want_ok "removal: the link itself stays" test -L "$base/usr/local/share/minimal"
case "$left" in
    *"$base/usr/local/share/minimal (a link to a directory"*) ok "removal: names the link in a directory's place" ;;
    *) bad "removal: names the link in a directory's place (got [$left])" ;;
esac
case "$left" in
    *"$base/usr/local/share/minimal/vmlinuz (through the link $base/usr/local/share/minimal)"*) ok "removal: names what it left behind the link" ;;
    *) bad "removal: names what it left behind the link (got [$left])" ;;
esac
want_err "removal: what has no link on its way still goes" test -e "$base/usr/local/bin/min"

# A link higher up: /usr/local/share itself.
base="$tmp/linked-high"
stage "$base"
mv "$base/usr/local/share" "$tmp/share-real"
ln -s "$tmp/share-real" "$base/usr/local/share"
left="$(remove "$base")"
want_ok "removal: a link at usr/local/share keeps what is behind it" test -f "$tmp/share-real/minimal/vmlinuz"
want_ok "removal: a link at usr/local/share stays" test -L "$base/usr/local/share"
case "$left" in
    *"(through the link $base/usr/local/share)"*) ok "removal: names usr/local/share as the link" ;;
    *) bad "removal: names usr/local/share as the link (got [$left])" ;;
esac

# --- build-pkg.sh: the signing-team check -----------------------------------
# Stand-ins for the macOS tools build-pkg.sh asks for, on PATH first.
stubs="$tmp/stubs"
mkdir -p "$stubs"
cat >"$stubs/uname" <<'EOF'
#!/bin/sh
case "$1" in -m) echo arm64 ;; *) echo Darwin ;; esac
EOF
# curl BUCKET/path [-o out]: the file under $PKG_TEST_BUCKET_DIR.
cat >"$stubs/curl" <<'EOF'
#!/bin/sh
out=""
url=""
while [ $# -gt 0 ]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        https://*) url="$1"; shift ;;
        *) shift ;;
    esac
done
src="$PKG_TEST_BUCKET_DIR/${url#"$PKG_TEST_BUCKET"/}"
[ -f "$src" ] || exit 22
if [ -n "$out" ]; then cp "$src" "$out"; else cat "$src"; fi
EOF
# shasum -a 256 FILE, from whichever SHA-256 tool the machine has.
cat >"$stubs/shasum" <<'EOF'
#!/bin/sh
shift 2
if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1"; else /usr/bin/shasum -a 256 "$1"; fi
EOF
# file -b FILE: Mach-O by its magic number, else a shell script.
cat >"$stubs/file" <<'EOF'
#!/bin/sh
case "$(od -An -tx1 -N4 "$2" | tr -d ' \n')" in
    cffaedfe) echo "Mach-O 64-bit executable arm64" ;;
    *) echo "POSIX shell script text executable, ASCII text" ;;
esac
EOF
# codesign --verify ... PATH: accepted when PATH's last component is in
# SIGNED (colon-separated); every call is logged.
cat >"$stubs/codesign" <<'EOF'
#!/bin/sh
echo "codesign $*" >>"$PKG_TEST_LOG"
for last in "$@"; do :; done
case ":$SIGNED:" in *":${last##*/}:"*) exit 0 ;; esac
exit 1
EOF
for t in pkgbuild productbuild xattr hdiutil; do
    printf '#!/bin/sh\necho "pkg_test: %s was reached" >&2\nexit 99\n' "$t" >"$stubs/$t"
done
chmod 0755 "$stubs"/*

bucket="https://bucket.invalid/minimal"
sha() { "$stubs/shasum" -a 256 "$1" | cut -d' ' -f1; }

# build CASE DEST=KIND...: a bucket on disk with one file for each DEST, then
# build-pkg.sh against it. Kinds: script (a shell script that marks that it
# ran), macho (a file that starts with the Mach-O magic number), data.
build() {
    _case="$1"
    shift
    _d="$tmp/build-$_case"
    mkdir -p "$_d/bucket/versions/v9" "$_d/bucket/files" "$_d/out"
    : >"$_d/bucket/versions/v9/components"
    _n=0
    for _spec in "$@"; do
        _dest="${_spec%%=*}"
        _kind="${_spec#*=}"
        _n=$((_n + 1))
        _f="$_d/bucket/files/f$_n"
        case "$_kind" in
            script) printf '#!/bin/sh\ntouch "%s/ran"\n' "$_d" >"$_f" ;;
            macho) printf '\317\372\355\376 not a real program\n' >"$_f" ;;
            data) echo "data" >"$_f" ;;
        esac
        printf 'c%s darwin arm64 v9 %s file %s files/f%s\n' "$_n" "$(sha "$_f")" "$_dest" "$_n" \
            >>"$_d/bucket/versions/v9/components"
    done
    : >"$_d/codesign.log"
    if PATH="$stubs:$PATH" PKG_TEST_BUCKET="$bucket" PKG_TEST_BUCKET_DIR="$_d/bucket" \
        PKG_TEST_LOG="$_d/codesign.log" MINIMAL_OVERRIDE_INSTALLER_BUCKET="$bucket" \
        bash "$build_pkg" --version v9 --out "$_d/out" >"$_d/stdout" 2>"$_d/stderr"; then
        echo 0 >"$_d/rc"
    else
        echo $? >"$_d/rc"
    fi
    BUILD_DIR="$_d"
}
export SIGNED

# A shell script at bin/min with a checksum that matches its manifest row.
SIGNED="Minimal.app"
build script-min bin/min=script bin/Minimal.app/Contents/MacOS/minzoned=macho
want_err "build-pkg: a script at bin/min stops the build" test "$(cat "$BUILD_DIR/rc")" = 0
want_ok "build-pkg: the refusal names bin/min and the Developer ID" \
    grep -q "the downloaded /usr/local/bin/min does not carry minimal's Developer ID" "$BUILD_DIR/stderr"
want_err "build-pkg: the script at bin/min never ran" test -e "$BUILD_DIR/ran"

# A bundle whose program is a script: the bundle is checked, whatever is in it.
SIGNED="Minimal.app:min"
build script-in-bundle bin/min=macho bin/bep.app/Contents/MacOS/bep=script \
    bin/Minimal.app/Contents/MacOS/minzoned=macho
want_err "build-pkg: a bundle with no Mach-O in it is still checked" test "$(cat "$BUILD_DIR/rc")" = 0
want_ok "build-pkg: the refusal names the bundle" \
    grep -q "the downloaded /usr/local/bin/bep.app does not carry minimal's Developer ID" "$BUILD_DIR/stderr"
want_err "build-pkg: the script in the bundle never ran" test -e "$BUILD_DIR/ran"

# An unsigned Mach-O at bin/min, refused as before.
SIGNED="Minimal.app"
build unsigned-macho bin/min=macho bin/Minimal.app/Contents/MacOS/minzoned=macho
want_ok "build-pkg: an unsigned Mach-O at bin/min is refused" \
    grep -q "the downloaded /usr/local/bin/min does not carry minimal's Developer ID" "$BUILD_DIR/stderr"

# Signed programs and a data file: step 3 passes and asks only about the
# programs. The build then stops at step 4, where the stand-in min (not a
# program) prints no version, which is past what this test checks.
SIGNED="Minimal.app:min"
build signed bin/min=macho bin/Minimal.app/Contents/MacOS/minzoned=macho data/vmlinuz=data
want_ok "build-pkg: a signed bin/min passes the check" \
    grep -q "==> /usr/local/bin/min: minimal's Developer ID" "$BUILD_DIR/stdout"
want_ok "build-pkg: the signed bundle passes the check" \
    grep -q "==> /usr/local/bin/Minimal.app: minimal's Developer ID" "$BUILD_DIR/stdout"
want_err "build-pkg: a data file under data/ is not asked about" grep -q vmlinuz "$BUILD_DIR/codesign.log"
want_err "build-pkg: the check did not stop the build" \
    grep -q "does not carry minimal's Developer ID" "$BUILD_DIR/stderr"

printf '%s passed, %s failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
