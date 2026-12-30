#!/usr/bin/env bash
# Build the gvproxy switch (containers/gvisor-tap-vsock) from source, at the
# commit pinned in vendor/gvproxy/gvproxy.lock plus every patch in
# vendor/gvproxy/patches/, with the Go toolchain the lock pins.
#
# Why a source build: no upstream release carries the two patches.
# - 0001: the release's unexpose closes a forward's listener and leaves the
#   connections it accepted open, so a withdrawn port keeps serving the
#   connections already through it. The patch closes them and reports the count.
# - 0002: the release drops a new connection from a port whose last connection
#   the switch closed first, for up to 60 s. The patch answers it.
# The build vendors its Go modules, so it needs no module proxy.
#
# Reproducible on purpose: CGO_ENABLED=0, -mod=vendor, -trimpath,
# -buildvcs=false and fixed ldflags, so every host builds the same bytes for an
# asset and scripts/fetch-gvproxy.sh can check the result against the lock.
#
# Usage:
#   scripts/build-gvproxy.sh <dest-path> <asset>   build one asset
#   scripts/build-gvproxy.sh --test <name>         run one Go test on the patched tree
#   scripts/build-gvproxy.sh --test-patches        run every Go test the patches add
#
# Assets: gvproxy-linux-amd64, gvproxy-linux-arm64, gvproxy-darwin (darwin-arm64).
#
# Environment (for tests and CI caches):
#   GVPROXY_LOCK      the lock file   (default vendor/gvproxy/gvproxy.lock)
#   GVPROXY_PATCHES   the patch dir   (default vendor/gvproxy/patches)
#   GVPROXY_GO_CACHE  where a fetched Go toolchain is kept
#                     (default ${XDG_CACHE_HOME:-$HOME/.cache}/minimal/go)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOCK="${GVPROXY_LOCK:-$ROOT/vendor/gvproxy/gvproxy.lock}"
PATCHES="${GVPROXY_PATCHES:-$ROOT/vendor/gvproxy/patches}"
REPO=https://github.com/containers/gvisor-tap-vsock
MODULE=github.com/containers/gvisor-tap-vsock

die() { echo "build-gvproxy: $*" >&2; exit 1; }

usage() {
  echo "usage: build-gvproxy.sh <dest-path> <asset>" >&2
  echo "       build-gvproxy.sh --test <name>" >&2
  echo "       build-gvproxy.sh --test-patches" >&2
  exit 2
}

test_name=""
test_patches=""
dest=""
asset=""
case "${1:-}" in
  --test) [ $# -eq 2 ] || usage; test_name="$2" ;;
  --test-patches) [ $# -eq 1 ] || usage; test_patches=1 ;;
  ""|-*) usage ;;
  *) [ $# -eq 2 ] || usage; dest="$1"; asset="$2" ;;
esac

[ -f "$LOCK" ] || die "no lock file at $LOCK"
lock_value() { sed -n "s/^$1=//p" "$LOCK"; }
VERSION="$(lock_value version)"
COMMIT="$(lock_value commit)"
GO_VERSION="$(lock_value go)"
if [ -z "$VERSION" ] || [ -z "$COMMIT" ] || [ -z "$GO_VERSION" ]; then
  die "malformed $LOCK: need version=, commit= and go= lines"
fi

if [ -n "$asset" ]; then
  case "$asset" in
    gvproxy-linux-amd64) goos=linux;  goarch=amd64 ;;
    gvproxy-linux-arm64) goos=linux;  goarch=arm64 ;;
    gvproxy-darwin)      goos=darwin; goarch=arm64 ;;
    *) die "unknown asset ${asset}: expected gvproxy-linux-amd64, gvproxy-linux-arm64 or gvproxy-darwin" ;;
  esac
fi

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# Every patch must carry the digest the lock records for it, before anything
# is fetched: a patch edited without the lock, or the lock without the patch,
# stops the build here.
patches=()
if [ -d "$PATCHES" ]; then
  for patch in "$PATCHES"/*.patch; do
    [ -e "$patch" ] || continue
    name="$(basename "$patch")"
    want="$(lock_value "patch.${name}")"
    [ -n "$want" ] || die "patch ${name} has no patch.${name}= line in $LOCK"
    got="$(sha256_of "$patch")"
    if [ "$got" != "$want" ]; then
      echo "build-gvproxy: patch ${name} does not match its SHA-256 in $LOCK" >&2
      echo "  got:  ${got}" >&2
      echo "  want: ${want}" >&2
      exit 1
    fi
    patches+=("$patch")
  done
fi
# A patch the lock names must be present, or the build is not the pinned one.
while IFS= read -r name; do
  [ -n "$name" ] || continue
  [ -f "$PATCHES/$name" ] || die "patch ${name} is in $LOCK but not in $PATCHES"
done < <(sed -n 's/^patch\.\([^=]*\)=.*/\1/p' "$LOCK")

# The tests the patches add, as one -run alternation. A patch with none stops
# the run: its change would have no test.
if [ -n "$test_patches" ]; then
  for patch in "${patches[@]+"${patches[@]}"}"; do
    names="$(sed -n 's/^+func \(Test[A-Za-z0-9_]*\)(.*/\1/p' "$patch" | paste -sd '|' -)"
    [ -n "$names" ] || die "patch $(basename "$patch") adds no Go test"
    test_name="${test_name:+$test_name|}$names"
  done
  [ -n "$test_name" ] || die "no patch in $PATCHES"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# The Go toolchain: the one on PATH when it is the pinned version, else the
# pinned release archive, verified against the lock's digest for this host
# on every run.
go_bin=""
if command -v go >/dev/null 2>&1 && [ "$(GOTOOLCHAIN=local go env GOVERSION 2>/dev/null)" = "go${GO_VERSION}" ]; then
  go_bin="$(command -v go)"
else
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)  host=linux-amd64 ;;
    Linux-aarch64) host=linux-arm64 ;;
    Darwin-arm64)  host=darwin-arm64 ;;
    *) die "no pinned Go toolchain for $(uname -s)-$(uname -m)" ;;
  esac
  go_sha="$(lock_value "go-${host}")"
  [ -n "$go_sha" ] || die "no go-${host}= line in $LOCK"
  go_cache="${GVPROXY_GO_CACHE:-${XDG_CACHE_HOME:-$HOME/.cache}/minimal/go}"
  archive="${go_cache}/go${GO_VERSION}.${host}.tar.gz"
  # Only the release archive is cached, never an unpacked toolchain. Its digest
  # is checked against the lock on every run, before it is unpacked, so a
  # cached toolchain that was changed after download never runs in the build.
  if [ -f "$archive" ] && [ "$(sha256_of "$archive")" != "$go_sha" ]; then
    echo "build-gvproxy: cached ${archive} does not match its SHA-256 in $LOCK; downloading it again"
    rm -f "$archive"
  fi
  if [ ! -f "$archive" ]; then
    url="https://go.dev/dl/go${GO_VERSION}.${host}.tar.gz"
    echo "build-gvproxy: downloading ${url}"
    mkdir -p "$go_cache"
    download="$(mktemp "${go_cache}/download.XXXXXX")"
    curl -fsSL "$url" -o "$download" || { rm -f "$download"; die "could not download ${url}"; }
    # Renamed into place, so a concurrent build never sees half an archive.
    mv -f "$download" "$archive"
  fi
  # Hash the copy that is unpacked, so the bytes checked are the bytes used.
  cp "$archive" "${WORK}/go.tar.gz"
  got="$(sha256_of "${WORK}/go.tar.gz")"
  if [ "$got" != "$go_sha" ]; then
    rm -f "$archive"
    echo "build-gvproxy: SHA-256 mismatch for go${GO_VERSION}.${host}.tar.gz" >&2
    echo "  got:  ${got}" >&2
    echo "  want: ${go_sha}" >&2
    exit 1
  fi
  tar -xzf "${WORK}/go.tar.gz" -C "$WORK"
  rm -f "${WORK}/go.tar.gz"
  go_root="${WORK}/go"
  go_bin="${go_root}/bin/go"
fi

# Fetch the pinned commit directly (not the tag): a moved or deleted tag can
# never change what we build.
SRC="${WORK}/src"
echo "build-gvproxy: fetching ${REPO} @ ${COMMIT} (${VERSION})"
git init -q "$SRC"
git -C "$SRC" remote add origin "$REPO"
git -C "$SRC" fetch -q --depth 1 origin "$COMMIT"
git -C "$SRC" checkout -q FETCH_HEAD
actual="$(git -C "$SRC" rev-parse HEAD)"
[ "$actual" = "$COMMIT" ] || die "fetched HEAD ${actual} is not the pinned commit ${COMMIT}"

# Apply the carried patches in sorted order (the glob sorts). `git apply`
# exits non-zero on any rejected hunk and leaves the tree untouched, so a stale
# patch stops the build instead of producing an unpatched switch.
for patch in "${patches[@]+"${patches[@]}"}"; do
  name="$(basename "$patch")"
  echo "build-gvproxy: applying ${name}"
  if ! git -C "$SRC" apply --verbose "$patch"; then
    die "patch ${name} does not apply to gvisor-tap-vsock ${COMMIT} (${VERSION}); rebase it or drop it"
  fi
done

# A pinned, offline, local toolchain: no automatic toolchain switch, no module
# downloads, and no settings from the caller's environment.
export GOTOOLCHAIN=local GOFLAGS=-mod=vendor GOPROXY=off GOWORK=off CGO_ENABLED=0

if [ -n "$test_name" ]; then
  # Each name on its own: `go test -run` passes over a name it does not find.
  while IFS= read -r name; do
    (cd "$SRC" && grep -rqE --include='*_test.go' "^func ${name}\(" pkg cmd 2>/dev/null) \
      || die "no Go test named ${name} under pkg or cmd in the patched tree"
  done < <(printf '%s\n' "$test_name" | tr '|' '\n')
  # The packages whose tests define the name, so one test compiles one package.
  pkgs=()
  while IFS= read -r file; do
    pkgs+=("./$(dirname "$file")")
  done < <(cd "$SRC" && grep -rlE --include='*_test.go' "^func (${test_name})\(" pkg cmd 2>/dev/null | sort -u)
  echo "build-gvproxy: go test -run '^(${test_name})\$' ${pkgs[*]}"
  (cd "$SRC" && "$go_bin" test -count=1 -v -run "^(${test_name})\$" "${pkgs[@]}")
  exit $?
fi

ldflags="-s -w -buildid= -X ${MODULE}/pkg/types.gitVersion=${VERSION}-minimal"
echo "build-gvproxy: building ${asset} (${goos}/${goarch}) with go${GO_VERSION}"
(cd "$SRC" && GOOS="$goos" GOARCH="$goarch" "$go_bin" build \
  -mod=vendor -trimpath -buildvcs=false -ldflags "$ldflags" \
  -o "${WORK}/${asset}" ./cmd/gvproxy)

mkdir -p "$(dirname "$dest")"
tmp="${dest}.build.$$"
cp "${WORK}/${asset}" "$tmp"
chmod +x "$tmp"
mv -f "$tmp" "$dest"
echo "build-gvproxy: ${asset} ${VERSION} at ${dest} ($(sha256_of "$dest"))"
