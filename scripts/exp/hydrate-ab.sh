#!/usr/bin/env bash
# EXPERIMENT ONLY (exp/hydrate-extract-ab, minimal#1192; never merge).
#
# A/B matrix for source-tarball extraction, driving the extract_bench example
# (crates/common/examples/extract_bench.rs). Needs no root.
#
#   hydrate-ab.sh list
#   hydrate-ab.sh fetch CACHE_DIR [NAME...]
#   hydrate-ab.sh run --cache CACHE_DIR --dest DIR --out DIR [options]
#
# run options:
#   --bench PATH          extract_bench binary
#                         (default: <repo>/target/release/examples/extract_bench)
#   --label NAME          names this disk/run; output goes to OUT/NAME/ (default:
#                         the basename of --dest)
#   --tarballs a,b,...    subset of the names in 'list' (default: all)
#   --concurrency "1 4 8" concurrency levels
#   --max-concurrency N   skip levels above N
#   --sync "per_file none end"   (end_files is also accepted)
#   --xz "lzma_rs lzma_rust2"    (only for .tar.xz; other formats run once)
#   --modes "inline blocking"
#   --reps R              measured rounds (default 3); each round runs every cell
#                         once, so configurations interleave instead of running
#                         back to back
#   --workers K           tokio worker threads (default: CPU count, like res-work)
#   --dry-run             print the cells and their disk need, run nothing
#
# Each cell's peak scratch use is checked against free space on --dest first;
# a cell that would not fit (with 1 GiB to spare) is skipped and logged.
# Every extraction is deleted as soon as it has been measured.
# TMPDIR is set to DEST/.tmp so lzma_rs's decompressed-tar tempfile lands on
# the disk under test.
set -euo pipefail

# name|url|sha256|tree_mb|tar_mb
# url and sha256 are the pkgs build.ncl sources (gs:// as its public https URL).
# tree_mb: extracted size estimate (regular-file bytes from 'tar -tv' plus
# ~2 KB block slack per file). tar_mb: the decompressed tar, which lzma_rs
# writes to a tempfile first (xz only; 0 for streamed formats).
TARBALLS=(
    "gnutls|https://www.gnupg.org/ftp/gcrypt/gnutls/v3.8/gnutls-3.8.14.tar.xz|7e2d258071f5db9620aa7ff34259331d004f7beafa3eb18560cfaf60acfbf02a|85|75"
    "numpy|https://files.pythonhosted.org/packages/source/n/numpy/numpy-2.5.5.tar.gz|5cddc243c75114ba845f01b1f87aca1572dbf7b6c2d88636ed3e1d2bccd7f1bf|90|0"
    "ffmpeg|https://ffmpeg.org/releases/ffmpeg-9.1.tar.xz|1a4d394ae63d190a526cd052eb4415c156b5c5e2df37efab41a7de0b8fde2433|120|103"
    "emacs|https://ftpmirror.gnu.org/emacs/emacs-31.1.tar.xz|1da5790d9580c81932b5bf700633114468da7b3412d69faa767daebf974f4586|335|324"
    "binutils|https://storage.googleapis.com/minimal-staging-archives/binutils-2.47.tar.xz|154ab23b60070e8f27013c22977f1129425d67d1e8acd6e13010e617811e4cff|375|335"
    "linux|https://storage.googleapis.com/minimal-staging-archives/linux-6.12.120.tar.xz|00cef364529fbbb19aa0b69b28292af615d60d395caff411c76c753e3292ac24|1700|1560"
)

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
bench=""

die() {
    echo "hydrate-ab: $*" >&2
    exit 2
}

usage() {
    sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
}

# Prints the record for NAME, or fails.
record() {
    local rec
    for rec in "${TARBALLS[@]}"; do
        if [ "${rec%%|*}" = "$1" ]; then
            printf '%s\n' "$rec"
            return 0
        fi
    done
    die "unknown tarball '$1' (see: $0 list)"
}

cmd_list() {
    local rec name url sha tree tar
    printf '%-9s %8s %7s  %s\n' name tree_mb tar_mb url
    for rec in "${TARBALLS[@]}"; do
        IFS='|' read -r name url sha tree tar <<<"$rec"
        printf '%-9s %8s %7s  %s\n' "$name" "$tree" "$tar" "$url"
    done
}

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

cmd_fetch() {
    [ $# -ge 1 ] || die "fetch needs CACHE_DIR"
    local cache="$1"
    shift
    mkdir -p "$cache"
    local names=("$@") rec name url sha tree tar file
    if [ ${#names[@]} -eq 0 ]; then
        for rec in "${TARBALLS[@]}"; do names+=("${rec%%|*}"); done
    fi
    for name in "${names[@]}"; do
        rec="$(record "$name")"
        IFS='|' read -r name url sha tree tar <<<"$rec"
        file="$cache/${url##*/}"
        if [ -f "$file" ] && [ "$(sha256_of "$file")" = "$sha" ]; then
            echo "ok      $file"
            continue
        fi
        echo "fetch   $url"
        curl -fL --retry 3 -o "$file.part" "$url"
        if [ "$(sha256_of "$file.part")" != "$sha" ]; then
            rm -f "$file.part"
            die "$name: sha256 mismatch (want $sha)"
        fi
        mv "$file.part" "$file"
        echo "ok      $file"
    done
}

# Records the host and the disk under DEST into FILE.
record_env() {
    local dest="$1" file="$2" src
    src="$(findmnt -no SOURCE -T "$dest" 2>/dev/null || echo unknown)"
    {
        echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
        echo "uname: $(uname -a)"
        echo "nproc: $(nproc 2>/dev/null || echo unknown)"
        echo "caches_dropped: no (no root). One discarded warm-up extraction per tarball"
        echo "  runs first, so every measured run reads a page-cache-warm tarball (as in"
        echo "  production, where the cache hit has just been sha256-hashed)."
        echo "--- findmnt -T $dest"
        findmnt -T "$dest" -o TARGET,SOURCE,FSTYPE,OPTIONS 2>&1 || true
        echo "--- lsblk -s $src"
        lsblk -s -o NAME,MODEL,ROTA,SIZE,TYPE,FSTYPE,SCHED "$src" 2>&1 || true
        echo "--- df -h $dest"
        df -h "$dest" 2>&1 || true
        echo "--- free -m"
        free -m 2>&1 || true
        echo "--- bench"
        echo "$bench"
        sha256_of "$bench"
        git -C "$repo" rev-parse HEAD 2>/dev/null || true
    } >"$file"
}

free_mb() {
    df -Pm "$1" | awk 'NR == 2 { print $4 }'
}

cmd_run() {
    local cache="" dest="" out="" label="" subset="" max_c=0 dry=0
    local concs="1 4 8" syncs="per_file none end" xzs="lzma_rs lzma_rust2"
    local modes="inline blocking" reps=3 workers=""
    bench="$repo/target/release/examples/extract_bench"
    while [ $# -gt 0 ]; do
        case "$1" in
            --bench) bench="$2"; shift 2 ;;
            --cache) cache="$2"; shift 2 ;;
            --dest) dest="$2"; shift 2 ;;
            --out) out="$2"; shift 2 ;;
            --label) label="$2"; shift 2 ;;
            --tarballs) subset="$2"; shift 2 ;;
            --concurrency) concs="$2"; shift 2 ;;
            --max-concurrency) max_c="$2"; shift 2 ;;
            --sync) syncs="$2"; shift 2 ;;
            --xz) xzs="$2"; shift 2 ;;
            --modes) modes="$2"; shift 2 ;;
            --reps) reps="$2"; shift 2 ;;
            --workers) workers="$2"; shift 2 ;;
            --dry-run) dry=1; shift ;;
            *) die "unknown option '$1'" ;;
        esac
    done
    [ -n "$cache" ] && [ -n "$dest" ] && [ -n "$out" ] || die "run needs --cache, --dest and --out"
    [ "$dry" = 1 ] || [ -x "$bench" ] || die "no bench binary at $bench (cargo build --release --example extract_bench -p common)"
    mkdir -p "$dest"
    dest="$(cd "$dest" && pwd)"
    [ -n "$label" ] || label="$(basename "$dest")"

    local names=() rec
    if [ -n "$subset" ]; then
        IFS=',' read -r -a names <<<"$subset"
    else
        for rec in "${TARBALLS[@]}"; do names+=("${rec%%|*}"); done
    fi

    local outdir="$out/$label"
    mkdir -p "$outdir" "$dest/.tmp"
    export TMPDIR="$dest/.tmp"
    local results="$outdir/results.jsonl" skipped="$outdir/skipped.txt"

    local fstype src opts rota
    fstype="$(findmnt -no FSTYPE -T "$dest" 2>/dev/null || echo unknown)"
    src="$(findmnt -no SOURCE -T "$dest" 2>/dev/null || echo unknown)"
    opts="$(findmnt -no OPTIONS -T "$dest" 2>/dev/null || echo unknown)"
    rota="$(lsblk -dno ROTA "$src" 2>/dev/null | tr -d ' ' || true)"
    local tags=(--tag "label=$label" --tag "fstype=$fstype" --tag "source=$src"
        --tag "mount_opts=$opts" --tag "rota=${rota:-unknown}" --tag "caches_dropped=no")
    local wflag=()
    [ -z "$workers" ] || wflag=(--runtime-workers "$workers")

    echo "hydrate-ab: dest=$dest ($fstype on $src, $opts) out=$outdir" >&2
    echo "hydrate-ab: page cache is NOT dropped (that needs root: sync; echo 3 >/proc/sys/vm/drop_caches)." >&2
    echo "hydrate-ab: a discarded warm-up extraction of each tarball runs first instead." >&2
    if [ "$dry" = 0 ]; then
        record_env "$dest" "$outdir/env.txt"
    fi

    local name url sha tree tar file c s x m need cells=0 round xzlist cell
    # Warm-up: one discarded extraction per tarball, default settings.
    for name in "${names[@]}"; do
        rec="$(record "$name")"
        IFS='|' read -r name url sha tree tar <<<"$rec"
        file="$cache/${url##*/}"
        [ "$dry" = 1 ] || [ -f "$file" ] || die "$file missing (run: $0 fetch $cache $name)"
        if [ "$dry" = 0 ]; then
            "$bench" --dest "$dest" --reps 0 --warmup 1 --concurrency 1 "${wflag[@]}" \
                "${tags[@]}" --tag "tarball=$name" "$file" >>"$outdir/warmup.jsonl"
        fi
    done

    for round in $(seq 1 "$reps"); do
        for name in "${names[@]}"; do
            rec="$(record "$name")"
            IFS='|' read -r name url sha tree tar <<<"$rec"
            file="$cache/${url##*/}"
            case "$file" in
                *.tar.xz) xzlist="$xzs" ;;
                *) xzlist="lzma_rs" ;; # the setting does nothing here; run once
            esac
            for c in $concs; do
                if [ "$max_c" -gt 0 ] && [ "$c" -gt "$max_c" ]; then continue; fi
                for x in $xzlist; do
                    need=$((c * tree))
                    if [ "$x" = lzma_rs ]; then need=$((need + c * tar)); fi
                    for s in $syncs; do
                        for m in $modes; do
                            cells=$((cells + 1))
                            cell="$name sync=$s xz=$x mode=$m c=$c round=$round need=${need}MB"
                            if [ "$dry" = 1 ]; then
                                echo "$cell"
                                continue
                            fi
                            if [ $((need + 1024)) -gt "$(free_mb "$dest")" ]; then
                                echo "skip (space) $cell free=$(free_mb "$dest")MB" | tee -a "$skipped" >&2
                                continue
                            fi
                            echo "run  $cell" >&2
                            MINIMAL_EXP_EXTRACT_SYNC="$s" MINIMAL_EXP_XZ="$x" \
                                "$bench" --dest "$dest" --reps 1 --concurrency "$c" --mode "$m" \
                                "${wflag[@]}" "${tags[@]}" --tag "tarball=$name" --tag "round=$round" \
                                --tag "need_mb=$need" "$file" >>"$results" ||
                                echo "FAILED $cell" | tee -a "$skipped" >&2
                        done
                    done
                done
            done
        done
    done
    echo "hydrate-ab: $cells cells; results in $results" >&2
}

case "${1:-}" in
    list) shift; cmd_list ;;
    fetch) shift; cmd_fetch "$@" ;;
    run) shift; cmd_run "$@" ;;
    *) usage ;;
esac
