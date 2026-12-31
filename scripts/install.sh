#!/bin/sh
#
# install.sh — the minimal curl|sh fallback installer.
#
# A single POSIX-sh script served for `curl … | sh`. It resolves a target
# (default `stable`) to a version via a pointer file, fetches that version's
# components manifest, and for each component that applies to the host OS/arch
# it verifies whether the correct file is already installed (by hashing the
# on-disk file) and, if not, downloads, checksum-verifies, and atomically
# installs it. Reruns re-download only components whose hash changed.
#
# See docs/specs/07-spec-installer/07-spec-installer.md.
#
# Usage:
#   curl --proto '=https' --tlsv1.2 -fsSL <URL>/install.sh | sh
#   curl … | sh -s -- unstable          # pick a non-default target
#   curl … | sh -s -- --version 0.6.0   # install a staged version, no pointer
#   curl … | sh -s -- --force-stop      # stop live sessions without asking
#   curl … | sh -s -- --skip-state-archive  # upgrade from 0.7 without the state copy
#   curl … | sh -s -- --uninstall       # remove what a prior run installed
#   curl … | sh -s -- -v                # list each file it installs
#   curl … | sh -s -- --help            # list every option
#
# An upgrade must stop the running daemon before it swaps its binaries.
# When that daemon has active sessions the installer asks on the terminal before
# ending them; --force-stop (or a non-empty MINIMAL_INSTALL_FORCE_STOP) skips the
# question, for scripted upgrades that must not block.
#
# The install never elevates. At its end the installed `min` probes what the
# host still lacks (`min finalize-install --show`); when something is missing
# and a terminal is attached the closing card lists it and offers to run
# `min finalize-install` (one script run with sudo, default yes); declined, it
# names the command, and without a terminal it prints the one line that runs
# the script with sudo, and never blocks. A finished host sees no offer.
#
# Uninstall walks the local install record (no network) and removes each file
# whose on-disk bytes still match what the installer recorded writing. It
# stops the running daemon first — asking on the terminal when that daemon
# has active sessions, exactly as an upgrade does — and accepts --force
# (remove modified files too), --force-stop (stop live sessions without
# asking), --purge (also delete the minimal data/state/cache trees, which
# hold every box: it asks first), --yes (answer that question yes), and
# --dry-run.
#
# After the files are placed, the installer wires up shell integration:
# it generates per-shell init files that prepend the bin dir to PATH, installs
# tab completions for `min` by running the freshly-installed binary, and adds a
# marker-fenced source line to the current shell's rc file. Uninstall undoes all
# of it (the generated files are ordinary install-record rows; the rc block is
# stripped by its markers).
#
# Every component the manifest carries installs by the same generic loop, and
# one of them carries a contract worth naming: `minzoned` (NET-122's
# box-zone answerer) installs as `bin/minzoned` beside `min` on every Linux
# platform the manifest ships `min` for, and an upgrade replaces it like every
# other `bin` row — same SHA-256 compare, same swap. On macOS it installs
# inside an app bundle, `bin/Minimal.app`, still beside `min`, one row per
# bundle file: macOS lists a background service under an app's name and icon
# only when its program belongs to a signed app bundle. The installed copy is
# ONLY the copy source: the session-start advisory finds it beside `min` and
# its one privileged command copies it to a root-owned path before the service
# manager ever runs it. The installer itself writes no answerer service — no
# systemd unit, no launchd plist, nothing at the root-owned paths — and no
# unit or plist it does write names the user-prefix path, because a unit that
# ran the user-writable copy would run whatever its owner last put there.
#
# The script targets strict POSIX `sh` (not bash): it runs identically under
# dash, macOS's frozen bash 3.2, busybox, and zsh-invoked-sh. It depends only on
# tooling present by default on every target: a downloader (curl or wget), a
# SHA-256 tool (sha256sum, shasum, or openssl), and awk/uname/mkdir/mv/chmod.

set -eu

# The entire executable body lives in main(), invoked as the very last line, so
# a truncated `curl … | sh` download fails to parse instead of executing a
# partial, syntactically-valid prefix of the script.
main() {

# --- Configuration ---------------------------------------------------------

# Bucket root. Hardcoded, overridable for staging/tests. Must be HTTPS: the
# downloader wrappers enforce a TLS 1.2 floor and refuse redirect downgrades.
BUCKET="${MINIMAL_OVERRIDE_INSTALLER_BUCKET:-https://storage.googleapis.com/minimal-one}"

# Manifest column layout this installer understands. The manifest carries a
# `# format:` header; a mismatch is a hard error, not a misparse.
SUPPORTED_FORMAT=1

# --- Output helpers --------------------------------------------------------

# All diagnostics go to stderr so a future machine-readable stdout stays clean.
#
# A component row is written in two halves on a terminal (the verb first, the
# finished row rewritten over it), so anything that prints in between has to
# close the open row first or its message lands mid-line. Every path out of
# this script prints through say/die, so closing there covers all of them.
# The progress line (see progress below) is cleared rather than closed.
row_open=0
progress_open=0
end_row() {
    [ "$row_open" -eq 0 ] || { row_open=0; printf '\n' >&2; }
    [ "$progress_open" -eq 0 ] || { progress_open=0; printf '\r\033[K' >&2; }
}
say() { end_row; printf '%s\n' "$*" >&2; }
die() { end_row; printf 'install: %s\n' "$*" >&2; exit 1; }

# --- Presentation ----------------------------------------------------------

# `curl … | sh` lands on everything from a modern terminal to a CI log with no
# terminal at all, so presentation degrades along two independent axes:
#
#   attr  — bold/dim SGR attributes. Needs stderr to be a terminal, NO_COLOR
#           unset or empty (no-color.org: only a non-empty value suppresses),
#           and a TERM that is not `dumb`. Also gates the two effects that
#           only make sense live: the in-place row rewrite and the mark.
#   glyph — the ▸ marker and → arrow (the marker matches `min`'s prompt theme
#           and the `min dash` cursor). Needs a UTF-8 locale; ASCII otherwise.
#           Independent of attr: UTF-8 in a redirected log is still fine.
#
# The closing card's status marks follow the CLI's output rules
# (docs/internal/cli-output.md, rule 7): a green ✓, a red ✗ or a yellow !
# on a terminal, and the same words with no mark when stderr is a pipe or a
# file. A mark needs a terminal on stderr and the glyph axis. Its colour
# needs attr as well, so NO_COLOR and TERM=dumb keep the mark and drop the
# colour. MINIMAL_INSTALL_PLAIN=1 forces every axis off.
attr=0
glyph=0
sym=0
if [ -z "${MINIMAL_INSTALL_PLAIN:-}" ]; then
    if [ -t 2 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; then
        attr=1
    fi
    case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in
        *UTF-8*|*utf-8*|*UTF8*|*utf8*) glyph=1 ;;
    esac
    if [ -t 2 ] && [ "$glyph" -eq 1 ]; then
        sym=1
    fi
fi

if [ "$attr" -eq 1 ]; then
    b="$(printf '\033[1m')"
    dim="$(printf '\033[2m')"
    rst="$(printf '\033[0m')"
    green="$(printf '\033[32m')"
    red="$(printf '\033[31m')"
    yellow="$(printf '\033[33m')"
else
    b='' dim='' rst='' green='' red='' yellow=''
fi

# ok, bad and note: the status mark and the space after it, or nothing.
if [ "$sym" -eq 1 ]; then
    ok="${green}✓${rst} "
    bad="${red}✗${rst} "
    note="${yellow}!${rst} "
else
    ok='' bad='' note=''
fi

if [ "$glyph" -eq 1 ]; then
    mark='▸' arrow='→' sep='·'
else
    mark='>' arrow='->' sep='-'
fi

# One table row: the component in a fixed dim column, its verb, and an
# optional dim detail (a size, a path). `row_wait` writes the in-progress half
# and `row` finishes it — on a terminal by rewriting the same line, so a slow
# download narrates itself and still leaves exactly one clean line behind;
# everywhere else the two halves are ordinary consecutive lines, which is what
# a CI log wants anyway.
row_wait() {
    printf '  %s%-18s%s %s' "$dim" "$1" "$rst" "$2" >&2
    if [ "$attr" -eq 1 ]; then
        row_open=1
    else
        printf '\n' >&2
    fi
}
row() {
    if [ "$progress_open" -eq 1 ]; then
        end_row
    fi
    if [ "$row_open" -eq 1 ]; then
        row_open=0
        printf '\r\033[K' >&2
    fi
    if [ -n "${3:-}" ]; then
        printf '  %s%-18s%s %-12s %s%s%s\n' "$dim" "$1" "$rst" "$2" "$dim" "$3" "$rst" >&2
    else
        printf '  %s%-18s%s %s\n' "$dim" "$1" "$rst" "$2" >&2
    fi
}

# The component table is for -v. Without it, a terminal shows one progress
# line, rewritten in place as each component is checked, and cleared when the
# loop ends; a pipe or a file gets no line per component. Either way the
# closing card's first line sums the run up.
vrow() {
    if [ "$verbose" -eq 1 ]; then row "$@"; fi
}
vrow_wait() {
    if [ "$verbose" -eq 1 ]; then row_wait "$@"; fi
}
# progress <component>: the next component, of $comp_total.
comp_done=0
comp_total=0
progress() {
    comp_done=$((comp_done + 1))
    [ "$verbose" -eq 0 ] && [ "$attr" -eq 1 ] || return 0
    printf '\r\033[K  Installing Minimal %s  %s of %s  %s%s%s' \
        "$VERSION" "$comp_done" "$comp_total" "$dim" "$1" "$rst" >&2
    progress_open=1
}

# Byte count -> one short human string. Integer arithmetic only (POSIX sh has
# no floats), so the MB tenth is computed by scaling before dividing.
human_size() {
    _hs="$1"
    if [ "$_hs" -ge 1048576 ]; then
        printf '%s.%s MB\n' "$((_hs / 1048576))" "$(((_hs % 1048576) * 10 / 1048576))"
    elif [ "$_hs" -ge 1024 ]; then
        printf '%s KB\n' "$((_hs / 1024))"
    else
        printf '%s B\n' "$_hs"
    fi
}

# Shell-quote one word for a command line that is itself re-parsed by another
# shell (the manual remedies maybe_remove_finalize_install composes are run
# verbatim through `sh -c`, or pasted at a prompt). Double quotes do not
# survive that second parse — $HOME and $(…) would expand again — so a
# pathname with spaces or an embedded $ stays one literal word only when it
# is single-quoted with each `'` doubled as '\''.
shq() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

# The word that runs the installed `min` in advice: bare `min` when PATH
# resolves `min` to $bindir/min, else its path, shell-quoted when it holds a
# character a shell would read. A bare `min` that PATH does not resolve
# there fails, or runs another install's `min`.
min_word() {
    if [ "$(command -v min 2>/dev/null)" = "$bindir/min" ]; then
        printf 'min'
        return 0
    fi
    case "$bindir/min" in
        *[!A-Za-z0-9_./+@%,:=-]*) shq "$bindir/min" ;;
        *) printf '%s' "$bindir/min" ;;
    esac
}

# A command quoted for a line of advice: in single quotes, or in double
# quotes when it holds a single quote of its own (a shell-quoted path).
cmdq() {
    case "$1" in
        *"'"*) printf '"%s"' "$1" ;;
        *) printf "'%s'" "$1" ;;
    esac
}

# $HOME-relative display path: the card and the table are meant to be read, and
# an absolute /Users/... prefix on every line is noise. A path resolved with
# `pwd -P` (a symlinked state's target) starts with the physical $HOME, which
# differs from $HOME when $HOME runs through a link (/home -> /var/home on
# Fedora Atomic), so that prefix takes the ~ as well.
tilde() {
    case "$1" in
        "${HOME:-}"/*) printf '~%s\n' "${1#"$HOME"}"; return ;;
    esac
    if [ -z "${home_phys+x}" ]; then
        home_phys="$(cd -P "${HOME:-/nonexistent}" 2>/dev/null && pwd -P)" || home_phys=
        [ "$home_phys" != / ] || home_phys=
    fi
    if [ -n "$home_phys" ]; then
        case "$1" in
            "$home_phys"/*) printf '~%s\n' "${1#"$home_phys"}"; return ;;
        esac
    fi
    printf '%s\n' "$1"
}

# The mark, character-for-character the one in the README's session demo
# (docs/public/loadout-demo.cast): the three strokes of
# docs/public/minimal-mark-dark.svg in block glyphs, over the `minimal ·` line
# the same demo prints. One rendering of the mark in the terminal, not two.
#
# Terminal-only (attr), because a mark in a log file is litter, and only on a
# first install (see first_run below). The cast paints it 256-color 215; here
# it is bold and otherwise unpainted, like everything else the installer and
# the CLI print (crates/minimal/src/theme.rs). Without UTF-8 the blocks would
# render as mojibake, so that host gets the wordmark line alone.
wordmark() {
    [ "$attr" -eq 1 ] || return 0
    printf '\n' >&2
    if [ "$glyph" -eq 1 ]; then
        printf '%s%s\n%s\n%s%s\n\n' "$b" \
            '     ████  ████▄' \
            '  ▄▄▄ ▀███▄ ▀███▄' \
            '  ▀███  ▀███  ▀███' "$rst" >&2
    fi
    printf '  %sminimal%s %s%s Build Software You Can Trust%s\n' \
        "$b" "$rst" "$dim" "$sep" "$rst" >&2
}

# The installed min's daily update check (inbox#589) stays out of every `min`
# this script runs: the probe, finalize-install and the daemon stops run
# before the closing card discloses the check, so they mint no install id,
# send nothing and print nothing.
MINIMAL_UNDER_INSTALLER=1
export MINIMAL_UNDER_INSTALLER

# --- Usage ------------------------------------------------------------------

# usage — the options of both modes, on stdout for --help.
usage() {
    cat <<'USAGE'
Install or upgrade Minimal, or remove it.

Usage:
  curl --proto '=https' --tlsv1.2 -fsSL https://go.minimal.dev/stable | sh -s -- [options]
  sh install.sh [options] [<channel>]       install from <channel> (default: stable)
  sh install.sh --uninstall [options]       remove what an install placed

Install options:
  --version <version>    install that version, not the channel's current one
  --force-stop           end running sessions without asking
  --skip-state-archive   upgrade from 0.7 without a copy of the box state
  -v, --verbose          list each file, the shell completion setup and the install record
  -h, --help             print this help

Uninstall options (after --uninstall):
  --force                also remove files you changed since the install
  --force-stop           end running sessions without asking
  --purge                also delete every box and Minimal's data, state and cache directories
  -y, --yes              answer yes to the --purge question
  -n, --dry-run          print what would be removed, and remove nothing
  -h, --help             print this help
USAGE
}

# usage_error <sentence> — a usage error: the sentence, the way to the
# options, and exit 2. It names --help rather than printing the whole list,
# so the error stays the last thing on the screen.
usage_error() {
    printf 'install: %s\n' "$1" >&2
    printf 'Run the installer with --help to list its options.\n' >&2
    exit 2
}

# --- Mode dispatch: install (default) vs uninstall -------------------------

# `--uninstall` as the FIRST argument switches to uninstall mode; it is parsed
# here, before the target charset check, because `--uninstall` otherwise
# validates as a target and would be fetched as one. Uninstall is offline and
# takes its own flags; install mode's sole positional is the target, left in `$@`
# for target resolution below. The two modes are mutually exclusive.
MODE=install
# The box state's version marker (R2.6): a file in the box state directory
# that an install of 0.8 or later writes and --uninstall keeps.
state_marker=state-version
uninstall_force=0
uninstall_purge=0
uninstall_yes=0
dry_run=0
# Install mode's escape hatch for the active-sessions prompt, settable by
# flag or environment because `curl … | sh` makes argv awkward. Deliberately NOT
# named --force: that flag already means "remove modified files" in uninstall.
force_stop=0
# `--version VER` installs versions/VER/ directly instead of resolving a target
# pointer: how a staged release that no channel points at yet gets tested.
version_arg=
version_set=0
if [ -n "${MINIMAL_INSTALL_FORCE_STOP:-}" ]; then
    force_stop=1
fi
# An upgrade from 0.7 copies the box state aside before it swaps the
# binaries (see archive_box_state). --skip-state-archive, or a non-empty
# MINIMAL_INSTALL_SKIP_STATE_ARCHIVE, upgrades without the copy.
skip_state_archive=0
if [ -n "${MINIMAL_INSTALL_SKIP_STATE_ARCHIVE:-}" ]; then
    skip_state_archive=1
fi
# -h or --help anywhere among the arguments prints the usage, before any
# mode's own checks: `--bogus --help`, `--version --help` and
# `--uninstall --bogus --help` print it too (R2.1a).
for _ha in "$@"; do
    case "$_ha" in
        -h|--help) usage; exit 0 ;;
    esac
done

# -v lists each component, the shell completion setup and the install record,
# as the installer did before the closing card summed the run up.
verbose=0
if [ "${1-}" = "--uninstall" ]; then
    MODE=uninstall
    shift
    while [ $# -gt 0 ]; do
        case "$1" in
            --force)      uninstall_force=1 ;;
            --purge)      uninstall_purge=1 ;;
            -y|--yes)     uninstall_yes=1 ;;
            --force-stop) force_stop=1 ;;
            -n|--dry-run) dry_run=1 ;;
            -h|--help)    usage; exit 0 ;;
            *)            usage_error "--uninstall has no option $1." ;;
        esac
        shift
    done
else
    # Install mode's options. Filter them out of "$@" wherever they appear (by
    # rotating the kept arguments to the end) so the sole positional — the
    # target — is still $1 for target resolution, whichever side of the
    # flags it was on.
    argn=$#
    while [ "$argn" -gt 0 ]; do
        case "$1" in
            --force-stop) force_stop=1 ;;
            --skip-state-archive) skip_state_archive=1 ;;
            --version)
                case "${2-}" in
                    ''|-*) die "--version needs a value (e.g. --version 0.6.0)" ;;
                esac
                version_arg="$2"; version_set=1
                shift
                argn=$((argn - 1)) ;;
            --version=*)
                version_arg="${1#--version=}"; version_set=1
                case "$version_arg" in
                    ''|-*) die "--version needs a value (e.g. --version 0.6.0)" ;;
                esac ;;
            -v|--verbose) verbose=1 ;;
            -h|--help)    usage; exit 0 ;;
            # Anything else that starts with - is no target: the target
            # charset allows -, so without this a mistyped flag was fetched
            # as a release of that name.
            --uninstall)  usage_error "--uninstall must be the first option: sh -s -- --uninstall [options]" ;;
            -*)           usage_error "the installer has no option $1." ;;
            *)            set -- "$@" "$1" ;;
        esac
        shift
        argn=$((argn - 1))
    done
fi

# --- Environment probing (downloader, hasher, platform) --------------------

# Prefer curl, else wget. Both enforce HTTPS + TLS 1.2 and refuse a
# redirect that would downgrade the scheme. Uninstall never fetches, so a
# missing downloader is fatal only in install mode.
DL_TOOL=
if command -v curl >/dev/null 2>&1; then
    DL_TOOL=curl
elif command -v wget >/dev/null 2>&1; then
    DL_TOOL=wget
elif [ "$MODE" = install ]; then
    die "need a downloader: neither curl nor wget found on PATH"
fi

# Download $1 (url) to $2 (path). Fails non-zero on any HTTP/transport error.
fetch() {
    case "$DL_TOOL" in
        curl) curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL "$1" -o "$2" ;;
        wget) wget --https-only --secure-protocol=TLSv1_2 -qO "$2" "$1" ;;
    esac
}

# Prefer sha256sum, else `shasum -a 256`, else `openssl dgst -sha256`.
# Each wrapper prints the bare lowercase hex digest, nothing else.
SHA_TOOL=
if command -v sha256sum >/dev/null 2>&1; then
    SHA_TOOL=sha256sum
elif command -v shasum >/dev/null 2>&1; then
    SHA_TOOL=shasum
elif command -v openssl >/dev/null 2>&1; then
    SHA_TOOL=openssl
else
    die "need a SHA-256 tool: none of sha256sum, shasum, openssl found on PATH"
fi

# Emit the lowercase hex digest of file $1 on stdout.
sha256() {
    case "$SHA_TOOL" in
        sha256sum) sha256sum "$1" | awk '{print $1}' ;;
        shasum)    shasum -a 256 "$1" | awk '{print $1}' ;;
        openssl)   openssl dgst -sha256 "$1" | awk '{print $NF}' ;;
    esac
}

# Normalize OS/arch so one CPU has one name across platforms. Tool discovery
# uses `command -v`, never `which` (see above).
os=
case "$(uname -s)" in
    Linux)  os=linux ;;
    Darwin) os=darwin ;;
    *)      die "unsupported OS: $(uname -s) (installer covers Linux and macOS)" ;;
esac

arch=
case "$(uname -m)" in
    amd64|x86_64)  arch=amd64 ;;
    arm64|aarch64) arch=arm64 ;;
    *)             die "unsupported architecture: $(uname -m)" ;;
esac

[ -n "${HOME:-}" ] || die "HOME is not set; cannot resolve install prefixes"

# --- Destination prefix resolution -----------------------------------------

# Map a prefix token to an absolute directory through a fixed case.
# The manifest string is NEVER shell-expanded or eval'ed; an unknown token is a
# hard error. Note the XDG variable names and that ~/.local/bin has no XDG var
# (hence MINIMAL_BIN).
resolve_prefix() {
    case "$1" in
        bin)   printf '%s\n' "${MINIMAL_BIN:-$HOME/.local/bin}" ;;
        lib)   printf '%s\n' "${XDG_LIB_HOME:-$HOME/.local/lib}" ;;
        data)  printf '%s\n' "${XDG_DATA_HOME:-$HOME/.local/share}/minimal" ;;
        state) printf '%s\n' "${XDG_STATE_HOME:-$HOME/.local/state}/minimal" ;;
        cache) printf '%s\n' "${XDG_CACHE_HOME:-$HOME/.cache}/minimal" ;;
        *)     die "unknown dest prefix token: $1" ;;
    esac
}

# The data/state/cache directory the runtime itself writes, which --purge
# removes alongside the resolve_prefix one. Mirrors crates/paths
# (minimal_data_dir, minimal_state_dir, minimal_cache_dir): an XDG variable
# counts only when it is an absolute path, as the XDG spec says and the runtime
# does, and the macOS cache is ~/Library/Caches/minimal whatever XDG_CACHE_HOME
# says, because the runtime takes it from the platform cache directory.
runtime_dir() {
    case "$1" in
        data)  _rd_xdg="${XDG_DATA_HOME:-}";  _rd_home="$HOME/.local/share" ;;
        state) _rd_xdg="${XDG_STATE_HOME:-}"; _rd_home="$HOME/.local/state" ;;
        cache)
            if [ "$os" = darwin ]; then
                printf '%s\n' "$HOME/Library/Caches/minimal"
                return 0
            fi
            _rd_xdg="${XDG_CACHE_HOME:-}"; _rd_home="$HOME/.cache" ;;
        *)     die "unknown runtime dir token: $1" ;;
    esac
    case "$_rd_xdg" in
        /*) printf '%s\n' "$_rd_xdg/minimal" ;;
        *)  printf '%s\n' "$_rd_home/minimal" ;;
    esac
}

# The bin prefix, resolved once. Needed early: the pre-upgrade daemon stop
# runs the `min` already installed there, before the component loop
# replaces it.
bindir="$(resolve_prefix bin)"

# The prior run's install record maps each component to the hash of the
# file it placed on disk. Its path is needed early too: its absence is what
# makes this a first install rather than an upgrade, which is the one run that
# gets the mark. The on-disk files — not this record — remain the skip oracle
#: a deleted or tampered file matches nothing and is reinstalled.
state_dir="$(resolve_prefix state)"
prev_record="$state_dir/installed"
first_run=0
[ -f "$prev_record" ] || first_run=1

# Whole-second wall clock for the closing card. `date +%s` is not in POSIX but
# is in every shipped date (GNU, BSD, busybox); a host without it just loses
# the elapsed line.
t0="$(date +%s 2>/dev/null || echo 0)"

# --- Shared shell-integration paths and markers ----------------------------

# Where the generated (not downloaded) shell-integration files live. Init
# scripts sit under the minimal-owned data prefix; completions go to each
# shell's standard user-level lookup dir. Shared by install (write/record) and
# uninstall (strip/prune). The rc files themselves are the user's; the
# installer only ever appends/removes one marker-fenced block.
init_dir="$(resolve_prefix data)/shell-init"
bash_comp_dir="${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions"
zsh_comp_dir="${XDG_DATA_HOME:-$HOME/.local/share}/zsh/completions"
fish_comp_dir="${XDG_CONFIG_HOME:-$HOME/.config}/fish/completions"
fish_config="${XDG_CONFIG_HOME:-$HOME/.config}/fish/config.fish"
zshrc="${ZDOTDIR:-$HOME}/.zshrc"
# zsh's compinit caches completion registrations here, and its staleness check
# is only (zsh version, completion-file count) — it cannot see `_min` appear,
# change, or vanish when the count happens to stay equal. The dump is a pure,
# regenerable cache: both install and uninstall drop it when they change the
# zsh completions, forcing a real rescan on the next zsh startup.
zcompdump="${ZDOTDIR:-$HOME}/.zcompdump"

marker_start='# >>> minimal >>>'
marker_end='# <<< minimal <<<'

# Remove the marker-fenced block from rc file $1. Rewrites via a temp
# sibling + atomic mv — `sed -i` is not portable across BSD/GNU. A file without
# the start marker is never rewritten (or even opened for write).
strip_rc_block() {
    [ -f "$1" ] || return 0
    grep -q '>>> minimal >>>' "$1" 2>/dev/null || return 0
    # Refuse a file whose start marker has no matching end marker (hand edits
    # happen): the filter below would otherwise silently drop everything from
    # that marker to EOF — the strip must never cost the user their rc tail.
    # Distinct exit code so add_rc_block can tell "markers are broken" from
    # "file not writable". Checked before the dry-run branch so a dry run
    # predicts the real outcome.
    if ! awk -v s="$marker_start" -v e="$marker_end" \
            '$0==s {open=1} $0==e {open=0} END {exit open}' "$1"; then
        say "  warning: unterminated minimal block in $1, left untouched"
        return 2
    fi
    if [ "$dry_run" -eq 1 ]; then
        say "  would remove shell-init block from $(tilde "$1")"
        return 0
    fi
    _tmp="$1.tmp.$$"
    awk -v s="$marker_start" -v e="$marker_end" \
        '$0==s {skip=1; next} $0==e {skip=0; next} !skip' "$1" >"$_tmp" \
        || { rm -f "$_tmp"; die "failed to rewrite $1"; }
    mv -f "$_tmp" "$1"
    say "  removed shell-init block from $(tilde "$1")"
}

# Offer to also remove what `min finalize-install` installed on uninstall,
# together with the system AppArmor profile. `min finalize-install` (opt-in,
# with root) points the host's resolver at the box zone and installs the
# Minimal box-name service — on macOS, the boot unit that reserves the local
# range too; on Linux, the user-namespace profile (recorded as the step's
# own), the classifier tree (recorded the same way) with the units that
# rebuild it at boot, and the kvm and TPM device group memberships. None of it is in
# the install record, and all of it outlives `min`. The profile may instead
# have been installed separately, with root, by install-apparmor-profile.sh
# (no record): it outlives minimald the same way, so it rides in the same
# prompt, removed through the shipped loader's own --uninstall (run here,
# before the record walk deletes that loader). Gated on any of those host
# paths being present, so a host that never set up sees nothing. On an
# interactive terminal, prompt once and, on yes, run `min finalize-install
# --undo` (here, before the walk deletes `min`) and the loader for an
# unrecorded profile; piped (curl|sh), non-interactive, or dry-run, advise the
# root commands for everything found instead, which stay valid after the
# walk. Those commands follow what `min finalize-install --undo` runs
# (linux_undo_command and macos_undo_command in
# crates/minimal/src/resolver.rs): install_test.sh executes them against a
# fake root and fails when that file names a path this advice does not. The
# profile and the classifier tree come away only by the step's record; one
# without its record was installed another way. The roots are overridable
# for install_test.sh.
maybe_remove_finalize_install() {
    _fi_root="${MINIMAL_OVERRIDE_FINALIZE_INSTALL_ROOT:-}"
    _aa_dir="${MINIMAL_OVERRIDE_APPARMOR_DIR:-/etc/apparmor.d}"
    _aa_profile="$_aa_dir/minimald"
    _aa_tunable="$_aa_dir/tunables/minimald"
    _aa_record="$_fi_root/var/lib/minimal/finalize-install-apparmor-profile"
    _kvm_record="$_fi_root/var/lib/minimal/finalize-install-kvm-group"
    _tpm_record="$_fi_root/var/lib/minimal/finalize-install-tpm-group"
    _cls_record="$_fi_root/var/lib/minimal/finalize-install-classifier"
    _cls_root=/sys/fs/cgroup/minimald.slice
    _lib_dir="$_fi_root/usr/local/lib/minimal"
    # _ns_files are the files the DNS remedy removes; _ns_paths adds what else
    # says the setup is there. _ns_chan is the answerer's channel socket, kept
    # out of both lists because the macOS path has a space in it and its
    # presence alone never says the service is installed.
    if [ "$os" = darwin ]; then
        # Minimal.app is the app bundle the service's program is installed
        # in, a directory (so the remedy removes it, and only it and the
        # .old a replaced bundle leaves, with -r); the bare minzoned is where
        # an install from before the bundle put the program. The logcap
        # plist and /private/var/log/minimal are the service's log and the
        # unit that caps its size; the log directory goes with -r too.
        _ns_files="/etc/resolver/min.internal /Library/LaunchDaemons/dev.gominimal.zone.plist /Library/PrivilegedHelperTools/Minimal.app /Library/PrivilegedHelperTools/Minimal.app.old /Library/PrivilegedHelperTools/minzoned /Library/LaunchDaemons/dev.minimal.local-range.plist /Library/PrivilegedHelperTools/dev.minimal.local-range /Library/LaunchDaemons/dev.gominimal.zone.logcap.plist /private/var/log/minimal/minzoned.log /private/var/log/minimal"
        _ns_paths="$_ns_files"
        _ns_chan="$_fi_root/Library/Application Support/minimal/run/answerer.sock"
    else
        # minzone0-link.service is the boot unit that re-creates the link at
        # every boot. Its enable link goes with it, before the daemon-reload.
        _ns_files="/etc/systemd/system/minzoned.socket /etc/systemd/system/minzoned.service /usr/local/lib/minimal/minzoned /etc/systemd/system/minzone0-link.service /etc/systemd/system/multi-user.target.wants/minzone0-link.service"
        _ns_paths="$_ns_files /sys/class/net/minzone0"
        _ns_chan="$_fi_root/run/minimal/answerer.sock"
    fi
    _ns_rm=
    _ns_rm_r=
    for _ns_p in $_ns_files; do
        case "$_ns_p" in
            */Minimal.app|*/Minimal.app.old|*/var/log/minimal) _ns_rm_r="$_ns_rm_r $(shq "$_fi_root$_ns_p")" ;;
            *) _ns_rm="$_ns_rm $(shq "$_fi_root$_ns_p")" ;;
        esac
    done
    _ns_rm="$_ns_rm $(shq "$_ns_chan")"
    if [ "$os" = darwin ]; then
        # The local range unit added 127.0.64.1-254 to lo0. The aliases go
        # with it, unless a VM is running: its boxes use them. pgrep -q and
        # bare names keep the line free of unquoted paths. /etc/resolver and
        # /Library/PrivilegedHelperTools go only when empty (rmdir).
        _ns_undo="sudo launchctl bootout system/dev.gominimal.zone; sudo launchctl bootout system/dev.minimal.local-range; sudo launchctl bootout system/dev.gominimal.zone.logcap; sudo rm -f$_ns_rm; sudo rm -rf$_ns_rm_r; if pgrep -qx minvmd; then echo 'note: a VM is running, so the loopback IPs boxes use stay on lo0. The other items come off without stopping a VM. To remove the IPs as well, stop every VM, then run this line again.' >&2; else i=1; while [ \$i -le 254 ]; do sudo ifconfig lo0 -alias 127.0.64.\$i 2>/dev/null; i=\$((i + 1)); done; fi; sudo rmdir $(shq "${_ns_chan%/*}") $(shq "$_fi_root/Library/Application Support/minimal") $(shq "$_fi_root/etc/resolver") $(shq "$_fi_root/Library/PrivilegedHelperTools") 2>/dev/null || true"
    else
        _ns_undo="sudo systemctl disable --now minzoned.socket minzoned.service; sudo rm -f$_ns_rm; sudo systemctl daemon-reload; sudo systemctl reset-failed minzoned.socket minzoned.service; [ ! -e $(shq "$_fi_root/sys/class/net/minzone0") ] || { sudo resolvectl revert minzone0; sudo ip link del minzone0; }; sudo rmdir $(shq "${_ns_chan%/*}") $(shq "$_lib_dir") 2>/dev/null || true"
    fi
    # What is found, as a list for the prompt; what `min finalize-install
    # --undo` removes; the manual remedy, one root command line per item.
    _fi_list=
    _fi_owned=
    _fi_dns=
    _fi_undo=
    _aa_unowned=
    _qb_found=
    for _ns_p in $_ns_paths; do
        if [ -e "$_fi_root$_ns_p" ]; then
            _fi_list="the host DNS setup ($_ns_p)"
            _fi_owned=1
            _fi_dns=1
            _fi_undo="      $_ns_undo"
            break
        fi
    done
    if [ "$os" != darwin ]; then
        if [ -e "$_aa_profile" ]; then
            if [ -e "$_aa_record" ]; then
                _fi_list="$_fi_list${_fi_list:+, }the user-namespace profile ($_aa_profile)"
                _fi_owned=1
                _fi_undo="$_fi_undo${_fi_undo:+
}      sudo apparmor_parser -R $(shq "$_aa_profile"); sudo rm -f $(shq "$_aa_profile") $(shq "$_aa_tunable") $(shq "$_aa_dir/tunables/minimald.d/local"); sudo rmdir $(shq "$_aa_dir/tunables/minimald.d") 2>/dev/null; sudo rm -f $(shq "$_aa_record")"
            else
                _fi_list="$_fi_list${_fi_list:+, }the system AppArmor profile ($_aa_profile, not min finalize-install's)"
                _aa_unowned=1
                _fi_undo="$_fi_undo${_fi_undo:+
}      sudo apparmor_parser -R $(shq "$_aa_profile"); sudo rm -f $(shq "$_aa_profile") $(shq "$_aa_tunable")"
            fi
        fi
        # The classifier's units, the boot unit first: it re-runs the step at
        # every boot, so left enabled it lays the tree and the table out again.
        # They are disabled before their files go, and before the tree's line.
        # Only the units whose files are there are named: systemctl refuses a
        # whole call that names a unit this host does not have, and an install
        # carries either the placement socket pair or the earlier path pair.
        _cls_rm=
        _cls_found=
        _cls_units=
        for _cls_p in /etc/systemd/system/minimald-classifier.service /etc/systemd/system/minimald-place.socket /etc/systemd/system/minimald-place@.service /etc/systemd/system/minimald-place.path /etc/systemd/system/minimald-place.service /usr/local/lib/minimal/install-host-classifier.sh; do
            _cls_rm="$_cls_rm $(shq "$_fi_root$_cls_p")"
            if [ -z "$_cls_found" ] && [ -e "$_fi_root$_cls_p" ]; then
                _cls_found="$_cls_p"
            fi
            case "$_cls_p" in
                /etc/systemd/system/*@.service) ;;
                /etc/systemd/system/*)
                    if [ -e "$_fi_root$_cls_p" ]; then
                        _cls_units="$_cls_units ${_cls_p##*/}"
                    fi
                    ;;
            esac
        done
        if [ -n "$_cls_found" ]; then
            _fi_list="$_fi_list${_fi_list:+, }the classifier units ($_cls_found)"
            _fi_owned=1
            _fi_undo="$_fi_undo${_fi_undo:+
}      ${_cls_units:+sudo systemctl disable --now$_cls_units; }sudo rm -f$_cls_rm; sudo systemctl daemon-reload; sudo rmdir $(shq "$_lib_dir") 2>/dev/null || true"
        fi
        # The QUIC block helper and its sudoers rule, an item of their own.
        # `min finalize-install --undo` does not remove them, so a yes
        # removes them here, and either one left prints the manual remedy.
        _qb_rm=
        for _qb_p in /usr/local/lib/minimal/quic443-leaf /etc/sudoers.d/minimal-quic443-leaf; do
            _qb_rm="$_qb_rm $(shq "$_fi_root$_qb_p")"
            if [ -z "$_qb_found" ] && [ -e "$_fi_root$_qb_p" ]; then
                _qb_found="$_qb_p"
            fi
        done
        if [ -n "$_qb_found" ]; then
            _fi_list="$_fi_list${_fi_list:+, }the QUIC block helper and its sudoers rule ($_qb_found)"
            _fi_owned=1
            _fi_undo="$_fi_undo${_fi_undo:+
}      sudo rm -f$_qb_rm; sudo rmdir $(shq "$_lib_dir") 2>/dev/null || true"
        fi
        # The tree, by the step's record only: a tree without the record was
        # installed another way and stays. The record goes once the tree has.
        if [ -e "$_cls_record" ]; then
            _fi_list="$_fi_list${_fi_list:+, }the classifier tree ($_cls_root)"
            _fi_owned=1
            _fi_undo="$_fi_undo${_fi_undo:+
}      sudo nft delete table inet minimal_class; { [ ! -d $(shq "$_fi_root$_cls_root") ] || sudo find $(shq "$_fi_root$_cls_root") -depth -type d -exec rmdir {} +; } && sudo rm -f $(shq "$_cls_record")"
        fi
        if [ -e "$_kvm_record" ]; then
            _fi_list="$_fi_list${_fi_list:+, }the kvm group membership"
            _fi_owned=1
            _fi_undo="$_fi_undo${_fi_undo:+
}      while IFS= read -r u; do sudo gpasswd -d \"\$u\" kvm; done < $(shq "$_kvm_record"); sudo rm -f $(shq "$_kvm_record")"
        fi
        if [ -e "$_tpm_record" ]; then
            _fi_list="$_fi_list${_fi_list:+, }the TPM device group membership"
            _fi_owned=1
            _fi_undo="$_fi_undo${_fi_undo:+
}      while read -r g u; do sudo gpasswd -d \"\$u\" \"\$g\"; done < $(shq "$_tpm_record"); sudo rm -f $(shq "$_tpm_record")"
        fi
    fi
    [ -n "$_fi_list" ] || return 0

    if [ "$dry_run" -eq 1 ]; then
        say "  would offer to remove the host setup outside the install record: $_fi_list"
        return 0
    fi

    # Prompt only when stdin is a terminal. Under `curl … | sh -s -- --uninstall`
    # stdin is the script pipe, not a tty, so advise rather than consume it.
    if [ -t 0 ]; then
        _fi_min="$bindir/min"
        _aa_loader="$(resolve_prefix data)/apparmor/install-apparmor-profile.sh"
        printf 'Also remove the host setup installed with root outside the install record: %s? [y/N] ' \
            "$_fi_list" >&2
        _fi_ans=
        read -r _fi_ans || _fi_ans=
        case "$_fi_ans" in
            [Yy]*)
                _fi_ok=1
                if [ -n "$_fi_owned" ]; then
                    { [ -x "$_fi_min" ] && "$_fi_min" finalize-install --undo; } || _fi_ok=
                fi
                # `min finalize-install --undo` does not remove the QUIC
                # block helper or its sudoers rule, so remove them here.
                if [ -n "$_qb_found" ]; then
                    for _qb_p in /usr/local/lib/minimal/quic443-leaf /etc/sudoers.d/minimal-quic443-leaf; do
                        if [ -e "$_fi_root$_qb_p" ]; then
                            sudo rm -f "$_fi_root$_qb_p" || _fi_ok=
                        fi
                        [ ! -e "$_fi_root$_qb_p" ] || _fi_ok=
                    done
                    sudo rmdir "$_lib_dir" 2>/dev/null || true
                fi
                if [ -n "$_aa_unowned" ]; then
                    { [ -f "$_aa_loader" ] && command -v sudo >/dev/null 2>&1 \
                        && sudo bash "$_aa_loader" --uninstall; } || _fi_ok=
                fi
                [ -n "$_fi_ok" ] && return 0
                say "  warning: could not remove it all automatically; do it manually (root):"
                say "$_fi_undo"
                return 0
                ;;
            *) return 0 ;;
        esac
    fi

    say ""
    say "note: still installed on this host, with root, outside the install record: $_fi_list."
    if [ -n "$_fi_owned" ]; then
        say "  \`min finalize-install --undo\` removes what min finalize-install installed, while min"
        say "  is installed. With min gone, remove everything listed with:"
        if [ "$os" = darwin ] && [ -n "$_fi_dns" ]; then
            say "  The DNS service (launchd job dev.gominimal.zone) keeps running until these commands run."
        fi
    else
        say "  it was installed separately with root; remove it too with:"
    fi
    say "$_fi_undo"
}

# --- Uninstall (walk the install record and undo it) -----------------------

# purge_trees — the minimal-owned data, state and cache trees that exist,
# one per line: each where the installer resolves it and where the runtime
# writes it, and only an absolute .../minimal path (R8.2). The --purge walk
# in do_uninstall removes these. A path with a line break in it would read
# back as two paths, and the second can be outside the minimal-owned tree,
# so it fails the list (non-zero) and says which directory it is.
purge_trees() {
    for _pt in data state cache; do
        _pt_inst="$(resolve_prefix "$_pt")"
        _pt_run="$(runtime_dir "$_pt")"
        [ "$_pt_run" != "$_pt_inst" ] || _pt_run=
        for _pt_d in "$_pt_inst" "$_pt_run"; do
            case "$_pt_d" in
                *"
"*)
                    _pt_var="XDG_$(printf '%s' "$_pt" | tr '[:lower:]' '[:upper:]')_HOME"
                    say "uninstall: the path of the Minimal $_pt directory has a line break in it, so --purge cannot list it safely."
                    say "Set $_pt_var and HOME to paths without a line break, then run the uninstall again."
                    return 1
                    ;;
            esac
            case "$_pt_d" in
                /*/minimal) ;;
                *) continue ;;
            esac
            [ -d "$_pt_d" ] && printf '%s\n' "$_pt_d"
        done
    done
    return 0
}

# purge_box_rows — the boxes the installed `min` lists, one per line as
# name, state and project in aligned columns, for the --purge question
# (#4181). A box with no name shows its short id, the first 8 characters,
# as `min` does. The project is its name, or its folder when it has none.
# The listing is `min box list --all -o json`, whose objects open and close
# at two spaces with one key per line at four. Fails, printing why on
# stdout as a sentence, when it cannot list them:
#
# - no daemon runs, or the host `min` selects is not running: `min box list`
#   starts the daemon of the host it selects (ensure_daemon in
#   crates/minimal/src/cmd/boxes/list.rs), which on the VM provider boots a
#   VM, only to show it. See purge_selected_host;
# - a `min` that cannot list them (one from before `min box list`);
# - a listing that left out a host that did not answer;
# - a listing whose layout this parser does not read, so that it never
#   says there are no boxes while boxes exist.
purge_box_rows() {
    if ! [ -x "$bindir/min" ]; then
        echo "min is not installed."
        return 1
    fi
    case "$(daemon_state)" in
        running) ;;
        stopped) echo "This run cannot name them while Minimal is stopped."; return 1 ;;
        *) echo "The installed min could not list them."; return 1 ;;
    esac
    if min_has_host_stop; then
        if ! _pb_sel="$(purge_selected_host)"; then
            echo "The installed min could not list them."
            return 1
        fi
        case "$_pb_sel" in
            *" running") ;;
            *" not responding")
                echo "This run cannot name them while ${_pb_sel% not responding} is not responding."
                return 1
                ;;
            *)
                echo "This run cannot name them while ${_pb_sel%% *} is stopped."
                return 1
                ;;
        esac
    fi
    _pb_err="$(mktemp 2>/dev/null || mktemp -t minimal)" || {
        echo "The installed min could not list them."
        return 1
    }
    if ! _pb_json="$("$bindir/min" box list --all -o json 2>"$_pb_err" </dev/null)" \
        || grep -qF -e "$host_unreached_msg" "$_pb_err"; then
        rm -f "$_pb_err"
        echo "The installed min could not list them."
        return 1
    fi
    rm -f "$_pb_err"
    _pb_rows="$(printf '%s\n' "$_pb_json" | awk -v home="${HOME:-}" '
        function val(line) {
            sub(/^ *"[a-z_]*": */, "", line); sub(/,$/, "", line)
            if (line == "null") return ""
            sub(/^"/, "", line); sub(/"$/, "", line)
            return line
        }
        /^  \{/ { name = ""; id = ""; state = ""; pname = ""; path = "" }
        !/^[ \t]*[][]*[ \t]*$/ { content = 1 }
        /^    "id": /           { id = val($0) }
        /^    "name": /         { name = val($0) }
        /^    "state": /        { state = val($0) }
        /^    "project_name": / { pname = val($0) }
        /^    "project": /      { path = val($0) }
        /^  \}/ {
            objs++
            if (name == "") name = substr(id, 1, 8)
            if (name == "") next
            proj = pname
            if (proj == "") {
                proj = path
                if (home != "" && index(proj, home "/") == 1) proj = "~" substr(proj, length(home) + 1)
            }
            n++; c1[n] = name; c2[n] = state; c3[n] = proj
            if (length(name) > w1) w1 = length(name)
            if (length(state) > w2) w2 = length(state)
        }
        END {
            if ((content && objs == 0) || (objs > 0 && n == 0)) exit 1
            fmt = "%-" w1 "s  %-" w2 "s  %s\n"
            for (i = 1; i <= n; i++) printf fmt, c1[i], c2[i], c3[i]
        }
    ')" || {
        echo "The installed min could not list them."
        return 1
    }
    [ -z "$_pb_rows" ] || printf '%s\n' "$_pb_rows"
}

# purge_selected_host — the host a `min box list` of the installed `min`
# selects, and its state from `min host list`, as "<host> <state>". A host
# with no row has no daemon to answer, so it is stopped. Fails when either
# listing fails or does not read as expected.
#
# Only the selected host matters: `min box list` starts it, and only probes
# every other host. A stopped other host gives the boxes its saved records
# hold, marked stopped (list_other_host in crates/minimal/src/cmd/boxes/
# list.rs), so a stopped named VM beside a running default does not keep its
# boxes out of the listing.
#
# The selected host is the default VM or the native daemon, instance 0
# (resolve_host_dir in crates/minimal-client): this run passes no --vm. The
# provider decides which: --provider, then MIN_PROVIDER, then the provider
# key of config.toml, then the VM provider where /dev/kvm opens, and always
# the VM provider on macOS (resolve_default_provider in
# crates/minimal/src/cmd/hosts.rs). The installer does not repeat that
# chain. It asks `min provider list`, which without --all prints the
# provider `min` selects, through the same resolution, and starts nothing.
# Every `min` with `min host stop` has it.
#
# Rows of other hosts are not read, so a stopped `audit.local-minvmd0` row
# changes nothing: RC2's `min host list` misreads the audit-log folder as a
# named VM (#4211).
purge_selected_host() {
    _ps_prov="$("$bindir/min" provider list 2>/dev/null </dev/null \
        | awk 'NR == 2 { print $1; exit }')" || return 1
    case "$_ps_prov" in
        local|local-minvmd) ;;
        *) return 1 ;;
    esac
    _ps_host="${_ps_prov}0"
    _ps_hl="$("$bindir/min" host list 2>/dev/null </dev/null)" || return 1
    _ps_state="$(printf '%s\n' "$_ps_hl" | awk -v h="$_ps_host" '
        NR > 1 && $1 == h {
            s = $3; for (i = 4; i <= NF; i++) s = s " " $i
            print s; exit
        }')"
    printf '%s %s\n' "$_ps_host" "${_ps_state:-stopped}"
}

# purge_other_hosts <selected host> — the hosts of the provider `min` does
# not select whose saved box records hold a box, one name per line as `min
# host list` names it. On Linux `min box list` covers only the selected
# provider's hosts, and --purge deletes the other provider's boxes too
# (#4181). It reads the records in the state trees --purge deletes, and runs
# nothing, so no host starts and no VM boots:
#
# - the native host, local0, keeps a box as sessions/<short>/record.json,
#   <short> being 5 lowercase hex characters, unless a .deleting-<short>
#   tombstone marks its delete as begun (BoxDir::is_retained in
#   crates/boxes/src/store.rs);
# - a VM host, providers/local-minvmd<N> and each named VM below it, keeps
#   its boxes in box-registry.json and box-kept-boxes.json, less the build
#   rows of box-build-rows.json, which are no boxes (persisted_box_names in
#   crates/minvmd/src/box_registry.rs, the records `min box list` gives for
#   a stopped VM). The audit-log folder is no VM: RC2 misreads it as one
#   (#4211).
purge_other_hosts() {
    case "$1" in
        local-minvmd*) _po_want=local ;;
        local[0-9]*)   _po_want=vm ;;
        *) return 0 ;;
    esac
    _po_inst="$(resolve_prefix state)"
    _po_run="$(runtime_dir state)"
    [ "$_po_run" != "$_po_inst" ] || _po_run=
    _po_seen=
    for _po_st in "$_po_inst" "$_po_run"; do
        case "$_po_st" in
            /*/minimal) ;;
            *) continue ;;
        esac
        [ -d "$_po_st" ] || continue
        if [ "$_po_want" = local ]; then
            for _po_rec in "$_po_st"/sessions/[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]/record.json; do
                [ -f "$_po_rec" ] || continue
                _po_dir="${_po_rec%/record.json}"
                [ -e "${_po_dir%/*}/.deleting-${_po_dir##*/}" ] && continue
                _po_seen="$_po_seen local0"
                break
            done
            continue
        fi
        for _po_h in "$_po_st"/providers/local-minvmd*; do
            [ -d "$_po_h" ] || continue
            _po_n="${_po_h##*/local-minvmd}"
            case "$_po_n" in
                ''|*[!0-9]*|0?*) continue ;;
            esac
            vm_dir_holds_boxes "$_po_h" && _po_seen="$_po_seen local-minvmd$_po_n"
            for _po_v in "$_po_h"/*; do
                [ -d "$_po_v" ] || continue
                _po_vm="${_po_v##*/}"
                case "$_po_vm" in
                    default|guest|audit|audit.*|-*|*[!a-z0-9-]*) continue ;;
                esac
                [ "${#_po_vm}" -le 24 ] || continue
                vm_dir_holds_boxes "$_po_v" && _po_seen="$_po_seen $_po_vm.local-minvmd$_po_n"
            done
        done
    done
    # Both state trees can hold the same host: name it once.
    for _po_name in $_po_seen; do
        printf '%s\n' "$_po_name"
    done | awk '!seen[$0]++'
}

# vm_dir_holds_boxes <dir> — whether a VM's state dir has a box id in its
# saved box records that is not a build row's. See purge_other_hosts.
vm_dir_holds_boxes() {
    _vh_ids="$(cat "$1/box-registry.json" "$1/box-kept-boxes.json" 2>/dev/null \
        | grep -o '"box_id"[[:space:]]*:[[:space:]]*"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/')"
    [ -n "$_vh_ids" ] || return 1
    _vh_builds="$(grep -o '"box_id"[[:space:]]*:[[:space:]]*"[^"]*"' "$1/box-build-rows.json" 2>/dev/null \
        | sed 's/.*"\([^"]*\)"$/\1/')"
    printf '%s\n' "$_vh_ids" | grep -qvxF -e "$_vh_builds"
}

# confirm_purge <trees> — --purge deletes every box and its files with the
# state tree, so it names each box the installed `min` lists, says which
# trees go, and asks on the terminal (R8.2). <trees> is the list
# do_uninstall deletes, one per line, so what it shows and what goes cannot
# drift. A box listing that cannot be had is one line saying why. A line
# follows for each host of the other provider whose records hold boxes
# (purge_other_hosts), then the trees. --yes answers yes. With no terminal and no --yes it
# refuses, and the caller aborts before anything is removed. Returns
# non-zero when the purge must not run. Nothing to delete asks nothing.
confirm_purge() {
    _cp_trees="$1"
    [ -n "$_cp_trees" ] || return 0
    # The hosts of the provider `min` does not select whose records hold
    # boxes: its listing leaves them out, and --purge deletes them too.
    _cp_sel=
    _cp_other=
    if [ -x "$bindir/min" ] && min_has_host_stop \
        && _cp_sel="$(purge_selected_host)"; then
        _cp_sel="${_cp_sel%% *}"
        _cp_other="$(purge_other_hosts "$_cp_sel")"
    fi
    # do_uninstall already printed the blank line that opens its output.
    if _cp_boxes="$(purge_box_rows)"; then
        if [ -n "$_cp_boxes" ]; then
            say "--purge deletes every box and its files:"
            printf '%s\n' "$_cp_boxes" | while IFS= read -r _cp_b; do
                say "      $_cp_b"
            done
        elif [ -n "$_cp_other" ]; then
            say "--purge deletes every box and its files. There are no boxes on $_cp_sel."
        else
            say "--purge deletes every box and its files. There are no boxes."
        fi
    else
        say "--purge deletes every box and its files. $_cp_boxes"
    fi
    if [ -n "$_cp_other" ]; then
        printf '%s\n' "$_cp_other" | while IFS= read -r _cp_h; do
            say "Boxes on $_cp_h aren't listed here; --purge deletes them too."
        done
    fi
    say "It also deletes these directories:"
    printf '%s\n' "$_cp_trees" | while IFS= read -r _cp_d; do
        say "      $(tilde "$_cp_d")"
    done
    [ "$uninstall_yes" -eq 0 ] || return 0
    _tty="${MINIMAL_OVERRIDE_TTY:-/dev/tty}"
    if ! (exec <"$_tty") 2>/dev/null; then
        say "There is no terminal to confirm on. Run it again with --yes to delete them."
        purge_no_terminal=1
        return 1
    fi
    printf 'Delete every box and these directories? [y/N] ' >&2
    _ans=
    read -r _ans <"$_tty" || _ans=
    # A terminal echoes the typed answer and its newline. An answer read
    # from a file (MINIMAL_OVERRIDE_TTY) echoes nothing, so the line after
    # the question would land on it.
    { [ -t 0 ] || printf '\n' >&2; } <"$_tty"
    case "$_ans" in
        [Yy]*) return 0 ;;
        *)     purge_declined=1; return 1 ;;
    esac
}
purge_declined=0
purge_no_terminal=0

# --- Versions on the 0.8 line ---------------------------------------------

# Defined before uninstall mode, which reads them too (state_version_of).
# ver_mm <version> — "<major> <minor>" for a version that starts X.Y (a
# leading `v` allowed, anything after the minor ignored); fails otherwise.
ver_mm() {
    _vm="${1#v}"
    _vm_maj="${_vm%%.*}"
    [ "$_vm_maj" != "$_vm" ] || return 1
    _vm_min="${_vm#*.}"
    _vm_min="${_vm_min%%[!0-9]*}"
    case "$_vm_maj" in ''|*[!0-9]*) return 1 ;; esac
    [ -n "$_vm_min" ] || return 1
    printf '%s %s\n' "$_vm_maj" "$_vm_min"
}
# ver_before_0_8 / ver_from_0_8 <version> — which side of the 0.8 line a
# version is on. A version neither can place is on neither side.
ver_before_0_8() {
    _vb="$(ver_mm "$1")" || return 1
    [ "${_vb% *}" -eq 0 ] && [ "${_vb#* }" -lt 8 ]
}
ver_from_0_8() {
    _vf="$(ver_mm "$1")" || return 1
    [ "${_vf% *}" -gt 0 ] || [ "${_vf#* }" -ge 8 ]
}

# client_version — the X.Y.Z that a `min version` on stdin reports, or empty.
client_version() {
    sed -n 's/^Client: minimal v\{0,1\}\([0-9][0-9]*\.[0-9][0-9]*\.[0-9][0-9]*\).*/\1/p' \
        | head -n 1
}

# installed_key <dir> — the `key` the installer wrote into <dir>/install.toml:
# the version it installed.
installed_key() {
    [ -f "$1/install.toml" ] || return 0
    sed -n 's/^key = "\(.*\)"$/\1/p' "$1/install.toml" | head -n 1
}

# A path with `.`, `..` and repeated slashes folded away, by text alone: no
# component has to exist, so a dangling link's target folds too. A `..` above
# `/` stays at `/`. Absolute paths only.
fold_path() {
    printf '%s\n' "$1" | awk -F/ '{
        n = 0
        for (i = 2; i <= NF; i++) {
            if ($i == "" || $i == ".") continue
            if ($i == "..") { if (n > 0) n--; continue }
            part[++n] = $i
        }
        out = ""
        for (i = 1; i <= n; i++) out = out "/" part[i]
        print (out == "" ? "/" : out)
    }'
}

# The pre-rewrite installer linked `minimal` and `minctl` in the bin dir into
# ~/.minimal/shim/. This installer places neither name, so after an upgrade
# those links dangle and typing either name fails with "No such file or
# directory" (R9.5). Remove a link only while its target, read from the bin
# dir's physical path when it is relative and folded with fold_path, lies
# inside ~/.minimal/shim/. $HOME is matched as spelled and as its physical path. Any
# other link or file at those names is the user's. The shim tree itself is
# not touched. Sets shim_links_removed for the uninstall summary.
remove_shim_links() {
    shim_links_removed=0
    _sl_phys="$(cd "$HOME" 2>/dev/null && pwd -P)" || _sl_phys=
    # A relative target climbs from where the bin dir really is, so it is
    # read from the bin dir's physical path.
    _sl_base="$(cd "$bindir" 2>/dev/null && pwd -P)" || _sl_base="$bindir"
    for _sl in minimal minctl; do
        _sl_path="$bindir/$_sl"
        [ -L "$_sl_path" ] || continue
        _sl_to="$(readlink "$_sl_path")" || continue
        case "$_sl_to" in
            /*) ;;
            *) _sl_to="$_sl_base/$_sl_to" ;;
        esac
        _sl_to="$(fold_path "$_sl_to")"
        _sl_in=0
        # Quoted, one value each: an unquoted list would glob a $HOME that
        # holds `*`, `?` or `[`.
        for _sl_home in "$HOME" "$_sl_phys"; do
            [ -n "$_sl_home" ] || continue
            case "$_sl_to" in
                "$(fold_path "$_sl_home")/.minimal/shim/"*) _sl_in=1 ;;
            esac
        done
        [ "$_sl_in" -eq 1 ] || continue
        if [ "$dry_run" -eq 1 ]; then
            row "old $_sl link" "would remove" "$(tilde "$_sl_path")"
            shim_links_removed=$((shim_links_removed + 1))
        elif rm -f "$_sl_path" 2>/dev/null; then
            row "old $_sl link" removed "$(tilde "$_sl_path")"
            shim_links_removed=$((shim_links_removed + 1))
        else
            say "  warning: could not remove $(tilde "$_sl_path"), a link into ~/.minimal/shim"
        fi
    done
}

# Offline teardown driven solely by the local install record. The record
# is a tab-delimited table of `component<TAB>dest<TAB>manifest-hash<TAB>installed-hash`
# rows, where `dest` is absolute and `installed-hash` is the SHA-256 of the bytes
# actually written. Uninstall keys off `installed-hash`; the manifest-hash column
# is unused here (it equals installed-hash for records written by this installer,
# but may differ in records written by older signing installers). A file is removed
# only if it is still byte-for-byte what we recorded writing, so a
# user's edited or replaced file is kept unless --force. Runs entirely on local
# state: no network, manifest, or bucket.
do_uninstall() {
    state_dir="$(resolve_prefix state)"
    record="$state_dir/installed"

    # No record means nothing to undo (or it is already gone). Absence is
    # success, so a second --uninstall is a clean no-op.
    # The shim installer's links (R9.5) are not in any record, so they are
    # handled here too.
    if [ ! -f "$record" ]; then
        remove_shim_links
        if [ "$shim_links_removed" -eq 0 ]; then
            say "uninstall: nothing to uninstall (no install record at $(tilde "$record"))"
        else
            say "uninstall: no install record at $(tilde "$record"), so nothing else to uninstall"
        fi
        return 0
    fi
    say ""
    [ "$dry_run" -eq 1 ] && say "uninstall: dry run — nothing will be removed"

    # --purge deletes every box, so it asks first, before anything stops or
    # moves (R8.2). A refusal here leaves the install as it was.
    # The trees --purge deletes, taken once: the question shows this list and
    # the purge below deletes exactly it.
    purge_list=
    if [ "$uninstall_purge" -eq 1 ]; then
        purge_list="$(purge_trees)" || die "aborted: nothing was removed"
    fi
    if [ "$uninstall_purge" -eq 1 ] && [ "$dry_run" -eq 0 ]; then
        if ! confirm_purge "$purge_list"; then
            # A no is the answer, not an error, and a refusal with no
            # terminal already said why: each says what it kept.
            if [ "$purge_declined" -eq 1 ] || [ "$purge_no_terminal" -eq 1 ]; then
                say "Nothing was removed."
                exit 1
            fi
            die "aborted: nothing was removed"
        fi
    fi

    # A 0.8 install from before the state version marker (R2.6) has none.
    # install.toml and `min` are still on disk here, so the state's version
    # is read from them, as state_from_0_8 does, and the marker is written
    # before the walk removes them. A key that does not name 0.8 or later
    # asks `min`. The key is read where the installer wrote install.toml ($state_dir),
    # and the marker goes into the box state the runtime writes ($_um_dir).
    # The two differ when XDG_STATE_HOME is relative.
    _um_dir="$(runtime_dir state)"
    if [ "$dry_run" -eq 0 ] && [ -d "$_um_dir" ] && [ ! -f "$_um_dir/$state_marker" ]; then
        _um_ver="$(installed_key "$state_dir")"
        # Only a key from 0.8 on settles it. A key that names 0.7 can be left
        # by an upgrade that stopped after it replaced `min`, so `min` is
        # asked then too, as it is for a commit hash.
        if [ -z "$_um_ver" ] || ! ver_from_0_8 "$_um_ver"; then
            _um_ver=
            if [ -x "$bindir/min" ]; then
                _um_ver="$("$bindir/min" version </dev/null 2>/dev/null | client_version)" || _um_ver=
            fi
        fi
        if [ -n "$_um_ver" ] && ver_from_0_8 "$_um_ver"; then
            # A marker that cannot be written ends the uninstall here, before
            # anything is stopped or removed: without it, install.toml and
            # `min` are the only signs of 0.8 state, and the walk removes both.
            ( printf '%s\n' "$_um_ver" >"$_um_dir/$state_marker.tmp" \
                && mv -f "$_um_dir/$state_marker.tmp" "$_um_dir/$state_marker" ) 2>/dev/null || {
                rm -f "$_um_dir/$state_marker.tmp" 2>/dev/null || true
                say "uninstall: could not write $(tilde "$_um_dir/$state_marker")."
                say "That file keeps a later 0.7 install from starting on the box state that 0.8 wrote."
                say "Free some space or fix the permissions of $(tilde "$_um_dir"), then run the uninstall again."
                die "aborted: nothing was stopped or removed"
            }
        fi
    fi

    # The walk below deletes `min` itself, so the daemon it runs must be
    # stopped first, while the `min` that matches it is still on disk — a
    # daemon left running through an uninstall+reinstall keeps serving the old
    # build, and every daemon-backed command on the fresh install then hits a
    # version skew. Same escalation as the upgrade swap: graceful stop, consent
    # on the terminal if sessions are live, --force after. Uninstall and the
    # upgrade share the once-guard, so a `min` removed here stays removed.
    # A daemon that is still running after the stop aborts the uninstall
    # before anything is removed: with `min` gone, nothing the user has left
    # can stop it. The dry run names the stop only when a daemon answers, or
    # when this run cannot tell whether one does.
    if [ "$dry_run" -eq 1 ]; then
        if [ -x "$bindir/min" ]; then
            case "$(daemon_state)" in
                running) say "  would stop the running daemon (it is stopped on the real run)" ;;
                unknown) say "  would stop the daemon if one is running (this run cannot tell whether one is)" ;;
            esac
        fi
    else
        stop_running_daemon || uninstall_stop_abort
        [ "$daemon_still_running" = 0 ] || uninstall_stop_abort
    fi

    # Before the walk (which deletes `min` and the shipped loader), offer to
    # tear down what was installed with root outside the record too.
    maybe_remove_finalize_install

    # Tab, computed once, so rows are split on tab alone: a dest under a
    # $HOME containing spaces must still parse as one field.
    tab="$(printf '\t')"
    removed=0 absent=0 kept_modified=0 kept_foreign=0 had_zsh_completions=0

    # `comp` is informational here and the manifest-hash column (`_`) is unused;
    # `dest`/`want` (the installed hash) drive removal. Read from the record via
    # redirection so the loop body runs in this shell (counters persist).
    while IFS="$tab" read -r comp dest _ want; do
        [ -n "$dest" ] || continue

        # A completions-zsh row (whatever the file's fate below) means a
        # compinit dump may hold a `min` registration; noted for the cache
        # drop after the walk.
        [ "$comp" = completions-zsh ] && had_zsh_completions=1

        # Already gone (not even a dangling symlink) — count and continue, which
        # is what makes an interrupted run re-runnable.
        if [ ! -e "$dest" ] && [ ! -L "$dest" ]; then
            row "$comp" "already gone"
            absent=$((absent + 1))
            continue
        fi

        # A `link:<target>` row is a symlink the installer created; the
        # regular-file rules below don't apply. It is still ours while the
        # path is a symlink pointing at the recorded target — `rm` removes the
        # link itself, never what it points at. A retargeted link is the
        # user's edit (kept unless --force); a non-symlink is foreign, always
        # kept.
        case "$want" in
            link:*)
                if [ ! -L "$dest" ]; then
                    row "$comp" kept "$(tilde "$dest") is not a symlink the installer wrote"
                    kept_foreign=$((kept_foreign + 1))
                elif [ "$(readlink "$dest")" != "${want#link:}" ] && [ "$uninstall_force" -eq 0 ]; then
                    row "$comp" kept "retargeted since install; pass --force to remove"
                    kept_modified=$((kept_modified + 1))
                elif [ "$dry_run" -eq 1 ]; then
                    row "$comp" "would remove" "$(tilde "$dest")"
                    removed=$((removed + 1))
                else
                    rm -f "$dest" || die "failed to remove $dest"
                    row "$comp" removed "$(tilde "$dest")"
                    removed=$((removed + 1))
                fi
                continue
                ;;
        esac

        # A `file` row only ever wrote a regular file. A symlink or directory
        # now at this path is something else — never follow it into a delete.
        if [ -L "$dest" ] || [ ! -f "$dest" ]; then
            row "$comp" kept "$(tilde "$dest") is not a regular file the installer wrote"
            kept_foreign=$((kept_foreign + 1))
            continue
        fi

        # Remove only if the on-disk bytes still equal the recorded
        # installed-hash, unless --force.
        if [ "$(sha256 "$dest")" != "$want" ] && [ "$uninstall_force" -eq 0 ]; then
            row "$comp" kept "modified since install; pass --force to remove"
            kept_modified=$((kept_modified + 1))
            continue
        fi

        if [ "$dry_run" -eq 1 ]; then
            row "$comp" "would remove" "$(tilde "$dest")"
        else
            rm -f "$dest" || die "failed to remove $dest"
            row "$comp" removed "$(tilde "$dest")"
        fi
        removed=$((removed + 1))
    done <"$record"

    # Strip the marker-fenced shell-init block from every rc file the
    # installer may have edited (which shell's rc got it depends on $SHELL at
    # install time, so try them all — a file without markers is untouched).
    # The generated init/completion files themselves are ordinary record rows,
    # already handled by the walk above.
    kept_rc=0
    for _rc in "$HOME/.bashrc" "$HOME/.bash_profile" "$zshrc" "$fish_config" "$HOME/.profile"; do
        # An unterminated block returns non-zero (file kept, warning printed);
        # that must not abort the walk over the remaining rc candidates, but it
        # does mean a block survives, which the record teardown below must see.
        strip_rc_block "$_rc" || kept_rc=1
    done

    # The shim installer's leftover links (R9.5), counted as removed.
    remove_shim_links
    removed=$((removed + shim_links_removed))

    # The `min` registration also lives on inside zsh's compinit dump
    # (see zcompdump above); left behind, the first `min <tab>` in every new
    # zsh fails with "function definition file not found". Dropped only when
    # the record shows zsh completions were installed: the dump belongs to
    # the user, and an install that never touched zsh completions has no
    # business clearing their cache.
    if [ "$had_zsh_completions" -eq 1 ] && [ -f "$zcompdump" ]; then
        if [ "$dry_run" -eq 1 ]; then
            say "  would remove compinit dump cache $(tilde "$zcompdump")"
        elif rm -f "$zcompdump" 2>/dev/null; then
            say "  removed compinit dump cache $(tilde "$zcompdump")"
        else
            say "  warning: could not remove compinit dump cache $(tilde "$zcompdump")"
        fi
    fi

    # Teardown LAST, after the walk and the shell teardown above. The record is
    # the only inventory a later run has, and `--uninstall` treats its absence as
    # "nothing to undo", so dropping it early strands whatever the run failed to
    # remove: an unremoved rc block (or a kept component) would become
    # uninstallable. Remove it only once the footprint is fully gone; otherwise
    # retain it so a later `--force`/manual cleanup still has something to work
    # from. Re-running is idempotent: already-removed rows re-classify as
    # already-gone.
    if [ "$kept_modified" -ne 0 ] || [ "$kept_foreign" -ne 0 ]; then
        say "  kept install record $(tilde "$record") (unremoved entries remain)"
    elif [ "$kept_rc" -ne 0 ]; then
        say "  kept install record $(tilde "$record") (shell-init block remains)"
    elif [ "$dry_run" -eq 1 ]; then
        say "  would remove install record $(tilde "$record")"
    else
        rm -f "$record"
    fi

    # --purge additionally deletes the minimal-owned trees wholesale (build
    # cache included): exactly $purge_list, the list the question showed
    # (purge_trees says which trees and why). It never removes files outside
    # those roots.
    if [ "$uninstall_purge" -eq 1 ] && [ -n "$purge_list" ]; then
        # One path per line, read literally: no field splitting or globbing.
        while IFS= read -r d; do
            [ -n "$d" ] && [ -d "$d" ] || continue
            if [ "$dry_run" -eq 1 ]; then
                say "  would purge $d"
            else
                rm -rf "$d"
                say "  purged $(tilde "$d")"
            fi
        done <<PURGE_LIST
$purge_list
PURGE_LIST
    fi

    # The box state's version marker (R2.6) stays while the state holds
    # anything else: it is what refuses a 0.7 install over that state after
    # this uninstall. Alone in the directory it guards nothing, and it goes,
    # so the prune below can remove the emptied directory.
    _um_dir="$(runtime_dir state)"
    if [ "$dry_run" -eq 0 ] && [ -f "$_um_dir/$state_marker" ] \
        && [ "$(ls -A "$_um_dir" 2>/dev/null)" = "$state_marker" ]; then
        rm -f "$_um_dir/$state_marker"
    fi

    # Prune now-empty minimal-owned dirs with rmdir only (never rm -rf):
    # the shared bin/lib dirs are removed only if empty, and a non-empty dir fails
    # rmdir harmlessly. --purge (above) already cleared the data/state/cache trees.
    # lib (~/.local/lib) is shared like bin, so it is only ever rmdir'd-if-empty,
    # never purged.
    if [ "$dry_run" -eq 0 ]; then
        # Shell-integration dirs first: the init dir must empty out
        # before the data prefix can, and the completion dirs (plus their
        # parents, which the installer may have created) are shared with other
        # tools so, like bin, they are only ever rmdir'd-if-empty. The macOS
        # app bundles' directories (bin/Minimal.app, bin/bep.app) go
        # innermost first, so the bin dir can empty out after them.
        for d in "$init_dir" \
                 "$bindir/Minimal.app/Contents/MacOS" \
                 "$bindir/Minimal.app/Contents/Resources" \
                 "$bindir/Minimal.app/Contents/_CodeSignature" \
                 "$bindir/Minimal.app/Contents" \
                 "$bindir/Minimal.app" \
                 "$bindir/bep.app/Contents/MacOS" \
                 "$bindir/bep.app/Contents/_CodeSignature" \
                 "$bindir/bep.app/Contents" \
                 "$bindir/bep.app" \
                 "$(resolve_prefix data)/apparmor/tunables" \
                 "$(resolve_prefix data)/apparmor" \
                 "$bash_comp_dir" "${bash_comp_dir%/*}" \
                 "$zsh_comp_dir" "${zsh_comp_dir%/*}" \
                 "$fish_comp_dir"; do
            if [ -d "$d" ]; then
                rmdir "$d" 2>/dev/null || true
            fi
        done
        for p in bin lib data state cache; do
            d="$(resolve_prefix "$p")"
            if [ -d "$d" ]; then
                rmdir "$d" 2>/dev/null || true
            fi
        done
    fi

    # A run that merely kept modified files still did what was asked; only
    # an unexpected internal failure (via set -e / die) is non-zero.
    say ""
    say "uninstall: $removed removed, $absent already gone, $kept_modified kept (modified), $kept_foreign kept (foreign)"
    [ "$dry_run" -eq 1 ] && say "uninstall: dry run — nothing was actually removed"
    return 0
}

# --- Daemon stop (shared by the upgrade swap and the uninstall walk) ---------

# Swapping binaries under a running daemon wedges it: the daemon keeps
# serving from the old image while the new `min` talks to it. Stop it first,
# using the `min` ALREADY on disk — that one matches the daemon it started, and
# it is about to be overwritten. Deliberately best-effort and silent: nothing
# installed yet, no daemon running, or a `min` too old to have `stop` all mean
# "nothing to stop", and none of them should fail an install whose binaries are
# otherwise fine. `min stop` only connects (it never autospawns), so with no
# daemon up this is a failed connect and nothing more.
#
# The graceful `min stop` goes first because it already refuses while sessions
# are live, printing exactly this message — the one signal that an upgrade is
# about to destroy someone's work, and worth a question. Matched literally
# rather than on exit status: a bare non-zero also means no daemon, a failed
# connect, or a transport drop on an otherwise successful stop, and none of
# those may turn every upgrade into a prompt.
#
# Every `min` below reads from /dev/null: a child that ever read stdin would
# eat the applicable-manifest rows still to be installed (the upgrade calls
# this inside the component loop).
sessions_live_msg='daemon has active sessions'

# A `min` from this release on has no bare `min stop`: `min host stop <host>`
# stops each running box on that host, then its daemon. It refuses nothing, so
# min_stop makes its own running-box check before a graceful stop, and refuses
# with $sessions_live_msg as bare `min stop` did. A listing that fails proves
# nothing, so it refuses too, with $boxes_unknown_msg. A box list fails on a
# version skew, which is the post-swap case, so a failed listing never ends a
# box without consent. A listing that could not reach a host exits 0 but
# leaves that host's boxes out, so it counts as a failed listing. A failed
# `min host list` names no host to stop, so min_stop refuses with
# $hosts_unknown_msg, with or without --force. A `min host list` that exits 0
# but notes named VMs it could not read may leave out a host that runs, so
# min_stop refuses that with $hosts_incomplete_msg, with or without --force.
# An older `min`, without `min host stop`, still gets bare `min stop`.
boxes_unknown_msg='daemon did not list its boxes'
hosts_unknown_msg='min host list failed'
hosts_incomplete_msg='min host list left out named VMs'
# What `min box list` prints on stderr for a host it could not reach.
host_unreached_msg='its boxes are not listed'

# Succeeds when the `min` on disk has `min host stop`.
min_has_host_stop() {
    "$bindir/min" host stop --help >/dev/null 2>&1 </dev/null
}

# The local hosts that are not stopped, one name per line. A row of `min host
# list` is `HOST PROVIDER STATE`. The header and the notes after the rows do
# not name a provider, and the box `min` runs in (local-box) is never stopped.
# Fails when `min host list` fails, and when it notes named VMs it could not
# read: a host left out of the listing can run.
live_hosts() {
    _hl="$(host_listing)" || return 1
    printf '%s\n' "$_hl" | live_host_rows
}

# The whole `min host list`. Returns 1 when it fails, and 2 when it notes
# named VMs it could not read.
host_listing() {
    _hl_all="$("$bindir/min" host list 2>/dev/null </dev/null)" || return 1
    case "$_hl_all" in
        *"$hosts_unlisted_msg"*) return 2 ;;
    esac
    printf '%s\n' "$_hl_all"
}

# The rows of a `min host list` on stdin that name a local host that is not
# stopped, as live_hosts prints them.
live_host_rows() {
    awk 'NR > 1 && $2 ~ /^local(-minvmd)?$/ && $3 != "stopped" { print $1 }'
}

# The providers of those hosts, each once.
live_host_providers() {
    awk 'NR > 1 && $2 ~ /^local(-minvmd)?$/ && $3 != "stopped" && !seen[$2]++ { print $2 }'
}

# boxes_on <min host list output> [option...]: every box on the hosts of each
# provider with a host that runs, as `min box list --all [option...]` prints
# them, one listing per provider. That command covers only the provider `min`
# selects, so a box on the native host is not in the listing of a `min` that
# selects the VM. It also starts that provider's default host, <provider>0. So
# when only named VMs of a provider run, each is listed on its own with --vm,
# which starts no other host. A host that does not answer fails this, the
# default one too: the listing could start it, and its boxes are unknown.
boxes_on() {
    _bo_list="$1"
    shift
    for _bo_p in $(printf '%s\n' "$_bo_list" | live_host_providers); do
        # The provider's hosts that run, with - for one that does not answer.
        _bo_live="$(printf '%s\n' "$_bo_list" | awk -v p="$_bo_p" \
            'NR > 1 && $2 == p && $3 != "stopped" { print ($3 == "running" ? $1 : "-") }')"
        if printf '%s\n' "$_bo_live" | grep -qxF -e -; then
            return 1
        fi
        if printf '%s\n' "$_bo_live" | grep -qxF "${_bo_p}0"; then
            MIN_PROVIDER="$_bo_p" "$bindir/min" box list --all "$@" </dev/null || return 1
            continue
        fi
        for _bo_h in $_bo_live; do
            case "$_bo_h" in
                *".${_bo_p}0") ;;
                *) return 1 ;;
            esac
            MIN_PROVIDER="$_bo_p" "$bindir/min" --vm "${_bo_h%."${_bo_p}0"}" \
                box list --all "$@" </dev/null || return 1
        done
    done
}

# What `min host list` prints after its table for a VM host whose named VMs
# it could not read.
hosts_unlisted_msg='are not listed, because'


# min_stop [--force]: stop the daemons the `min` on disk talks to. Its output
# and exit status are those of the stop, as bare `min stop` gave them.
min_stop() {
    if ! min_has_host_stop; then
        "$bindir/min" stop "$@" </dev/null
        return
    fi
    _hl_rc=0
    _hl_out="$(host_listing)" || _hl_rc=$?
    case "$_hl_rc" in
        0) ;;
        2)
            echo "$hosts_incomplete_msg" >&2
            return 1
            ;;
        *)
            echo "$hosts_unknown_msg" >&2
            return 1
            ;;
    esac
    _hosts="$(printf '%s\n' "$_hl_out" | live_host_rows)"
    [ -n "$_hosts" ] || return 0
    if [ "${1:-}" != --force ]; then
        # stderr rides with the JSON, so a host the listing did not reach
        # shows up beside the rows.
        if ! _boxes="$(boxes_on "$_hl_out" -o json 2>&1)"; then
            echo "$boxes_unknown_msg" >&2
            return 1
        fi
        case "$_boxes" in
            *"$host_unreached_msg"*)
                echo "$boxes_unknown_msg" >&2
                return 1
                ;;
        esac
        # A box is live while pending, materializing or running, as the
        # daemon counts it and as listed_box_ids reads it.
        if printf '%s\n' "$_boxes" | grep -qE '"state": *"(pending|materializing|running)"'; then
            echo "$sessions_live_msg" >&2
            return 1
        fi
    fi
    _rc=0
    for _h in $_hosts; do
        "$bindir/min" host stop "$@" "$_h" </dev/null || _rc=1
    done
    return "$_rc"
}

# The stop command to name in advice, with --force when $1 is --force. A
# `min` with `min host stop` names the host when one host runs.
stop_command() {
    if min_has_host_stop; then
        _sh="$(live_hosts)" || _sh=
        case "$_sh" in
            ""|*"
"*) _sh='<host>' ;;
        esac
        printf '%s host stop%s %s' "$(min_word)" "${1:+ $1}" "$_sh"
    else
        printf '%s stop%s' "${_stale_min:-$(min_word)}" "${1:+ $1}"
    fi
}

# Ask, on the CONTROLLING TERMINAL, whether to end the live sessions. Under
# `curl … | sh` stdin is the script pipe, so reading the answer from it would
# consume the script; /dev/tty is the only sound source (overridable so the
# test harness can drive both answers). No terminal to ask on — CI, a
# non-interactive shell — means nobody can consent: say so and let the caller
# abort, rather than hang or silently destroy work. Returns non-zero when the
# upgrade must not proceed. The argument names the calling stop: `pre` (the
# default) may tell the user to rerun with --force-stop, which works before
# the swaps; `post` runs after them, where a rerun replaces nothing and could
# never reach this stop, so it must not suggest one. The second argument is
# what the refused stop printed.
confirm_force_stop() {
    _tty="${MINIMAL_OVERRIDE_TTY:-/dev/tty}"
    _ends='them'
    say ""
    case "${2:-}" in
        *"$boxes_unknown_msg"*)
            say "warning: the running daemon did not list its boxes, so this run cannot tell if a box runs."
            _ends='every box that runs'
            ;;
        *)
            say "warning: the running daemon has active sessions:"
            # Only the live boxes, the ones a yes covers: a box that is
            # stopped or exited ends nothing. A listing that fails, or that
            # names no session because only a build box runs (its id is
            # null), falls back to every row of the hosts that run. A bare
            # `min ls` could start a stopped host, so only a `min` without
            # `min host stop` runs it. A listing with no box is one line that
            # says so, which is left out: another listing has the box.
            if _live="$(listed_box_ids)" && [ -n "$(printf '%s' "$_live" | tr -d '[:space:]')" ]; then
                printf '%s\n' "$_live" | sed '/^$/d; s/^/  /' >&2
            elif min_has_host_stop; then
                if _hl_out="$(host_listing)"; then
                    boxes_on "$_hl_out" | grep -vxF 'No boxes on this machine.' >&2 || true
                fi
            else
                "$bindir/min" ls >&2 </dev/null || true
            fi
            ;;
    esac
    say ""
    stop_question_asked=0
    if ! (exec <"$_tty") 2>/dev/null; then
        if [ "${1:-pre}" = post ]; then
            say "there is no terminal to confirm on."
        else
            say "there is no terminal to confirm on; rerun with --force-stop"
            say "(or MINIMAL_INSTALL_FORCE_STOP=1) to stop those sessions anyway."
        fi
        return 1
    fi
    # In a plain uninstall the boxes stop and stay: say so, because the
    # question reads like a deletion (R8.2).
    if [ "$MODE" = uninstall ] && [ "$uninstall_purge" -eq 0 ]; then
        say "The uninstall keeps your boxes and their files. Only --purge deletes them."
    fi
    printf 'Stopping the daemon ends %s. Continue? [y/N] ' "$_ends" >&2
    stop_question_asked=1
    _ans=
    read -r _ans <"$_tty" || _ans=
    case "$_ans" in
        [Yy]*) return 0 ;;
        *)     return 1 ;;
    esac
}

# daemon_stop_consent records that this run may end live sessions: the user
# passed --force-stop, or answered yes on the terminal. The post-swap stop
# reads it, so it never forces a stop the user did not agree to. A yes covers
# only the sessions the question listed, so their ids are kept in
# pre_swap_sessions (listed_box_ids, one per line). A listing that fails leaves
# it empty, and then every session the post-swap stop finds counts as new.
daemon_stop_tried=0
daemon_stop_consent=0
pre_swap_sessions=

# listed_box_ids prints the id of every box the installed min lists, one per
# line. A min from 0.7 or from the 0.8 development line before #3937 has
# `min ls --raw`. A later one removed it, so its ids come from
# `min box list --all -o json`, kept to the live boxes, since the consent
# covers live sessions: a stopped box on a stopped VM is in that listing and
# in no question the user answered. The JSON writes each object's keys one
# per line, an object opening and closing at two spaces: a line that starts
# with `"id": "` holds a box's id, and a `"state"` of `pending`,
# `materializing` or `running` marks it live, as the daemon counts it. A
# build box's id is null, and a string value cannot start a line, so neither
# is read as an id. Fails when neither listing works, when a host did not
# answer, and when the JSON has a layout this parser does not know.
listed_box_ids() {
    if _ids="$("$bindir/min" ls --raw 2>/dev/null </dev/null)"; then
        printf '%s\n' "$_ids"
        return 0
    fi
    # A host that did not answer leaves its boxes out of a listing that
    # still exits 0, and a live session there would go unseen, so that
    # listing proves nothing either.
    _lerr="$(mktemp 2>/dev/null || mktemp -t minimal)" || return 1
    if min_has_host_stop; then
        # A host listing that left out named VMs leaves out their boxes too.
        _json="$(_lh="$(host_listing)" && boxes_on "$_lh" -o json 2>"$_lerr")"
    else
        _json="$("$bindir/min" box list --all -o json 2>"$_lerr" </dev/null)"
    fi || {
        rm -f "$_lerr"
        return 1
    }
    if grep -qF -e "$host_unreached_msg" "$_lerr"; then
        rm -f "$_lerr"
        return 1
    fi
    rm -f "$_lerr"
    # A layout this parser does not know fails rather than reading as no
    # live box: a listing with content but no `"id":` key it recognises, or
    # one whose objects do not each close where this parser expects, proves
    # nothing, and the post-swap check must then refuse to force a stop.
    printf '%s\n' "$_json" | awk '
        /^  \{/ { id = ""; running = 0 }
        /^ *"id": / { keys++ }
        /^ *"id": *"/ { id = $0; sub(/^ *"id": *"/, "", id); sub(/".*$/, "", id) }
        /^ *"state": *"(pending|materializing|running)"/ { running = 1 }
        /^  \}/ { closed++; if (id != "" && running) print id }
        !/^[ \t]*[][]*[ \t]*$/ { content = 1 }
        END { if ((content && keys == 0) || closed != keys) exit 1 }
    '
}
stop_running_daemon() {
    [ "$daemon_stop_tried" -eq 0 ] || return 0
    daemon_stop_tried=1
    [ "$force_stop" -eq 0 ] || daemon_stop_consent=1
    [ -x "$bindir/min" ] || return 0
    # A `min` that reads MIN_PROVIDER refuses a value that names no provider.
    # One that does not predates it, and ran the native daemon on Linux.
    if [ "$os" = linux ] && ! MIN_PROVIDER=min-installer-probe "$bindir/min" version </dev/null 2>&1 \
        | grep -qF 'MIN_PROVIDER=min-installer-probe names no provider'; then
        stale_provider=local
    fi

    if [ "$force_stop" -eq 0 ]; then
        # Stopped gracefully (or there was nothing to stop): done, no --force.
        if _stop_out="$(min_stop 2>&1)"; then
            return 0
        fi
        case "$_stop_out" in
            *"$sessions_live_msg"*|*"$boxes_unknown_msg"*)
                pre_swap_sessions="$(listed_box_ids)" || pre_swap_sessions=
                confirm_force_stop pre "$_stop_out" || return 1
                daemon_stop_consent=1
                ;;
            *"$hosts_unknown_msg"*|*"$hosts_incomplete_msg"*)
                hosts_unknown_refusal "$_stop_out"
                return 1
                ;;
        esac
        # Any other failure falls through to the force stop, silent as before.
    fi
    if ! _stop_out="$(min_stop --force 2>&1)"; then
        case "$_stop_out" in
            *"$hosts_unknown_msg"*|*"$hosts_incomplete_msg"*)
                hosts_unknown_refusal "$_stop_out"
                return 1
                ;;
        esac
        # A failed stop with no daemon answering is the ordinary "nothing to
        # stop" (no daemon, a `min` too old to stop). One that answers is
        # still running, and a probe that fails proves nothing: either way
        # the uninstall must not remove `min` under it.
        case "$(daemon_state)" in
            running) daemon_still_running=1 ;;
            unknown) daemon_still_running=unknown ;;
        esac
    fi
    return 0
}

# Set to 1 when the force stop failed and a daemon still answers, and to
# unknown when it failed and the probe after it failed too.
daemon_still_running=0
# Set by confirm_force_stop when it asked on the terminal, so a refusal can
# tell a declined question from one it could not ask.
stop_question_asked=0

# Prints running, stopped or unknown for the daemon the `min` on disk talks
# to. A `min` with `min host stop` lists its local hosts. An older one runs
# `min version`, which never starts a daemon and prints a server line only
# when one answers. A listing or a `min version` that fails is unknown, never
# stopped: it cannot show that no daemon runs.
daemon_state() {
    if min_has_host_stop; then
        # A listing that notes named VMs it could not read is incomplete:
        # a VM left out of it can still run.
        if ! _da="$(host_listing)"; then
            echo unknown
        elif [ -n "$(printf '%s\n' "$_da" | live_host_rows)" ]; then
            echo running
        else
            echo stopped
        fi
        return 0
    fi
    # `min version` writes its server line to stderr when the daemon does
    # not answer, so stderr is read too.
    if ! _da="$("$bindir/min" version 2>&1 </dev/null)" \
        || ! printf '%s\n' "$_da" | grep -q '^Client: '; then
        echo unknown
    elif printf '%s\n' "$_da" | grep -q '^Server: minimald '; then
        echo running
    elif daemon_unreachable_unknown "$_da"; then
        echo unknown
    else
        echo stopped
    fi
}

# Succeeds when `min version` output ($1) says the daemon did not answer for
# a reason that does not show it is gone. A connect that finds no socket
# (No such file or directory) or no listener (Connection refused) means no
# daemon runs. Any other cause (a timeout, a failed handshake) can be a
# daemon that runs and does not answer.
daemon_unreachable_unknown() {
    printf '%s\n' "$1" | grep -F "$daemon_unreachable_line" \
        | grep -v -e 'No such file or directory' -e 'Connection refused' >/dev/null
}
# How `min version` opens the server line it writes to stderr when the
# daemon does not answer.
daemon_unreachable_line='Server: (daemon unreachable'


# The command that shows whether a daemon runs, for advice.
daemon_check_command() {
    if min_has_host_stop; then
        printf '%s host list' "$(min_word)"
    else
        printf '%s version' "${_stale_min:-$(min_word)}"
    fi
}

# Ends an uninstall whose daemon stop was refused or failed, before anything
# is removed, and names the next step for the cause.
uninstall_stop_abort() {
    # A failed `min host list` found no daemon to stop, so whether one runs
    # is unknown. hosts_unknown_refusal already named the check.
    if [ "$hosts_unknown_refused" -eq 1 ]; then
        say "install: aborted: nothing was removed. This run cannot tell whether the daemon still runs."
        exit 1
    fi
    if [ "$daemon_still_running" = unknown ]; then
        say "install: aborted: nothing was removed. This run cannot tell whether the daemon still runs."
        say "the stop failed. Run $(cmdq "$(daemon_check_command)") to see whether the daemon runs."
        say "run $(cmdq "$(stop_command --force)") to stop it, then run the uninstall again."
        exit 1
    fi
    say "install: aborted: nothing was removed. The daemon is still running."
    if [ "$daemon_still_running" = 1 ]; then
        say "the stop failed. Run $(cmdq "$(stop_command --force)"), then run the uninstall again."
    else
        declined_stop_hint uninstall
    fi
    exit 1
}

# After a stop question the user answered no, the next step for the run
# named by $1 (install or uninstall): --force-stop, which both accept. With
# no terminal, confirm_force_stop already named it, and a refusal that asked
# nothing (a failed `min host list`) has its own next step.
declined_stop_hint() {
    [ "$stop_question_asked" -eq 1 ] || return 0
    case "${_stop_out:-}" in
        *"$boxes_unknown_msg"*)
            say "to stop the daemon and every box that runs, run the $1 again with --force-stop." ;;
        *)
            say "to end the sessions, run the $1 again with --force-stop." ;;
    esac
}

# Why the pre-swap stop refuses when `min host list` fails or leaves out
# named VMs ($1 is what the refused stop printed): with no complete host
# list, this run cannot find every daemon to stop.
hosts_unknown_refused=0
hosts_unknown_refusal() {
    hosts_unknown_refused=1
    say ""
    case "${1:-}" in
        *"$hosts_incomplete_msg"*)
            say "warning: 'min host list' left out named VMs it could not read, so this run cannot find every daemon to stop." ;;
        *)
            say "warning: 'min host list' failed, so this run cannot find the daemon to stop." ;;
    esac
    say "run $(cmdq "$(min_word) host list") to see why."
}

# Dispatch uninstall before any target/manifest work. resolve_prefix and
# the SHA/platform probes above are all it needs; it never resolves a target.
if [ "$MODE" = uninstall ]; then
    do_uninstall
    exit 0
fi

# --- Target -> version -> manifest resolution ------------------------------

# The target. A non-empty MINIMAL_INSTALL_TARGET_OVERRIDE (injected by
# the download endpoint for a pinned target) wins over an argument; otherwise
# it is the optional first argument, defaulting to `stable`. The default applies only when
# no argument is given (`${1-…}`, not `${1:-…}`): an explicitly-passed empty
# string is a malformed target and must be rejected, not silently turned into
# `stable`. Validated against the safe charset before use. The charset forbids
# `/`, so a value is always a single path segment; `.` and `..` are rejected
# outright because curl normalizes `$BUCKET/..` back past the bucket prefix
# (RFC 3986 dot-segment removal) before the request is sent.
#
# `--version` replaces the target: the version is named directly, so there is
# no pointer to fetch. It takes the same charset and dot-segment guard as a
# fetched version (below). It also replaces MINIMAL_INSTALL_TARGET_OVERRIDE:
# the endpoint injects that into every script it serves, so the user did not
# choose it, and `go.minimal.dev/<channel> | sh -s -- --version VER` must
# work. A target the user passes as an argument cannot be combined with it.
if [ "$version_set" -eq 1 ]; then
    if [ $# -gt 0 ]; then
        die "pass a target or --version, not both"
    fi
    case "$version_arg" in
        ''|.|..|*[!A-Za-z0-9._-]*) die "invalid version '$version_arg' (allowed: A-Za-z0-9._-, not '.'/'..')" ;;
    esac
else
    target="${MINIMAL_INSTALL_TARGET_OVERRIDE:-${1-stable}}"
    case "$target" in
        ''|.|..|*[!A-Za-z0-9._-]*) die "invalid target '$target' (allowed: A-Za-z0-9._-, not '.'/'..')" ;;
    esac
fi

# A trap-cleaned temp dir for the pointer and manifest. The BSD/GNU mktemp
# template split is bridged the portable way.
tmpdir="$(mktemp -d 2>/dev/null || mktemp -d -t minimal)" || die "mktemp failed"
trap 'rm -rf "$tmpdir"' EXIT

# Resolve the target to a version via the pointer file. Command
# substitution strips the trailing newline; the charset check catches any
# internal whitespace or smuggled path segment.
if [ "$version_set" -eq 1 ]; then
    VERSION="$version_arg"
else
    fetch "$BUCKET/$target" "$tmpdir/pointer" \
        || die "could not fetch target pointer '$target' from $BUCKET/$target"
    VERSION="$(cat "$tmpdir/pointer")"
    # Same guard as the target: reject `.`/`..` so a compromised pointer cannot
    # make `versions/$VERSION/components` normalize outside the versioned prefix.
    case "$VERSION" in
        ''|.|..|*[!A-Za-z0-9._-]*) die "target '$target' resolved to a malformed version" ;;
    esac
fi
# The mark waits for a resolved version: a run that cannot even reach the
# bucket should print an error, not a logo.
if [ "$first_run" -eq 1 ]; then
    wordmark
fi
# The version the run installs heads the component table, so it prints with
# -v only. The closing card names it otherwise.
if [ "$verbose" -eq 1 ]; then
    say ""
    if [ "$version_set" -eq 1 ]; then
        say "$mark version $b$VERSION$rst"
    else
        say "$mark target '$target' $arrow $b$VERSION$rst"
    fi
    say ""
fi

# --- Box state across the 0.8 line ------------------------------------------

# Minimal 0.8 writes a box state that 0.7 cannot read: the box index
# (`sessions/index.json` under the state directory) carries a
# `format_version`, and a 0.7 daemon refuses or misreads the store. Two
# guards follow from it. A 0.7 install over 0.8 state is refused before
# anything is downloaded. An upgrade from 0.7 to 0.8 or later copies the
# state directory aside (archive_box_state, after the pre-swap daemon stop),
# so that a later return to 0.7 has a state that 0.7 wrote.
box_state="$(runtime_dir state)"
# box_state_dir — the directory that holds the state. When $box_state is a
# symlink, it is the link's target, resolved once here: the copy goes beside
# the target, and the refusal moves the target, so the link stays and points
# at whatever state is restored there. Otherwise it is $box_state itself.
box_state_dir="$box_state"
if [ -L "$box_state" ]; then
    _bsd="$(cd -P "$box_state" 2>/dev/null && pwd -P)" || _bsd=
    [ -z "$_bsd" ] || box_state_dir="$_bsd"
fi

# Whether the state on disk is 0.8 state: the marker $state_marker in the
# box state directory names a version from 0.8 on, an install.toml there
# does, or the box index carries a format_version above 0. Only the marker
# survives --uninstall. The key is read from $box_state, not $state_dir:
# the two differ when XDG_STATE_HOME is relative, and the refusal's `mv`
# moves $box_state. A key left in $state_dir would repeat the refusal.
#
# A nightly or candidate installed by its commit hash writes the hash as the
# key, which places no version. The `min` that install put in $bindir does,
# so it is asked, once per run. The box index alone cannot answer for the VM
# provider: there it is inside the VM's data volume, not under $box_state.
state_from_0_8() {
    # The marker an install of 0.8 or later leaves, which an uninstall keeps.
    _sv="$(sed -n 1p "$box_state/$state_marker" 2>/dev/null)" || _sv=
    if [ -n "$_sv" ] && ver_from_0_8 "$_sv"; then
        return 0
    fi
    _sk="$(installed_key "$box_state")"
    if [ -n "$_sk" ] && ver_from_0_8 "$_sk"; then
        return 0
    fi
    if [ -n "$_sk" ] && ! ver_mm "$_sk" >/dev/null && [ -x "$bindir/min" ]; then
        if [ -z "${_sk_min_asked:-}" ]; then
            _sk_min_asked=1
            _sk_min="$("$bindir/min" version </dev/null 2>/dev/null | client_version)" || _sk_min=
        fi
        if [ -n "$_sk_min" ] && ver_from_0_8 "$_sk_min"; then
            return 0
        fi
    fi
    [ -f "$box_state/sessions/index.json" ] \
        && grep -q '"format_version"[[:space:]]*:[[:space:]]*[1-9]' "$box_state/sessions/index.json"
}

# refuse_over_0_8_state — print the R2.6 refusal and exit 1. The 0.8 hosts
# are stopped first: their sockets and locks live under the state directory,
# and a live daemon writes the box index by absolute path into whatever is
# there after the move. Then the move aside, and the newest saved 0.7 copy.
refuse_over_0_8_state() {
    say "install: refused to install Minimal $VERSION over the box state in $(tilde "$box_state")."
    say "Minimal 0.8 or later wrote that state, and $VERSION cannot read it."
    # A symlinked state is moved at its target: the link stays, and points
    # at the state that is restored there.
    if [ "$box_state_dir" != "$box_state" ]; then
        say "$(tilde "$box_state") is a link to $(tilde "$box_state_dir"). The steps below move $(tilde "$box_state_dir") and keep the link."
    fi
    if [ -x "$bindir/min" ]; then
        case ":${PATH:-}:" in
            *":$bindir:"*) _rf_min=min ;;
            *)             _rf_min="$(shq "$bindir/min")" ;;
        esac
        say "Stop every Minimal host first, so that no daemon writes to the state while it moves."
        if min_has_host_stop; then
            say "List the hosts, then stop each one that is not stopped:"
            say "      $_rf_min host list"
            say "      $_rf_min host stop <host>"
        else
            say "      $_rf_min stop"
        fi
        say "Then move the state aside, and run this installer again:"
    else
        say "Move the state aside, then run this installer again:"
    fi
    # The move target must not exist: `mv` into an existing directory nests
    # the state inside it. A target an earlier refusal left gets a suffix.
    _b08="$box_state_dir.0.8"
    [ ! -e "$_b08" ] || _b08="$box_state_dir.0.8.$t0"
    [ ! -e "$_b08" ] || _b08="$box_state_dir.0.8.$t0.$$"
    say "      mv $(shq "$box_state_dir") $(shq "$_b08")"
    # The newest saved copy by modification time, and how many others. The
    # copies are beside the target. A copy from an installer before the
    # target rule is beside the link: it is copied back, not moved, because
    # the link's directory can be on another file system.
    _rf_new=
    _rf_other=0
    _rf_at=
    for _rf_base in "$box_state_dir" "$box_state"; do
        for _ba in "$_rf_base".0.7.*; do
            [ -d "$_ba" ] || continue
            if [ -z "$_rf_new" ]; then
                _rf_new="$_ba"
            else
                _rf_other=$((_rf_other + 1))
                [ ! "$_ba" -nt "$_rf_new" ] || _rf_new="$_ba"
            fi
        done
        if [ -n "$_rf_new" ]; then
            _rf_at="$_rf_base"
            break
        fi
        [ "$box_state_dir" != "$box_state" ] || break
    done
    if [ -n "$_rf_new" ]; then
        say "An upgrade to 0.8 saved the earlier state in $(tilde "$_rf_new")."
        if [ "$_rf_other" -eq 1 ]; then
            say "1 older copy is beside it, in $(tilde "$_rf_at").0.7.*."
        elif [ "$_rf_other" -gt 1 ]; then
            say "$_rf_other older copies are beside it, in $(tilde "$_rf_at").0.7.*."
        fi
        say "To use it again, run this before the installer:"
        if [ "$_rf_at" = "$box_state_dir" ]; then
            say "      mv $(shq "$box_state_dir") $(shq "$_b08") && mv $(shq "$_rf_new") $(shq "$box_state_dir")"
        else
            say "      mv $(shq "$box_state_dir") $(shq "$_b08") && cp -Rp $(shq "$_rf_new") $(shq "$box_state_dir")"
        fi
    fi
    exit 1
}

# A version that is not X.Y (a nightly is named by its commit hash) is placed
# after the manifest fetch, from the downloaded `min version`. Until then it
# is refused on nothing.
if ver_before_0_8 "$VERSION" && state_from_0_8; then
    refuse_over_0_8_state
fi

# upgrade_from_0_7 and archive_from are set after the manifest fetch
# (place_version), before the component loop.
upgrade_from_0_7=
archive_from=
archive_tried=0
archive_dest=

# archive_box_state — copy $box_state_dir to $box_state_dir.<0.7 version>
# (beside the link's target when the state is a symlink), once,
# after the pre-swap daemon stop and before the first executable swap. A
# copy-on-write clone comes first (GNU `cp --reflink=always`, macOS
# `cp -c`): it takes no space up front. Without one, the copy needs the
# state's allocated size free on the file system beside it. When that space
# is short the function refuses and returns 1, and the caller aborts before
# any executable is replaced. The plain copy keeps sparse files sparse
# (GNU `cp --sparse=always`), so a VM disk image costs only its used blocks.
archive_box_state() {
    [ -n "$archive_from" ] || return 0
    [ "$archive_tried" -eq 0 ] || return 0
    archive_tried=1
    [ -d "$box_state" ] || return 0
    # The copy goes beside the directory that holds the state: for a
    # symlinked state, beside the link's target. Its contents are copied
    # into a new directory: a copy of the link would be another link to the
    # data 0.8 is about to migrate. `du` measures the resolved directory too.
    _ab_src="$box_state_dir"
    archive_dest="$_ab_src.$archive_from"
    [ ! -e "$archive_dest" ] || archive_dest="$_ab_src.$archive_from.$t0"
    [ ! -e "$archive_dest" ] || archive_dest="$_ab_src.$archive_from.$t0.$$"
    _ab_err="$tmpdir/archive.cp.err"
    : >"$_ab_err"
    _ab_cow=0
    case "$os" in
        linux)
            mkdir "$archive_dest" 2>"$_ab_err" \
                && cp -a --reflink=always "$_ab_src/." "$archive_dest" >/dev/null 2>"$_ab_err" \
                && _ab_cow=1
            ;;
        darwin)
            mkdir "$archive_dest" 2>"$_ab_err" \
                && cp -c -Rp "$_ab_src/." "$archive_dest" >/dev/null 2>"$_ab_err" \
                && _ab_cow=1
            ;;
    esac
    if [ "$_ab_cow" -eq 0 ]; then
        rm -rf "$archive_dest"
        _ab_need="$(du -sk "$_ab_src" 2>/dev/null | awk 'NR==1 {print $1}')" || _ab_need=
        _ab_free="$(df -Pk "${box_state_dir%/*}" 2>/dev/null | awk 'NR==2 {print $4}')" || _ab_free=
        case "$_ab_need" in ''|*[!0-9]*) _ab_need= ;; esac
        case "$_ab_free" in ''|*[!0-9]*) _ab_free= ;; esac
        # A size or a free count that did not read proves nothing: the copy
        # is tried, and a failed copy refuses below.
        if [ -n "$_ab_need" ] && [ -n "$_ab_free" ] && [ "$_ab_need" -ge "$_ab_free" ]; then
            say "install: not enough free space to save a copy of the box state before the upgrade."
            say "$(tilde "$box_state") uses $(human_size $((_ab_need * 1024))), and $(human_size $((_ab_free * 1024))) is free beside it."
            say "No executables were replaced. Free some space, then run this installer again."
            say "To upgrade without the copy, run this installer with --skip-state-archive."
            return 1
        fi
        if [ "$os" = linux ] && mkdir "$archive_dest" 2>"$_ab_err" \
            && cp -a --sparse=always "$_ab_src/." "$archive_dest" >/dev/null 2>"$_ab_err"; then
            :
        else
            rm -rf "$archive_dest"
            if ! { mkdir "$archive_dest" 2>"$_ab_err" \
                && cp -Rp "$_ab_src/." "$archive_dest" >/dev/null 2>"$_ab_err"; }; then
                rm -rf "$archive_dest"
                say "install: could not save a copy of $(tilde "$box_state") before the upgrade."
                _ab_why="$(tail -n 1 "$_ab_err" 2>/dev/null)" || _ab_why=
                [ -z "$_ab_why" ] || say "cp said: $_ab_why"
                say "No executables were replaced."
                say "To upgrade without the copy, run this installer with --skip-state-archive."
                return 1
            fi
        fi
    fi
    # The copy is 0.7 state. A 0.8 marker in it (R2.6), which an uninstall
    # kept before an older installer put 0.7 on this state, would refuse the
    # restore that the 0.7 refusal prints. The copy does not keep it.
    rm -f "$archive_dest/$state_marker"
    vrow "box state" saved "$(tilde "$archive_dest")"
    return 0
}

# Fetch that version's immutable components manifest.
manifest="$tmpdir/components"
fetch "$BUCKET/versions/$VERSION/components" "$manifest" \
    || die "could not fetch components manifest for version $VERSION"

# Refuse a manifest whose format this installer does not understand.
fmt="$(awk '/^#[ \t]*format:/ {print $3; exit}' "$manifest")"
[ -n "$fmt" ] || die "manifest has no '# format:' header"
[ "$fmt" = "$SUPPORTED_FORMAT" ] \
    || die "unsupported manifest format '$fmt' (this installer supports $SUPPORTED_FORMAT); upgrade the installer"

# --- Field extraction, skip/download/verify/install ------------------------

# Select every data row that applies to this host by EXACT
# field equality on awk-split columns. Comment and blank lines are dropped.
# The rows are written to a file and consumed by a `while read` fed via redirection
# so the loop body runs in this shell: its `die` exits the whole script and its counters persist.
applicable="$tmpdir/applicable"
awk -v o="$os" -v a="$arch" \
    '!/^#/ && NF && $2==o && $3==a {print}' "$manifest" >"$applicable"
[ -s "$applicable" ] || die "manifest lists no components for $os/$arch at version $VERSION"

# --- Place the version on the 0.8 line ---------------------------------------

# The 0.7 release the `min` on disk reports, or empty. That `min` is the
# build that wrote the state, so it is the one to ask. An install.toml that
# already names 0.8 or later skips the question.
from_0_7=
_ik="$(installed_key "$state_dir")"
if [ -x "$bindir/min" ] && { [ -z "$_ik" ] || ! ver_from_0_8 "$_ik"; }; then
    _af="$("$bindir/min" version </dev/null 2>/dev/null | client_version)" || _af=
    if [ -n "$_af" ] && [ "$(ver_mm "$_af")" = "0 7" ]; then
        from_0_7="$_af"
    fi
fi

# The version this run installs, as X.Y.Z, or empty when it cannot be placed.
# A version that is not X.Y (a nightly named by its commit hash) is read from
# the `min` this manifest ships, and only when the answer matters: the state
# is from 0.8 or later, or the `min` on disk is from 0.7. A `min` on disk with
# the manifest hash is asked directly. Otherwise it is downloaded to the temp
# dir, checked against the manifest hash, and asked. Nothing is replaced.
placed_version=
if ver_mm "$VERSION" >/dev/null; then
    placed_version="$VERSION"
elif [ -n "$from_0_7" ] || state_from_0_8; then
    _pv_row="$(awk '$6 == "file" && $7 == "bin/min" {print; exit}' "$applicable")"
    if [ -n "$_pv_row" ]; then
        read -r _ _ _ _ _pv_want _ _ _pv_src <<PVEOF
$_pv_row
PVEOF
        if [ -x "$bindir/min" ] && [ "$(sha256 "$bindir/min")" = "$_pv_want" ]; then
            placed_version="$("$bindir/min" version </dev/null 2>/dev/null | client_version)" \
                || placed_version=
        else
            _pv_bin="$tmpdir/min.version-probe"
            if fetch "$BUCKET/$_pv_src" "$_pv_bin" 2>/dev/null \
                && [ "$(sha256 "$_pv_bin")" = "$_pv_want" ]; then
                chmod +x "$_pv_bin"
                if [ "$os" = darwin ]; then
                    xattr -d com.apple.quarantine "$_pv_bin" 2>/dev/null || true
                fi
                placed_version="$("$_pv_bin" version </dev/null 2>/dev/null | client_version)" \
                    || placed_version=
            fi
            rm -f "$_pv_bin"
        fi
    fi
fi
# A version placed only now gets the R2.6 refusal here, still before any
# component is downloaded or replaced.
if [ "$placed_version" != "$VERSION" ] && ver_before_0_8 "$placed_version" \
    && state_from_0_8; then
    refuse_over_0_8_state
fi

# The 0.7 release this run upgrades from, or empty: set when this run
# installs 0.8 or later over a `min` from 0.7. A version that could not be
# placed counts as 0.8 or later here, because an extra copy is safe. The copy
# (archive_from) also needs a state directory and no --skip-state-archive.
if [ -n "$from_0_7" ] \
    && { [ -z "$placed_version" ] || ver_from_0_8 "$placed_version"; }; then
    upgrade_from_0_7="$from_0_7"
fi
if [ -n "$upgrade_from_0_7" ] && [ "$skip_state_archive" -eq 0 ] && [ -d "$box_state" ]; then
    archive_from="$upgrade_from_0_7"
fi

records="$tmpdir/installed"
: >"$records"
installed=0 skipped=0
comp_total="$(awk 'END {print NR}' "$applicable")"

# The pre-swap stop used the OLD `min`, the one that matched the daemon. Two
# ways leave a daemon of the old build running after the swap anyway:
#
# - An install can START with no `min` on disk (a fresh prefix over a leftover
#   socket, or an uninstall whose walk kept a modified `min` that a later
#   --force removed). Then nothing above stopped anything.
# - An attached client autospawns a replacement daemon the moment the pre-swap
#   stop ends, and that window spans every swap after the first. The daemon it
#   spawns serves the old version from the binaries the run is replacing.
#
# Either way every daemon-backed command on the new install then speaks to it
# across a version skew. So once the swaps are done, probe with the NEW `min`
# and stop only a daemon whose version differs from it. `min version` never
# autospawns. It reports the client and, when a daemon answers, its version
# too. Matching versions or no answer stop nothing and say nothing, so an
# ordinary install, an up-to-date rerun, and a daemon respawned from the new
# binaries are all left alone.
#
# A session can open in a respawned daemon while the run is still going (a
# `min new`, an unattended job), and R5.5 never ends a session unasked. So the
# stop is graceful unless this run already holds consent: --force-stop, or a
# yes to the pre-swap question. The yes covers only the sessions that question
# listed. So before it forces, the stop lists the daemon's live sessions, and
# any session the yes did not see (or a listing that fails) makes the stop
# graceful again. A graceful stop refused for live sessions asks
# on the terminal, as the pre-swap stop does. Declined, or with no terminal to
# ask on, it leaves the daemon running and says how to stop it: the swaps are
# done, so the install itself still succeeds. A stop that fails for any other
# reason is never escalated to a force stop: if the daemon still answers on
# the old build, the run says so and names the stop.
#
# The new `min` must reach the daemon the old one ran. On Linux a `min` from
# before MIN_PROVIDER always ran the native daemon, and a new `min` with no
# flag runs the VM where /dev/kvm opens. So when the pre-swap stop found such
# an old `min` (stale_provider=local), this stop runs with MIN_PROVIDER=local,
# in a subshell so nothing after it inherits the variable, and its advice names
# `--provider local`.
stale_stop_tried=0
stale_provider=
stop_stale_daemon() {
    [ "$stale_stop_tried" -eq 0 ] || return 0
    stale_stop_tried=1
    [ -x "$bindir/min" ] || return 0
    if [ -n "$stale_provider" ]; then
        (MIN_PROVIDER="$stale_provider"; export MIN_PROVIDER; stop_stale_daemon_now)
    else
        stop_stale_daemon_now
    fi
}

stop_stale_daemon_now() {
    _stale_min="$(min_word)${stale_provider:+ --provider $stale_provider}"
    _sv="$(skewed_daemon_version)" || return 0
    say "stopping a daemon still running from build $_sv"
    if [ "$force_stop" -eq 0 ] && { [ "$daemon_stop_consent" -eq 0 ] || ! sessions_seen_pre_swap; }; then
        # The plain stop goes first. Only its refusal for live sessions (or
        # for boxes it could not list) asks before a force stop: a force
        # stop ends sessions, and no other failure is the user's consent.
        if _stop_out="$(min_stop 2>&1)"; then
            return 0
        fi
        case "$_stop_out" in
            *"$sessions_live_msg"*|*"$boxes_unknown_msg"*)
                if confirm_force_stop post "$_stop_out"; then
                    force_stop_stale "$_sv"
                    return 0
                fi
                # Declined, or no terminal to ask on. The binaries are in
                # place, so the install goes on and says how to stop it.
                case "$_stop_out" in
                    *"$boxes_unknown_msg"*)
                        say "warning: the daemon did not list its boxes, so it still runs build $_sv."
                        say "run $(cmdq "$(stop_command --force)") to stop it now. That ends every box that runs in it."
                        ;;
                    *)
                        say "warning: the daemon has active sessions, so it still runs build $_sv."
                        say "run $(cmdq "$(stop_command --force)") to end those sessions and stop it now."
                        say "run $(cmdq "$(stop_command)") to stop it after those sessions end."
                        ;;
                esac
                return 0
                ;;
        esac
        # Any other failure: the stop may still have worked (a dropped
        # connection on a stop that went through), so ask the daemon again.
        stale_stop_failed "$_sv"
        return 0
    fi
    force_stop_stale "$_sv"
}

# The build the running daemon reports when it differs from the new `min`'s,
# in the long form `min version` prints. Exits 1 when no daemon answers or
# the builds match, and 2 when nothing is known: `min version` fails, prints
# no client line, or says the daemon did not answer for a reason that does
# not show it is gone (daemon_unreachable_unknown). The two are compared in the short form, the one the CLI's
# version gate compares: the long form adds the commit of a dev build in
# parentheses, and two builds that differ only there are no skew to the gate.
skewed_daemon_version() {
    _vout="$("$bindir/min" version 2>&1 </dev/null)" || return 2
    _cv="$(printf '%s\n' "$_vout" | sed -n 's/^Client: minimal //p')"
    [ -n "$_cv" ] || return 2
    _skv="$(printf '%s\n' "$_vout" | sed -n 's/^Server: minimald //p')"
    if [ -z "$_skv" ] && daemon_unreachable_unknown "$_vout"; then
        return 2
    fi
    [ -n "$_skv" ] && [ "${_cv%% (*}" != "${_skv%% (*}" ] || return 1
    printf '%s\n' "$_skv"
}

# Succeeds when every live session the daemon lists now was in the list the
# pre-swap yes covered. A failed listing proves nothing, so it fails too.
sessions_seen_pre_swap() {
    _now="$(listed_box_ids)" || return 1
    printf '%s\n' "$_now" | while read -r _id; do
        [ -z "$_id" ] && continue
        printf '%s\n' "$pre_swap_sessions" | grep -qxF -e "$_id" || exit 1
    done
}

# The post-swap force stop. It follows a "stopping a daemon" line, so a failed
# stop is reported rather than left looking like success.
force_stop_stale() {
    min_stop --force >/dev/null 2>&1 && return 0
    stale_stop_failed "$1"
}

# A post-swap stop that exited non-zero, of the daemon on build $1. When the
# daemon still answers on another build, say so and name the stop: the
# install still succeeds, since the binaries are in place. When it no longer
# answers, the stop worked. When `min version` fails, nothing is known, and
# that is reported too, never taken as a stop that worked.
stale_stop_failed() {
    _frc=0
    _fsv="$(skewed_daemon_version)" || _frc=$?
    if [ "$_frc" -eq 2 ]; then
        say "warning: the stop failed. This run cannot tell whether the daemon still runs build $1."
        say "run $(cmdq "${_stale_min:-$(min_word)} version") to see the build the daemon runs."
        say "if it shows build $1, run $(cmdq "$(stop_command --force)") to stop it. That ends every session in it."
        return 0
    fi
    [ "$_frc" -eq 0 ] || return 0
    say "warning: the stop failed, so the daemon still runs build $_fsv."
    say "run $(cmdq "$(stop_command --force)") to stop it. That ends every session in it."
}

# Set once the pre-swap stop has run and the first executable is about to be
# replaced. From then on a `die` (a failed download or checksum on a later
# component) must still run the post-swap stop below: an attached client can
# already have respawned the daemon from the half-replaced binaries. The EXIT
# trap does that. From the trap, confirm_force_stop can ask its question after
# the die message. That is acceptable: it only asks when a terminal is present,
# and the question lists the sessions a yes would end.
daemon_stop_ran=0
trap 'if [ "$daemon_stop_ran" -eq 1 ]; then stop_stale_daemon; fi; rm -rf "$tmpdir"' EXIT

# No field ever contains whitespace, so default IFS splitting is exact.
# The os/arch/version columns are consumed into `_` (already matched in awk, or
# informational); comp/want/kind/dest/src are what drive the install.
while read -r comp _ _ _ want kind dest src; do
    # `file` and `symlink` are the kinds this installer understands; an
    # unknown kind is a hard error, not a silent skip (the column reserves
    # room for archive kinds later).
    case "$kind" in
        file|symlink) ;;
        *) die "component $comp has unsupported kind '$kind'" ;;
    esac

    # dest is `<prefix-token>/<subpath>`. Require both halves.
    case "$dest" in
        */*) ;;
        *)   die "component $comp has malformed dest '$dest' (no subpath)" ;;
    esac
    prefix="${dest%%/*}"
    subpath="${dest#*/}"

    # Reject an absolute subpath or any `..` component before it is used
    # to build a path, closing the traversal vector.
    case "$subpath" in
        ''|/*|..|../*|*/..|*/../*) die "component $comp has unsafe dest subpath '$subpath'" ;;
    esac

    dir="$(resolve_prefix "$prefix")"
    target_file="$dir/$subpath"

    # A symlink component: `src` is the LINK TARGET rather than a bucket
    # path, resolved by the OS relative to the link's own directory. It gets
    # the same traversal discipline as the dest subpath, so a manifest can only
    # point a link within its own prefix. Nothing is downloaded either way.
    if [ "$kind" = symlink ]; then
        case "$src" in
            ''|/*|..|../*|*/..|*/../*) die "component $comp has unsafe symlink target '$src'" ;;
        esac
        progress "$comp"
        if [ -L "$target_file" ] && [ "$(readlink "$target_file")" = "$src" ]; then
            vrow "$comp" current
            skipped=$((skipped + 1))
        else
            # Atomic like a file component: create the link as a temp sibling
            # and rename it
            # over whatever holds the path now — notably a stale regular file
            # from a release that shipped this component as a copy.
            mkdir -p "$dir"
            tmp="$target_file.tmp.$$"
            ln -s "$src" "$tmp" || { rm -f "$tmp"; die "failed to create symlink for $comp"; }
            mv -f "$tmp" "$target_file"
            vrow "$comp" linked "$arrow $src"
            installed=$((installed + 1))
        fi
        # No artifact hashes exist for a link; both hash columns carry the
        # link target instead (`link:` cannot collide with a hex digest), so
        # --uninstall can verify the link is still ours.
        printf '%s\t%s\t%s\t%s\n' "$comp" "$target_file" "link:$src" "link:$src" >>"$records"
        continue
    fi

    # The on-disk file is the skip oracle: it is up to date when its hash
    # equals the manifest `sha256`. A changed manifest hash (a new release) fails
    # this check and is re-downloaded.
    progress "$comp"
    if [ -f "$target_file" ]; then
        on_disk="$(sha256 "$target_file")"
        if [ "$on_disk" = "$want" ]; then
            vrow "$comp" current
            skipped=$((skipped + 1))
            printf '%s\t%s\t%s\t%s\n' "$comp" "$target_file" "$want" "$on_disk" >>"$records"
            continue
        fi
    fi

    # Create the destination dir, then download to a temp sibling
    # IN that dir so the final rename is a same-filesystem atomic swap. Create
    # the target file's PARENT (not just the prefix root): a component whose
    # subpath nests dirs (e.g. apparmor/tunables/minimald) needs them made first.
    mkdir -p "${target_file%/*}"
    tmp="$target_file.tmp.$$"
    vrow_wait "$comp" downloading
    fetch "$BUCKET/$src" "$tmp" || { rm -f "$tmp"; die "download failed: $comp ($src)"; }

    # Verify the DOWNLOAD against the manifest before any local
    # post-processing modifies it; a mismatch removes the temp file and aborts,
    # so a truncated/corrupt artifact is never placed.
    got="$(sha256 "$tmp")"
    [ "$got" = "$want" ] || { rm -f "$tmp"; die "checksum mismatch for $comp (want $want, got $got)"; }

    # Bin components appear executable at their final path atomically:
    # chmod the temp file, then rename.
    [ "$prefix" = bin ] && chmod +x "$tmp"

    # macOS: strip the Gatekeeper quarantine attribute from a freshly-downloaded
    # Mach-O (a bin executable or the shipped lib dylib) so it runs without a
    # Gatekeeper prompt.
    if [ "$os" = darwin ] && { [ "$prefix" = bin ] || [ "$prefix" = lib ]; }; then
        xattr -d com.apple.quarantine "$tmp" 2>/dev/null || true
    fi

    # Last moment before the first live file is swapped, so a run where
    # every component is up to date (or one that dies fetching/verifying) never
    # touches a healthy daemon. The guard inside makes this a no-op after the
    # first replaced component. Only executable images wedge a running daemon
    # (bin, and lib — minvmd's @rpath dylib); replacing a data file (e.g. a
    # re-shipped apparmor text) must not kill live sessions.
    # A declined (or unconfirmable) stop aborts here, still before the first
    # rename: the downloaded temp file is dropped, no record is written, and
    # the daemon and its sessions are left exactly as they were. The message
    # claims only what the abort point guarantees — the stop runs before the
    # FIRST bin/lib swap, so no executable has been replaced, but a `data` row
    # earlier in the manifest may already have been.
    case "$prefix" in
        bin|lib)
            stop_running_daemon || {
                rm -f "$tmp"
                if [ "$hosts_unknown_refused" -eq 1 ]; then
                    say "install: aborted: no executables were replaced. This run cannot tell whether the daemon still runs."
                else
                    say "install: aborted: no executables were replaced. The daemon is still running."
                    declined_stop_hint install
                fi
                exit 1
            }
            # A failed copy aborts after the stop above. The trap only stops
            # daemons, so a daemon the stop ended stays down: say so.
            archive_box_state || {
                rm -f "$tmp"
                say "This run stopped the daemon, if one was running. It did not start it again."
                exit 1
            }
            daemon_stop_ran=1
            ;;
    esac

    mv -f "$tmp" "$target_file"
    vrow "$comp" installed "$(human_size "$(wc -c <"$target_file" | tr -d ' ')")"
    installed=$((installed + 1))
    # Record the manifest hash paired with the on-disk hash, so a later
    # run and `--uninstall` know what this run placed. The
    #
    # paired-column format is retained for compatibility with records
    # written by earlier installer versions.
    printf '%s\t%s\t%s\t%s\n' "$comp" "$target_file" "$want" "$(sha256 "$target_file")" >>"$records"
done <"$applicable"
# The progress line goes once every component is in place.
end_row

# The post-swap stop: stop_stale_daemon, defined above the loop.
if [ "$installed" -gt 0 ]; then
    stop_stale_daemon
fi

# --- Generated shell-init files and completions ----------------------------

# Append a generated file to this run's install record so a later run and
# `--uninstall` treat it exactly like a downloaded component. No
# manifest hash exists for generated content, so both hash columns carry the
# on-disk digest.
record_generated() {
    _h="$(sha256 "$2")"
    printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$_h" "$_h" >>"$records"
}

# Per-shell init files, regenerated on every run. Each embeds the bin
# dir as resolved NOW and guards at shell startup (dir exists, not already on
# PATH), so sourcing is idempotent and a no-op once the user manages PATH
# themselves. Only shell-runtime variables are escaped in the heredocs; the
# unescaped $bindir/$zsh_comp_dir/$fish_comp_dir expand at generation time.
mkdir -p "$init_dir"

cat >"$init_dir/bash.sh" <<EOF
# minimal shell init for bash
# Completions are auto-loaded from $bash_comp_dir/

if [ -d "$bindir" ]; then
    case ":\${PATH}:" in
        *":$bindir:"*) ;;
        *) export PATH="$bindir:\$PATH" ;;
    esac
fi
EOF
record_generated shell-init-bash "$init_dir/bash.sh"

cat >"$init_dir/zsh.sh" <<EOF
# minimal shell init for zsh
# Adds the completions dir to fpath before compinit.

if [ -d "$bindir" ]; then
    case ":\${PATH}:" in
        *":$bindir:"*) ;;
        *) export PATH="$bindir:\$PATH" ;;
    esac
fi

# Completions
if [ -d "$zsh_comp_dir" ]; then
    fpath=("$zsh_comp_dir" \$fpath)
    autoload -Uz compinit
    compinit
    # compinit trusts a cached dump whenever its (zsh version, completion-file
    # count) header matches — a check that misses real changes, e.g. one
    # completions dir replacing another with the same file count. If min is
    # still unregistered while its completion file exists, the dump lied:
    # drop it and scan for real. The file-exists guard keeps this from
    # rebuilding the dump on every startup when completions were never
    # generated.
    if [ -f "$zsh_comp_dir/_min" ] && [ -z "\${_comps[min]:-}" ]; then
        rm -f "\${ZDOTDIR:-\$HOME}/.zcompdump"
        compinit
    fi
fi
EOF
record_generated shell-init-zsh "$init_dir/zsh.sh"

cat >"$init_dir/fish.fish" <<EOF
# minimal shell init for fish
# Completions are auto-loaded from $fish_comp_dir/

if test -d "$bindir"
    fish_add_path --prepend "$bindir"
end
EOF
record_generated shell-init-fish "$init_dir/fish.fish"

# Tab completions, installed by the just-installed binary itself
# (`min completions install <shell>`), so they always match the installed
# version and the bookkeeping — target dir per shell, atomic write,
# unwritable-dir tolerance, zsh zcompdump invalidation — has exactly one
# implementation, reachable by everyone rather than only by `curl | sh` users.
# The binary prints every path it wrote on stdout, one per line; that is the
# contract, and those paths are what this records. A failure here is a warning,
# not an error: the binaries are already correctly installed, and completions
# regenerate on the next run.
gen_completions() {
    _out="$tmpdir/completions.out"
    _err="$tmpdir/completions.err"
    # One shell per call, so each record row still names the shell it belongs
    # to (uninstall walks those rows). The binary exits 0 even when it skipped
    # a shell with a warning, so a non-zero status means the binary itself is
    # unusable — the one case where its stderr is dropped rather than relayed,
    # since an unrunnable `min` produces the shell's noise, not a warning.
    if ! "$bindir/min" completions install "$1" >"$_out" 2>"$_err"; then
        [ "$verbose" -eq 0 ] || say "  completions: warning: could not generate $1 completions (non-fatal)"
        comp_failed="$comp_failed $1"
        return 0
    fi
    # Its warnings (an unwritable dir) and notices (a dropped compinit dump)
    # arrive on stderr. With -v they are re-emitted here, so they read like
    # the rest of the installer's output. Without it the closing card says
    # in one line what each shell got.
    if [ "$verbose" -eq 1 ]; then
        while IFS= read -r _line; do
            say "  completions: $_line"
        done <"$_err"
    fi
    _cg_placed=0
    while IFS= read -r _path; do
        [ -f "$_path" ] || continue
        record_generated "completions-$1" "$_path"
        _cg_placed=1
    done <"$_out"
    if [ "$_cg_placed" -eq 1 ]; then
        comp_ready="$comp_ready $1"
    elif grep -q 'no bash-completion loader' "$_err"; then
        comp_needs_loader="$comp_needs_loader $1"
    else
        comp_failed="$comp_failed $1"
        # The one reason the binary gives for a shell it could not write.
        _cg_dir="$(sed -n 's/.*(\(.*\) is not writable).*/\1/p' "$_err" | head -n 1)"
        [ -z "$_cg_dir" ] || comp_unwritable="$comp_unwritable${comp_unwritable:+, }$(tilde "$_cg_dir")"
    fi
}

# join_and <word>... — "a", "a and b", "a, b and c".
join_and() {
    _ja=
    while [ $# -gt 0 ]; do
        if [ -z "$_ja" ]; then
            _ja="$1"
        elif [ $# -eq 1 ]; then
            _ja="$_ja and $1"
        else
            _ja="$_ja, $1"
        fi
        shift
    done
    printf '%s' "$_ja"
}

# completions_line — the card's line on the shell completions: which shells
# are ready, and what each other one lacks. Empty when none was tried.
completions_line() {
    [ -n "$comp_ready$comp_needs_loader$comp_failed" ] || return 0
    _cl=
    _cl_mark="$ok"
    # Word splitting is wanted here: each list is space-separated shell names.
    # shellcheck disable=SC2086
    [ -z "$comp_ready" ] || _cl="$(join_and $comp_ready) ready"
    if [ -n "$comp_needs_loader" ]; then
        # shellcheck disable=SC2086
        _cl="$_cl${_cl:+; }$(join_and $comp_needs_loader) needs the bash-completion package"
        _cl_mark="$note"
    fi
    if [ -n "$comp_failed" ]; then
        # shellcheck disable=SC2086
        _cl="$_cl${_cl:+; }$(join_and $comp_failed) could not be set up"
        [ -z "$comp_unwritable" ] || _cl="$_cl ($comp_unwritable not writable)"
        _cl_mark="$note"
    fi
    printf '  %sShell completions: %s\n' "$_cl_mark" "$_cl"
}

comp_ready=
comp_needs_loader=
comp_failed=
comp_unwritable=
if [ -x "$bindir/min" ]; then
    # One open row across all three shells: each shell's own warnings (an
    # unwritable dir) close it and print above, so the finished row still
    # lands last and still reads as one line.
    vrow_wait completions generating
    gen_completions bash
    gen_completions zsh
    gen_completions fish
    vrow completions installed "bash zsh fish"
else
    vrow completions skipped "$(tilde "$bindir")/min not present"
fi

# --- Install record and PATH advisory --------------------------------------

# Migration: the switch binary used to install as `bin/gvproxy` and now installs
# as `bin/gvproxy-min` (the bin prefix is on PATH, and podman/crc ship their own
# `gvproxy` there). The renamed component is a *new* row, so the old file is no
# longer referenced by any manifest and the record walk would never revisit it —
# it would sit on PATH forever, which is the collision the rename exists to
# remove. Undo it here on the same terms as uninstall: remove it only when its
# bytes are still exactly what we recorded writing, so a user who replaced that
# path with their own gvproxy keeps it.
remove_renamed_gvproxy() {
    [ -f "$prev_record" ] || return 0
    _tab="$(printf '\t')"
    # Only a RENAME justifies deleting the old path. If the manifest this run
    # installed still ships a `gvproxy` component, the file on disk is the one
    # we just placed — deleting it would leave the host with no switch binary
    # at all, on every run. Channels advance independently, so a post-rename
    # installer WILL be pointed at a pre-rename manifest.
    if cut -f1 "$records" | grep -qx gvproxy; then
        return 0
    fi
    while IFS="$_tab" read -r _comp _dest _ _want; do
        [ "$_comp" = gvproxy ] || continue
        [ -n "$_dest" ] || continue
        [ -f "$_dest" ] || continue
        # A symlink row, or one we did not write, is not ours to remove.
        [ -L "$_dest" ] && continue
        case "$_want" in link:*) continue ;; esac
        # No dry-run branch: --dry-run is an uninstall-only option, and
        # uninstall is dispatched long before this runs.
        if [ "$(sha256 "$_dest")" != "$_want" ]; then
            say "  gvproxy: kept $_dest (modified since install; now shipped as gvproxy-min)"
        elif rm -f "$_dest"; then
            say "  gvproxy: removed $_dest (renamed to gvproxy-min)"
        else
            # Carry the row into this run's record so the next run retries.
            # Without it the migration gets exactly one attempt — the record is
            # replaced below — and a stale gvproxy would sit on PATH forever,
            # which is the collision the rename exists to remove.
            say "  gvproxy: could not remove $_dest; will retry on the next install"
            printf '%s\t%s\t%s\t%s\n' "$_comp" "$_dest" "$_want" "$_want" >>"$records"
        fi
    done <"$prev_record"
}

# --- Switch binary verification ---------------------------------------

# NET-041: an own-IP session is served by a switch binary (gvproxy-min) the
# daemon spawns from the exact paths this installer writes to
# (switch::installed_gvproxy_bin). Check the binary this run shipped is
# present and executable — and say which path was checked — BEFORE the
# rename cleanup that follows can delete anything: an activate that
# cannot find its switch fails far away from the installer that left it
# broken, and a mid-rename host still holding only `bin/gvproxy` must not
# have that file removed before the failure is known. Records hold a row for
# every applicable component — skipped and current ones included — so the
# scan below sees the row even when nothing was downloaded this run.
verify_switch_binary() {
    _tab="$(printf '\t')"
    # `$records` holds only this platform's applicable rows, and at most one
    # gvproxy-min row, so the last assignment is also the only one.
    _dest="$(awk -F"$_tab" '$1 == "gvproxy-min" { d = $2 } END { print d }' "$records")"
    # A pre-rename manifest still ships the component under its old name; that
    # path is then the switch binary the host actually has.
    [ -n "$_dest" ] ||
        _dest="$(awk -F"$_tab" '$1 == "gvproxy" { d = $2 } END { print d }' "$records")"
    if [ -z "$_dest" ]; then
        # No row at all: this channel ships no switch binary, so there is
        # nothing to break. Not an error — data-only channels exist.
        vrow switch-binary skipped "this channel ships no switch binary"
        return 0
    fi
    [ -x "$_dest" ] ||
        die "switch binary $_dest is not present or not executable; own-IP sessions need it"
    vrow switch-binary verified "$_dest"
}
verify_switch_binary
remove_renamed_gvproxy

# --- minzoned files a previous release placed elsewhere ------------------

# On macOS `minzoned` moved from `bin/minzoned` into the app bundle
# `bin/Minimal.app`. The component kept its name and changed its dest, so the
# file at the old dest is in no manifest any more and the record written below
# no longer lists it: it would sit on PATH forever, where `min` could still
# find it as a copy source. Remove it on the same terms as uninstall, only
# when its bytes are still exactly what was recorded, and only when this run
# placed the component somewhere else: a manifest that ships no `minzoned`
# at all leaves the old file alone. The same walk covers the bundle's other
# files, so a channel that points back at a release from before the bundle
# leaves no half bundle behind.
remove_moved_minzoned() {
    [ -f "$prev_record" ] || return 0
    cut -f1 "$records" | grep -qx minzoned || return 0
    _tab="$(printf '\t')"
    while IFS="$_tab" read -r _comp _dest _ _want; do
        case "$_comp" in
            minzoned|minzoned-*) ;;
            *) continue ;;
        esac
        [ -n "$_dest" ] || continue
        # Still a path this run placed a file at: nothing moved.
        if cut -f2 "$records" | grep -qxF "$_dest"; then
            continue
        fi
        [ -f "$_dest" ] || continue
        [ -L "$_dest" ] && continue
        if [ "$(sha256 "$_dest")" != "$_want" ]; then
            say "  $_comp: kept $_dest (modified since install; the release now places it elsewhere)"
        elif rm -f "$_dest"; then
            say "  $_comp: removed $_dest (the release now places it elsewhere)"
        else
            # Carry the row into this run's record so the next run retries:
            # the record is replaced below, and without the row the old file
            # would never be revisited.
            say "  $_comp: could not remove $_dest; will retry on the next install"
            printf '%s\t%s\t%s\t%s\n' "$_comp" "$_dest" "$_want" "$_want" >>"$records"
        fi
    done <"$prev_record"
    # The bundle's directories, when the walk emptied them: innermost first.
    for _d in "$bindir/Minimal.app/Contents/MacOS" \
              "$bindir/Minimal.app/Contents/Resources" \
              "$bindir/Minimal.app/Contents/_CodeSignature" \
              "$bindir/Minimal.app/Contents" \
              "$bindir/Minimal.app"; do
        if [ -d "$_d" ]; then
            rmdir "$_d" 2>/dev/null || true
        fi
    done
}
remove_moved_minzoned

# --- The libkrun library a previous release shipped -----------------------

# On macOS a release used to ship libkrun as `lib/libkrun.1.dylib`, which
# `minvmd` loaded. `minvmd` now carries libkrun, the component is in no
# manifest, and the record written below no longer lists the file, so neither
# a later install nor uninstall would ever look at it again. Remove it on the
# same terms as uninstall, only when its bytes are still exactly what was
# recorded, and only when this run placed a `minvmd` and no `libkrun`: a
# manifest that still ships the library, or one that ships no `minvmd` and so
# leaves the old one in place, keeps it.
remove_dropped_libkrun() {
    [ -f "$prev_record" ] || return 0
    cut -f1 "$records" | grep -qx minvmd || return 0
    if cut -f1 "$records" | grep -qx libkrun; then
        return 0
    fi
    _tab="$(printf '\t')"
    while IFS="$_tab" read -r _comp _dest _ _want; do
        [ "$_comp" = libkrun ] || continue
        [ -n "$_dest" ] || continue
        [ -f "$_dest" ] || continue
        [ -L "$_dest" ] && continue
        if [ "$(sha256 "$_dest")" != "$_want" ]; then
            say "  libkrun: kept $_dest (modified since install; minvmd no longer uses it)"
        elif rm -f "$_dest"; then
            say "  libkrun: removed $_dest (minvmd now carries it)"
            # Only when that emptied it: the prefix is the user's.
            rmdir "${_dest%/*}" 2>/dev/null || true
        else
            # Carry the row into this run's record so the next run retries.
            say "  libkrun: could not remove $_dest; will retry on the next install"
            printf '%s\t%s\t%s\t%s\n' "$_comp" "$_dest" "$_want" "$_want" >>"$records"
        fi
    done <"$prev_record"
}
remove_dropped_libkrun

# Persist the resolved (component, dest, installed-hash) rows for this
# platform, replacing the prior record read during the loop. Enables a future
# uninstall and surfaces prefix drift across XDG changes.
mkdir -p "$state_dir"
# The install's own description, for the installed min's daily update check
# (inbox#589): the channel this run resolved, how it was installed, and the
# pointer it installed, which is what "up to date" compares against.
# Written whole then renamed, and recorded so --uninstall removes it.
# A --version install followed no channel: it is `pinned`, which the check
# answers with nothing, so it is never told a channel moved on. `bin` names
# the binary the file describes: another min on this machine (a development
# build, a copy in another prefix) is not this install and ignores it. A
# literal string, so a backslash in the path is kept; a path with a `'` makes
# the file unreadable, and that min then reports as a `source` build.
if [ "$version_set" -eq 1 ]; then
    install_channel=pinned
else
    install_channel="$target"
fi
# `origin` is where the install command was copied from: the installer
# endpoint adds MINIMAL_INSTALL_ORIGIN to the script it serves for a path
# such as /stable/docs (INA-057). It is written only when it is 1 to 64
# characters of the target charset, spelled out so no locale widens the
# ranges (INA-058). The installed min sends it with its update check; this
# script sends it nowhere (INA-063, INA-078).
install_origin=
case "${MINIMAL_INSTALL_ORIGIN:-}" in
    ''|*[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-]*) ;;
    *)
        if [ "${#MINIMAL_INSTALL_ORIGIN}" -le 64 ]; then
            install_origin="$MINIMAL_INSTALL_ORIGIN"
        fi
        ;;
esac
{
    printf 'channel = "%s"\nmethod = "installer"\nkey = "%s"\n' "$install_channel" "$VERSION"
    if [ -n "$install_origin" ]; then
        printf 'origin = "%s"\n' "$install_origin"
    fi
    printf "bin = '%s'\n" "$bindir/min"
} >"$state_dir/install.toml.tmp"
mv -f "$state_dir/install.toml.tmp" "$state_dir/install.toml"
record_generated install-metadata "$state_dir/install.toml"
mv -f "$records" "$prev_record"

# --- The box state's version marker (R2.6) ----------------------------------

# $box_state/state-version names the release that last installed over this
# state, when that release is 0.8 or later. It is not in the install record,
# so --uninstall keeps it, and the R2.6 guard still refuses a 0.7 install
# over this state after an uninstall: by then install.toml and min are gone,
# and on the VM provider the box index is inside the VM's data volume. The
# version is the one this run placed, else $VERSION when it is X.Y, else what
# the min just installed reports (an install by commit hash). Best-effort: a
# state dir that cannot be written fails nothing.
_sm_ver="$placed_version"
if [ -z "$_sm_ver" ] && ver_mm "$VERSION" >/dev/null; then
    _sm_ver="$VERSION"
fi
if [ -z "$_sm_ver" ] && [ -x "$bindir/min" ]; then
    _sm_ver="$("$bindir/min" version </dev/null 2>/dev/null | client_version)" || _sm_ver=
fi
if [ -n "$_sm_ver" ] && ver_from_0_8 "$_sm_ver"; then
    ( mkdir -p "$box_state" \
        && printf '%s\n' "$_sm_ver" >"$box_state/$state_marker.tmp" \
        && mv -f "$box_state/$state_marker.tmp" "$box_state/$state_marker" ) 2>/dev/null || true
fi

# --- Hook the current shell's rc file --------------------------------------

# Append one marker-fenced block sourcing the matching init file to the
# rc of the user's login shell ($SHELL). The markers are ours to own: a block
# already sourcing the current init file is left alone (reruns add nothing),
# but a marker block with any other content is stale — e.g. the pre-rewrite
# installer's, sourcing ~/.minimal/shim/shell-init — and is replaced, or PATH
# and completions silently break on upgraded machines. The markers are also
# what --uninstall strips (strip_rc_block).
add_rc_block() {
    _verb=added
    _hook_ok=1
    if grep -q '>>> minimal >>>' "$1" 2>/dev/null; then
        if grep -qxF "$2" "$1" 2>/dev/null; then
            return 0
        fi
        # Subshell: strip_rc_block dies on a failed rewrite, which must stay
        # non-fatal (and quiet) here; only the subshell exits. Exit 2 means an
        # unterminated marker block: never append after a stray start marker —
        # a later strip would then eat everything between it and our end
        # marker, the exact truncation the strip guard exists to prevent.
        _strip_rc=0
        ( strip_rc_block "$1" ) >/dev/null 2>&1 || _strip_rc=$?
        if [ "$_strip_rc" -eq 2 ]; then
            say "  warning: cannot hook minimal shell support: unterminated minimal block in $1"
            say "  fix or remove its '# >>> minimal >>>' block, or add this line yourself:"
            say "      $2"
            return 0
        fi
        [ "$_strip_rc" -eq 0 ] || _hook_ok=0
        _verb=replaced
    fi
    # Non-fatal: by this point the binaries are correctly installed, so an
    # unwritable rc file must not turn a successful install into a failure.
    # Warn, tell the user what to add by hand, and keep going (the PATH
    # advisory below still fires).
    # The subshell wrapper (not just 2>/dev/null on the command) is what keeps
    # a redirection failure quiet: that error is printed by the shell itself,
    # before the command-level stderr redirect is in effect.
    if [ "$_hook_ok" -eq 1 ]; then
        ( mkdir -p "${1%/*}" \
            && printf '\n%s\n%s\n%s\n' "$marker_start" "$2" "$marker_end" >>"$1" ) 2>/dev/null \
            || _hook_ok=0
    fi
    if [ "$_hook_ok" -eq 0 ]; then
        say "  warning: failed to hook minimal shell support ($1 is not writable)"
        say "  to enable it yourself, add this line to your shell rc:"
        say "      $2"
        return 0
    fi
    vrow shell-init "$_verb" "$(tilde "$1")"
    if [ "$_verb" = added ]; then
        rc_added="$rc_added${rc_added:+ and }$(tilde "$1")"
    else
        rc_updated="$rc_updated${rc_updated:+ and }$(tilde "$1")"
    fi
}
rc_added=
rc_updated=

posix_line="[ -f \"$init_dir/bash.sh\" ] && . \"$init_dir/bash.sh\""
shell_name="${SHELL:-/bin/sh}"
shell_name="${shell_name##*/}"
case "$shell_name" in
    bash)
        # Append to whichever bash rc files exist (a login-shell-only
        # .bash_profile must also see PATH); with neither present, create
        # .bashrc so a fresh machine still gets wired up.
        if [ -f "$HOME/.bashrc" ] || [ -f "$HOME/.bash_profile" ]; then
            for _rc in "$HOME/.bashrc" "$HOME/.bash_profile"; do
                if [ -f "$_rc" ]; then
                    add_rc_block "$_rc" "$posix_line"
                fi
            done
        else
            add_rc_block "$HOME/.bashrc" "$posix_line"
        fi
        ;;
    zsh)
        add_rc_block "$zshrc" "[ -f \"$init_dir/zsh.sh\" ] && . \"$init_dir/zsh.sh\""
        ;;
    fish)
        add_rc_block "$fish_config" "if test -f \"$init_dir/fish.fish\"; source \"$init_dir/fish.fish\"; end"
        ;;
    *)
        # Unknown or unset shell: .profile is the POSIX login-shell rc.
        add_rc_block "$HOME/.profile" "$posix_line"
        ;;
esac

# The shim installer's leftover `minimal` and `minctl` links (R9.5).
remove_shim_links

# The record path is the first thing a support answer asks for, so -v
# prints it.
if [ "$verbose" -eq 1 ]; then
    say ""
    say "  ${dim}record: $(tilde "$prev_record")$rst"
fi

# --- The closing card -------------------------------------------------------

# The last thing a `curl … | sh` user sees: the version, a line for each fact
# that is true of this run, the host setup that is still missing, the next
# commands and the update check's disclosure. A line prints only when its
# fact holds: the boxes line only on an upgrade from 0.7, the setup lines
# only while `min finalize-install` has something to do. It carries the PATH
# advisory when it applies: the rc hook above only takes effect in NEW
# shells, so in this one the commands below would not resolve, and saying so
# is part of the next step rather than a footnote after it.

# The run's own receipt: how long it took, what changed and what did not. A
# pipe gets it as the one line that sums up the components.
elapsed=
if [ "$t0" -gt 0 ]; then
    t1="$(date +%s 2>/dev/null || echo 0)"
    if [ "$t1" -ge "$t0" ]; then
        elapsed=" in $((t1 - t0)) s"
    fi
fi
if [ "$installed" -eq 0 ]; then
    receipt="Already up to date  ${dim}($skipped files)$rst"
elif [ "$skipped" -eq 0 ]; then
    receipt="Installed$elapsed  ${dim}($installed files)$rst"
else
    receipt="Installed$elapsed  ${dim}($installed updated, $skipped already current)$rst"
fi
card_head="Minimal $VERSION"
if [ "$version_set" -eq 0 ] && [ "$target" != stable ]; then
    card_head="$card_head ($target)"
fi
say ""
say "$b$card_head$rst"
say "  $ok$receipt"
if [ -n "$upgrade_from_0_7" ]; then
    if [ -n "$archive_dest" ]; then
        say "  ${ok}Your $upgrade_from_0_7 boxes are kept  ${dim}(backup: $(tilde "$archive_dest"))$rst"
    else
        say "  ${ok}Your $upgrade_from_0_7 boxes are kept"
    fi
fi
[ -z "$rc_added" ] || say "  ${ok}Added a line for Minimal to $rc_added"
[ -z "$rc_updated" ] || say "  ${ok}Updated the line for Minimal in $rc_updated"
completions_line >&2

# --- Finish the host: offer `min finalize-install` -------------------------

# The install itself never elevates, so a host may still lack a privileged
# part: the user-namespace profile on Ubuntu 24.04+, the box-name resolver
# link and answerer (every host, macOS included), the classifier tree, KVM
# group membership. The just-installed `min` probes all of them in ONE call
# (`finalize-install --show --script`, exit 0 whatever it finds): the summary
# on stderr — a ✓/✗ line per item — and on stdout the one script a run
# executes, printed only while some item is `missing`, the only state the
# step changes. One call, because each probe reads the daemon and, with none
# running (a fresh install, always), waits out its connect retries. A finished
# host (no ✗ in the summary), or a `min` too old to know the command, adds
# nothing to the card. With something missing, the card lists what is missing
# (fi_card_lines) and offers the step, default yes: it is non-destructive and
# undoable, and sudo's own password prompt is a second consent. The question
# names the command a yes runs, and the line before it how to read the root
# script first (#4003). The answer comes from the controlling terminal
# (overridable for install_test.sh), never stdin, which under `curl … | sh`
# is the script itself. Declined: name the command that finishes later. No
# terminal to ask on: no question, and the one line that runs the script
# with sudo (cli-output rule 6). The run prints the same summary again on its
# stdout before it elevates, then its closing lines; only the lines the
# probe's summary did not already show are printed, so a kvm-group join's
# "starts at your next login" reaches the operator once. Its prompt is on
# the terminal and its outcome on stderr. A ✗ item no script can run — the names
# item `waiting on a daemon` until the first `min` starts one, or a `cannot`
# — gets its card line and no offer: there is nothing to run yet. A failed step
# is reported and the installer still exits 0: Minimal is installed either
# way. Every printed command names `min` as this shell can resolve it: bare
# only once $bindir is on PATH, which on a fresh install it is not yet.

# answerer_copy_differs — whether this run shipped a `minzoned` whose bytes
# differ from the root-owned copy `min finalize-install` installed: the
# DNS service then runs the old program until the step runs again. False
# when either file is missing or unreadable. The root is overridable for
# install_test.sh. Sets $_ac_source to what the step's script copies from:
# the shipped program on Linux, the app bundle around it on macOS.
answerer_copy_differs() {
    _ac_root="${MINIMAL_OVERRIDE_FINALIZE_INSTALL_ROOT:-}"
    if [ "$os" = darwin ]; then
        _ac_source="$bindir/Minimal.app"
        _ac_shipped="$_ac_source/Contents/MacOS/minzoned"
        _ac_installed="$_ac_root/Library/PrivilegedHelperTools/Minimal.app/Contents/MacOS/minzoned"
    else
        _ac_shipped="$bindir/minzoned"
        _ac_source="$_ac_shipped"
        _ac_installed="$_ac_root/usr/local/lib/minimal/minzoned"
    fi
    [ -f "$_ac_shipped" ] && [ -f "$_ac_installed" ] && [ -r "$_ac_installed" ] || return 1
    [ "$(sha256 "$_ac_shipped")" != "$(sha256 "$_ac_installed" 2>/dev/null)" ]
}

# The label `min finalize-install` gives the box-name item
# (finalize_install.rs NAMES_LABEL). The card words that item itself.
fi_names_label='DNS names for boxes (<box>.min.internal) in every program on this machine'

# The label `min finalize-install` gives the box network rules item
# (finalize_install.rs CLASSIFIER_LABEL). The card words that item itself
# while the probe's facts say the rules are out of date.
fi_rules_label="deny-all egress enforcement for boxes that share this machine's address (--network host_ip with --deny-all-egress)"

# fi_card_lines <names-state> — the probe's summary on stdin, as card lines:
# the items that are not done. The summary's heading and its ✓ lines are left
# out, because the card shows what is still to do. One fact goes in each
# sentence, so the line reads the same with the mark (on a terminal) and
# without it (in a pipe).
#
# The box-name item gets the card's own words, one line for each state the
# probe can report, and none of the probe's facts:
#
# - waiting (every fresh install: no daemon runs yet to say where its DNS
#   service listens): the yellow !, as nothing is wrong yet, and the step to
#   take after the first `min`, as rule 4's → line;
# - missing, with <names-state> `stale` (this release ships another minzoned
#   than the root-owned copy, see answerer_copy_differs): a one-time update;
# - missing otherwise: a one-time setup;
# - an item no script can fix keeps the probe's cause, like every other.
#
# The box network rules item, with <rules-state> `stale` (the probe's facts
# name rules from an older version, or DNS servers that changed): the card
# says the rules need an update, then the probe's facts.
#
# Any other missing item says it needs setup, then the probe's facts.
fi_card_lines() {
    awk -v mark="$bad" -v wait="$note" -v arrow="$arrow" -v names="$fi_names_label" \
        -v fimin="$_fi_min" -v state="$1" -v rules="$fi_rules_label" -v rstate="$2" '
        $0 == "install status on this machine:" { next }
        /^  ✓ / { skip = 0; next }
        /^  ✗ / {
            skip = 0
            item = substr($0, length("  ✗ ") + 1)
            if (index(item, names) == 1 && index(item, " — waiting on a daemon") > 0) {
                print "  " wait "Box names (<box>.min.internal) need one more step."
                print "    " arrow " after your first min, run " fimin " finalize-install"
            } else if (item == rules && rstate == "stale") {
                print "  " mark "Box network rules (--network host_ip) need an update."
            } else if (index(item, " — ") > 0) {
                print "  " mark item
            } else if (item == names) {
                skip = 1
                if (state == "stale") {
                    print "  " mark "Box names (<box>.min.internal) need a one-time update."
                    print "    Your DNS helper comes from another Minimal release."
                } else {
                    print "  " mark "Box names (<box>.min.internal) need a one-time setup."
                }
            } else {
                print "  " mark "Needs setup: " item
            }
            next
        }
        /^  / { if (!skip) print; next }
        { skip = 0; print "  " $0 }
    '
}

# fi_ran_lines — the new lines of a completed run on stdin, as card lines: its
# "✓ <item>: installed" lines with the mark of the card, and its closing lines
# under them.
fi_ran_lines() {
    awk -v mark="$ok" -v names="$fi_names_label" '
        $0 == "  ✓ " names ": installed" {
            print "  " mark "Box names (<box>.min.internal) work in every app on this machine."
            next
        }
        /^  ✓ / { print "  " mark substr($0, length("  ✓ ") + 1); next }
        /^ *$/ { next }
        { sub(/^ +/, ""); print "  " $0 }
    '
}

# fi_rules_state — "stale" when the probe summary on stdin lists the rules
# item as missing and its indented facts name the box network rules, and
# "current" otherwise. Facts are joined with spaces, so a phrase the probe
# wraps across two lines still matches.
fi_rules_state() {
    awk -v rules="$fi_rules_label" '
        /^  (✓|✗) / { inblock = ($0 == "  ✗ " rules); next }
        /^   / { if (inblock) facts = facts " " $0; next }
        { inblock = 0 }
        END {
            gsub(/[ \t]+/, " ", facts)
            print (index(facts, "box network rules") > 0 ? "stale" : "current")
        }
    '
}

offer_finalize_install() {
    [ -x "$bindir/min" ] || return 0
    _fi_summary="$tmpdir/finalize-summary"
    _fi_script="$tmpdir/finalize-script"
    "$bindir/min" finalize-install --show --script </dev/null \
        >"$_fi_script" 2>"$_fi_summary" || return 0
    grep -q '✗' "$_fi_summary" || return 0
    # Every command the card shows for the step names the binary a yes runs,
    # $bindir/min: bare `min` only when PATH resolves `min` to it (min_word).
    # Another `min` earlier on PATH would otherwise preview its own root
    # script, not the one that runs.
    _fi_min="$(min_word)"
    # An upgrade that ships a new minzoned leaves the installed DNS service
    # on the old copy. The card calls that an update only when the probe's
    # script copies this release's minzoned, so the run the question offers
    # replaces it.
    _fi_names=missing
    if [ -s "$_fi_script" ] && answerer_copy_differs && grep -qF "\"$_ac_source" "$_fi_script"; then
        _fi_names=stale
    fi
    # The probe's own warnings (a broken named VM it skipped) are not the
    # summary; the installer prints the status lines and nothing else.
    # Rules from an older release, or rules made for other DNS servers, are
    # out of date: the probe's facts under the missing rules item, and under
    # no other item, name the box network rules.
    _fi_rules="$(fi_rules_state <"$_fi_summary")"
    grep -v '^warning: ' "$_fi_summary" | fi_card_lines "$_fi_names" "$_fi_rules" >&2 || true
    [ -s "$_fi_script" ] || return 0
    _fi_tty="${MINIMAL_OVERRIDE_TTY:-/dev/tty}"
    if (exec <"$_fi_tty") 2>/dev/null; then
        # The question names the command a yes runs, and how to read the
        # root script before sudo asks for a password (#4003).
        say ""
        say "  To read the script it runs as root first: $_fi_min finalize-install --show --script"
        printf '  Run %s finalize-install now? It asks sudo for your password. [Y/n] ' "$_fi_min" >&2
        _fi_ans=
        read -r _fi_ans <"$_fi_tty" || _fi_ans=
        case "$_fi_ans" in
            ""|[Yy]*)
                _fi_run="$tmpdir/finalize-run"
                _fi_err="$tmpdir/finalize-run-err"
                _fi_rc=0
                "$bindir/min" finalize-install <"$_fi_tty" >"$_fi_run" 2>"$_fi_err" || _fi_rc=$?
                # The run rebuilds the probe's plan, so its stderr repeats the
                # probe's warnings; drop those and keep the rest (its own
                # errors). sudo's password prompt is on the terminal, not here.
                grep -v '^warning: ' "$_fi_err" >&2 || true
                if [ "$_fi_rc" -eq 0 ]; then
                    # The run's stdout is the summary again, then its closing
                    # lines (what starts when: a kvm group joins at the next
                    # login). Show only what the probe did not already.
                    grep -vxF -f "$_fi_summary" "$_fi_run" | fi_ran_lines >&2 || true
                    return 0
                fi
                say "  ${bad}Setup did not finish. To try again, run: $_fi_min finalize-install"
                return 0
                ;;
        esac
        say "  To finish setup later, run: $_fi_min finalize-install"
        return 0
    fi
    # No terminal to ask on: no question, and the one line that finishes the
    # setup from a shell without one.
    say "  To finish setup, run:"
    say "    f=\$(mktemp) && $_fi_min finalize-install --show --script > \"\$f\" && sudo sh \"\$f\""
}
offer_finalize_install

case ":${PATH:-}:" in
    *":$bindir:"*) ;;
    *) say ""
       say "  $(tilde "$bindir") is not on your PATH in this shell yet."
       say "  Start a new shell, or run:"
       say "    export PATH=\"$bindir:\$PATH\"" ;;
esac

# The next commands: on a first install, the two that start a project; on
# any other run, the boxes there are and the box of this project.
say ""
say "  Next:"
if [ "$first_run" -eq 1 ] && [ -z "$upgrade_from_0_7" ]; then
    say "    min init     create a minimal.toml in this folder"
else
    say "    min ls       your boxes"
fi
say "    min          start or attach a box in this project"

# The update check's disclosure (inbox#589), for every install: this card is
# the only one an install without a terminal (an agent's, a script's) reads,
# so it lists every item the request sends, as the CLI's own disclosure does
# (INA-064, INA-065), and names the switch. It says only what the version it
# installed does:
#
# - origin: the check sends where the install command was copied from, as
#   min does from 0.8 on;
# - basic: the check without that item, as from 0.7.4 to the last 0.7;
# - none: a release before 0.7.4, which has no check and sends nothing.
#
# A version that is not X.Y.Z (a candidate, a nightly by commit hash) is
# placed by the `min` this run installed: its disclosure names the item, and
# a `min` with the check names the endpoint. A `min` that cannot be read gets
# the full list, which is what a current `min` sends.
update_check_kind() {
    case "${VERSION#v}" in
        *[!0-9.]*|.*|*.|*..*|*.*.*.*) ;;
        *.*.*)
            _uk="${VERSION#v}"
            _uk_maj="${_uk%%.*}"; _uk="${_uk#*.}"
            _uk_min="${_uk%%.*}"; _uk_patch="${_uk#*.}"
            if [ "$_uk_maj" -gt 0 ] || [ "$_uk_min" -ge 8 ]; then
                echo origin
            elif [ "$_uk_min" -eq 7 ] && [ "$_uk_patch" -ge 4 ]; then
                echo basic
            else
                echo none
            fi
            return 0 ;;
    esac
    if [ -r "$bindir/min" ]; then
        if grep -qF 'where the install command was copied from' "$bindir/min" 2>/dev/null; then
            echo origin
        elif grep -qF 'update.minimal.dev' "$bindir/min" 2>/dev/null; then
            echo basic
        else
            echo none
        fi
        return 0
    fi
    echo origin
}

# card_note <text> — a paragraph of the card's dim footer, wrapped to fit 90
# columns with its indent.
card_note() {
    printf '%s\n' "$1" | fold -s -w 86 | sed 's/ *$//' | while IFS= read -r _cn; do
        say "  $dim$_cn$rst"
    done
}

check_kind="$(update_check_kind)"
if [ "$version_set" -eq 1 ]; then
    check_opening="min reports this install once a day, with no release notices for --version. It sends update.minimal.dev the channel (pinned),"
else
    check_opening="min checks once a day for a newer $target release. It sends update.minimal.dev the channel,"
fi
say ""
case "$check_kind" in
    none)
        card_note "min $VERSION does not check for updates and sends nothing."
        ;;
    basic)
        card_note "$check_opening version, OS, architecture, install method and a random install id."
        card_note "Turn off: MINIMAL_TELEMETRY=0 $sep docs.minimal.dev/reference/telemetry#update-check"
        ;;
    *)
        # The origin item (INA-064): the same content as min's disclosure and
        # the telemetry page.
        card_note "$check_opening version, OS, architecture, install method, a random install id and where the install command was copied from (for example, the docs), which names a page or a file, not a person or a machine."
        card_note "Turn off: MINIMAL_TELEMETRY=0 $sep docs.minimal.dev/reference/telemetry#update-check"
        ;;
esac
say ""
}

main "$@"
