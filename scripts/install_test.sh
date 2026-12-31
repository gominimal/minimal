#!/bin/sh
#
# install_test.sh — POSIX-sh test harness for scripts/install.sh.
#
# Exercises Units 1–9 of docs/specs/07-spec-installer against a local mock
# bucket and a stubbed downloader, then asserts the spec's proof artifacts.
#
# The downloader is stubbed by prepending a temp dir to PATH containing a fake
# `curl` that maps `<BUCKET>/<path>` to `<mock>/<path>`, copies the file, and
# bumps a per-run download counter — so "zero downloads on rerun" is checkable
# without a network. The installer's own HTTPS/TLS wrapper flags are passed to
# the stub and ignored; real transport security is covered by the end-to-end
# run against the real bucket, not here.
#
# Usage:
#   scripts/install_test.sh             # runs every case, under `sh`
#   scripts/install_test.sh <case>      # runs the one named case
#   sh scripts/install_test.sh          # ditto
# CI additionally runs it under dash (and macOS /bin/sh where available).

set -eu

here="$(cd "$(dirname "$0")" && pwd)"
installer="$here/install.sh"
[ -f "$installer" ] || { echo "cannot find install.sh next to test" >&2; exit 1; }

# The shell the installer-under-test runs in (default sh; CI overrides to dash).
SH="${SH:-sh}"

root="$(mktemp -d 2>/dev/null || mktemp -d -t minimal-installtest)"
trap 'rm -rf "$root"' EXIT

pass=0 fail=0
ok()   { pass=$((pass + 1)); printf 'ok   - %s\n' "$*"; }
bad()  { fail=$((fail + 1)); printf 'FAIL - %s\n' "$*"; }
check(){ if [ "$1" = "$2" ]; then ok "$3"; else bad "$3 (want [$1] got [$2])"; fi; }

# Assertion wrappers over a command: the message is first, the command follows.
# Written as an explicit if/else, not `cmd && ok || bad` (which shellcheck flags
# SC2015 and which silently runs `bad` if `ok` ever returned non-zero).
want_ok()  { _m="$1"; shift; if "$@"; then ok "$_m"; else bad "$_m"; fi; }
want_err() { _m="$1"; shift; if "$@"; then bad "$_m"; else ok "$_m"; fi; }

# want_card_last <message> — true when the run's parting block is the closing
# card (R10.4). Keyed on the card's last content line rather than on `tail -n 1`,
# because the card ends on a blank line for the shell prompt that follows.
want_card_last() {
    case "$(awk 'NF {l=$0} END {print l}' "$OUT")" in
        *docs.minimal.dev*) ok "$1" ;;
        *)                  bad "$1 (last line: $(awk 'NF {l=$0} END {print l}' "$OUT"))" ;;
    esac
}

# out_has <words> — true when the last run's output holds <words>, read as
# one line with runs of spaces folded: the card wraps its paragraphs to the
# width of a terminal, so a phrase can span two lines.
out_has() {
    tr '\n' ' ' <"$OUT" | sed 's/  */ /g' | grep -qF -- "$1"
}

# A literal ESC, for asserting that redirected output carries no SGR sequences.
esc="$(printf '\033')"

# record_has <component> <path> <record> — true when the install record holds a
# row pairing that component with that exact path (columns 1 and 2).
record_has() {
    awk -v c="$1" -v p="$2" '$1==c && $2==p {hit=1} END{exit !hit}' "$3"
}

# record_has_comp <component> <record> — true when the install record lists the
# named component at any path (used to assert every VM-stack part is recorded).
record_has_comp() {
    awk -v c="$1" '$1==c {hit=1} END{exit !hit}' "$2"
}

# manifest_has <component> <os> <arch> [manifest] — true when the release
# component table holds a row for that component/os/arch. The default manifest
# is the one the installer just fetched.
manifest_has() {
    _mh="${4:-$mock/versions/v1/components}"
    awk -v c="$1" -v o="$2" -v a="$3" \
        '!/^#/ && NF && $1==c && $2==o && $3==a {hit=1} END{exit !hit}' "$_mh"
}

# The harness computes expected hashes with whatever SHA-256 tool the host has.
# macOS ships `shasum`, not `sha256sum`, so pick portably (same order the
# installer under test uses) — otherwise the macOS lane fails in the harness
# rather than exercising the installer.
if command -v sha256sum >/dev/null 2>&1; then
    hash_file() { sha256sum "$1" | awk '{print $1}'; }
elif command -v shasum >/dev/null 2>&1; then
    hash_file() { shasum -a 256 "$1" | awk '{print $1}'; }
elif command -v openssl >/dev/null 2>&1; then
    hash_file() { openssl dgst -sha256 "$1" | awk '{print $NF}'; }
else
    echo "install_test: no SHA-256 tool available for the harness" >&2; exit 1
fi

# --- Mock bucket -----------------------------------------------------------

BUCKET_HOST="https://mock.invalid/minimal-one"
mock="$root/bucket"
mkdir -p "$mock/versions/v1"

# write_min_stub <path> [label] — the stand-in for the real binary at every
# point install.sh runs it: `completions install <shell>` (R9.3), `ls` and
# `stop` for the live-session prompt (R5.5). The completions arm implements the
# same contract the real command does — write the shell's file under its
# XDG-derived path, print that path on stdout, warn on stderr and still exit 0
# when the directory is not writable, drop a stale compinit dump for zsh —
# because the installer now delegates all of it and only reads the printed
# paths.
write_min_stub() {
    printf '#!/bin/sh\n# mock min (%s)\n' "${2:-previous release}" >"$1"
    cat >>"$1" <<'MOCKEOF'
# The words the installer's closing card looks for in a `min` it cannot place
# by version, one per line: this one has the update check (the endpoint),
# and it sends the origin item.
# update.minimal.dev
# where the install command was copied from
# Every call records whether it ran with the installer's update-check guard
# (MINIMAL_UNDER_INSTALLER) and its verb, in $HOME/min.calls.
printf '%s %s\n' "${MINIMAL_UNDER_INSTALLER:-unset}" "${1:-}" >>"$HOME/min.calls"
# The provider each call ran under (its MIN_PROVIDER, or unset) and its verb,
# in $HOME/min.provider.
printf '%s %s\n' "${MIN_PROVIDER:-unset}" "${1:-}" >>"$HOME/min.provider"
# MIN_PROVIDER as `min` reads it: a value that names no provider is refused,
# unless this stub stands for a `min` from before the variable (the
# "pre-provider" label), which ignores it. With $HOME/kvm.opens, a call of a
# current `min` with no MIN_PROVIDER reaches the VM provider, where no daemon
# runs: `version` prints no server line, `stop` finds nothing, `ls` lists
# nothing.
_pre_provider=0
grep -q '^# mock min (pre-provider)' "$0" && _pre_provider=1
# The "host-stop" label stands for a `min` with `min host stop` and no bare
# `min stop`. Its host local0 runs while $HOME/host.running exists. A local-box
# host, the box `min` runs in, always runs, and the installer never stops it.
_host_stop=0
grep -q '^# mock min (host-stop)' "$0" && _host_stop=1
# $HOME/host_stop.enabled: this case's min, the one the swap installs
# included, has `min host stop`.
[ -f "$HOME/host_stop.enabled" ] && _host_stop=1
# `min --vm <name> ...` runs the command on that named VM.
_vm=
if [ "${1:-}" = --vm ]; then
    _vm="$2"
    shift 2
fi
_on_vm=0
if [ "$_pre_provider" -eq 0 ]; then
    case "${MIN_PROVIDER:-}" in
        ""|local|local-minvmd) ;;
        *)
            echo "error: MIN_PROVIDER=$MIN_PROVIDER names no provider. Set MIN_PROVIDER to local or local-minvmd, or unset it." >&2
            exit 1
            ;;
    esac
    if [ -f "$HOME/kvm.opens" ] && [ -z "${MIN_PROVIDER:-}" ]; then
        _on_vm=1
    fi
fi
if [ "$_on_vm" -eq 1 ]; then
    case "${1:-}" in
        version) printf 'Client: minimal v1\n'; exit 0 ;;
        stop) printf 'vm %s\n' "$*" >>"$HOME/stop.calls"; echo "error: no daemon is running" >&2; exit 1 ;;
        ls) exit 0 ;;
    esac
fi
# $HOME/probe.fail.after_stop: once a stop fails, `min version` and `min
# host list` fail too. The file may hold N: only a failing stop that is at
# least the Nth stop call does that.
probe_fail_after_stop() {
    [ -f "$HOME/probe.fail.after_stop" ] || return 0
    _pf_n="$(cat "$HOME/probe.fail.after_stop")"
    _pf_calls="$(wc -l <"$HOME/stop.calls" | tr -d ' ')"
    [ "$_pf_calls" -ge "${_pf_n:-1}" ] || return 0
    : >"$HOME/version.fail"
    : >"$HOME/hostlist.fail"
}
comp_target() {
    case "$1" in
        bash) printf '%s/bash-completion/completions/min\n' "${XDG_DATA_HOME:-$HOME/.local/share}" ;;
        zsh)  printf '%s/zsh/completions/_min\n'            "${XDG_DATA_HOME:-$HOME/.local/share}" ;;
        fish) printf '%s/fish/completions/min.fish\n'       "${XDG_CONFIG_HOME:-$HOME/.config}" ;;
    esac
}
comp_install() {
    _t="$(comp_target "$1")"
    _d="${_t%/*}"
    # $HOME/no_bash_loader: no bash-completion loader on this host, so bash
    # is skipped with the real command's warning.
    if [ "$1" = bash ] && [ -f "$HOME/no_bash_loader" ]; then
        echo "warning: skipping bash completions: no bash-completion loader found on this system, so nothing would source $_d (install bash-completion >= 2.0, then re-run)" >&2
        return 0
    fi
    if ! ( mkdir -p "$_d" && : >"$_t.tmp.$$" ) 2>/dev/null; then
        echo "warning: failed to install $1 completions ($_d is not writable)" >&2
        return 0
    fi
    printf '# mock min completions for %s\n' "$1" >"$_t.tmp.$$"
    mv -f "$_t.tmp.$$" "$_t"
    printf '%s\n' "$_t"
    if [ "$1" = zsh ]; then
        _dump="${ZDOTDIR:-$HOME}/.zcompdump"
        if [ -f "$_dump" ] && rm -f "$_dump" 2>/dev/null; then
            echo "cleared compinit dump cache $_dump" >&2
        fi
    fi
}
case "${1:-}" in
    completions)
        shift
        [ "${1:-}" = install ] || { echo "mock min: no such completions verb: ${1:-}" >&2; exit 2; }
        shift
        [ $# -gt 0 ] || set -- bash zsh fish
        for _s in "$@"; do comp_install "$_s"; done
        ;;
    version)
        # $HOME/version.fail: `min version` itself fails.
        if [ -f "$HOME/version.fail" ]; then
            echo "error: the state directory cannot be read" >&2
            exit 1
        fi
        # The post-swap probe contract: client line always, server line only
        # when a daemon answers. $HOME/minver.client / minver.server override
        # the reported versions (default: matching, so ordinary scenarios
        # stop nothing); an empty minver.server means "no daemon answered".
        # $HOME/minver.download overrides it for a `min` that runs from
        # anywhere but $HOME/bin: the copy the installer downloads to place
        # a version named by a commit hash.
        if [ -f "$HOME/minver.download" ] && [ "$0" != "$HOME/bin/min" ]; then
            _vc="$(cat "$HOME/minver.download")"
        elif [ -s "$HOME/minver.client" ]; then
            _vc="$(cat "$HOME/minver.client")"
        else
            _vc=v1
        fi
        printf 'Client: minimal %s\n' "$_vc"
        # $HOME/minver.unreachable: no daemon answers, and the reason it
        # holds goes to stderr, as `min version` writes it.
        if [ -s "$HOME/minver.unreachable" ]; then
            printf 'Server: (daemon unreachable: %s)\n' "$(cat "$HOME/minver.unreachable")" >&2
        elif [ -s "$HOME/minver.server" ]; then
            printf 'Server: minimald %s\n' "$(cat "$HOME/minver.server")"
        elif [ -f "$HOME/daemon.running" ]; then
            # A modelled daemon (see `stop` below) answers with this build
            # when it serves the minimald on disk, and an older one otherwise.
            if cmp -s "$HOME/daemon.running" "$HOME/bin/minimald"; then
                printf 'Server: minimald %s\n' "$_vc"
            else
                printf 'Server: minimald old\n'
            fi
        fi
        ;;
    ls)
        # `ls --raw` prints one session id per line: those in
        # $HOME/sessions.ids, else session-alpha while sessions are live.
        # $HOME/ls_raw.gone: a min from after #3937, which has no `--raw`.
        if [ "${2:-}" = --raw ] && [ -f "$HOME/ls_raw.gone" ]; then
            echo "error: unexpected argument '--raw' found" >&2
            exit 2
        fi
        if [ "${2:-}" = --raw ]; then
            if [ -f "$HOME/sessions.ids" ]; then
                cat "$HOME/sessions.ids"
            elif [ -f "$HOME/sessions.live" ]; then
                printf 'session-alpha\n'
            fi
        else
            : >"$HOME/ls.called"
            printf 'session-alpha  running\n'
        fi
        ;;
    host)
        if [ "$_host_stop" -eq 0 ]; then
            echo "error: unrecognized subcommand 'host'" >&2
            exit 2
        fi
        case "${2:-}" in
            list)
                # $HOME/hostlist.fail: the host listing fails.
                if [ -f "$HOME/hostlist.fail" ]; then
                    echo "error: the providers directory cannot be read" >&2
                    exit 1
                fi
                printf 'HOST             PROVIDER       STATE\n'
                if [ -f "$HOME/host.running" ]; then
                    printf 'local0           local          running\n'
                else
                    printf 'local0           local          stopped\n'
                fi
                printf 'box0             local-box      running\n'
                # $HOME/hostlist.vm_stopped: a second local host, the VM
                # provider's, is stopped.
                if [ -f "$HOME/hostlist.vm_stopped" ]; then
                    printf 'local-minvmd0    local-minvmd   stopped\n'
                fi
                # $HOME/hostlist.rows: more rows, as the file holds them.
                [ -f "$HOME/hostlist.rows" ] && cat "$HOME/hostlist.rows"
                printf 'note: a stand-in note line after the rows\n'
                # $HOME/hostlist.unlisted: the named VMs of a VM host could
                # not be read, and the listing leaves them out.
                # $HOME/hostlist.unlisted_once: the same, for one listing.
                if [ -f "$HOME/hostlist.unlisted" ] || [ -f "$HOME/hostlist.unlisted_once" ]; then
                    rm -f "$HOME/hostlist.unlisted_once"
                    printf 'The named VMs of local-minvmd0 are not listed, because /x/providers/local-minvmd0 cannot be read: Permission denied (os error 13).\n'
                fi
                ;;
            stop)
                [ "${3:-}" = --help ] && exit 0
                printf '%s\n' "$*" >>"$HOME/stop.calls"
                # $HOME/hoststop.fail: the host stop fails, and the host runs on.
                if [ -f "$HOME/hoststop.fail" ]; then
                    probe_fail_after_stop
                    # $HOME/hoststop.fail.stopped: the host stopped anyway, and
                    # with $HOME/hostlist.unlisted.after_stop, the listing after
                    # it leaves out the named VMs.
                    if [ -f "$HOME/hoststop.fail.stopped" ]; then
                        rm -f "$HOME/host.running"
                        [ -f "$HOME/hostlist.unlisted.after_stop" ] && : >"$HOME/hostlist.unlisted"
                    fi
                    echo "error: the daemon did not answer" >&2
                    exit 1
                fi
                # `min host stop` stops every running box, then the daemon.
                rm -f "$HOME/host.running" "$HOME/daemon.running" \
                    "$HOME/sessions.live" "$HOME/sessions.ids"
                # $HOME/daemon.reconnect: a client respawns the daemon from
                # the binary on disk, as for bare `min stop`, and
                # $HOME/respawn.sessions opens sessions in it.
                if [ -f "$HOME/daemon.reconnect" ] && [ -f "$HOME/bin/minimald" ]; then
                    cat "$HOME/bin/minimald" >"$HOME/daemon.running"
                    : >"$HOME/host.running"
                    if [ -f "$HOME/respawn.sessions" ]; then
                        : >"$HOME/sessions.live"
                        [ -s "$HOME/respawn.sessions" ] \
                            && cp "$HOME/respawn.sessions" "$HOME/sessions.ids"
                    fi
                    # $HOME/hostlist.unlisted_once.after_respawn: the first
                    # host listing after the swap leaves out the named VMs.
                    if [ -f "$HOME/hostlist.unlisted_once.after_respawn" ]; then
                        mv "$HOME/hostlist.unlisted_once.after_respawn" "$HOME/hostlist.unlisted_once"
                    fi
                fi
                ;;
            *) echo "mock min: no such host verb: ${2:-}" >&2; exit 2 ;;
        esac
        ;;
    provider)
        # `provider list` prints the provider this `min` selects: local, or
        # local-minvmd with $HOME/provider.vm.
        if [ "$_host_stop" -eq 0 ]; then
            echo "error: unrecognized subcommand 'provider'" >&2
            exit 2
        fi
        printf 'PROVIDER       HOSTS\n'
        if [ -f "$HOME/provider.vm" ]; then
            printf 'local-minvmd   local-minvmd0\n'
        else
            printf 'local          local0\n'
        fi
        ;;
    box)
        # The listing covers the provider this `min` selects: MIN_PROVIDER,
        # else the one `provider list` prints. Each call adds that provider
        # to $HOME/boxlist.providers, with `:<name>` after it for a call with
        # --vm. $HOME/boxes.provider names the one line that has boxes, and
        # the listing of any other is empty.
        _bprov="${MIN_PROVIDER:-local}"
        [ -z "${MIN_PROVIDER:-}" ] && [ -f "$HOME/provider.vm" ] && _bprov=local-minvmd
        _bprov="$_bprov${_vm:+:$_vm}"
        printf '%s\n' "$_bprov" >>"$HOME/boxlist.providers"
        # Without `-o json` the listing is a table, one row per box, or one
        # line that says there is none.
        _btable=1
        case " $* " in *" -o json "*) _btable=0 ;; esac
        if [ -f "$HOME/boxes.provider" ] && [ "$(cat "$HOME/boxes.provider")" != "$_bprov" ]; then
            if [ "$_btable" -eq 1 ]; then
                echo "No boxes on this machine."
            else
                printf '[]\n'
            fi
            exit 0
        fi
        if [ "$_btable" -eq 1 ]; then
            printf 'session-alpha  running\n'
            exit 0
        fi
        # $HOME/boxlist.json: the listing prints this file, as a `min` with
        # boxes in several projects does.
        if [ -f "$HOME/boxlist.json" ]; then
            cat "$HOME/boxlist.json"
            exit 0
        fi
        # `box list --all -o json`: session-alpha runs while sessions are
        # live. $HOME/boxlist.fail: the listing fails.
        # $HOME/boxlist.unreached: a host does not answer, and the listing
        # leaves its boxes out but exits 0, as `min box list` does.
        if [ -f "$HOME/boxlist.fail" ]; then
            echo "error: the daemon runs another build" >&2
            exit 1
        fi
        if [ -f "$HOME/boxlist.unreached" ]; then
            echo "Could not reach host local1; its boxes are not listed." >&2
        fi
        # $HOME/boxlist.compact: a min whose JSON is on one line, a layout
        # the installer's parser does not know.
        # $HOME/boxlist.only_build_box: the only live box is a build box,
        # whose id is null.
        if [ -f "$HOME/boxlist.only_build_box" ]; then
            printf '[\n  {\n    "id": null,\n    "state": "running"\n  }\n]\n'
        elif [ -f "$HOME/boxlist.compact" ] && [ -f "$HOME/sessions.live" ]; then
            printf '[{"id":"session-alpha","state":"running"}]\n'
        elif [ -f "$HOME/sessions.live" ] && [ -s "$HOME/sessions.ids" ]; then
            # The ids in $HOME/sessions.ids, each a running box, with a
            # stopped box (a stopped VM's) and a build box whose id is null
            # beside them: neither is a live session.
            # $HOME/boxlist.state: the state each listed session reports,
            # for example `materializing`, a live state that is not `running`.
            _bstate=running
            [ -f "$HOME/boxlist.state" ] && _bstate="$(cat "$HOME/boxlist.state")"
            printf '['
            while read -r _sid; do
                printf '\n  {\n    "id": "%s",\n    "state": "%s"\n  },' "$_sid" "$_bstate"
            done <"$HOME/sessions.ids"
            # $HOME/boxlist.no_build_box: no build box runs, so the only
            # live boxes are the sessions above.
            if [ -f "$HOME/boxlist.no_build_box" ]; then
                printf '\n  {\n    "id": "stopped-on-a-stopped-vm",\n    "state": "stopped"\n  }\n]\n'
            else
                printf '\n  {\n    "id": "stopped-on-a-stopped-vm",\n    "state": "stopped"\n  },'
                printf '\n  {\n    "id": null,\n    "state": "running"\n  }\n]\n'
            fi
        elif [ -f "$HOME/sessions.live" ]; then
            printf '[\n  {\n    "id": "session-alpha",\n    "state": "running"\n  }\n]\n'
        else
            printf '[\n  {\n    "id": "session-beta",\n    "state": "stopped"\n  }\n]\n'
        fi
        ;;
    stop)
        printf '%s\n' "$*" >>"$HOME/stop.calls"
        if [ "$_host_stop" -eq 1 ]; then
            echo "error: unrecognized subcommand 'stop'" >&2
            exit 2
        fi
        # $HOME/stop.fail: a plain stop fails for a reason other than live
        # sessions, and the daemon keeps running.
        if [ -f "$HOME/stop.fail" ] && [ "${2:-}" != "--force" ]; then
            probe_fail_after_stop
            echo "error: stop failed" >&2
            exit 1
        fi
        if [ -f "$HOME/sessions.live" ] && [ "${2:-}" != "--force" ]; then
            echo "daemon has active sessions; pass --force to shut down anyway" >&2
            exit 1
        fi
        # $HOME/stopforce.fail: a forced stop fails and the daemon keeps running.
        if [ -f "$HOME/stopforce.fail" ] && [ "${2:-}" = "--force" ]; then
            probe_fail_after_stop
            echo "error: stop failed" >&2
            exit 1
        fi
        # A daemon that stops is gone; --force takes its live sessions with
        # it. $HOME/daemon.running carries the daemon binary the running
        # daemon serves from, and a $HOME/daemon.reconnect client autospawns
        # a replacement daemon from whatever is on disk the moment the
        # previous one stops — a respawn holds no live sessions of its own,
        # and serves from the binaries present at the moment it spawns.
        rm -f "$HOME/daemon.running"
        [ "${2:-}" = "--force" ] && rm -f "$HOME/sessions.live" "$HOME/sessions.ids"
        if [ -f "$HOME/daemon.reconnect" ] && [ -f "$HOME/bin/minimald" ]; then
            cat "$HOME/bin/minimald" >"$HOME/daemon.running"
            # $HOME/respawn.sessions: the client opens a session in the
            # respawned daemon, as a `min new` during the install would. A
            # non-empty file holds the ids of the sessions it opens.
            if [ -f "$HOME/respawn.sessions" ]; then
                : >"$HOME/sessions.live"
                [ -s "$HOME/respawn.sessions" ] && cp "$HOME/respawn.sessions" "$HOME/sessions.ids"
            fi
            # $HOME/ls_raw.gone_after_respawn: the min on disk after the swap
            # is one from after #3937, with no `ls --raw`, while the one before
            # the swap had it.
            if [ -f "$HOME/ls_raw.gone_after_respawn" ]; then : >"$HOME/ls_raw.gone"; fi
            # $HOME/boxlist.unreached.after_respawn: after the swap, a host
            # does not answer the box listing.
            if [ -f "$HOME/boxlist.unreached.after_respawn" ]; then
                : >"$HOME/boxlist.unreached"
            fi
            # $HOME/respawn.notty names a terminal file that goes away at the
            # respawn: the user answered once, then left.
            if [ -s "$HOME/respawn.notty" ]; then rm -f "$(cat "$HOME/respawn.notty")"; fi
        fi
        # $HOME/stop.fail.stops: a plain stop that stops the daemon, then
        # exits non-zero, as a dropped connection on a stop that went
        # through does.
        if [ -f "$HOME/stop.fail.stops" ] && [ "${2:-}" != "--force" ]; then
            echo "error: connection closed" >&2
            exit 1
        fi
        ;;
    finalize-install)
        # Every invocation is recorded, arguments and all, in $HOME/finalize.calls.
        # The probe (`--show --script`) answers like the real command: the
        # summary on stderr, exit 0 whatever it finds, and on stdout the script
        # only while some item is missing. $HOME/finalize.summary marks a host
        # with a `missing` item; $HOME/finalize.waiting one whose names item
        # waits on a daemon; $HOME/finalize.cannot one whose open item no script
        # can fix — each holds the summary to print, as the real command renders
        # it. $HOME/finalize.show.status makes the probe exit with that status
        # and print nothing (a `min` too old to know the command). The plain run
        # prints the summary on stdout, as the real command does before it
        # elevates, exits with $HOME/finalize.run.status (default 0), and on
        # success ends with $HOME/finalize.closing's lines, its closing lines.
        printf '%s\n' "$*" >>"$HOME/finalize.calls"
        fi_summary_file=
        for _f in summary waiting cannot; do
            [ -f "$HOME/finalize.$_f" ] && fi_summary_file="$HOME/finalize.$_f"
        done
        case "${2:-} ${3:-}" in
            "--show --script")
                if [ -f "$HOME/finalize.show.status" ]; then
                    echo "mock min: unrecognized subcommand 'finalize-install'" >&2
                    exit "$(cat "$HOME/finalize.show.status")"
                fi
                echo "warning: skipping VM broken-vm: its control socket did not answer" >&2
                if [ -n "$fi_summary_file" ]; then
                    cat "$fi_summary_file" >&2
                else
                    echo "Every part of the install is finished on this machine; there is nothing to run." >&2
                fi
                # $HOME/finalize.script, when present, is the script the
                # probe prints in place of the stand-in one.
                if [ -f "$HOME/finalize.summary" ]; then
                    if [ -f "$HOME/finalize.script" ]; then
                        cat "$HOME/finalize.script"
                    else
                        printf '#!/bin/sh\n# mock finalize-install script\n'
                    fi
                fi
                ;;
            " ")
                # The run rebuilds the probe's plan, warnings included.
                echo "warning: skipping VM broken-vm: its control socket did not answer" >&2
                if [ -n "$fi_summary_file" ]; then
                    cat "$fi_summary_file"
                fi
                if [ -f "$HOME/finalize.run.status" ]; then
                    echo "min finalize-install: the script exited with status 1" >&2
                    exit "$(cat "$HOME/finalize.run.status")"
                fi
                # A completed run ends with its closing lines on stdout, as
                # the real command does: $HOME/finalize.closing when present.
                [ -f "$HOME/finalize.closing" ] && cat "$HOME/finalize.closing"
                ;;
        esac
        ;;
esac
MOCKEOF
    chmod +x "$1"
}

# Platform-diverse artifacts with padded columns and comment/blank lines, to
# prove awk field-splitting survives padding (R3.1/R3.3). The `minimal` CLI
# artifacts are runnable sh scripts that answer `completions install <shell>`,
# because the installer installs completions by executing the installed bin/min
# (R9.3); the other artifacts stay opaque bodies.
# Linux amd64 release artifacts, including the VM stack (NET-048).
printf 'linux-amd64-minimald-body\n'     >"$mock/versions/v1/minimald-linux-amd64"
write_min_stub "$mock/versions/v1/minimal-linux-amd64"  linux-amd64
# The answerer NET-122's advisory copies from beside min (NET-122).
printf 'linux-amd64-answerer-body\n'    >"$mock/versions/v1/minzoned-linux-amd64"
printf 'linux-amd64-minvmd-body\n'       >"$mock/versions/v1/minvmd-linux-amd64"
printf 'linux-amd64-initramfs-body\n'   >"$mock/versions/v1/initramfs-amd64.cpio"
printf 'linux-amd64-rootfs-body\n'      >"$mock/versions/v1/rootfs-amd64.img"
printf 'linux-amd64-vmlinuz-body\n'     >"$mock/versions/v1/vmlinuz-amd64"
# The switch binary the daemon spawns for own-IP sessions (NET-041); shipped
printf 'mock-gvproxy-switch-body\n'      >"$mock/versions/v1/gvproxy-min-linux-amd64"
# as bin/gvproxy-min so the installer has a row to verify.

# Linux arm64 release artifacts, including the VM stack (NET-050).
printf 'linux-arm64-minimald-body\n'    >"$mock/versions/v1/minimald-linux-arm64"
write_min_stub "$mock/versions/v1/minimal-linux-arm64" linux-arm64
printf 'linux-arm64-answerer-body\n'    >"$mock/versions/v1/minzoned-linux-arm64"
printf 'linux-arm64-minvmd-body\n'      >"$mock/versions/v1/minvmd-linux-arm64"
printf 'linux-arm64-initramfs-body\n'    >"$mock/versions/v1/initramfs-arm64.cpio"
printf 'linux-arm64-rootfs-body\n'       >"$mock/versions/v1/rootfs-arm64.img"
printf 'linux-arm64-vmlinuz-body\n'      >"$mock/versions/v1/vmlinuz-arm64"
printf 'mock-gvproxy-switch-arm64-body\n' >"$mock/versions/v1/gvproxy-min-linux-arm64"

# macOS arm64 guest payload (kept distinct from the linux arm64 rootfs so each
# architecture is exercised with its own artifact and hash).
write_min_stub "$mock/versions/v1/minimal-darwin-arm64" darwin-arm64
printf 'darwin-arm64-answerer-body\n'    >"$mock/versions/v1/minzoned-macos-arm64"
# One of the other files of the app bundle the answerer ships in on macOS.
printf 'darwin-arm64-answerer-info-body\n' >"$mock/versions/v1/minzoned-macos-arm64-Info.plist"
printf 'darwin-arm64-rootfs-body\n'      >"$mock/versions/v1/rootfs-darwin-arm64.img"

# AppArmor components: noarch text (the loader is a runnable stub here), shipped
# to Linux hosts under the data prefix (see stage-release.sh).
printf 'mock-apparmor-profile-body\n'  >"$mock/versions/v1/minimald.apparmor"
printf 'mock-apparmor-tunable-body\n'  >"$mock/versions/v1/minimald.apparmor-tunable"
printf '#!/bin/sh\n# mock apparmor loader\n' >"$mock/versions/v1/install-apparmor-profile.sh"

# Hashes for every artifact referenced by the component table below.
h_minimald="$(hash_file "$mock/versions/v1/minimald-linux-amd64")"
h_minimal="$(hash_file "$mock/versions/v1/minimal-linux-amd64")"
h_answerer="$(hash_file "$mock/versions/v1/minzoned-linux-amd64")"
h_minvmd="$(hash_file "$mock/versions/v1/minvmd-linux-amd64")"
h_initramfs="$(hash_file "$mock/versions/v1/initramfs-amd64.cpio")"
h_rootfs="$(hash_file "$mock/versions/v1/rootfs-amd64.img")"
h_vmlinuz="$(hash_file "$mock/versions/v1/vmlinuz-amd64")"
h_gvmin="$(hash_file "$mock/versions/v1/gvproxy-min-linux-amd64")"

h_minimald_arm="$(hash_file "$mock/versions/v1/minimald-linux-arm64")"
h_minimal_arm="$(hash_file "$mock/versions/v1/minimal-linux-arm64")"
h_answerer_arm="$(hash_file "$mock/versions/v1/minzoned-linux-arm64")"
h_minvmd_arm="$(hash_file "$mock/versions/v1/minvmd-linux-arm64")"
h_initramfs_arm="$(hash_file "$mock/versions/v1/initramfs-arm64.cpio")"
h_rootfs_arm="$(hash_file "$mock/versions/v1/rootfs-arm64.img")"
h_vmlinuz_arm="$(hash_file "$mock/versions/v1/vmlinuz-arm64")"
h_gvmin_arm="$(hash_file "$mock/versions/v1/gvproxy-min-linux-arm64")"

h_dmin="$(hash_file "$mock/versions/v1/minimal-darwin-arm64")"
h_danswerer="$(hash_file "$mock/versions/v1/minzoned-macos-arm64")"
h_dinfo="$(hash_file "$mock/versions/v1/minzoned-macos-arm64-Info.plist")"
h_drootfs="$(hash_file "$mock/versions/v1/rootfs-darwin-arm64.img")"

h_aaprof="$(hash_file "$mock/versions/v1/minimald.apparmor")"
h_aatun="$(hash_file "$mock/versions/v1/minimald.apparmor-tunable")"
h_aaload="$(hash_file "$mock/versions/v1/install-apparmor-profile.sh")"

printf 'v1\n' >"$mock/stable"

write_manifest() {
    fmt="${1:-1}"
    {
        printf '# format: %s\n' "$fmt"
        printf '# component   os      arch    version   sha256   kind   dest   src\n'
        printf '\n'
        # Linux amd64: full CLI, daemon, switch, and VM host stack (NET-048).
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            minimald linux amd64 v1 "$h_minimald" file bin/minimald versions/v1/minimald-linux-amd64
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            minimal linux amd64 v1 "$h_minimal" file bin/min versions/v1/minimal-linux-amd64
        # The answerer installs beside min on every platform min ships for
        # (NET-122); the installed copy is only the advisory's copy source.
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            minzoned linux amd64 v1 "$h_answerer" file bin/minzoned versions/v1/minzoned-linux-amd64
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            gvproxy-min linux amd64 v1 "$h_gvmin" file bin/gvproxy-min versions/v1/gvproxy-min-linux-amd64
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            minvmd linux amd64 v1 "$h_minvmd" file bin/minvmd versions/v1/minvmd-linux-amd64
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            initramfs linux amd64 v1 "$h_initramfs" file data/initramfs.cpio versions/v1/initramfs-amd64.cpio
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            rootfs linux amd64 v1 "$h_rootfs" file data/rootfs.img versions/v1/rootfs-amd64.img
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            vmlinuz linux amd64 v1 "$h_vmlinuz" file data/vmlinuz versions/v1/vmlinuz-amd64
        # Linux arm64: the same VM host stack must ship for arm64 (NET-050).
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            minimald linux arm64 v1 "$h_minimald_arm" file bin/minimald versions/v1/minimald-linux-arm64
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            minimal linux arm64 v1 "$h_minimal_arm" file bin/min versions/v1/minimal-linux-arm64
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            minzoned linux arm64 v1 "$h_answerer_arm" file bin/minzoned versions/v1/minzoned-linux-arm64
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            gvproxy-min linux arm64 v1 "$h_gvmin_arm" file bin/gvproxy-min versions/v1/gvproxy-min-linux-arm64
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            minvmd linux arm64 v1 "$h_minvmd_arm" file bin/minvmd versions/v1/minvmd-linux-arm64
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            initramfs linux arm64 v1 "$h_initramfs_arm" file data/initramfs.cpio versions/v1/initramfs-arm64.cpio
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            rootfs linux arm64 v1 "$h_rootfs_arm" file data/rootfs.img versions/v1/rootfs-arm64.img
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            vmlinuz linux arm64 v1 "$h_vmlinuz_arm" file data/vmlinuz versions/v1/vmlinuz-arm64
        # macOS arm64: VM host stack is macOS-native, guest payload is arm64.
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            minimal darwin arm64 v1 "$h_dmin" file bin/min versions/v1/minimal-darwin-arm64
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            minzoned darwin arm64 v1 "$h_danswerer" file bin/Minimal.app/Contents/MacOS/minzoned versions/v1/minzoned-macos-arm64
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            minzoned-info darwin arm64 v1 "$h_dinfo" file bin/Minimal.app/Contents/Info.plist versions/v1/minzoned-macos-arm64-Info.plist
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            rootfs darwin arm64 v1 "$h_drootfs" file data/rootfs.img versions/v1/rootfs-darwin-arm64.img
        # AppArmor support files ship to every Linux arch.
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            apparmor-profile linux amd64 v1 "$h_aaprof" file data/apparmor/minimald versions/v1/minimald.apparmor
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            apparmor-profile linux arm64 v1 "$h_aaprof" file data/apparmor/minimald versions/v1/minimald.apparmor
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            apparmor-tunable linux amd64 v1 "$h_aatun" file data/apparmor/tunables/minimald versions/v1/minimald.apparmor-tunable
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            apparmor-tunable linux arm64 v1 "$h_aatun" file data/apparmor/tunables/minimald versions/v1/minimald.apparmor-tunable
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            apparmor-installer linux amd64 v1 "$h_aaload" file data/apparmor/install-apparmor-profile.sh versions/v1/install-apparmor-profile.sh
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            apparmor-installer linux arm64 v1 "$h_aaload" file data/apparmor/install-apparmor-profile.sh versions/v1/install-apparmor-profile.sh
        # Symlink rows (R5.6): sha256 is the `-` placeholder, src is the link
        # target relative to dest's directory.
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            git-remote-min linux amd64 v1 - symlink bin/git-remote-min min
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            git-remote-min linux arm64 v1 - symlink bin/git-remote-min min
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            git-remote-min darwin arm64 v1 - symlink bin/git-remote-min min
    } >"$mock/versions/v1/components"
}
write_manifest 1

# The pristine manifest every scenario that rewrites it restores from. Saved
# once, up front, so each case below is self-contained whether it runs alone
# or in the full sweep.
cp "$mock/versions/v1/components" "$root/good-components"

# --- Stubbed downloader (fake curl on PATH) --------------------------------

stubbin="$root/stubbin"
mkdir -p "$stubbin"
dlcount="$root/dlcount"
: >"$dlcount"
# Every URL the installer asks for, one per line, for the cases that pin
# where the installer's requests go and what they carry (INA-063, INA-078).
urllog="$root/urls"
: >"$urllog"

cat >"$stubbin/curl" <<STUB
#!/bin/sh
# Fake curl: find the -o OUT and the URL among the installer's flags, map the
# URL to the mock bucket, copy, and count the download.
out= url=
while [ \$# -gt 0 ]; do
  case "\$1" in
    -o) out="\$2"; shift 2 ;;
    https://*|http://*) url="\$1"; shift ;;
    *) shift ;;
  esac
done
[ -n "\$url" ] || { echo "stub curl: no url" >&2; exit 2; }
printf '%s\n' "\$url" >>"$urllog"
rel="\${url#$BUCKET_HOST/}"
src="$mock/\$rel"
[ -f "\$src" ] || { echo "stub curl: 404 \$url" >&2; exit 22; }
# Count artifact fetches only, not the pointer or the manifest, so "zero
# downloads on rerun" means "no component re-downloaded" (spec R5.1).
case "\$rel" in
  versions/*/components) : ;;
  versions/*)            printf 'x\n' >>"$dlcount" ;;
esac
if [ -n "\$out" ]; then cp "\$src" "\$out"; else cat "\$src"; fi
STUB
chmod +x "$stubbin/curl"
# Force the wget path off so selection is deterministic across hosts.
cat >"$stubbin/wget" <<'STUB'
#!/bin/sh
echo "stub wget should not be used in tests" >&2
exit 1
STUB
chmod +x "$stubbin/wget"

# Stub `uname` so the host platform the installer sees is fixed by the STUB_UNAME
# env, not the CI runner — the same assertions then hold under Linux and macOS,
# and the darwin-only code path (below) is exercised on every lane.
cat >"$stubbin/uname" <<'STUB'
#!/bin/sh
case "$1" in
  -m) printf '%s\n' "${STUB_UNAME_M:-x86_64}" ;;
  *)  printf '%s\n' "${STUB_UNAME_S:-Linux}" ;;
esac
STUB
chmod +x "$stubbin/uname"

# Stub `xattr`: record the invocation; exit 0 (the installer swallows failure).
cat >"$stubbin/xattr" <<STUB
#!/bin/sh
printf '%s\n' "\$*" >>"$root/xattr.calls"
STUB
chmod +x "$stubbin/xattr"

# Remedy-bin: the whole PATH the advisory's commands run with (see
# apply_remedies), so a command that is not here fails instead of reaching
# the host's. sudo is a pass-through, so the "root" removals act on the
# seeded fake root. Commands that only change live host state (systemd, nft,
# gpasswd, apparmor_parser, ip, resolvectl, launchctl) log their call to
# $remedy_calls and succeed. `rm`, `rmdir` and `find` are the real ones, so
# each remedy provably removes its artifact.
remedybin="$root/remedybin"
remedy_calls="$root/remedy.calls"
mkdir -p "$remedybin"
cat >"$remedybin/sudo" <<'STUB'
#!/bin/sh
exec "$@"
STUB
chmod +x "$remedybin/sudo"
for _rb_cmd in systemctl nft gpasswd apparmor_parser ip resolvectl launchctl ifconfig; do
    cat >"$remedybin/$_rb_cmd" <<STUB
#!/bin/sh
printf '%s %s\\n' "$_rb_cmd" "\$*" >>"$remedy_calls"
STUB
    chmod +x "$remedybin/$_rb_cmd"
done
# pgrep logs its call and finds no process unless $remedy_vm exists, so a
# scenario can say a VM is running.
remedy_vm="$root/remedy.vm"
cat >"$remedybin/pgrep" <<STUB
#!/bin/sh
printf 'pgrep %s\\n' "\$*" >>"$remedy_calls"
[ -e "$remedy_vm" ]
STUB
chmod +x "$remedybin/pgrep"
for _rb_cmd in rm rmdir find; do
    _rb_real="$(command -v "$_rb_cmd")"
    # A builtin or an alias comes back as a bare name, and the link would
    # point at itself.
    case "$_rb_real" in
        /*) ;;
        *) echo "remedy-bin: no real $_rb_cmd on PATH" >&2; exit 1 ;;
    esac
    ln -s "$_rb_real" "$remedybin/$_rb_cmd"
done
# The shell the remedies run in, resolved now: the remedy PATH has no shell.
remedy_sh="$(command -v "$SH")"

downloads() { wc -l <"$dlcount" | tr -d ' '; }
reset_dl()  { : >"$dlcount"; }

# --- Run helper ------------------------------------------------------------

# Host platform the installer sees, via the uname stub. Default to linux/amd64;
# the darwin scenario flips these around its run and restores them after.
PLAT_S=Linux
PLAT_M=x86_64

# The login shell the installer sees ($SHELL drives the rc-hook branch, R9.2).
# Scenarios set TEST_SHELL around their runs; empty means /bin/sh (the
# unknown-shell fallback branch).
TEST_SHELL=

# Stand-in for /etc/apparmor.d, where uninstall looks for the system profile.
# Empty points the override at a nonexistent path (a host without a system
# profile), so the uninstall prompt stays silent; scenarios point it at a
# fixture to drive it.
APPARMOR_DIR=

# Root the installer looks under for the host paths `min finalize-install` installs.
# Empty points it at a nonexistent directory, so this host's own setup never
# leaks into a scenario; scenarios seed a fake root to drive the offer.
FINALIZE_INSTALL_ROOT=

# Stand-in for /dev/tty, where the active-sessions prompt (R5.5) and the
# finalize-install offer (NET-122) read their answers. Empty points the
# installer at a path that cannot be opened — the harness's own terminal must
# never be read, and every scenario that does not stage an answer must behave
# like a non-interactive run. Scenarios point it at a file holding the
# keystroke. FORCE_STOP fills MINIMAL_INSTALL_FORCE_STOP.
TTY_FILE=
FORCE_STOP=

# Whether the bin prefix is already on the installer's PATH. Empty — the
# default, and a fresh install's reality — leaves it off, so every command
# the installer prints must name the installed `min` by path; a non-empty
# value prepends $hp/bin, the state of a rerun from a shell the rc hook
# already reached.
BIN_ON_PATH=

# A directory put first on the installer's PATH, for stubs one scenario needs
# (the state-archive cases stub cp and df). SKIP_ARCHIVE fills
# MINIMAL_INSTALL_SKIP_STATE_ARCHIVE.
EXTRA_BIN=
SKIP_ARCHIVE=

# XDG_CACHE_HOME the installer sees. Empty means $hp/xdg-cache; a scenario sets
# a relative value (from inside its own home, so nothing resolves outside it)
# to drive the purge's absolute-path rule.
CACHE_HOME=

# A non-empty VERBOSE runs an install with -v, for the cases that read the
# component table or the completion notes, which print with -v only.
VERBOSE=

# run <label> <homeprefix> [args...] ; sets rc, captures combined output in $OUT.
OUT=
run() {
    label="$1"; hp="$2"; shift 2
    OUT="$root/out.$label"
    # Uninstall mode takes no -v.
    _run_v=
    if [ -n "$VERBOSE" ] && [ "${1-}" != --uninstall ]; then
        _run_v=1
    fi
    set +e
    env -i \
        PATH="${EXTRA_BIN:+$EXTRA_BIN:}${BIN_ON_PATH:+$hp/bin:}$stubbin:/usr/bin:/bin" \
        TERM=xterm-256color \
        HOME="$hp" \
        SHELL="${TEST_SHELL:-/bin/sh}" \
        MINIMAL_BIN="$hp/bin" \
        XDG_DATA_HOME="$hp/xdg-data" \
        XDG_STATE_HOME="${STATE_HOME:-$hp/xdg-state}" \
        XDG_CACHE_HOME="${CACHE_HOME:-$hp/xdg-cache}" \
        XDG_CONFIG_HOME="$hp/xdg-config" \
        MINIMAL_OVERRIDE_INSTALLER_BUCKET="$BUCKET_HOST" \
        STUB_UNAME_S="$PLAT_S" \
        STUB_UNAME_M="$PLAT_M" \
        MINIMAL_OVERRIDE_APPARMOR_DIR="${APPARMOR_DIR:-$root/no-such-apparmor.d}" \
        MINIMAL_OVERRIDE_FINALIZE_INSTALL_ROOT="${FINALIZE_INSTALL_ROOT:-$root/no-such-finalize-install-root}" \
        MINIMAL_OVERRIDE_TTY="${TTY_FILE:-$root/no-such-tty}" \
        MINIMAL_INSTALL_FORCE_STOP="${FORCE_STOP:-}" \
        MINIMAL_INSTALL_SKIP_STATE_ARCHIVE="${SKIP_ARCHIVE:-}" \
        MINIMAL_INSTALL_TARGET_OVERRIDE="${TARGET_OVERRIDE:-}" \
        ${ORIGIN+"MINIMAL_INSTALL_ORIGIN=$ORIGIN"} \
        ${TELEMETRY+"MINIMAL_TELEMETRY=$TELEMETRY"} \
        ${DNT+"DO_NOT_TRACK=$DNT"} \
        ${CI_ENV+"CI=$CI_ENV"} \
        "$SH" "$installer" "$@" ${_run_v:+-v} </dev/null >"$OUT" 2>&1
    rc=$?
    set -e
}

# apply_remedies <expected-lines> — the proof behind the advisory: run every
# remedy line the last run printed (each is one 6-space-indented root command)
# so the artifacts the advisory named are actually removed from the seeded
# fake root; the scenario then asserts each one is gone. `rm`, `rmdir` and
# `find` are real, so two guards keep a line from reaching the host. A line
# is refused before it runs unless every path in it is a single-quoted one
# under $root (the bare tokens the remedies use are allow-listed), which
# covers an advisory printed without the root override and a stray indented
# line from other installer output. And the line runs with the remedy-bin as
# its whole PATH, so a command with no stub there fails. It also runs from
# $root with $root as its HOME, so a relative or `~` operand, which the first
# guard does not see, stays inside the fake root too. Keep the indent in
# sync with the advisory lines maybe_remove_finalize_install() embeds in
# scripts/install.sh.
apply_remedies() {
    _ar_want="$1"; _ar_ok=0
    : >"$remedy_calls"
    while IFS= read -r _ar_line; do
        [ -n "$_ar_line" ] || continue
        # What is left of the line once every quoted path under $root and
        # every allow-listed token is taken out: a slash still there is a
        # path somewhere else.
        _ar_rest="$(printf '%s\n' "$_ar_line" | awk -v r="'$root/" -v q="'" '{
            s = $0; out = ""
            while ((i = index(s, r)) > 0) {
                out = out substr(s, 1, i - 1)
                s = substr(s, i + length(r))
                j = index(s, q)
                if (j == 0) { out = out "/"; s = ""; break }
                s = substr(s, j + 1)
            }
            out = out s
            gsub(/2>\/dev\/null/, "", out)
            gsub(/system\/dev\.(gominimal\.zone|minimal\.local-range)/, "", out)
            print out
        }')"
        _ar_refuse=
        case "$_ar_line" in *..*) _ar_refuse=1 ;; esac
        case "$_ar_rest" in */*) _ar_refuse=1 ;; esac
        if [ -n "$_ar_refuse" ]; then
            bad "a printed remedy names a path outside the fake root: $_ar_line"
            continue
        fi
        if (cd "$root" && HOME="$root" PATH="$remedybin" "$remedy_sh" -c "$_ar_line"); then
            _ar_ok=$((_ar_ok + 1))
        else
            bad "a printed remedy failed to run: $_ar_line"
        fi
    done <<EOF
$(awk '/^      /{sub(/^      /, ""); print}' "$OUT")
EOF
    check "$_ar_want" "$_ar_ok" "every printed remedy ran ($_ar_want line(s))"
}

# ===========================================================================
echo "# install.sh tests (SH=$SH)"

case_install() {
    # --- Unit 5: install, skip-on-rerun (R5.1), atomic + exec (R5.4) -----------
    H1="$root/h1"; mkdir -p "$H1"
    reset_dl
    run first "$H1"
    check 0 "$rc" "fresh install exits 0"
    want_ok "minimald installed to bin" test -f "$H1/bin/minimald"
    want_ok "bin component is executable (R5.4)" test -x "$H1/bin/minimald"
    check "$h_minimald" "$(hash_file "$H1/bin/minimald")" "installed content matches manifest hash"
    # Only linux/amd64 rows apply on this host: darwin row must not be installed.
    want_err "darwin-only component skipped on linux host" test -e "$H1/data/rootfs.img"
    n1="$(downloads)"; want_ok "first run downloaded ($n1)" test "$n1" -gt 0
    want_ok "symlink component placed as a symlink (R5.6)" test -L "$H1/bin/git-remote-min"
    check "min" "$(readlink "$H1/bin/git-remote-min")" "symlink points at its manifest target (R5.6)"

    # A successful run closes on the card, after every bookkeeping note (here the
    # PATH advisory fires), so the parting block is what the user is left looking
    # at (R10.4).
    want_ok "fresh install emits the closing card (R10.4)" \
        grep -qx "Minimal v1" "$OUT"
    want_ok "the card sums the components up in one line (R10.2)" \
        grep -qE "^  Installed in [0-9]+ s  \([0-9]+ files\)$" "$OUT"
    want_err "without -v there is no line per component (R10.2)" \
        grep -qE "^  minimald +installed" "$OUT"
    want_err "without -v the install record is not named (R10.2)" grep -q "record: " "$OUT"
    want_ok "the card names min init on a first install (R10.4)" \
        grep -qE "^    min init +create a minimal.toml in this folder$" "$OUT"
    want_ok "the card names the first command (R10.4)" \
        grep -qE "^    min +start or attach a box in this project$" "$OUT"
    want_ok "the card says which shells got completions (R9.3)" \
        grep -qx "  Shell completions: bash, zsh and fish ready" "$OUT"
    want_ok "the card announces the rc line it added (R9.2)" \
        grep -qx "  Added a line for Minimal to ~/.profile" "$OUT"
    want_err "a pipe gets no status mark (R10.1)" grep -qE "✓|✗" "$OUT"
    want_card_last "the card closes a fresh install (R10.4)"
    # The install's description for the update check (R6.1b): the target,
    # the method and the pointer installed, recorded so uninstall removes it.
    _im="$H1/xdg-state/minimal/install.toml"
    want_ok "install.toml is written beside the record (R6.1b)" test -f "$_im"
    want_ok "install.toml names the target channel (R6.1b)" grep -qx 'channel = "stable"' "$_im"
    want_ok "install.toml names the installer as the method (R6.1b)" grep -qx 'method = "installer"' "$_im"
    want_ok "install.toml carries the installed pointer (R6.1b)" grep -qx 'key = "v1"' "$_im"
    want_ok "install.toml names the binary it describes (R6.1b)" grep -qxF "bin = '$H1/bin/min'" "$_im"
    want_ok "the installer runs its own min calls (R6.1b)" test -s "$H1/min.calls"
    want_err "every min call of the installer is kept out of the update check (R6.1b)" \
        grep -qv '^1 ' "$H1/min.calls"
    want_ok "install.toml is recorded for uninstall (R6.1b)" \
        record_has install-metadata "$_im" "$H1/xdg-state/minimal/installed"
    want_ok "the card points at the update check's docs (R6.1b)" grep -q "reference/telemetry#update-check" "$OUT"
    want_ok "the card says what the check sends (R6.1b)" out_has "It sends update.minimal.dev the channel,"
    want_ok "the card names the install method and the id among the fields (R6.1b)" \
        out_has "architecture, install method, a random install id and where the install command"
    want_ok "the card names the check's off switch (R6.1b)" grep -q "MINIMAL_TELEMETRY=0" "$OUT"
    # Nothing on a redirected stream may carry terminal escapes (R10.1): this
    # output is a file, so a stray SGR here would land in every CI log. `run` sets a
    # terminal-like TERM, so what this pins is the `[ -t 2 ]` half of the guard:
    # with TERM unset the assertion would still pass if that check were dropped.
    want_err "no terminal escapes when stderr is not a terminal (R10.1)" \
        grep -q "$esc" "$OUT"

    reset_dl
    run second "$H1"
    check 0 "$rc" "rerun exits 0"
    check 0 "$(downloads)" "rerun performs zero downloads (R5.1/R2 reruns cheap)"
    want_card_last "the card closes an up-to-date rerun (R10.4)"
    want_ok "an up-to-date rerun says so in one line (R10.2)" \
        grep -qE "^  Already up to date  \([0-9]+ files\)$" "$OUT"
    want_ok "a rerun names min ls, not min init (R10.4)" grep -qE "^    min ls +your boxes$" "$OUT"
    want_err "a rerun that added no rc line announces none (R9.2)" grep -q "Added a line" "$OUT"

    # -v keeps the component table and the install record (R10.2).
    VERBOSE=1
    run verbose "$H1"
    VERBOSE=
    check 0 "$rc" "a -v rerun exits 0"
    want_ok "-v lists each component (R10.2)" grep -qE "^  minimald +current" "$OUT"
    want_ok "-v names the install record (R10.2)" grep -q "record: ~/xdg-state/minimal/installed" "$OUT"
    want_ok "-v names the target (R10.2)" grep -q "target 'stable'" "$OUT"
    want_card_last "the card still closes a -v run (R10.4)"


    # Corrupt one on-disk binary and retarget the symlink -> only the binary
    # re-fetches (a symlink repair needs no download), and both are restored.
    printf 'tampered\n' >"$H1/bin/minimald"
    rm -f "$H1/bin/git-remote-min"; ln -s minimald "$H1/bin/git-remote-min"
    reset_dl
    run third "$H1"
    check 0 "$rc" "rerun after tamper exits 0"
    check 1 "$(downloads)" "only the changed component re-downloads"
    check "$h_minimald" "$(hash_file "$H1/bin/minimald")" "tampered binary restored"
    check "min" "$(readlink "$H1/bin/git-remote-min")" "retargeted symlink repaired without a download (R5.6)"
}

case_apparmor() {
    # --- AppArmor components ---------------------------------------------------
    # The components assert over a home holding a completed install, so this
    # case seeds its own instead of inheriting another case's. The installer
    # ships them and says nothing about them: the Ubuntu 24.04+ user-namespace
    # restriction is one of the items `min finalize-install` probes and offers
    # (the installer_offers_finalize_install_on_a_tty case), not an installer
    # note of its own.
    H_A="$root/ha"; mkdir -p "$H_A"
    run aa_seed "$H_A"
    check 0 "$rc" "apparmor seed install exits 0"
    # The three noarch apparmor components install under the data prefix on Linux.
    aa_root="$H_A/xdg-data/minimal/apparmor"
    want_ok "apparmor profile installed under data prefix"  test -f "$aa_root/minimald"
    want_ok "apparmor tunable installed under data prefix"  test -f "$aa_root/tunables/minimald"
    want_ok "apparmor loader installed under data prefix"   test -f "$aa_root/install-apparmor-profile.sh"
    want_err "the installer carries no AppArmor-only note of its own" \
        grep -q "restricts unprivileged user namespaces" "$OUT"

    # Darwin hosts never receive the apparmor components (linux-only manifest rows).
    HAA_D="$root/haa_d"; mkdir -p "$HAA_D"
    PLAT_S=Darwin; PLAT_M=arm64
    run aa_darwin "$HAA_D"
    PLAT_S=Linux; PLAT_M=x86_64
    check 0 "$rc" "darwin install exits 0"
    want_err "apparmor components skipped on darwin" \
        test -e "$HAA_D/xdg-data/minimal/apparmor/minimald"

}

case_apparmor_uninstall() {
    # --- Uninstall: offer to remove the system AppArmor profile ----------------
    # A non-interactive uninstall (stdin is /dev/null, not a tty) advises the root
    # removal command and never elevates: the seeded system profile survives, while
    # the shipped loader is removed by the record walk like any other component.
    # Without the step's record the profile is not `min finalize-install`'s, so
    # the advisory does not point at `--undo`. The printed remedy is then
    # executed with the remedy-bin stubs on PATH, proving it removes the profile.
    HAA_U="$root/haa_u"; mkdir -p "$HAA_U"
    run aa_u_seed "$HAA_U"
    check 0 "$rc" "uninstall-apparmor seed install exits 0"
    fake_aa="$root/fake-apparmor.d"; mkdir -p "$fake_aa/tunables"
    printf 'profile\n' >"$fake_aa/minimald"
    printf 'tunable\n' >"$fake_aa/tunables/minimald"
    APPARMOR_DIR="$fake_aa"
    run aa_u_run "$HAA_U" --uninstall
    APPARMOR_DIR=
    check 0 "$rc" "uninstall with a loaded system profile exits 0"
    want_ok "uninstall advises the system profile is still installed" \
        grep -q "still installed on this host.*system AppArmor profile" "$OUT"
    want_err "an unrecorded profile is not offered to min finalize-install --undo" \
        grep -q "min finalize-install --undo" "$OUT"
    want_ok "non-interactive uninstall never elevates (profile survives)" \
        test -f "$fake_aa/minimald"
    apply_remedies 1
    want_err "the printed remedy removes the system profile" \
        test -e "$fake_aa/minimald"
    want_err "uninstall removed the shipped apparmor loader" \
        test -e "$HAA_U/xdg-data/minimal/apparmor/install-apparmor-profile.sh"
}

case_finalize_install_uninstall() {
    # --- Uninstall: advise removing what min finalize-install installed ----------
    # A non-interactive uninstall on a host where `min finalize-install` ran advises
    # `min finalize-install --undo` and the root commands that stay valid once `min`
    # is gone, and never elevates: the seeded host files survive the uninstall.
    # Each printed remedy is then executed (see apply_remedies) and must actually
    # remove its artifact from the fake root. Every artifact the step owns is
    # detected on its own, and everything found shares one advisory. A host that
    # never ran the step sees nothing.

    # The remedy runner fails closed. A line naming a path outside the fake
    # root is refused before it runs, and a command the remedy-bin does not
    # carry fails, so neither can reach this host. Each shows as a failure,
    # counted here and then taken back out of the tally.
    _g_pass=$pass; _g_fail=$fail
    OUT="$root/out.remedy_guard"
    printf "      sudo rm -f '/no-such-minimal-dir/guard-probe'\n      sudo rm -f '%s/../guard-probe'\n      sudo rm -f \"%s/guard-probe\"\n      sudo uname\n" \
        "$root" "$root" >"$OUT"
    apply_remedies 0 >/dev/null 2>&1
    _g_refused=$((fail - _g_fail)); _g_counted=$((pass - _g_pass))
    pass=$_g_pass; fail=$_g_fail
    check 4 "$_g_refused" "the remedy runner refuses an unrooted path, a .. path, a path not single-quoted and an unstubbed command"
    check 1 "$_g_counted" "the remedy runner counts no refused line as run"

    # The advice and `min finalize-install --undo` name the same paths: every
    # absolute path constant in the undo's source appears in the code of
    # maybe_remove_finalize_install, apart from the ones that are not the
    # step's to remove. A path added to the undo and not to the advice fails
    # here. The path has to stand as a whole word in a line that is not a
    # comment, so a mention in a comment or a longer path that starts with it
    # does not count. This shows the function names the path, not that a
    # remedy removes it: the seeded scenarios below are the proof of removal.
    _advice="$root/advice.body"
    sed -n '/^maybe_remove_finalize_install()/,/^}$/p' "$installer" \
        | grep -v '^ *#' >"$_advice" || true
    advice_names() {
        awk -v p="$1" '{
            s = $0
            while ((i = index(s, p)) > 0) {
                c = substr(s, i + length(p), 1)
                if (c == "" || index(" \"\047;}", c) > 0) found = 1
                s = substr(s, i + 1)
            }
        } END { exit !found }' "$_advice"
    }
    want_err "a path that only starts a longer one is not named by the advice" \
        advice_names /usr/local/lib/min
    _src="$here/../crates"
    _undo_paths="$({
        awk '/const [A-Z_]+: &str =/ { want = 2 } want > 0 { print; want-- }' \
            "$_src/minimal/src/resolver.rs"
        grep 'const GLOBAL_CHANNEL_SOCK' "$_src/zoneanswerer/src/answerer.rs"
    } | sed -n 's|.*"\(/[^"]*\)".*|\1|p' | sort -u)"
    _undo_n=0
    while IFS= read -r _undo_p; do
        case "$_undo_p" in
            # Read by the step, never written: the host's own resolver files.
            /etc/nsswitch.conf|/etc/resolv.conf) continue ;;
            # System directories the step installs into and leaves.
            /Library/LaunchDaemons|/Library/PrivilegedHelperTools) continue ;;
            # Paths inside the app bundle, which the advice removes whole.
            /Library/PrivilegedHelperTools/Minimal.app/*) continue ;;
            # A fixture path in the source's own tests.
            /opt/minimal-test/*) continue ;;
            '') continue ;;
        esac
        _undo_n=$((_undo_n + 1))
        want_ok "the uninstall advice names the undo's path $_undo_p" \
            advice_names "$_undo_p"
    done <<EOF
$_undo_paths
EOF
    want_ok "the undo's source yielded its paths ($_undo_n)" test "$_undo_n" -ge 15

    # The host DNS setup, every file of it, with the answerer's channel socket
    # and the directories the step made for it.
    HNS="$root/hns"; mkdir -p "$HNS"
    run ns_seed "$HNS"
    check 0 "$rc" "uninstall-net-setup seed install exits 0"
    # The fake root holds a space and a literal $HOME: a remedy is a command
    # line another shell parses again (apply_remedies runs it through `sh -c`;
    # a pasted prompt is the same), so every path has to come through as one
    # single-quoted word, never split and never expanded.
    fake_ns="$root/fake net root \$HOME"
    ns_files="etc/systemd/system/minzoned.socket etc/systemd/system/minzoned.service usr/local/lib/minimal/minzoned run/minimal/answerer.sock"
    for f in $ns_files sys/class/net/minzone0; do
        mkdir -p "$fake_ns/$(dirname "$f")"
        printf 'unit\n' >"$fake_ns/$f"
    done
    FINALIZE_INSTALL_ROOT="$fake_ns"
    run ns_run "$HNS" --uninstall
    FINALIZE_INSTALL_ROOT=
    check 0 "$rc" "uninstall with the host DNS setup present exits 0"
    want_err "uninstall removes install.toml (R6.1b)" test -e "$HNS/xdg-state/minimal/install.toml"
    want_ok "uninstall advises the host DNS setup is still installed" \
        grep -q "still installed on this host.*host DNS setup" "$OUT"
    want_ok "advisory names min finalize-install --undo" grep -q "min finalize-install --undo" "$OUT"
    for f in $ns_files; do
        want_ok "non-interactive uninstall never elevates ($f survives)" test -f "$fake_ns/$f"
    done
    apply_remedies 1
    for f in $ns_files run/minimal usr/local/lib/minimal; do
        want_err "the printed remedy removes $f" test -e "$fake_ns/$f"
    done
    want_ok "the remedy stops the service" \
        grep -qx "systemctl disable --now minzoned.socket minzoned.service" "$remedy_calls"
    want_ok "the remedy deletes the link" grep -qx "ip link del minzone0" "$remedy_calls"
    check "resolvectl revert minzone0" \
        "$(grep -E '^(resolvectl|ip) ' "$remedy_calls" | head -n 1)" \
        "the link's DNS configuration is reverted before the link is deleted"

    # The same on macOS, where the channel's path has a space in it.
    HNSD="$root/hns_darwin"; mkdir -p "$HNSD"
    PLAT_S=Darwin; PLAT_M=arm64
    run nsd_seed "$HNSD"
    check 0 "$rc" "darwin: uninstall-net-setup seed install exits 0"
    fake_nsd="$root/fake net root-d \$HOME"
    for f in etc/resolver/min.internal Library/LaunchDaemons/dev.gominimal.zone.plist \
        Library/PrivilegedHelperTools/Minimal.app/Contents/MacOS/minzoned \
        Library/PrivilegedHelperTools/Minimal.app/Contents/Info.plist \
        Library/PrivilegedHelperTools/Minimal.app.old/Contents/MacOS/minzoned \
        Library/PrivilegedHelperTools/minzoned Library/LaunchDaemons/dev.minimal.local-range.plist \
        Library/PrivilegedHelperTools/dev.minimal.local-range \
        "Library/Application Support/minimal/run/answerer.sock"; do
        mkdir -p "$fake_nsd/$(dirname "$f")"
        printf 'unit\n' >"$fake_nsd/$f"
    done
    FINALIZE_INSTALL_ROOT="$fake_nsd"
    run nsd_run "$HNSD" --uninstall
    FINALIZE_INSTALL_ROOT=
    PLAT_S=Linux; PLAT_M=x86_64
    check 0 "$rc" "darwin: uninstall with the host DNS setup present exits 0"
    want_ok "darwin: uninstall advises the host DNS setup is still installed" \
        grep -q "still installed on this host.*host DNS setup" "$OUT"
    want_ok "darwin: non-interactive uninstall never elevates (resolver file survives)" \
        test -f "$fake_nsd/etc/resolver/min.internal"
    apply_remedies 1
    for f in etc/resolver/min.internal Library/LaunchDaemons/dev.gominimal.zone.plist \
        Library/PrivilegedHelperTools/Minimal.app Library/PrivilegedHelperTools/Minimal.app.old \
        Library/PrivilegedHelperTools/minzoned Library/LaunchDaemons/dev.minimal.local-range.plist \
        Library/PrivilegedHelperTools/dev.minimal.local-range \
        "Library/Application Support/minimal"; do
        want_err "darwin: the printed remedy removes $f" test -e "$fake_nsd/$f"
    done
    for f in Library/LaunchDaemons "Library/Application Support"; do
        want_ok "darwin: the system directory $f stays" test -d "$fake_nsd/$f"
    done
    for f in etc/resolver Library/PrivilegedHelperTools; do
        want_err "darwin: the printed remedy removes the empty directory $f" test -e "$fake_nsd/$f"
    done
    for job in dev.gominimal.zone dev.minimal.local-range; do
        want_ok "darwin: the remedy boots out $job" \
            grep -qx "launchctl bootout system/$job" "$remedy_calls"
    done
    want_ok "darwin: the remedy asks whether a VM is running" \
        grep -qx "pgrep -qx minvmd" "$remedy_calls"
    for addr in 127.0.64.1 127.0.64.128 127.0.64.254; do
        want_ok "darwin: the remedy removes the lo0 alias $addr" \
            grep -qx "ifconfig lo0 -alias $addr" "$remedy_calls"
    done
    check 254 "$(grep -c '^ifconfig lo0 -alias 127\.0\.64\.' "$remedy_calls")" \
        "darwin: the remedy removes all 254 lo0 aliases"
    want_err "darwin: the remedy removes no alias outside 127.0.64.1-254" \
        grep -qE "^ifconfig lo0 -alias 127\.0\.64\.(0|255)\$" "$remedy_calls"
    want_ok "darwin: the note says the DNS service runs until the commands run" \
        grep -q "The DNS service (launchd job dev.gominimal.zone) keeps running until these commands run." "$OUT"

    # A VM is running: the aliases stay and the line says why.
    : >"$remedy_vm"
    _vm_line="$(awk '/^      /{sub(/^      /, ""); print; exit}' "$OUT")"
    : >"$remedy_calls"
    _vm_err="$( (cd "$root" && HOME="$root" PATH="$remedybin" "$remedy_sh" -c "$_vm_line") 2>&1)"
    check 0 "$?" "darwin: the remedy runs while a VM is running"
    rm -f "$remedy_vm"
    want_err "darwin: the remedy keeps the lo0 aliases while a VM is running" \
        grep -q "^ifconfig " "$remedy_calls"
    case "$_vm_err" in
        *"a VM is running, so the loopback IPs boxes use stay on lo0"*) _vm_said=1 ;;
        *) _vm_said=0 ;;
    esac
    check 1 "$_vm_said" "darwin: the remedy says the aliases stay while a VM is running"

    HNS2="$root/hns2"; mkdir -p "$HNS2"
    run ns2_seed "$HNS2"
    run ns2_run "$HNS2" --uninstall
    check 0 "$rc" "uninstall on a host without the setup exits 0"
    want_err "a host that never ran min finalize-install sees no advisory" \
        grep -q "min finalize-install" "$OUT"

    # The user-namespace profile with the step's record: offered to --undo, with
    # the record in the manual remedy.
    HNS3="$root/hns3"; mkdir -p "$HNS3"
    run ns3_seed "$HNS3"
    fake_aa3="$root/fake apparmor.d-3 \$HOME"; mkdir -p "$fake_aa3/tunables/minimald.d"
    printf 'profile\n' >"$fake_aa3/minimald"
    printf 'tunable\n' >"$fake_aa3/tunables/minimald"
    printf 'local\n' >"$fake_aa3/tunables/minimald.d/local"
    fake_ns3="$root/fake-net-setup-root-3"
    mkdir -p "$fake_ns3/var/lib/minimal"
    : >"$fake_ns3/var/lib/minimal/finalize-install-apparmor-profile"
    APPARMOR_DIR="$fake_aa3"; FINALIZE_INSTALL_ROOT="$fake_ns3"
    run ns3_run "$HNS3" --uninstall
    APPARMOR_DIR=; FINALIZE_INSTALL_ROOT=
    check 0 "$rc" "uninstall with a recorded profile exits 0"
    want_ok "a recorded profile is advised as min finalize-install's" \
        grep -q "still installed on this host.*user-namespace profile" "$OUT"
    want_ok "a recorded profile points at min finalize-install --undo" \
        grep -q "min finalize-install --undo" "$OUT"
    want_ok "the recorded profile survives a non-interactive uninstall" \
        test -f "$fake_aa3/minimald"
    apply_remedies 1
    for f in minimald tunables/minimald tunables/minimald.d; do
        want_err "the printed remedy removes the profile's $f" test -e "$fake_aa3/$f"
    done
    want_ok "the remedy leaves the host's own tunables directory" test -d "$fake_aa3/tunables"
    want_err "the printed remedy removes the step's record" \
        test -e "$fake_ns3/var/lib/minimal/finalize-install-apparmor-profile"
    want_ok "the remedy unloads the profile" \
        grep -qxF "apparmor_parser -R $fake_aa3/minimald" "$remedy_calls"

    # The classifier tree, by the step's record, with the units that rebuild it
    # at boot: the units' line comes first, so the boot unit is disabled before
    # the tree goes.
    HNS4="$root/hns4"; mkdir -p "$HNS4"
    run ns4_seed "$HNS4"
    fake_ns4="$root/fake net root-4 \$HOME"
    cls_tree="sys/fs/cgroup/minimald.slice"
    cls_files="etc/systemd/system/minimald-classifier.service etc/systemd/system/minimald-place.path etc/systemd/system/minimald-place.service usr/local/lib/minimal/install-host-classifier.sh usr/local/lib/minimal/quic443-leaf etc/sudoers.d/minimal-quic443-leaf var/lib/minimal/finalize-install-classifier"
    mkdir -p "$fake_ns4/$cls_tree/classifier-table" "$fake_ns4/$cls_tree/daemon" \
        "$fake_ns4/$cls_tree/boxes/allow" "$fake_ns4/$cls_tree/boxes/deny"
    for f in $cls_files; do
        mkdir -p "$fake_ns4/$(dirname "$f")"
        printf 'unit\n' >"$fake_ns4/$f"
    done
    FINALIZE_INSTALL_ROOT="$fake_ns4"
    run ns4_run "$HNS4" --uninstall
    FINALIZE_INSTALL_ROOT=
    check 0 "$rc" "uninstall with the classifier tree exits 0"
    want_ok "the classifier units are advised" \
        grep -q "still installed on this host.*classifier units" "$OUT"
    want_ok "the classifier tree is advised" \
        grep -q "still installed on this host.*classifier tree" "$OUT"
    want_ok "the QUIC block helper is advised as its own item" \
        grep -q "still installed on this host.*the QUIC block helper and its sudoers rule" "$OUT"
    want_ok "non-interactive uninstall never elevates (the tree survives)" \
        test -d "$fake_ns4/$cls_tree/classifier-table"
    apply_remedies 3
    for f in $cls_files "$cls_tree" usr/local/lib/minimal; do
        want_err "the printed remedies remove $f" test -e "$fake_ns4/$f"
    done
    check "systemctl disable --now minimald-classifier.service minimald-place.path minimald-place.service" \
        "$(head -n 1 "$remedy_calls")" "the boot unit is disabled before anything is removed"
    want_ok "the remedy removes the classifier table" \
        grep -qx "nft delete table inet minimal_class" "$remedy_calls"

    # The placement socket pair a current install leaves (gominimal/inbox#1206):
    # the remedy disables the units whose files are there, never the earlier
    # path pair this host does not carry, because systemctl refuses a whole
    # call that names a unit it does not have.
    HNS4S="$root/hns4s"; mkdir -p "$HNS4S"
    run ns4s_seed "$HNS4S"
    fake_ns4s="$root/fake net root-4s \$HOME"
    cls_files_s="etc/systemd/system/minimald-classifier.service etc/systemd/system/minimald-place.socket etc/systemd/system/minimald-place@.service usr/local/lib/minimal/install-host-classifier.sh usr/local/lib/minimal/quic443-leaf etc/sudoers.d/minimal-quic443-leaf var/lib/minimal/finalize-install-classifier"
    mkdir -p "$fake_ns4s/$cls_tree/classifier-table" "$fake_ns4s/$cls_tree/daemon" \
        "$fake_ns4s/$cls_tree/boxes/allow" "$fake_ns4s/$cls_tree/boxes/deny"
    for f in $cls_files_s; do
        mkdir -p "$fake_ns4s/$(dirname "$f")"
        printf 'unit\n' >"$fake_ns4s/$f"
    done
    FINALIZE_INSTALL_ROOT="$fake_ns4s"
    run ns4s_run "$HNS4S" --uninstall
    FINALIZE_INSTALL_ROOT=
    check 0 "$rc" "uninstall with the placement socket pair exits 0"
    want_ok "the socket pair's units are advised" \
        grep -q "still installed on this host.*classifier units" "$OUT"
    apply_remedies 3
    for f in $cls_files_s "$cls_tree" usr/local/lib/minimal; do
        want_err "the printed remedies remove $f" test -e "$fake_ns4s/$f"
    done
    check "systemctl disable --now minimald-classifier.service minimald-place.socket" \
        "$(head -n 1 "$remedy_calls")" "the remedy disables the units this host carries, and only those"

    # A tree without the step's record was installed another way: it is not
    # the step's to remove, so nothing advises removing it.
    HNS4B="$root/hns4b"; mkdir -p "$HNS4B"
    run ns4b_seed "$HNS4B"
    fake_ns4b="$root/fake-net-setup-root-4b"
    mkdir -p "$fake_ns4b/$cls_tree/classifier-table"
    FINALIZE_INSTALL_ROOT="$fake_ns4b"
    run ns4b_run "$HNS4B" --uninstall
    FINALIZE_INSTALL_ROOT=
    check 0 "$rc" "uninstall with an unrecorded classifier tree exits 0"
    want_err "an unrecorded classifier tree is not advised for removal" \
        grep -q "classifier tree" "$OUT"
    apply_remedies 0
    want_ok "an unrecorded classifier tree stays" test -d "$fake_ns4b/$cls_tree/classifier-table"

    # A tree something still holds stays, and so does its record: the record
    # goes only once the tree has. The remedy's failure is counted here and
    # then taken back out of the tally.
    HNS4C="$root/hns4c"; mkdir -p "$HNS4C"
    run ns4c_seed "$HNS4C"
    fake_ns4c="$root/fake-net-setup-root-4c"
    mkdir -p "$fake_ns4c/$cls_tree/daemon" "$fake_ns4c/var/lib/minimal"
    printf 'held\n' >"$fake_ns4c/$cls_tree/daemon/held"
    : >"$fake_ns4c/var/lib/minimal/finalize-install-classifier"
    FINALIZE_INSTALL_ROOT="$fake_ns4c"
    run ns4c_run "$HNS4C" --uninstall
    FINALIZE_INSTALL_ROOT=
    _h_pass=$pass; _h_fail=$fail
    apply_remedies 0 >/dev/null 2>&1
    _h_failed=$((fail - _h_fail))
    pass=$_h_pass; fail=$_h_fail
    check 1 "$_h_failed" "the tree's remedy fails while the tree is held"
    want_ok "a held tree keeps its record" \
        test -f "$fake_ns4c/var/lib/minimal/finalize-install-classifier"

    # The QUIC block helper and its sudoers rule, on their own: they are found,
    # named in the list, and the printed remedy removes both.
    HNS4D="$root/hns4d"; mkdir -p "$HNS4D"
    run ns4d_seed "$HNS4D"
    fake_ns4d="$root/fake net root-4d \$HOME"
    qb_files="usr/local/lib/minimal/quic443-leaf etc/sudoers.d/minimal-quic443-leaf"
    for f in $qb_files; do
        mkdir -p "$fake_ns4d/$(dirname "$f")"
        printf 'helper\n' >"$fake_ns4d/$f"
    done
    FINALIZE_INSTALL_ROOT="$fake_ns4d"
    run ns4d_run "$HNS4D" --uninstall
    FINALIZE_INSTALL_ROOT=
    check 0 "$rc" "uninstall with only the QUIC block helper exits 0"
    want_ok "the uninstall names the QUIC block helper and its sudoers rule" \
        grep -q "still installed on this host.*the QUIC block helper and its sudoers rule (/usr/local/lib/minimal/quic443-leaf)" "$OUT"
    want_err "the QUIC block helper is not called a classifier unit" \
        grep -q "classifier units" "$OUT"
    want_ok "non-interactive uninstall never elevates (the helper survives)" \
        test -f "$fake_ns4d/usr/local/lib/minimal/quic443-leaf"
    apply_remedies 1
    for f in $qb_files; do
        want_err "the printed remedy removes $f" test -e "$fake_ns4d/$f"
    done

    # The kvm group membership, by its record.
    HNS5="$root/hns5"; mkdir -p "$HNS5"
    run ns5_seed "$HNS5"
    fake_ns5="$root/fake net root-5 \$HOME"
    mkdir -p "$fake_ns5/var/lib/minimal"
    printf 'alice\n' >"$fake_ns5/var/lib/minimal/finalize-install-kvm-group"
    FINALIZE_INSTALL_ROOT="$fake_ns5"
    run ns5_run "$HNS5" --uninstall
    FINALIZE_INSTALL_ROOT=
    check 0 "$rc" "uninstall with the kvm record exits 0"
    want_ok "the kvm membership is advised" \
        grep -q "still installed on this host.*kvm group membership" "$OUT"
    want_ok "non-interactive uninstall never elevates (the record survives)" \
        test -f "$fake_ns5/var/lib/minimal/finalize-install-kvm-group"
    apply_remedies 1
    want_err "the printed remedy removes the kvm record" \
        test -e "$fake_ns5/var/lib/minimal/finalize-install-kvm-group"
    want_ok "the remedy takes the recorded membership back" \
        grep -qx "gpasswd -d alice kvm" "$remedy_calls"

    # The TPM device group membership, by its record: the group and the user.
    HNS5T="$root/hns5t"; mkdir -p "$HNS5T"
    run ns5t_seed "$HNS5T"
    fake_ns5t="$root/fake net root-5t \$HOME"
    mkdir -p "$fake_ns5t/var/lib/minimal"
    printf 'tss alice\n' >"$fake_ns5t/var/lib/minimal/finalize-install-tpm-group"
    FINALIZE_INSTALL_ROOT="$fake_ns5t"
    run ns5t_run "$HNS5T" --uninstall
    FINALIZE_INSTALL_ROOT=
    check 0 "$rc" "uninstall with the TPM group record exits 0"
    want_ok "the TPM device group membership is advised" \
        grep -q "still installed on this host.*TPM device group membership" "$OUT"
    want_ok "non-interactive uninstall never elevates (the TPM record survives)" \
        test -f "$fake_ns5t/var/lib/minimal/finalize-install-tpm-group"
    apply_remedies 1
    want_err "the printed remedy removes the TPM group record" \
        test -e "$fake_ns5t/var/lib/minimal/finalize-install-tpm-group"
    want_ok "the remedy takes the recorded TPM group membership back" \
        grep -qx "gpasswd -d alice tss" "$remedy_calls"

    # Everything at once, an unrecorded profile included: one advisory, one list.
    HNS6="$root/hns6"; mkdir -p "$HNS6"
    run ns6_seed "$HNS6"
    fake_aa6="$root/fake-apparmor.d-6"; mkdir -p "$fake_aa6/tunables"
    printf 'profile\n' >"$fake_aa6/minimald"
    fake_ns6="$root/fake-net-setup-root-6"
    mkdir -p "$fake_ns6/$cls_tree/classifier-table"
    all_files="$ns_files $cls_files var/lib/minimal/finalize-install-kvm-group"
    for f in $all_files; do
        mkdir -p "$fake_ns6/$(dirname "$f")"
        printf 'alice\n' >"$fake_ns6/$f"
    done
    APPARMOR_DIR="$fake_aa6"; FINALIZE_INSTALL_ROOT="$fake_ns6"
    run ns6_run "$HNS6" --uninstall
    APPARMOR_DIR=; FINALIZE_INSTALL_ROOT=
    check 0 "$rc" "uninstall with every artifact exits 0"
    check 1 "$(grep -c "still installed on this host" "$OUT")" "one advisory covers everything found"
    for item in "host DNS setup" "system AppArmor profile" "classifier units" "classifier tree" "kvm group membership"; do
        want_ok "the one advisory lists: $item" grep -q "still installed on this host.*$item" "$OUT"
    done
    for f in $all_files "$cls_tree/classifier-table"; do
        want_ok "non-interactive uninstall leaves $f in place" test -e "$fake_ns6/$f"
    done
    want_ok "non-interactive uninstall leaves the system profile in place" \
        test -f "$fake_aa6/minimald"
    apply_remedies 6
    for f in $all_files "$cls_tree" usr/local/lib/minimal run/minimal; do
        want_err "the printed remedies remove $f" test -e "$fake_ns6/$f"
    done
    want_err "the printed remedies remove the system profile" \
        test -e "$fake_aa6/minimald"
}

# --- The finalize-install offer (NET-122) -------------------------------------
# At the end of an install the installer runs the just-installed `min`'s probe
# once (`finalize-install --show --script`: the summary on stderr, the script
# on stdout only while some item is missing) and, while something is missing,
# shows the summary and offers the step. The stub `min` the mock bucket ships
# answers from files under the home (see write_min_stub) and records every
# invocation in $HOME/finalize.calls, so each case asserts what ran and with
# which arguments. The probe is the first `finalize-install` call every run
# makes, so the calls file is the whole story of a run.

fi_probe="finalize-install --show --script"
# The question names the command a yes runs (#4003): fi_prompt is its tail,
# after the installed `min`.
fi_prompt="finalize-install now? It asks sudo for your password. [Y/n]"
fi_status="install status on this machine"
# The card line of a missing item: the probe's words, saying it needs setup,
# with no mark in a pipe.
fi_item="  Needs setup: the private sandbox every box runs in"
# The real command's closing lines (finalize_install.rs PICKED_UP, NEEDS_LOGIN).
fi_picked_up="Running boxes pick this up on their next start."
fi_needs_login="KVM group membership starts at your next login: log out and back in, or restart the daemon from a new login."

# The harness bindir is never on the installer's PATH unless BIN_ON_PATH says
# so, so every printed command names the installed `min` by its path (the
# harness paths hold no character a shell reads, so min_word leaves them
# unquoted): fi_min <home> is that spelling, fi_pointer <home> the file
# route built on it.
fi_min()     { printf '%s/bin/min' "$1"; }
# shellcheck disable=SC2016 # the line is printed for the user to run, not expanded here
fi_pointer() { printf '    f=$(mktemp) && %s finalize-install --show --script > "$f" && sudo sh "$f"' "$(fi_min "$1")"; }
# fi_preview <home>: the line before the question that says how to read the
# script first; fi_later <home>: the pointer after a no.
fi_preview() { printf '  To read the script it runs as root first: %s finalize-install --show --script' "$(fi_min "$1")"; }
fi_later() { printf '  To finish setup later, run: %s finalize-install' "$(fi_min "$1")"; }
# The file route's tail, the one fragment every spelling of it shares.
# shellcheck disable=SC2016 # printed, not expanded
fi_route='sudo sh "$f"'

# fi_summary <home> [label] — mark <home>'s stub as a host with a missing item,
# with the summary the real command prints for one: a ✗ line and its facts.
fi_summary() {
    printf '%s:\n  ✗ %s\n      today: %s\n      this step: %s\n' "$fi_status" \
        "${2:-the private sandbox every box runs in}" \
        "no box can start on this machine" \
        "installs a profile for minimald alone" >"$1/finalize.summary"
}

case_installer_offers_finalize_install_on_a_tty() {
    # On a terminal, a host that lacks a step sees the summary and the offer,
    # and Enter — the default — runs `min finalize-install` once, with no
    # arguments. The run prints the summary again on its stdout before it
    # elevates, then its closing lines (the stub does too); the installer
    # shows only the lines the probe's summary did not, so the status block
    # appears exactly once and the closing lines reach the operator. The
    # probe's own warnings are not the summary and never reach the output.
    HF1="$root/hf1"; mkdir -p "$HF1"
    fi_summary "$HF1"
    printf '%s\n' "$fi_picked_up" "$fi_needs_login" >"$HF1/finalize.closing"
    printf '\n' >"$root/tty-enter"
    TTY_FILE="$root/tty-enter"
    run fi_enter "$HF1"
    TTY_FILE=
    check 0 "$rc" "an install that offers the step exits 0"
    want_err "the card leaves out the summary's heading" grep -q "$fi_status" "$OUT"
    want_ok "the missing item is shown with the probe's words" grep -qxF "$fi_item" "$OUT"
    want_ok "the missing item's facts follow it" grep -qF "today: no box can start on this machine" "$OUT"
    check 1 "$(grep -cF "Needs setup:" "$OUT")" "the item appears once, not again from the run"
    check 1 "$(grep -cF "$fi_picked_up" "$OUT")" "the run's closing line is shown, once"
    check 1 "$(grep -cF "$fi_needs_login" "$OUT")" "a kvm group join's next-login line is shown, once"
    want_err "the probe's warnings are not shown" grep -q "skipping VM" "$OUT"
    want_ok "the question names the command a yes runs (#4003)" \
        grep -qF "  Run $(fi_min "$HF1") $fi_prompt" "$OUT"
    want_ok "the question says how to read the root script first (#4003)" \
        grep -qxF "$(fi_preview "$HF1")" "$OUT"
    want_err "no line tells the user to run the step the question offers (#4003)" \
        grep -qF "To replace it" "$OUT"
    check "$fi_probe
finalize-install" "$(cat "$HF1/finalize.calls")" \
        "the probe runs once and Enter runs the step once, with no arguments"
    want_err "no pointer when the step ran" grep -qF "To finish setup" "$OUT"
    want_card_last "the card follows the offer (R10.4)"

    # An explicit yes is the same as Enter.
    HF2="$root/hf2"; mkdir -p "$HF2"
    fi_summary "$HF2"
    printf 'y\n' >"$root/tty-y"
    TTY_FILE="$root/tty-y"
    run fi_yes "$HF2"
    TTY_FILE=
    check 0 "$rc" "a confirmed offer exits 0"
    want_ok "y runs the step" grep -qx "finalize-install" "$HF2/finalize.calls"

    # macOS is a first-class host: every daemon there is VM-backed, and the
    # probe reports the names item (resolver link, answerer unit, reserved
    # range). The offer works the same way.
    HF3="$root/hf3"; mkdir -p "$HF3"
    fi_summary "$HF3" "DNS names for boxes (<box>.min.internal) in every program on this machine"
    PLAT_S=Darwin; PLAT_M=arm64
    TTY_FILE="$root/tty-enter"
    run fi_darwin "$HF3"
    TTY_FILE=
    PLAT_S=Linux; PLAT_M=x86_64
    check 0 "$rc" "darwin: an install that offers the step exits 0"
    want_ok "darwin: the names item is shown" \
        grep -qxF "  Box names (<box>.min.internal) need a one-time setup." "$OUT"
    want_ok "darwin: the offer is made" grep -qF "$fi_prompt" "$OUT"
    want_ok "darwin: Enter runs the step" grep -qx "finalize-install" "$HF3/finalize.calls"

    # A step that fails is reported with a retry pointer that names the
    # installed `min` by path (the bin dir is not on PATH in this shell yet),
    # and the installer still exits 0: Minimal is installed either way.
    HF4="$root/hf4"; mkdir -p "$HF4"
    fi_summary "$HF4"
    printf '1\n' >"$HF4/finalize.run.status"
    TTY_FILE="$root/tty-enter"
    run fi_failed "$HF4"
    TTY_FILE=
    check 0 "$rc" "a failed step does not fail the install"
    want_ok "a failed step says so in words, with no mark in a pipe" \
        grep -q "^  Setup did not finish\." "$OUT"
    want_ok "the run's own error reaches the operator" \
        grep -qF "the script exited with status 1" "$OUT"
    want_err "the run's repeated warnings do not" grep -q "skipping VM" "$OUT"
    want_ok "a failed step points at the retry by path" \
        grep -qF "To try again, run: $(fi_min "$HF4") finalize-install" "$OUT"
    want_card_last "the card follows a failed step (R10.4)"
}

case_installer_prints_the_pointer_when_declined_or_without_tty() {
    # Declining leaves the host as it is and prints the pointer: the spec's
    # line and, under it, the file route for a caller without a terminal,
    # both naming the installed `min` by path since the bin dir is not on
    # PATH in this shell yet.
    HF5="$root/hf5"; mkdir -p "$HF5"
    fi_summary "$HF5"
    printf 'n\n' >"$root/tty-n"
    TTY_FILE="$root/tty-n"
    run fi_declined "$HF5"
    TTY_FILE=
    check 0 "$rc" "a declined offer exits 0"
    want_ok "the offer was made" grep -qF "$fi_prompt" "$OUT"
    want_ok "declining names the command that finishes later, naming min by path (#4003)" \
        grep -qF "$(fi_later "$HF5")" "$OUT"
    want_err "declining on a terminal does not print the route for a shell without one" \
        grep -qF "$fi_route" "$OUT"
    check "$fi_probe" "$(cat "$HF5/finalize.calls")" "declining runs nothing but the probe"
    want_card_last "the card follows the pointer (R10.4)"

    # No terminal to ask on (`curl … | sh` in CI, a non-interactive shell):
    # the summary and the pointer, no question, no wait.
    HF6="$root/hf6"; mkdir -p "$HF6"
    fi_summary "$HF6"
    run fi_notty "$HF6"
    check 0 "$rc" "an install without a terminal exits 0"
    want_ok "without a terminal the missing item is still shown" grep -qxF "$fi_item" "$OUT"
    want_err "nothing is asked without a terminal" grep -qF "$fi_prompt" "$OUT"
    want_err "without a terminal no preview line for a question it does not ask" \
        grep -qF "To read the script" "$OUT"
    want_ok "without a terminal the card says what the line does" grep -qx "  To finish setup, run:" "$OUT"
    want_ok "without a terminal the file route is printed, exactly" \
        grep -qxF "$(fi_pointer "$HF6")" "$OUT"
    check 1 "$(grep -cF "$fi_route" "$OUT")" "the pointer is printed once"
    check "$fi_probe" "$(cat "$HF6/finalize.calls")" "without a terminal nothing but the probe runs"
    want_card_last "the card follows the pointer without a terminal (R10.4)"

    # Once the bin dir is on PATH (a rerun from a shell the rc hook reached),
    # the printed commands say `min` bare, as the spec writes them.
    HF6B="$root/hf6b"; mkdir -p "$HF6B"
    fi_summary "$HF6B"
    BIN_ON_PATH=1
    run fi_notty_onpath "$HF6B"
    BIN_ON_PATH=
    # shellcheck disable=SC2016 # the line is printed for the user to run, not expanded here
    want_ok "with the bin dir on PATH the file route names min bare" \
        grep -qxF '    f=$(mktemp) && min finalize-install --show --script > "$f" && sudo sh "$f"' "$OUT"

    # Another `min` earlier on PATH than the bin dir: a bare `min` in the
    # card would preview that binary's root script while a yes runs the
    # installed one. Every command the card shows for the step names the
    # installed `min` by path: the preview, the question, the later line and
    # the file route. The decoy never runs.
    decoy="$root/decoy-bin"; mkdir -p "$decoy"
    printf '#!/bin/sh\necho decoy-min-ran >>"%s/decoy.calls"\n' "$root" >"$decoy/min"
    chmod +x "$decoy/min"
    HF6D="$root/hf6d"; mkdir -p "$HF6D"
    fi_summary "$HF6D"
    EXTRA_BIN="$decoy"; BIN_ON_PATH=1; TTY_FILE="$root/tty-n"
    run fi_decoy_declined "$HF6D"
    TTY_FILE=
    check 0 "$rc" "an install with a decoy min earlier on PATH exits 0"
    want_ok "with a decoy min, the preview names the installed min" \
        grep -qxF "$(fi_preview "$HF6D")" "$OUT"
    want_ok "with a decoy min, the question names the installed min" \
        grep -qF "  Run $(fi_min "$HF6D") $fi_prompt" "$OUT"
    want_ok "with a decoy min, the later line names the installed min" \
        grep -qF "$(fi_later "$HF6D")" "$OUT"
    want_err "with a decoy min, no card command names min bare" \
        grep -qE "(first: | run: |Run )min finalize-install" "$OUT"
    run fi_decoy_notty "$HF6D"
    EXTRA_BIN=; BIN_ON_PATH=
    want_ok "with a decoy min, the file route names the installed min" \
        grep -qxF "$(fi_pointer "$HF6D")" "$OUT"
    want_err "the decoy min never runs" test -e "$root/decoy.calls"
}

case_installer_does_not_prompt_on_a_finished_host() {
    # A host that needs nothing completes without the offer, the summary or
    # the pointer: the receipt and the card, as before. Even with a terminal
    # to ask on.
    HF7="$root/hf7"; mkdir -p "$HF7"
    TTY_FILE="$root/tty-enter"
    run fi_finished "$HF7"
    TTY_FILE=
    check 0 "$rc" "a finished host exits 0"
    want_err "a finished host is not asked" grep -qF "$fi_prompt" "$OUT"
    want_err "a finished host sees no setup line" grep -qE "$fi_status|Needs setup" "$OUT"
    want_err "a finished host sees no pointer" grep -qF "To finish setup" "$OUT"
    check "$fi_probe" "$(cat "$HF7/finalize.calls")" "a finished host runs only the probe"
    want_card_last "the card is the parting block on a finished host (R10.4)"

    # A host whose only open item waits on a daemon (the names item, on every
    # fresh install) has nothing the step can run yet: the summary — the line
    # the real command renders for a waiting item — and when to come back, but
    # no question and no pointer to a step that would run nothing, even with a
    # terminal.
    HF8="$root/hf8"; mkdir -p "$HF8"
    printf '%s:\n  ✓ the private sandbox every box runs in\n  ✗ DNS names for boxes (<box>.min.internal) in every program on this machine — waiting on a daemon (no daemon is reachable to report the port its DNS service listens on)\n' \
        "$fi_status" >"$HF8/finalize.waiting"
    TTY_FILE="$root/tty-enter"
    run fi_waiting "$HF8"
    TTY_FILE=
    check 0 "$rc" "a waiting host exits 0"
    want_ok "a waiting host is told box names need one more step" \
        grep -qxF "  Box names (<box>.min.internal) need one more step." "$OUT"
    want_err "the card names no daemon" grep -qi "daemon" "$OUT"
    want_err "a waiting item is not called a missing one" grep -qF "Needs setup" "$OUT"
    want_err "a waiting host is not asked" grep -qF "$fi_prompt" "$OUT"
    want_err "a waiting host gets no pointer" grep -qF "$fi_route" "$OUT"
    want_ok "a waiting host is told the step to take, as a -> line" \
        grep -qxF "    -> after your first min, run $(fi_min "$HF8") finalize-install" "$OUT"
    check "$fi_probe" "$(cat "$HF8/finalize.calls")" "a waiting host runs only the probe"
    want_card_last "the card follows the waiting note (R10.4)"

    # A host whose only open item no script can fix (`cannot`) sees the
    # summary, which names the cause, and nothing else: no question, no
    # pointer, no come-back note.
    HF8C="$root/hf8c"; mkdir -p "$HF8C"
    printf '%s:\n  ✓ DNS names for boxes (<box>.min.internal) in every program on this machine\ncan'"'"'t do on this machine:\n  ✗ the private sandbox every box runs in — user namespaces are disabled on this machine (user.max_user_namespaces is 0 or missing), and no profile can turn them on\n' \
        "$fi_status" >"$HF8C/finalize.cannot"
    TTY_FILE="$root/tty-enter"
    run fi_cannot "$HF8C"
    TTY_FILE=
    check 0 "$rc" "a cannot-only host exits 0"
    want_ok "a cannot-only host sees the cause" grep -qF "can't do on this machine:" "$OUT"
    want_err "a cannot-only host is not asked" grep -qF "$fi_prompt" "$OUT"
    want_err "a cannot-only host gets no pointer" grep -qF "finalize-install" "$OUT"
    check "$fi_probe" "$(cat "$HF8C/finalize.calls")" "a cannot-only host runs only the probe"

    # A `min` that cannot answer the probe (too old to know the command) adds
    # nothing either: the installer stays silent rather than guess.
    HF9="$root/hf9"; mkdir -p "$HF9"
    fi_summary "$HF9"
    printf '2\n' >"$HF9/finalize.show.status"
    run fi_oldmin "$HF9"
    check 0 "$rc" "a min that cannot probe does not fail the install"
    want_err "a failed probe asks nothing" grep -qF "$fi_prompt" "$OUT"
    want_err "a failed probe prints no pointer" grep -qF "$fi_route" "$OUT"
    want_err "a failed probe's stderr is hidden" grep -q "unrecognized subcommand" "$OUT"
    check "$fi_probe" "$(cat "$HF9/finalize.calls")" "a failed probe is the run's only call"
}

case_installer_offers_finalize_install_for_a_stale_answerer() {
    # An upgrade that ships a new minzoned leaves the installed DNS service on
    # the old root-owned copy. The probe reports the stale copy as a missing
    # names item with a script that copies this release's minzoned, and the
    # installer names the stale copy and offers the step on a terminal: Enter
    # runs `min finalize-install`, which replaces the copy.
    fi_stale_line="DNS names for boxes (<box>.min.internal) in every program on this machine"
    fi_stale_fact="the installed DNS service runs a different minzoned than the one this version of Minimal ships; this step replaces it with this machine's own copy"
    fi_stale_named="  Box names (<box>.min.internal) need a one-time update."
    fi_stale_why="    Your DNS helper comes from another Minimal release."
    fi_stale_summary() {
        printf '%s:\n  ✗ %s\n      today: %s\n      this step: %s\n' "$fi_status" \
            "$fi_stale_line" "$fi_stale_fact" \
            "configures this machine's DNS (systemd-resolved) to send *.min.internal lookups to Minimal's DNS service on 127.0.0.1:7656 at every boot and installs that service" \
            >"$1/finalize.summary"
    }
    # fi_copy_script <home> <source> — a probe script that copies <source>,
    # as the real step's copy line names it.
    fi_copy_script() {
        # shellcheck disable=SC2016 # the script's own $t, not expanded here
        printf '#!/bin/sh\ninstall -m 0755 -o root -g root "%s" "$t"\n' "$2" >"$1/finalize.script"
    }
    HF10="$root/hf10"; mkdir -p "$HF10"
    fake_stale="$root/fake-stale-root"
    mkdir -p "$fake_stale/usr/local/lib/minimal"
    printf 'an-older-answerer-body\n' >"$fake_stale/usr/local/lib/minimal/minzoned"
    fi_stale_summary "$HF10"
    fi_copy_script "$HF10" "$HF10/bin/minzoned"
    FINALIZE_INSTALL_ROOT="$fake_stale"
    TTY_FILE="$root/tty-enter"
    printf '\n' >"$TTY_FILE"
    run fi_stale "$HF10"
    TTY_FILE=
    check 0 "$rc" "an install over a stale DNS service exits 0"
    want_err "the card does not repeat the probe's facts for box names" grep -qF "$fi_stale_fact" "$OUT"
    want_ok "the stale copy is named as an update" grep -qxF "$fi_stale_named" "$OUT"
    want_ok "the reason is a sentence of its own" grep -qxF "$fi_stale_why" "$OUT"
    want_err "no line tells the user to run the step the question offers (#4003)" \
        grep -qF "To replace it" "$OUT"
    want_ok "the installer offers the step, by name" \
        grep -qF "  Run $(fi_min "$HF10") $fi_prompt" "$OUT"
    check "$fi_probe
finalize-install" "$(cat "$HF10/finalize.calls")" \
        "the probe runs once and Enter runs the step that replaces the copy"
    want_card_last "the card follows the offer over a stale copy (R10.4)"

    # The probe offers a script that does not copy minzoned: the run would
    # not replace the copy, so the installer does not say it does.
    HF13="$root/hf13"; mkdir -p "$HF13"
    fi_stale_summary "$HF13"
    run fi_stale_no_copy "$HF13"
    check 0 "$rc" "a stale copy with a script that carries no copy exits 0"
    want_ok "the item is shown as a setup" \
        grep -qxF "  Box names (<box>.min.internal) need a one-time setup." "$OUT"
    want_err "no replace line without the copy" grep -qF "$fi_stale_named" "$OUT"
    want_err "no replace command without the copy" grep -qF "To replace it" "$OUT"

    # When the probe has no script to offer (it waits on a daemon), a run of
    # `min finalize-install` carries no replace step either: the installer
    # keeps the come-back note and does not name a replace.
    HF11="$root/hf11"; mkdir -p "$HF11"
    printf '%s:\n  ✗ %s — waiting on a daemon (no daemon answered within 5s)\n' \
        "$fi_status" "$fi_stale_line" >"$HF11/finalize.waiting"
    TTY_FILE="$root/tty-enter"
    run fi_stale_waiting "$HF11"
    TTY_FILE=
    check 0 "$rc" "a waiting host with a stale copy exits 0"
    want_ok "the come-back note is kept" \
        grep -qxF "    -> after your first min, run $(fi_min "$HF11") finalize-install" "$OUT"
    want_err "no replace line while waiting" grep -qF "$fi_stale_named" "$OUT"
    want_err "no replace command while waiting" grep -qF "To replace it" "$OUT"
    check "$fi_probe" "$(cat "$HF11/finalize.calls")" "a waiting host with a stale copy runs only the probe"

    # The same bytes on both sides are no stale copy: the offer stays, with
    # no replace line.
    HF12="$root/hf12"; mkdir -p "$HF12"
    cp "$mock/versions/v1/minzoned-linux-amd64" "$fake_stale/usr/local/lib/minimal/minzoned"
    fi_stale_summary "$HF12"
    fi_copy_script "$HF12" "$HF12/bin/minzoned"
    run fi_current "$HF12"
    FINALIZE_INSTALL_ROOT=
    check 0 "$rc" "a host with the current copy exits 0"
    want_err "a current copy is not named" grep -qF "$fi_stale_named" "$OUT"

    # macOS: the copy lives in the app bundle, and the step copies the bundle.
    HF14="$root/hf14"; mkdir -p "$HF14"
    fake_dstale="$root/fake-darwin-stale-root"
    mkdir -p "$fake_dstale/Library/PrivilegedHelperTools/Minimal.app/Contents/MacOS"
    printf 'an-older-answerer-body\n' \
        >"$fake_dstale/Library/PrivilegedHelperTools/Minimal.app/Contents/MacOS/minzoned"
    fi_stale_summary "$HF14"
    fi_copy_script "$HF14" "$HF14/bin/Minimal.app/Contents/MacOS/minzoned"
    FINALIZE_INSTALL_ROOT="$fake_dstale"
    PLAT_S=Darwin; PLAT_M=arm64
    run fi_darwin_stale "$HF14"
    check 0 "$rc" "darwin: an install over a stale DNS service exits 0"
    want_ok "darwin: the stale copy is named" grep -qF "$fi_stale_named" "$OUT"
    want_ok "darwin: without a terminal the line that replaces it is printed" \
        grep -qxF "$(fi_pointer "$HF14")" "$OUT"

    # macOS, waiting on a daemon: the come-back note, no replace line.
    HF15="$root/hf15"; mkdir -p "$HF15"
    printf '%s:\n  ✗ %s — waiting on a daemon (no daemon answered within 5s)\n' \
        "$fi_status" "$fi_stale_line" >"$HF15/finalize.waiting"
    run fi_darwin_stale_waiting "$HF15"
    PLAT_S=Linux; PLAT_M=x86_64
    FINALIZE_INSTALL_ROOT=
    check 0 "$rc" "darwin: a waiting host with a stale copy exits 0"
    want_ok "darwin: the come-back note is kept" grep -qF "after your first" "$OUT"
    want_err "darwin: no replace line while waiting" grep -qF "$fi_stale_named" "$OUT"
}

case_installer_offers_finalize_install_for_out_of_date_box_rules() {
    # An upgrade on a machine whose box network rules an older release
    # installed: the probe reports the rules item as missing with the reason.
    # The card says the box network rules need an update, keeps the probe's
    # reason, and offers `min finalize-install`, which Enter runs.
    fi_rules_line="deny-all egress enforcement for boxes that share this machine's address (--network host_ip with --deny-all-egress)"
    fi_rules_fact="the box network rules on this machine are missing their 0.9 version, so a box that shares this machine's address can still reach link-local and 100.64.0.0/10 addresses. Run min finalize-install to update them."
    fi_rules_named="  Box network rules (--network host_ip) need an update."
    # fi_rules_summary <home> <today> — a probe summary with the rules item
    # missing for <today>.
    fi_rules_summary() {
        printf '%s:\n  ✗ %s\n      today: %s\n      this step: %s\n' "$fi_status" \
            "$fi_rules_line" "$2" \
            "installs the cgroup tree and packet filter that enforce deny-all egress" \
            >"$1/finalize.summary"
        printf '#!/bin/sh\nnft -f /usr/local/lib/minimal/classifier.nft\n' >"$1/finalize.script"
    }
    HF16="$root/hf16"; mkdir -p "$HF16"
    fi_rules_summary "$HF16" "$fi_rules_fact"
    TTY_FILE="$root/tty-enter"
    printf '\n' >"$TTY_FILE"
    run fi_old_rules "$HF16"
    TTY_FILE=
    check 0 "$rc" "an install over out-of-date box network rules exits 0"
    want_ok "the card names the box network rules" grep -qxF "$fi_rules_named" "$OUT"
    want_err "the rules item is not called a setup" grep -qF "Needs setup: $fi_rules_line" "$OUT"
    want_ok "the probe's reason follows" grep -qF "today: $fi_rules_fact" "$OUT"
    want_ok "the installer offers the step, by name" \
        grep -qF "  Run $(fi_min "$HF16") $fi_prompt" "$OUT"
    check "$fi_probe
finalize-install" "$(cat "$HF16/finalize.calls")" \
        "the probe runs once and Enter runs the step that updates the rules"
    want_card_last "the card follows the offer over out-of-date rules"

    # Rules made for DNS servers that changed are out of date too.
    HF17="$root/hf17"; mkdir -p "$HF17"
    fi_rules_summary "$HF17" "the DNS servers in /etc/resolv.conf changed after the box network rules were installed, so the rules admit DNS to the old servers. Run min finalize-install to update them."
    run fi_dns_rules "$HF17"
    check 0 "$rc" "an install over rules for old DNS servers exits 0"
    want_ok "rules for old DNS servers are named as an update" grep -qxF "$fi_rules_named" "$OUT"

    # The same item missing for another reason is a setup, not an update.
    HF18="$root/hf18"; mkdir -p "$HF18"
    fi_rules_summary "$HF18" "deny-all egress is not enforced for boxes that share this machine's address: the step that enforces it is not installed, or did not finish"
    run fi_no_rules "$HF18"
    check 0 "$rc" "an install with no rules installed exits 0"
    want_err "missing rules are not called an update" grep -qF "$fi_rules_named" "$OUT"
    want_ok "missing rules are a setup" grep -qxF "  Needs setup: $fi_rules_line" "$OUT"

    # Only the rules item's facts count: another item whose fact names the
    # box network rules leaves a missing rules item a setup.
    HF19="$root/hf19"; mkdir -p "$HF19"
    printf '%s:\n  ✗ %s\n      today: %s\n  ✗ %s\n      today: %s\n' "$fi_status" \
        "kvm access" "the box network rules need a kvm group" \
        "$fi_rules_line" "deny-all egress is not enforced for boxes that share this machine's address" \
        >"$HF19/finalize.summary"
    printf '#!/bin/sh\nnft -f /usr/local/lib/minimal/classifier.nft\n' >"$HF19/finalize.script"
    run fi_other_item "$HF19"
    check 0 "$rc" "an install with the phrase under another item exits 0"
    want_err "the phrase under another item is not an update" grep -qF "$fi_rules_named" "$OUT"
    want_ok "the rules item stays a setup" grep -qxF "  Needs setup: $fi_rules_line" "$OUT"
}

case_checksum_mismatch() {
    # --- Unit 5: checksum mismatch (R5.3) --------------------------------------
    # Point the manifest's minimal hash at a wrong value; artifact stays as-is.
    awk '$1=="minimal" && $2=="linux" {$5="deadbeef"} {print}' "$root/good-components" \
        >"$mock/versions/v1/components"
    H2="$root/h2"; mkdir -p "$H2"
    reset_dl
    run mismatch "$H2"
    check 1 "$rc" "checksum mismatch exits non-zero (R5.3)"
    want_ok "mismatch names the failure" grep -q "checksum mismatch" "$OUT"
    want_err "no closing card on a failed install (R10.4)" \
        grep -qE "Minimal .+ is ready" "$OUT"
    want_err "no file installed on mismatch" test -e "$H2/bin/min"
    if ls "$H2/bin/"min.tmp.* >/dev/null 2>&1
    then bad "temp file left behind"; else ok "no .tmp file left (R5.3)"; fi
    cp "$root/good-components" "$mock/versions/v1/components"   # restore
}

case_help_and_usage_errors() {
    # --help prints the options on stdout and exits 0, before any download:
    # it once fetched a release named "--help". An unknown option, in either
    # mode, is a usage error: exit 2, nothing fetched, nothing installed.
    HU="$root/hu"; mkdir -p "$HU"
    : >"$urllog"
    run help "$HU" --help
    check 0 "$rc" "--help exits 0"
    want_ok "--help prints the usage" grep -q "^Usage:" "$OUT"
    want_ok "--help lists -v" grep -qE "^  -v, --verbose " "$OUT"
    want_ok "--help lists the uninstall options" grep -qE "^  --purge " "$OUT"
    want_ok "--help fetches nothing" test ! -s "$urllog"
    want_err "--help installs nothing" test -e "$HU/bin/min"
    _hu_out="$(env -i PATH="$stubbin:/usr/bin:/bin" HOME="$HU" "$SH" "$installer" --help 2>/dev/null)"
    case "$_hu_out" in
        Install*) ok "--help writes the usage to stdout" ;;
        *)        bad "--help writes the usage to stdout" ;;
    esac
    run help_short "$HU" -h
    check 0 "$rc" "-h exits 0"
    run help_after_target "$HU" unstable --help
    check 0 "$rc" "--help after a target exits 0"
    want_ok "--help after a target fetches nothing" test ! -s "$urllog"

    # --help wins wherever it sits, before any other check (R2.1a).
    for _hw in "--bogus --help" "--version --help" "--uninstall --bogus -h" "--force-stop --uninstall --help"; do
        # shellcheck disable=SC2086 # the words are separate arguments on purpose
        run help_wins "$HU" $_hw
        check 0 "$rc" "--help wins in: $_hw"
        want_ok "--help prints the usage in: $_hw" grep -q "^Usage:" "$OUT"
    done
    want_ok "--help after other arguments fetches nothing" test ! -s "$urllog"

    run bogus "$HU" --bogus
    check 2 "$rc" "an unknown option exits 2"
    want_ok "an unknown option is named" grep -qxF "install: the installer has no option --bogus." "$OUT"
    want_ok "an unknown option points at --help" grep -q "with --help" "$OUT"
    want_ok "an unknown option fetches nothing" test ! -s "$urllog"
    run bogus_short "$HU" -x
    check 2 "$rc" "an unknown short option exits 2"
    run late_uninstall "$HU" --force-stop --uninstall
    check 2 "$rc" "--uninstall after another option is a usage error"
    want_ok "--uninstall after another option says where it goes" \
        grep -q "must be the first option" "$OUT"
    want_ok "a misplaced --uninstall fetches nothing" test ! -s "$urllog"

    run u_help "$HU" --uninstall --help
    check 0 "$rc" "--uninstall --help exits 0"
    want_ok "--uninstall --help prints the usage" grep -q "^Usage:" "$OUT"
    run u_bogus "$HU" --uninstall --bogus
    check 2 "$rc" "an unknown uninstall option exits 2"
    want_ok "an unknown uninstall option is named" \
        grep -qxF "install: --uninstall has no option --bogus." "$OUT"
}

case_target_validation() {
    # --- Unit 2: target / version / format validation --------------------------
    H3="$root/h3"; mkdir -p "$H3"
    reset_dl
    run traversal "$H3" "../evil"
    check 1 "$rc" "path-like target exits non-zero (R2.1)"
    check 0 "$(downloads)" "invalid target fetches nothing (R2.1)"

    run emptytarget "$H3" ""
    check 1 "$rc" "empty target exits non-zero (R2.1)"

    # Dot-segment targets pass the charset but would let curl normalize the URL past
    # the bucket prefix; reject them outright, before any fetch.
    for dot in . ..; do
        reset_dl
        run "dottarget" "$H3" "$dot"
        check 1 "$rc" "dot-segment target '$dot' exits non-zero (R2.1)"
        check 0 "$(downloads)" "dot-segment target '$dot' fetches nothing"
    done

    # A compromised pointer resolving to a dot-segment version must also be rejected
    # (before the manifest fetch), not just the char whitelist.
    printf '..\n' >"$mock/dotversion"
    run dotversion "$H3" dotversion
    check 1 "$rc" "dot-segment version from pointer exits non-zero (R2.2)"

    write_manifest 999
    run badformat "$H3"
    check 1 "$rc" "unsupported manifest format exits non-zero (R2.4)"
    want_ok "format error names supported version (R2.4)" grep -q "supports 1" "$OUT"
    write_manifest 1

    # --version names the version directly: no pointer is fetched, so it installs
    # with the pointer file gone (R2.5).
    mv "$mock/stable" "$root/stable.saved"
    HV="$root/hv"; mkdir -p "$HV"
    run version "$HV" --version v1
    check 0 "$rc" "--version installs without a pointer (R2.5)"
    check "$h_minimald" "$(hash_file "$HV/bin/minimald")" "--version installs that version's bytes (R2.5)"
    want_ok "--version names the version, not a target (R2.5)" grep -qx "Minimal v1" "$OUT"
    want_ok "--version records a pinned install, never notified (R6.1b)" \
        grep -qx 'channel = "pinned"' "$HV/xdg-state/minimal/install.toml"
    want_ok "--version is told the install is counted (R6.1b)" out_has "with no release notices for --version"
    want_ok "--version is told what is sent and the switch (R6.1b)" grep -q "MINIMAL_TELEMETRY=0" "$OUT"
    want_ok "--version is told the channel it sends (R6.1b)" out_has "the channel (pinned), version, OS, architecture, install method"
    # `v1` is not a release the card can place by its name, so the card reads
    # the min it installed, which names the item (write_min_stub).
    want_ok "--version with a name the card cannot place reads the installed min (R6.1b)" \
        out_has "and where the install command was copied from (for example, the docs)"
    # A release the card can place is told which of the two it is. The mock
    # serves the same bytes under two more version names.
    ln -s v1 "$mock/versions/0.7.3"
    ln -s v1 "$mock/versions/0.7.4"
    HVO="$root/hvold"; mkdir -p "$HVO"
    run versionold "$HVO" --version 0.7.3
    check 0 "$rc" "--version 0.7.3 installs (R6.1b)"
    want_ok "a release before 0.7.4 is told it sends nothing (R6.1b)" \
        grep -q "min 0.7.3 does not check for updates and sends nothing" "$OUT"
    want_err "a release before 0.7.4 is told only what it does, not what other releases do (R6.1b)" \
        grep -q "0.7.4" "$OUT"
    if grep -q "MINIMAL_TELEMETRY=0" "$OUT"; then
        bad "a release before 0.7.4 is not told of a switch for a request it never makes (R6.1b)"
    else
        ok "a release before 0.7.4 is not told of a switch for a request it never makes (R6.1b)"
    fi
    HVN="$root/hvnew"; mkdir -p "$HVN"
    run versionnew "$HVN" --version 0.7.4
    check 0 "$rc" "--version 0.7.4 installs (R6.1b)"
    want_ok "0.7.4 is told it reports, with no range (R6.1b)" \
        out_has "min reports this install once a day, with no release notices for --version"
    want_ok "0.7.4 is told what it sends (R6.1b)" \
        out_has "the channel (pinned), version, OS, architecture, install method and a random install id."
    want_err "0.7.4 is not told it sends where the install command was copied from, which it does not (R6.1b)" \
        out_has "where the install command was copied from"
    want_ok "0.7.4 is told the switch (R6.1b)" grep -q "MINIMAL_TELEMETRY=0" "$OUT"
    rm "$mock/versions/0.7.3" "$mock/versions/0.7.4"
    # A candidate is named X.Y.Z-<suffix>, which the card does not place by
    # name: the min it installed says what its check sends. One built before
    # the item has the check without it, and one without the check has none.
    for _cv in 0.8.0-rc2 0.7.0-rc1; do
        mkdir -p "$mock/versions/$_cv"
        write_min_stub "$mock/versions/$_cv/minimal-linux-amd64" "$_cv"
        if [ "$_cv" = 0.8.0-rc2 ]; then
            grep -vF 'where the install command was copied from' \
                "$mock/versions/$_cv/minimal-linux-amd64" >"$root/cv.tmp"
        else
            grep -vF -e 'where the install command was copied from' -e 'update.minimal.dev' \
                "$mock/versions/$_cv/minimal-linux-amd64" >"$root/cv.tmp"
        fi
        cat "$root/cv.tmp" >"$mock/versions/$_cv/minimal-linux-amd64"
        _cvh="$(hash_file "$mock/versions/$_cv/minimal-linux-amd64")"
        awk -v h="$_cvh" -v src="versions/$_cv/minimal-linux-amd64" \
            '$1 == "minimal" && $2 == "linux" && $3 == "amd64" { $5 = h; $8 = src } { print }' \
            "$mock/versions/v1/components" >"$mock/versions/$_cv/components"
    done
    HVC="$root/hvrc2"; mkdir -p "$HVC"
    run versionrc2 "$HVC" --version 0.8.0-rc2
    check 0 "$rc" "--version 0.8.0-rc2 installs (R6.1b)"
    want_ok "a candidate whose min has the check is told what it sends (R6.1b)" \
        out_has "version, OS, architecture, install method and a random install id."
    want_err "a candidate whose min sends no origin is not told it does (R6.1b)" \
        out_has "where the install command was copied from"
    HVD="$root/hvrc1"; mkdir -p "$HVD"
    run versionrc1 "$HVD" --version 0.7.0-rc1
    check 0 "$rc" "--version 0.7.0-rc1 installs (R6.1b)"
    want_ok "a candidate whose min has no check is told it sends nothing (R6.1b)" \
        grep -q "min 0.7.0-rc1 does not check for updates and sends nothing" "$OUT"
    rm -rf "$mock/versions/0.8.0-rc2" "$mock/versions/0.7.0-rc1"
    HV2="$root/hv2"; mkdir -p "$HV2"
    run versioneq "$HV2" --force-stop --version=v1
    check 0 "$rc" "--version=VER with another flag installs (R2.5)"
    mv "$root/stable.saved" "$mock/stable"

    reset_dl
    run versiondot "$HV" --version ..
    check 1 "$rc" "dot-segment --version exits non-zero (R2.5)"
    check 0 "$(downloads)" "dot-segment --version fetches nothing (R2.5)"
    run versionbad "$HV" --version 'a/b'
    check 1 "$rc" "--version outside the charset exits non-zero (R2.5)"
    run versionnone "$HV" --version
    check 1 "$rc" "--version without a value exits non-zero (R2.5)"
    run versionflag "$HV" --version --force-stop
    check 1 "$rc" "--version followed by a flag exits non-zero (R2.5)"
    want_ok "a flag is not taken as the version (R2.5)" grep -q "needs a value" "$OUT"
    run versioneqnone "$HV" --version=
    check 1 "$rc" "--version= without a value exits non-zero (R2.5)"
    want_ok "an empty --version= needs a value (R2.5)" grep -q "needs a value" "$OUT"
    run versioneqflag "$HV" --version=--force-stop
    check 1 "$rc" "--version=-FLAG exits non-zero (R2.5)"
    want_ok "a flag is not taken as the --version= value (R2.5)" grep -q "needs a value" "$OUT"
    run versionboth "$HV" unstable --version v1
    check 1 "$rc" "a target plus --version exits non-zero (R2.5)"
    want_ok "the conflict is named (R2.5)" grep -q "not both" "$OUT"
    # go.minimal.dev injects MINIMAL_INSTALL_TARGET_OVERRIDE into every script
    # it serves. `--version` replaces it: no pointer is fetched, and the
    # install is pinned, not on the injected channel.
    HVC="$root/hvchan"; mkdir -p "$HVC"
    TARGET_OVERRIDE=unstable run versionchan "$HVC" --version v1
    check 0 "$rc" "--version under an injected channel installs (R2.5)"
    check "$h_minimald" "$(hash_file "$HVC/bin/minimald")" "--version under an injected channel installs that version's bytes (R2.5)"
    want_err "--version under an injected channel fetches no pointer (R2.5)" grep -q "target 'unstable'" "$OUT"
    want_ok "--version under an injected channel records a pinned install (R2.5)" \
        grep -qx 'channel = "pinned"' "$HVC/xdg-state/minimal/install.toml"
    TARGET_OVERRIDE=unstable run versionchanboth "$HV" unstable --version v1
    check 1 "$rc" "a target plus --version under an injected channel exits non-zero (R2.5)"
    want_ok "the conflict under an injected channel is named (R2.5)" grep -q "not both" "$OUT"
    run versionmissing "$HV" --version v9
    check 1 "$rc" "--version with no staged manifest exits non-zero (R2.5)"
}

case_prefix_resolution() {
    # --- Unit 4: prefix resolution + traversal rejection (R4.1/R4.2) -----------
    # A dest with a `..` component must be rejected, writing nothing.
    awk '$1=="minimal" && $2=="linux" {$7="bin/../../etc/x"} {print}' "$root/good-components" \
        >"$mock/versions/v1/components"
    H4="$root/h4"; mkdir -p "$H4"
    run unsafedest "$H4"
    check 1 "$rc" "unsafe .. dest exits non-zero (R4.2)"
    want_err "traversal wrote nothing (R4.2)" test -e "$H4/etc/x"
    # Absolute subpath likewise.
    awk '$1=="minimal" && $2=="linux" {$7="bin//etc/x"} {print}' "$root/good-components" \
        >"$mock/versions/v1/components"
    run absdest "$H4"
    check 1 "$rc" "absolute dest subpath exits non-zero (R4.2)"
    cp "$root/good-components" "$mock/versions/v1/components"

    # XDG_DATA_HOME steers the `data` prefix (R4.1): a one-off manifest with a
    # single data-prefixed row that applies to this host, asserting where it lands.
    {
        printf '# format: 1\n'
        printf '# c o a v s k d s\n'
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            rootfs linux amd64 v1 "$h_rootfs" file data/rootfs.img versions/v1/rootfs-amd64.img
    } >"$mock/versions/v1/components"
    H5="$root/h5"; mkdir -p "$H5"
    run datadest "$H5"
    check 0 "$rc" "data-prefixed component installs (R4.1)"
    want_ok "data resolves under XDG_DATA_HOME/minimal (R4.1)" \
        test -f "$H5/xdg-data/minimal/rootfs.img"
    cp "$root/good-components" "$mock/versions/v1/components"

    # The `lib` prefix (R4.1) is a bin SIBLING: it resolves to ~/.local/lib with NO
    # `/minimal` suffix (unlike data/state/cache), so a bin/<x> binary reaches a
    # shipped lib/<y> via a `@loader_path/../lib` rpath. XDG_LIB_HOME is unset in the
    # run env, so it must fall back to $HOME/.local/lib. A lib file is also not `bin`,
    # so it must NOT be marked executable.
    {
        printf '# format: 1\n'
        printf '# c o a v s k d s\n'
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            libkrun linux amd64 v1 "$h_rootfs" file lib/libkrun.1.dylib versions/v1/rootfs-amd64.img
    } >"$mock/versions/v1/components"
    H6="$root/h6"; mkdir -p "$H6"
    run libdest "$H6"
    check 0 "$rc" "lib-prefixed component installs (R4.1)"
    want_ok "lib falls back to HOME/.local/lib, no /minimal suffix (R4.1)" \
        test -f "$H6/.local/lib/libkrun.1.dylib"
    want_err "lib component is not marked executable (only bin gets +x)" \
        test -x "$H6/.local/lib/libkrun.1.dylib"
    cp "$root/good-components" "$mock/versions/v1/components"

    # A manifest without the min CLI (data-only) skips completions, non-fatally.
    want_err "completions skipped when min absent: the card claims none (R9.3)" \
        grep -q "Shell completions" "$root/out.datadest"
}

case_install_record() {
    # --- Unit 6: install record (R6.1) + PATH advisory (R6.2) ------------------
    # Reads the record a completed install wrote, so this case seeds its own home
    # rather than inheriting another case's.
    H_IR="$root/hir"; mkdir -p "$H_IR"
    run record_seed "$H_IR"
    check 0 "$rc" "record seed install exits 0"
    record="$H_IR/xdg-state/minimal/installed"
    want_ok "install record lists components (R6.1)" grep -q "minimald" "$record"
    want_ok "install record lists resolved dest (R6.1)" grep -q "$H_IR/bin/minimald" "$record"
    want_ok "install record lists hash (R6.1)" grep -q "$h_minimald" "$record"
    want_ok "symlink row records link:<target> in the hash columns (R6.1)" \
        grep -q "link:min" "$record"

    # bin not on PATH -> advisory printed.
    run advise_off "$H_IR"
    want_ok "PATH advisory printed when bin absent (R6.2)" grep -q "is not on your PATH" "$OUT"
    # bin on PATH -> advisory suppressed. Re-run with bin on PATH via a wrapper env.
    OUT="$root/out.advise_on"
    set +e
    env -i PATH="$stubbin:$H_IR/bin:/usr/bin:/bin" HOME="$H_IR" MINIMAL_BIN="$H_IR/bin" \
        XDG_STATE_HOME="$H_IR/xdg-state" XDG_DATA_HOME="$H_IR/xdg-data" XDG_CACHE_HOME="$H_IR/xdg-cache" \
        MINIMAL_OVERRIDE_INSTALLER_BUCKET="$BUCKET_HOST" \
        STUB_UNAME_S="$PLAT_S" STUB_UNAME_M="$PLAT_M" \
        "$SH" "$installer" >"$OUT" 2>&1
    set -e
    want_err "PATH advisory suppressed when bin present (R6.2)" grep -q "is not on your PATH" "$OUT"
}

# --- Install origin (INA-057, INA-058, INA-063, INA-064, INA-078, INA-093) ---

# origin_line <home> — the install record's origin line, or nothing.
origin_line() {
    grep '^origin' "$1/xdg-state/minimal/install.toml" || true
}

# urls_all_in_bucket — true when the run asked for at least one URL and every
# URL it asked for is under the bucket.
urls_all_in_bucket() {
    [ -s "$urllog" ] || return 1
    ! grep -v "^$BUCKET_HOST/" "$urllog" >/dev/null
}

case_origin_line_is_written_to_the_install_record() {
    HO="$root/ho"; mkdir -p "$HO"
    ORIGIN=docs run origin_docs "$HO"
    unset ORIGIN
    check 0 "$rc" "an install with an origin exits 0 (INA-057)"
    check 'origin = "docs"' "$(origin_line "$HO")" \
        "the origin is written to the install record (INA-057)"
    want_ok "the record keeps its key line beside the origin (INA-057)" \
        grep -qx 'key = "v1"' "$HO/xdg-state/minimal/install.toml"
    want_ok "the record keeps its bin line beside the origin (INA-057)" \
        grep -qxF "bin = '$HO/bin/min'" "$HO/xdg-state/minimal/install.toml"

    # The endpoint serves the origin as line 3 of the script, a plain
    # assignment after the channel line.
    _served="$root/served-install.sh"
    {
        sed -n 1p "$installer"
        printf 'MINIMAL_INSTALL_TARGET_OVERRIDE=stable\nMINIMAL_INSTALL_ORIGIN=gh\n'
        sed 1d "$installer"
    } >"$_served"
    _real_installer="$installer"
    installer="$_served"
    run origin_served "$HO"
    installer="$_real_installer"
    check 0 "$rc" "the served script with an origin line exits 0 (INA-057)"
    check 'origin = "gh"' "$(origin_line "$HO")" \
        "the origin line of the served script is written to the install record (INA-057)"

    _max="$(printf '%064d' 0 | tr 0 a)"
    ORIGIN="$_max" run origin_max "$HO"
    unset ORIGIN
    check "origin = \"$_max\"" "$(origin_line "$HO")" \
        "an origin of 64 characters is written (INA-057)"

    run origin_none "$HO"
    check 0 "$rc" "an install with no origin exits 0 (INA-057)"
    check "" "$(origin_line "$HO")" "an install with no origin writes no origin line (INA-057)"
}

case_bad_origin_is_not_written() {
    HB="$root/hbo"; mkdir -p "$HB"
    _long="$(printf '%065d' 0 | tr 0 a)"
    _n=0
    # shellcheck disable=SC2016 # literal bad values, not expanded here
    for _bad in "" "$_long" "do cs" "a/b" 'a"b' "a'b" 'a$b' 'a\b' "a=b" "a?b" \
        "$(printf 'd\303\251j\303\240')" "$(printf 'a\nb')" "$(printf 'a\033[31m')"; do
        _n=$((_n + 1))
        ORIGIN="$_bad" run "bad_origin_$_n" "$HB"
        unset ORIGIN
        check 0 "$rc" "an install with bad origin #$_n exits 0 (INA-058)"
        check "" "$(origin_line "$HB")" "bad origin #$_n is not written (INA-058)"
        want_ok "bad origin #$_n leaves the record whole (INA-058)" \
            grep -qxF "bin = '$HB/bin/min'" "$HB/xdg-state/minimal/install.toml"
    done
}

case_installer_contacts_only_the_release_bucket() {
    # The script: one bucket, the release bucket, and every download through
    # fetch() under it.
    # shellcheck disable=SC2016 # the script's own text, not expanded here
    want_ok "the default bucket is the release bucket (INA-063)" \
        grep -qF 'BUCKET="${MINIMAL_OVERRIDE_INSTALLER_BUCKET:-https://storage.googleapis.com/minimal-one}"' \
        "$installer"
    # shellcheck disable=SC2016 # expanded by the inner sh and grep, not here
    want_err "every fetch asks for a URL under the bucket (INA-063)" \
        sh -c 'grep -v "^[[:space:]]*#" "$1" | grep -oE "(^|[^_[:alnum:]])fetch \"[^\"]*\"" | grep -v "fetch \"\$BUCKET/" | grep -q .' _ "$installer"
    # The downloader is called only from fetch(): one curl line, one wget line.
    check 1 "$(grep -cE '^[[:space:]]*curl\) curl ' "$installer")" \
        "curl is called only from fetch() (INA-063)"
    check 0 "$(grep -vE '^[[:space:]]*(#|say |curl\) curl )' "$installer" | grep -cE '(^|[;&|(][[:space:]]*)curl ')" \
        "no other line calls curl (INA-063)"
    check 0 "$(grep -vE '^[[:space:]]*(#|say |wget\) wget )' "$installer" | grep -cE '(^|[;&|(][[:space:]]*)wget ')" \
        "no other line calls wget (INA-063)"
    want_err "the script opens no other connection (INA-063)" \
        grep -qE '/dev/(tcp|udp)/|(^|[[:space:]])(nc|ncat|netcat|telnet|socat) |s_client' "$installer"

    # A run: every URL it asks for is under the bucket.
    HC="$root/hcb"; mkdir -p "$HC"
    : >"$urllog"
    ORIGIN=docs run bucket_only "$HC"
    unset ORIGIN
    check 0 "$rc" "the install exits 0 (INA-063)"
    want_ok "the installer asks only the bucket (INA-063)" urls_all_in_bucket
}

case_installer_requests_carry_no_origin() {
    HN="$root/hno"; mkdir -p "$HN"
    # A record from an earlier install holds an origin of its own.
    ORIGIN=prevorigin42 run no_origin_seed "$HN"
    unset ORIGIN
    check 'origin = "prevorigin42"' "$(origin_line "$HN")" "the earlier install recorded its origin"
    : >"$urllog"
    ORIGIN=zzorigin7 run no_origin "$HN"
    unset ORIGIN
    check 0 "$rc" "the install exits 0 (INA-078)"
    want_ok "the run made its requests" test -s "$urllog"
    want_err "no request carries the origin (INA-078)" grep -q zzorigin7 "$urllog"
    want_err "no request carries the recorded origin (INA-078)" grep -q prevorigin42 "$urllog"
    want_err "no request carries the recorded binary path (INA-078)" grep -qF "$HN/bin" "$urllog"
}

case_installer_off_switch_keeps_the_origin_under_opt_in() {
    HF="$root/hfo"; mkdir -p "$HF"
    : >"$urllog"
    TELEMETRY=1 DNT=1 ORIGIN=zzorigin8 run opt_in_dnt "$HF"
    unset TELEMETRY DNT ORIGIN
    check 0 "$rc" "an opted-in install with DO_NOT_TRACK exits 0 (INA-093)"
    want_ok "it asks only the bucket (INA-093)" urls_all_in_bucket
    want_err "no request carries the origin with DO_NOT_TRACK (INA-093)" grep -q zzorigin8 "$urllog"

    : >"$urllog"
    TELEMETRY=1 CI_ENV=true ORIGIN=zzorigin9 run opt_in_ci "$HF"
    unset TELEMETRY CI_ENV ORIGIN
    check 0 "$rc" "an opted-in install with CI exits 0 (INA-093)"
    want_ok "it asks only the bucket (INA-093)" urls_all_in_bucket
    want_err "no request carries the origin with CI (INA-093)" grep -q zzorigin9 "$urllog"
}

# want_origin_item <label> — the closing card of the last run lists the origin
# item with the update check's other items (INA-064).
want_origin_item() {
    want_ok "$1: the card names the item with the other items (INA-064)" \
        out_has "install method, a random install id and where the install command was copied from"
    want_ok "$1: the card gives the docs as the example (INA-064)" \
        out_has "where the install command was copied from (for example, the docs)"
    want_ok "$1: the card says the item names a page or a file (INA-064)" \
        out_has "(for example, the docs), which names a page or a file, not a person or a machine."
}

case_closing_card_lists_the_origin() {
    HK="$root/hko"; mkdir -p "$HK"
    run card_channel "$HK"
    check 0 "$rc" "a channel install exits 0 (INA-064)"
    want_origin_item "a channel install"
    HKV="$root/hkov"; mkdir -p "$HKV"
    run card_pinned "$HKV" --version v1
    check 0 "$rc" "a --version install exits 0 (INA-064)"
    want_origin_item "a --version install"
}

case_preview_install() {
    H_PV="$root/hpreview"; mkdir -p "$H_PV"
    printf 'v1\n' >"$mock/preview"
    # The line that names the target prints only with -v (R10.2).
    VERBOSE=1
    run preview "$H_PV" preview
    VERBOSE=
    check 0 "$rc" "an install from preview exits 0"
    want_ok "an install from preview resolves the preview pointer (R2.1)" grep -q "target 'preview'" "$OUT"
    _im="$H_PV/xdg-state/minimal/install.toml"
    want_ok "install.toml names the preview channel (R6.1b)" grep -qx 'channel = "preview"' "$_im"
    want_ok "install.toml carries the preview pointer (R6.1b)" grep -qx 'key = "v1"' "$_im"
    want_ok "the card names the preview channel (R6.1b)" grep -q "newer preview release" "$OUT"
    rm -f "$mock/preview"
}

case_daemon_stop() {
    # --- Unit 5: pre-upgrade daemon stop (R5.5) --------------------------------
    # The installed `min` (the mock records its `stop` calls to $HOME/stop.calls) is
    # run once, only on a run that actually replaces a file, and only when it was
    # already on disk beforehand.

    # Seed <home> with a completed install, then stage the next run as an upgrade
    # (one stale component) whose on-disk `min` reports live sessions.
    stage_live_upgrade() {
        run "$2_seed" "$1"
        check 0 "$rc" "$2: seed install exits 0"
        printf 'stale\n' >"$1/bin/minimald"
        write_min_stub "$1/bin/min"
        : >"$1/sessions.live"
        rm -f "$1/stop.calls"
    }

    H8="$root/h8"; mkdir -p "$H8"
    run daemonfresh "$H8"
    check 0 "$rc" "fresh install exits 0"
    want_err "fresh install stops no daemon: none installed yet (R5.5)" test -e "$H8/stop.calls"

    # Everything up to date -> nothing replaced -> a healthy daemon is left alone.
    run daemonnoop "$H8"
    check 0 "$rc" "up-to-date rerun exits 0"
    want_err "up-to-date rerun stops no daemon (R5.5)" test -e "$H8/stop.calls"

    # An upgrade (two components stale) stops the daemon before the swap via the
    # min that is on disk now — an older build than the manifest's, still
    # runnable, still able to reach the daemon it started. With no sessions
    # running the graceful stop succeeds, so nothing is forced and nothing is
    # asked. No daemon answers the post-swap version probe here, so the
    # graceful stop is the only one.
    printf 'stale\n' >"$H8/bin/minimald"
    write_min_stub "$H8/bin/min" "previous release"
    run daemonupgrade "$H8"
    check 0 "$rc" "upgrade exits 0"
    want_ok "upgrade runs min stop (R5.5)" test -f "$H8/stop.calls"
    check "stop" "$(cat "$H8/stop.calls")" "stop is called once, gracefully (R5.5)"
    want_err "a graceful stop is never escalated to --force (R5.5)" \
        grep -qx "stop --force" "$H8/stop.calls"
    want_err "no sessions means no question (R5.5)" grep -q "Continue?" "$OUT"

    # Replacing only a data component must NOT stop the daemon: data files (the
    # apparmor profile/tunable/loader) are not executable images, and the running
    # daemon does not serve from them — only bin/lib swaps wedge it (R5.5).
    rm -f "$H8/stop.calls"
    printf 'tampered\n' >"$H8/xdg-data/minimal/apparmor/minimald"
    run daemondataonly "$H8"
    check 0 "$rc" "data-only rerun exits 0"
    want_err "data-only replacement leaves the daemon alone (R5.5)" test -e "$H8/stop.calls"
    check "$h_aaprof" "$(hash_file "$H8/xdg-data/minimal/apparmor/minimald")" \
        "tampered data component was re-placed"

    # A `min` that fails and shouts is non-fatal and silent: an old binary may not
    # know `stop --force`, and no daemon running is itself a non-zero `min stop`.
    H9="$root/h9"; mkdir -p "$H9"
    run daemonprep "$H9"
    check 0 "$rc" "prep install exits 0"
    cat >"$H9/bin/min" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"$HOME/stop.calls"
echo "old min: unrecognized subcommand 'stop'" >&2
echo "noise on stdout" >&1
exit 2
EOF
    chmod +x "$H9/bin/min"
    printf 'stale\n' >"$H9/bin/minimald"
    run daemonfails "$H9"
    check 0 "$rc" "a failing min stop does not fail the install (R5.5)"
    want_err "min stop stderr is hidden (R5.5)" grep -q "unrecognized subcommand" "$OUT"
    want_err "min stop stdout is hidden (R5.5)" grep -q "noise on stdout" "$OUT"
    check "$h_minimald" "$(hash_file "$H9/bin/minimald")" "the upgrade still completed (R5.5)"
    # Only the active-sessions refusal may prompt: every other non-zero stop (no
    # daemon, a failed connect, a min too old) stays silent and best-effort, and
    # still falls through to the force stop — the arm that covers a wedged daemon.
    want_err "a non-sessions stop failure asks nothing (R5.5)" grep -q "Continue?" "$OUT"
    want_err "a non-sessions stop failure lists nothing (R5.5)" grep -q "active sessions" "$OUT"
    want_ok "a non-sessions stop failure still force-stops (R5.5)" \
        grep -qx "stop --force" "$H9/stop.calls"

    # Live sessions turn the stop into a decision: the installer lists what is
    # running and asks. The answer is read from the controlling terminal, never
    # from stdin — under `curl … | sh` stdin is the script itself — so the harness
    # points MINIMAL_OVERRIDE_TTY at a file standing in for /dev/tty.
    #
    # These homes carry their own HL prefix rather than extending the plain H<n>
    # run, following the HAA_/HD/HU families above. Every scenario here deliberately
    # leaves a home a later run must not inherit — a `sessions.live` marker and a
    # `min` that refuses to stop while it exists — so a home reused by number
    # further down would not be the fresh install it reads as, and would abort on
    # the prompt instead.
    HL1="$root/hl1"; mkdir -p "$HL1"
    stage_live_upgrade "$HL1" liveyes
    printf 'y\n' >"$root/tty-yes"
    TTY_FILE="$root/tty-yes"
    run liveyes "$HL1"
    TTY_FILE=
    check 0 "$rc" "confirmed upgrade exits 0 (R5.5)"
    want_ok "the running sessions are listed (R5.5)" grep -q "session-alpha" "$OUT"
    want_ok "the user is asked before sessions die (R5.5)" grep -q "Continue?" "$OUT"
    want_ok "the graceful stop is tried first (R5.5)" grep -qx "stop" "$HL1/stop.calls"
    want_ok "confirmation escalates to --force (R5.5)" grep -qx "stop --force" "$HL1/stop.calls"
    check "$h_minimald" "$(hash_file "$HL1/bin/minimald")" "a confirmed upgrade completes (R5.5)"

    # Declining aborts before the first swap: non-zero, nothing installed, no
    # temp file left behind, and the daemon never force-stopped.
    HL2="$root/hl2"; mkdir -p "$HL2"
    stage_live_upgrade "$HL2" liveno
    printf 'n\n' >"$root/tty-no"
    TTY_FILE="$root/tty-no"
    run liveno "$HL2"
    TTY_FILE=
    check 1 "$rc" "declining aborts the install (R5.5)"
    want_ok "the abort reports no executable was replaced (R5.5)" \
        grep -qF "install: aborted: no executables were replaced. The daemon is still running." "$OUT"
    want_ok "the declined abort names --force-stop (#1143)" \
        grep -qxF "to end the sessions, run the install again with --force-stop." "$OUT"
    want_err "declining never force-stops (R5.5)" grep -qx "stop --force" "$HL2/stop.calls"
    check "stale" "$(cat "$HL2/bin/minimald")" "the stale component is left in place (R5.5)"
    want_err "no temp file survives the abort (R5.5)" ls "$HL2/bin/"*.tmp.* 2>/dev/null

    # No terminal to ask on (CI, a non-interactive shell): abort promptly naming the
    # escape hatch rather than hang on a read or destroy sessions unasked.
    HL3="$root/hl3"; mkdir -p "$HL3"
    stage_live_upgrade "$HL3" livenotty
    run livenotty "$HL3"
    check 1 "$rc" "an unconfirmable upgrade aborts (R5.5)"
    want_ok "the abort names the escape hatch (R5.5)" grep -q -- "--force-stop" "$OUT"
    want_ok "the unconfirmable abort reports no executable was replaced (#1143)" \
        grep -qxF "install: aborted: no executables were replaced. The daemon is still running." "$OUT"
    check 1 "$(grep -c -- "--force-stop" "$OUT")" \
        "the unconfirmable abort names --force-stop once (#1143)"
    want_err "nothing is asked without a terminal (R5.5)" grep -q "Continue?" "$OUT"
    want_err "an unconfirmable upgrade never force-stops (R5.5)" \
        grep -qx "stop --force" "$HL3/stop.calls"
    check "stale" "$(cat "$HL3/bin/minimald")" "nothing is installed without confirmation (R5.5)"

    # The escape hatch as a flag: force-stop straight away, no question, no hang.
    HL4="$root/hl4"; mkdir -p "$HL4"
    stage_live_upgrade "$HL4" liveforce
    run liveforce "$HL4" --force-stop
    check 0 "$rc" "--force-stop upgrade exits 0 (R5.5)"
    want_err "--force-stop asks nothing (R5.5)" grep -q "Continue?" "$OUT"
    want_err "--force-stop skips the graceful stop (R5.5)" grep -qx "stop" "$HL4/stop.calls"
    want_ok "--force-stop force-stops (R5.5)" grep -qx "stop --force" "$HL4/stop.calls"
    check "$h_minimald" "$(hash_file "$HL4/bin/minimald")" "a forced upgrade completes (R5.5)"

    # The same hatch through the environment, for a pipeline with no argv at all.
    HL5="$root/hl5"; mkdir -p "$HL5"
    stage_live_upgrade "$HL5" liveforceenv
    FORCE_STOP=1
    run liveforceenv "$HL5"
    FORCE_STOP=
    check 0 "$rc" "MINIMAL_INSTALL_FORCE_STOP upgrade exits 0 (R5.5)"
    want_err "the env hatch asks nothing (R5.5)" grep -q "Continue?" "$OUT"
    want_ok "the env hatch force-stops (R5.5)" grep -qx "stop --force" "$HL5/stop.calls"

    # The flag is filtered out of the arguments wherever it sits, so the target
    # positional still resolves (R2.1). Deliberately a NON-default target: with
    # `stable` a filter that dropped every positional would land on the default and
    # still look right.
    printf 'v1\n' >"$mock/unstable"
    HL6="$root/hl6"; mkdir -p "$HL6"
    stage_live_upgrade "$HL6" liveforcepos
    run liveforcepos "$HL6" unstable --force-stop
    check 0 "$rc" "target plus --force-stop exits 0 (R5.5/R2.1)"
    want_ok "the target survives the option filter (R2.1)" grep -qx "Minimal v1 (unstable)" "$OUT"
    want_ok "the trailing flag still force-stops (R5.5)" grep -qx "stop --force" "$HL6/stop.calls"

    # A daemon respawned mid-run serves the old version from the replaced
    # binaries: the stop above happened before the first swap, and an attached
    # client autospawns a replacement daemon within that window. The installer
    # must stop again once every swap is done, so the daemon the run leaves —
    # if any — is the one it just installed. The respawned daemon holds no
    # live sessions of its own, so the closing stop is a --force one, already
    # consented to by the pre-swap answer. A client that reconnects after the
    # last stop respawns the daemon from the NEW binaries, which is the
    # version the run just installed — the acceptable end state.
    HL7="$root/hl7"; mkdir -p "$HL7"
    stage_live_upgrade "$HL7" livereconnect
    printf 'stale\n' >"$HL7/daemon.running"
    : >"$HL7/daemon.reconnect"
    printf 'y\n' >"$root/tty-yes7"
    TTY_FILE="$root/tty-yes7"
    run livereconnect "$HL7"
    TTY_FILE=
    check 0 "$rc" "an upgrade with a respawning client exits 0 (R5.5)"
    check "stop
stop --force
stop --force" "$(cat "$HL7/stop.calls")" \
        "graceful stop, consented force stop, then the closing force stop (R5.5)"
    check "$h_minimald" "$(hash_file "$HL7/daemon.running")" \
        "the daemon the run leaves is the one just installed (R5.5)"
    check "$h_minimald" "$(hash_file "$HL7/bin/minimald")" "the upgrade still completes (R5.5)"

    # The same upgrade where the min before the swap has `ls --raw` and the
    # one after has not (#3937): the closing check reads the box listing,
    # which also lists a stopped box. A stopped box is no live session and
    # was in no question, so the pre-swap yes still covers the closing stop,
    # which is forced as in the case above.
    HL7R="$root/hl7r"; mkdir -p "$HL7R"
    stage_live_upgrade "$HL7R" livereconnectnoraw
    printf 'stale\n' >"$HL7R/daemon.running"
    : >"$HL7R/daemon.reconnect"
    : >"$HL7R/ls_raw.gone_after_respawn"
    printf 'y\n' >"$root/tty-yes7r"
    TTY_FILE="$root/tty-yes7r"
    run livereconnectnoraw "$HL7R"
    TTY_FILE=
    check 0 "$rc" "an upgrade whose new min has no ls --raw exits 0 (#3937)"
    want_ok "the min after the swap has no ls --raw (#3937)" test -f "$HL7R/ls_raw.gone"
    check "stop
stop --force
stop --force" "$(cat "$HL7R/stop.calls")" \
        "a stopped box in the box listing does not undo the pre-swap yes (#3937)"

    # A session opened in the respawned daemon while the run is still going
    # (a `min new`, an unattended job) is never ended unasked. Without
    # --force-stop or a yes on the terminal, the closing stop is graceful.
    # Refused for live sessions, it asks; with no terminal to ask on, it
    # leaves the old-build daemon running and tells the user how to stop it,
    # and the upgrade itself still succeeds.
    HL8="$root/hl8"; mkdir -p "$HL8"
    stage_live_upgrade "$HL8" liverespawnsession
    rm -f "$HL8/sessions.live"
    printf 'stale\n' >"$HL8/daemon.running"
    : >"$HL8/daemon.reconnect"
    : >"$HL8/respawn.sessions"
    run liverespawnsession "$HL8"
    check 0 "$rc" "an upgrade with a session opened mid-run exits 0 (R5.5)"
    check "stop
stop" "$(cat "$HL8/stop.calls")" \
        "graceful stop before the swap, graceful closing stop, no --force (R5.5)"
    want_ok "the session opened mid-run survives (R5.5)" test -f "$HL8/sessions.live"
    want_ok "the user is told how to stop the old daemon (R5.5)" \
        grep -q "min stop --force" "$OUT"
    want_ok "with no terminal, the closing stop says it cannot ask (R5.5)" \
        grep -q "there is no terminal to confirm on" "$OUT"
    want_err "the no-terminal closing stop does not suggest a rerun (R5.5)" \
        grep -q "rerun with --force-stop" "$OUT"
    check "$h_minimald" "$(hash_file "$HL8/bin/minimald")" "the upgrade still completes (R5.5)"

    # The same mid-run session with a yes on the terminal: the closing stop
    # asks, and only then forces the stop.
    HL8Y="$root/hl8y"; mkdir -p "$HL8Y"
    stage_live_upgrade "$HL8Y" liverespawnyes
    rm -f "$HL8Y/sessions.live"
    printf 'stale\n' >"$HL8Y/daemon.running"
    : >"$HL8Y/daemon.reconnect"
    : >"$HL8Y/respawn.sessions"
    printf 'y\n' >"$root/tty-yes8"
    TTY_FILE="$root/tty-yes8"
    run liverespawnyes "$HL8Y"
    TTY_FILE=
    check 0 "$rc" "an upgrade that ends a mid-run session on a yes exits 0 (R5.5)"
    want_ok "the closing stop asks before forcing (R5.5)" grep -q "Continue?" "$OUT"
    check "stop
stop
stop --force" "$(cat "$HL8Y/stop.calls")" \
        "graceful stop, graceful closing stop, then the consented force stop (R5.5)"

    # The same yes, but the forced closing stop fails: the run does not leave
    # the "stopping a daemon" line looking like success. It says the old
    # daemon may still be running and names the command to stop it.
    HL8F="$root/hl8f"; mkdir -p "$HL8F"
    stage_live_upgrade "$HL8F" liverespawnforcefail
    rm -f "$HL8F/sessions.live"
    printf 'stale\n' >"$HL8F/daemon.running"
    : >"$HL8F/daemon.reconnect"
    : >"$HL8F/respawn.sessions"
    : >"$HL8F/stopforce.fail"
    TTY_FILE="$root/tty-yes8"
    # $HOME/bin on PATH: the advice names bare `min`.
    BIN_ON_PATH=1
    run liverespawnforcefail "$HL8F"
    BIN_ON_PATH=
    TTY_FILE=
    check 0 "$rc" "an upgrade whose closing force stop fails still exits 0 (R5.5)"
    check "stop
stop
stop --force" "$(cat "$HL8F/stop.calls")" \
        "the closing stop asks, then tries the force stop once (R5.5)"
    want_ok "a failed closing force stop is reported (R5.5)" \
        grep -qF "warning: the stop failed, so the daemon still runs build old." "$OUT"
    want_ok "a failed closing force stop names the force stop (R5.5)" \
        grep -qxF "run 'min stop --force' to stop it. That ends every session in it." "$OUT"

    # The version check finds a daemon of the old build with a session the
    # pre-swap stop never saw, and the user answers no: nothing is forced.
    # The binaries are already in place, so the install still succeeds, and
    # the run warns and names the force stop.
    HL8N="$root/hl8n"; mkdir -p "$HL8N"
    stage_live_upgrade "$HL8N" liverespawndecline
    rm -f "$HL8N/sessions.live"
    printf 'stale\n' >"$HL8N/daemon.running"
    : >"$HL8N/daemon.reconnect"
    : >"$HL8N/respawn.sessions"
    printf 'n\n' >"$root/tty-no8n"
    TTY_FILE="$root/tty-no8n"
    # $HOME/bin on PATH: the advice names bare `min`.
    BIN_ON_PATH=1
    run liverespawndecline "$HL8N"
    BIN_ON_PATH=
    TTY_FILE=
    check 0 "$rc" "a declined closing stop does not abort the install (#1143)"
    want_ok "the closing stop asks (#1143)" grep -q "Continue?" "$OUT"
    check "stop
stop" "$(cat "$HL8N/stop.calls")" \
        "a declined closing stop is never forced (#1143)"
    want_ok "the session survives the declined closing stop (#1143)" test -f "$HL8N/sessions.live"
    want_ok "a declined closing stop warns (#1143)" \
        grep -qF "warning: the daemon has active sessions, so it still runs build old." "$OUT"
    want_ok "a declined closing stop names the force stop (#1143)" \
        grep -qxF "run 'min stop --force' to end those sessions and stop it now." "$OUT"
    want_ok "a declined closing stop names the plain stop (#1143)" \
        grep -qxF "run 'min stop' to stop it after those sessions end." "$OUT"
    want_err "a declined closing stop does not suggest a rerun (#1143)" \
        grep -q -- "--force-stop" "$OUT"
    check "$h_minimald" "$(hash_file "$HL8N/bin/minimald")" "the declined upgrade still completes (#1143)"
    # The no-terminal run above (HL8) prints the same warning.
    want_ok "with no terminal, the closing stop warns (#1143)" \
        grep -qxF "warning: the daemon has active sessions, so it still runs build old." "$root/out.liverespawnsession"

    # A plain closing stop that fails for another reason, with no session
    # reported, is not escalated to a force stop: the daemon still answers on
    # the old build, so the run says the stop failed and names the force stop.
    HL8S="$root/hl8s"; mkdir -p "$HL8S"
    stage_live_upgrade "$HL8S" liverespawnstopfail
    rm -f "$HL8S/sessions.live"
    printf 'stale\n' >"$HL8S/daemon.running"
    : >"$HL8S/daemon.reconnect"
    : >"$HL8S/stop.fail"
    run liverespawnstopfail "$HL8S"
    check 0 "$rc" "an upgrade whose closing stop fails still exits 0 (#1143)"
    check "stop
stop --force
stop" "$(cat "$HL8S/stop.calls")" \
        "a closing stop that fails is not escalated to --force (#1143)"
    want_ok "a failed closing stop is reported (#1143)" \
        grep -qxF "warning: the stop failed, so the daemon still runs build old." "$OUT"
    # $HOME/bin is not on PATH here, so the advice names the installed min
    # by its path.
    want_ok "a failed closing stop names the force stop by the min path (#1143)" \
        grep -qxF "run '$HL8S/bin/min stop --force' to stop it. That ends every session in it." "$OUT"

    # The same failed closing stop, but `min version` fails after it: this
    # run cannot tell whether the old daemon still runs, and says so rather
    # than take the failure for a stop that worked (#1143).
    HL8K="$root/hl8k"; mkdir -p "$HL8K"
    stage_live_upgrade "$HL8K" liverespawnprobefail
    rm -f "$HL8K/sessions.live"
    printf 'stale\n' >"$HL8K/daemon.running"
    : >"$HL8K/daemon.reconnect"
    : >"$HL8K/stop.fail"
    # The third stop call is the failed closing stop.
    printf '3\n' >"$HL8K/probe.fail.after_stop"
    # $HOME/bin on PATH: the advice names bare `min`.
    BIN_ON_PATH=1
    run liverespawnprobefail "$HL8K"
    BIN_ON_PATH=
    check 0 "$rc" "an upgrade whose probe fails after the closing stop exits 0 (#1143)"
    want_ok "the unknown closing stop is reported (#1143)" \
        grep -qxF "warning: the stop failed. This run cannot tell whether the daemon still runs build old." "$OUT"
    want_ok "the unknown closing stop names min version (#1143)" \
        grep -qxF "run 'min version' to see the build the daemon runs." "$OUT"
    want_ok "the unknown closing stop names the force stop (#1143)" \
        grep -qxF "if it shows build old, run 'min stop --force' to stop it. That ends every session in it." "$OUT"

    # A closing stop that exits non-zero after it stopped the daemon (a
    # dropped connection) is a stop that worked: the daemon a client
    # respawns serves the new build, and nothing is reported.
    HL8D="$root/hl8d"; mkdir -p "$HL8D"
    stage_live_upgrade "$HL8D" liverespawnstopdrop
    rm -f "$HL8D/sessions.live"
    printf 'stale\n' >"$HL8D/daemon.running"
    : >"$HL8D/daemon.reconnect"
    : >"$HL8D/stop.fail.stops"
    run liverespawnstopdrop "$HL8D"
    check 0 "$rc" "an upgrade whose closing stop drops its connection exits 0 (#1143)"
    want_err "a closing stop that worked is not reported as failed (#1143)" \
        grep -q "the stop failed" "$OUT"
    check "$h_minimald" "$(hash_file "$HL8D/daemon.running")" \
        "the daemon the run leaves is the one just installed (#1143)"

    # The version check compares the short versions, as the CLI's gate does.
    # Two builds that differ only in the commit `min version` adds in
    # parentheses are no skew, and the daemon is left alone.
    HL8V="$root/hl8v"; mkdir -p "$HL8V"
    stage_live_upgrade "$HL8V" shortversionmatch
    rm -f "$HL8V/sessions.live"
    printf 'v1 (aaaaaaaa)\n' >"$HL8V/minver.client"
    printf 'v1 (dirty bbbbbbbb)\n' >"$HL8V/minver.server"
    run shortversionmatch "$HL8V"
    check 0 "$rc" "an upgrade with a daemon on the same short version exits 0 (#1143)"
    want_err "a daemon on the same short version is not stopped (#1143)" \
        grep -q "stopping a daemon" "$OUT"
    check "stop" "$(cat "$HL8V/stop.calls")" \
        "only the pre-swap stop runs when the short versions match (#1143)"
    # A different short version is a skew, and the long one is shown.
    HL8W="$root/hl8w"; mkdir -p "$HL8W"
    stage_live_upgrade "$HL8W" shortversionskew
    rm -f "$HL8W/sessions.live"
    printf 'v1 (aaaaaaaa)\n' >"$HL8W/minver.client"
    printf 'v0 (aaaaaaaa)\n' >"$HL8W/minver.server"
    run shortversionskew "$HL8W"
    check 0 "$rc" "an upgrade with a daemon on another short version exits 0 (#1143)"
    want_ok "a daemon on another short version is stopped (#1143)" \
        grep -qxF "stopping a daemon still running from build v0 (aaaaaaaa)" "$OUT"

    # A yes to the pre-swap question covers only the sessions it listed. A
    # session the client opens in the respawned daemon after that yes is one
    # the user never saw, so the closing stop does not force it on the old
    # answer: it stops gracefully, and when that is refused it asks again.
    HL10="$root/hl10"; mkdir -p "$HL10"
    stage_live_upgrade "$HL10" livenewsessionyes
    printf 'stale\n' >"$HL10/daemon.running"
    : >"$HL10/daemon.reconnect"
    printf 'session-beta\n' >"$HL10/respawn.sessions"
    printf 'y\n' >"$root/tty-yes10"
    TTY_FILE="$root/tty-yes10"
    run livenewsessionyes "$HL10"
    TTY_FILE=
    check 0 "$rc" "an upgrade with a session opened after the pre-swap yes exits 0 (R5.5)"
    check 2 "$(grep -c "Continue?" "$OUT")" \
        "a session opened after the pre-swap yes is asked about again (R5.5)"
    check "stop
stop --force
stop
stop --force" "$(cat "$HL10/stop.calls")" \
        "the closing stop is graceful first, then forced on the second yes (R5.5)"
    check "$h_minimald" "$(hash_file "$HL10/daemon.running")" \
        "the daemon the run leaves is the one just installed (R5.5)"

    # The same upgrade with a min from after #3937, which has no
    # `ls --raw`: the installer reads the ids from `min box list --all -o json`
    # instead, and the closing stop still asks about the new session.
    HL10R="$root/hl10r"; mkdir -p "$HL10R"
    stage_live_upgrade "$HL10R" livenewsessionyesnoraw
    printf 'stale\n' >"$HL10R/daemon.running"
    : >"$HL10R/daemon.reconnect"
    : >"$HL10R/ls_raw.gone"
    printf 'session-beta\n' >"$HL10R/respawn.sessions"
    printf 'y\n' >"$root/tty-yes10r"
    TTY_FILE="$root/tty-yes10r"
    run livenewsessionyesnoraw "$HL10R"
    TTY_FILE=
    check 0 "$rc" "an upgrade whose min has no ls --raw exits 0 (#3937)"
    check 2 "$(grep -c "Continue?" "$OUT")" \
        "with no ls --raw, a session opened after the pre-swap yes is asked about again (#3937)"
    check "stop
stop --force
stop
stop --force" "$(cat "$HL10R/stop.calls")" \
        "with no ls --raw, the closing stop is graceful first, then forced on the second yes (#3937)"
    # The question lists the live boxes a yes covers, and not a stopped one.
    want_ok "the closing question lists the live session (#3937)" grep -q '^  session-beta$' "$OUT"
    want_err "the closing question does not list a stopped box (#3937)" \
        grep -q 'stopped-on-a-stopped-vm' "$OUT"

    # The same upgrade with a min whose `box list -o json` has a layout the
    # installer does not know: the listing proves nothing, so the closing
    # stop does not take the pre-swap yes as covering the live session and
    # asks again, never reading the unknown layout as no live box.
    HL10C="$root/hl10c"; mkdir -p "$HL10C"
    stage_live_upgrade "$HL10C" livecompactjson
    printf 'stale\n' >"$HL10C/daemon.running"
    : >"$HL10C/daemon.reconnect"
    : >"$HL10C/ls_raw.gone"
    : >"$HL10C/boxlist.compact"
    # The session the pre-swap yes covered is live again after the swap.
    printf 'session-alpha\n' >"$HL10C/respawn.sessions"
    printf 'y\n' >"$root/tty-yes10c"
    TTY_FILE="$root/tty-yes10c"
    run livecompactjson "$HL10C"
    TTY_FILE=
    check 0 "$rc" "an upgrade whose min lists boxes in an unknown JSON layout exits 0"
    check 2 "$(grep -c "Continue?" "$OUT")" \
        "an unknown JSON layout is no proof the live session was approved, so the closing stop asks again"

    # The approved session is live again after the swap, but the listing
    # also says a host did not answer: a session there could be one no yes
    # covered, so the closing stop asks again.
    HL10U="$root/hl10u"; mkdir -p "$HL10U"
    stage_live_upgrade "$HL10U" liveunreachedhost
    printf 'stale\n' >"$HL10U/daemon.running"
    : >"$HL10U/daemon.reconnect"
    : >"$HL10U/ls_raw.gone"
    printf 'session-alpha\n' >"$HL10U/respawn.sessions"
    printf 'y\n' >"$root/tty-yes10u"
    TTY_FILE="$root/tty-yes10u"
    : >"$HL10U/boxlist.unreached.after_respawn"
    run liveunreachedhost "$HL10U"
    TTY_FILE=
    check 0 "$rc" "an upgrade whose closing listing missed a host exits 0"
    check 2 "$(grep -c "Continue?" "$OUT")" \
        "a listing that missed a host proves no yes covers its sessions, so the closing stop asks again"

    # A session opened after the yes that is still materializing is live,
    # as the daemon counts it: the closing stop asks about it instead of
    # missing it because its state is not `running`.
    HL10M="$root/hl10m"; mkdir -p "$HL10M"
    stage_live_upgrade "$HL10M" livematerializing
    printf 'stale\n' >"$HL10M/daemon.running"
    : >"$HL10M/daemon.reconnect"
    : >"$HL10M/ls_raw.gone"
    printf 'session-beta\n' >"$HL10M/respawn.sessions"
    printf 'materializing\n' >"$HL10M/boxlist.state"
    # Every min of this run has `min host stop`, as every 0.8 min does, so
    # the closing stop takes the host-stop path that reads the box list.
    : >"$HL10M/host_stop.enabled"
    : >"$HL10M/host.running"
    # No build box runs, so only the materializing session is live.
    : >"$HL10M/boxlist.no_build_box"
    printf 'y\n' >"$root/tty-yes10m"
    TTY_FILE="$root/tty-yes10m"
    run livematerializing "$HL10M"
    TTY_FILE=
    check 0 "$rc" "an upgrade with a materializing session exits 0"
    check 2 "$(grep -c "Continue?" "$OUT")" \
        "a materializing session opened after the yes is asked about again"

    # The approved session is live again after the swap, but the host listing
    # says it left out named VMs: a box on one could be one no yes covered, so
    # the closing stop asks again, also when the next listing names them all.
    HL10V="$root/hl10v"; mkdir -p "$HL10V"
    stage_live_upgrade "$HL10V" liveunlistedvms
    printf 'stale\n' >"$HL10V/daemon.running"
    : >"$HL10V/daemon.reconnect"
    : >"$HL10V/ls_raw.gone"
    printf 'session-alpha\n' >"$HL10V/respawn.sessions"
    : >"$HL10V/host_stop.enabled"
    : >"$HL10V/host.running"
    : >"$HL10V/hostlist.unlisted_once.after_respawn"
    printf 'y\n' >"$root/tty-yes10v"
    TTY_FILE="$root/tty-yes10v"
    run liveunlistedvms "$HL10V"
    TTY_FILE=
    check 0 "$rc" "an upgrade whose closing host listing left out named VMs exits 0"
    want_err "the closing stop read the listing that left out named VMs" \
        test -e "$HL10V/hostlist.unlisted_once"
    check 2 "$(grep -c "Continue?" "$OUT")" \
        "a host listing that left out named VMs proves no yes covers their boxes, so the closing stop asks again"

    # The same session, but the terminal is gone after the pre-swap yes: the
    # closing stop never forces it. The session survives, and the user is
    # told how to stop the old-build daemon.
    HL11="$root/hl11"; mkdir -p "$HL11"
    stage_live_upgrade "$HL11" livenewsessionnotty
    printf 'stale\n' >"$HL11/daemon.running"
    : >"$HL11/daemon.reconnect"
    printf 'session-beta\n' >"$HL11/respawn.sessions"
    printf 'y\n' >"$root/tty-yes11"
    printf '%s\n' "$root/tty-yes11" >"$HL11/respawn.notty"
    TTY_FILE="$root/tty-yes11"
    run livenewsessionnotty "$HL11"
    TTY_FILE=
    check 0 "$rc" "an upgrade that cannot ask about a new session exits 0 (R5.5)"
    check "stop
stop --force
stop" "$(cat "$HL11/stop.calls")" \
        "the pre-swap yes does not force the closing stop over a new session (R5.5)"
    want_ok "the session opened after the yes survives (R5.5)" test -f "$HL11/sessions.live"
    want_ok "the user is told how to stop the old daemon (R5.5)" \
        grep -q "min stop --force" "$OUT"
    check "$h_minimald" "$(hash_file "$HL11/bin/minimald")" "the upgrade still completes (R5.5)"

    # A download that fails after the first swap still runs the closing stop,
    # from the EXIT trap, so the daemon a client respawned from the
    # half-replaced binaries does not outlive the failed run.
    # minimald is swapped first (the pre-swap stop runs there and the client
    # respawns from the old minimald), then minvmd fails its checksum.
    HL9="$root/hl9"; mkdir -p "$HL9"
    stage_live_upgrade "$HL9" livediemidrun
    rm -f "$HL9/sessions.live"
    printf 'stale\n' >"$HL9/bin/minvmd"
    printf 'stale\n' >"$HL9/daemon.running"
    : >"$HL9/daemon.reconnect"
    awk '$1=="minvmd" && $2=="linux" {$5="deadbeef"} {print}' "$root/good-components" \
        >"$mock/versions/v1/components"
    run livediemidrun "$HL9"
    cp "$root/good-components" "$mock/versions/v1/components"   # restore
    check 1 "$rc" "a checksum failure after the first swap exits non-zero (R5.3)"
    want_ok "the failure is named" grep -q "checksum mismatch for minvmd" "$OUT"
    check "stop
stop" "$(cat "$HL9/stop.calls")" \
        "the failed run still takes the closing stop (R5.5)"
    check "$h_minimald" "$(hash_file "$HL9/daemon.running")" \
        "the daemon the failed run leaves serves the minimald it installed (R5.5)"

    # An upgrade from a `min` that predates MIN_PROVIDER, on a Linux host where
    # /dev/kvm opens. The old `min` ran the native daemon, and a client
    # respawns it from the old binaries during the run. The new `min` with no
    # flag would reach the VM provider and find no daemon there, so the
    # closing stop runs with MIN_PROVIDER=local and stops the native one. The
    # variable stays inside that stop: the later finalize-install probe runs
    # without it.
    HL12="$root/hl12"; mkdir -p "$HL12"
    stage_live_upgrade "$HL12" nativebeforeprovider
    rm -f "$HL12/sessions.live"
    write_min_stub "$HL12/bin/min" pre-provider
    printf 'stale\n' >"$HL12/daemon.running"
    : >"$HL12/daemon.reconnect"
    : >"$HL12/kvm.opens"
    rm -f "$HL12/min.provider"
    run nativebeforeprovider "$HL12"
    check 0 "$rc" "an upgrade from a min before MIN_PROVIDER exits 0 (R5.5)"
    want_ok "the closing stop finds the old native daemon (R5.5)" \
        grep -q "stopping a daemon still running from build old" "$OUT"
    check "stop
stop" "$(cat "$HL12/stop.calls")" \
        "graceful stop before the swap, then a graceful closing stop of the native daemon (R5.5)"
    want_ok "the closing stop asks the native provider (R5.5)" \
        grep -qx "local version" "$HL12/min.provider"
    want_err "no call reached the VM provider (R5.5)" grep -q "^vm " "$HL12/stop.calls"
    want_err "nothing after the closing stop runs with MIN_PROVIDER=local (R5.5)" \
        grep -qx "local finalize-install" "$HL12/min.provider"
    check "$h_minimald" "$(hash_file "$HL12/daemon.running")" \
        "the daemon the run leaves is the one just installed (R5.5)"

    # The same host with a session opened in the respawned native daemon and
    # no terminal: the advice names the native provider, which a flagless
    # `min` no longer reaches there.
    HL13="$root/hl13"; mkdir -p "$HL13"
    stage_live_upgrade "$HL13" nativeadvice
    rm -f "$HL13/sessions.live"
    write_min_stub "$HL13/bin/min" pre-provider
    printf 'stale\n' >"$HL13/daemon.running"
    : >"$HL13/daemon.reconnect"
    : >"$HL13/respawn.sessions"
    : >"$HL13/kvm.opens"
    # $HOME/bin on PATH: the advice names bare `min`.
    BIN_ON_PATH=1
    run nativeadvice "$HL13"
    BIN_ON_PATH=
    check 0 "$rc" "an upgrade that leaves the native daemon running exits 0 (R5.5)"
    want_ok "the advice names the native provider (R5.5)" \
        grep -qxF "run 'min --provider local stop --force' to end those sessions and stop it now." "$OUT"
    want_ok "the advice names the native provider's plain stop (R5.5)" \
        grep -qxF "run 'min --provider local stop' to stop it after those sessions end." "$OUT"

    # A `min` with `min host stop` has no bare `min stop`. The installer stops
    # each local host that runs with `min host stop <host>`, after its own
    # check for running boxes, since `min host stop` refuses nothing.
    stage_host_stop_upgrade() {
        run "$2_seed" "$1"
        check 0 "$rc" "$2: seed install exits 0"
        printf 'stale\n' >"$1/bin/minimald"
        write_min_stub "$1/bin/min" host-stop
        : >"$1/host.running"
        rm -f "$1/stop.calls"
    }

    # No box runs: one graceful `min host stop local0`, no question, and the
    # host of the box `min` runs in is left alone.
    HS1="$root/hs1"; mkdir -p "$HS1"
    stage_host_stop_upgrade "$HS1" hoststop
    run hoststop "$HS1"
    check 0 "$rc" "an upgrade with min host stop exits 0 (BCLI-042)"
    check "host stop local0" "$(cat "$HS1/stop.calls")" \
        "the upgrade stops the host by name, gracefully (BCLI-042)"
    want_err "no question when no box runs (BCLI-042)" grep -q "Continue?" "$OUT"
    check "$h_minimald" "$(hash_file "$HS1/bin/minimald")" "the upgrade completes (BCLI-042)"

    # A running box: the installer's own check refuses the graceful stop,
    # lists the sessions and asks. A yes forces the host stop.
    HS2="$root/hs2"; mkdir -p "$HS2"
    stage_host_stop_upgrade "$HS2" hoststopyes
    : >"$HS2/sessions.live"
    printf 'y\n' >"$root/tty-yes-hs2"
    TTY_FILE="$root/tty-yes-hs2"
    run hoststopyes "$HS2"
    TTY_FILE=
    check 0 "$rc" "a confirmed upgrade with min host stop exits 0 (BCLI-042)"
    want_ok "the running sessions are listed (BCLI-042)" grep -q "session-alpha" "$OUT"
    want_ok "the user is asked before a running box ends (BCLI-042)" grep -q "Continue?" "$OUT"
    check "host stop --force local0" "$(cat "$HS2/stop.calls")" \
        "no host is stopped before the yes, then the forced host stop (BCLI-042)"

    # A running box and no terminal: abort, name the escape hatch, stop nothing.
    HS3="$root/hs3"; mkdir -p "$HS3"
    stage_host_stop_upgrade "$HS3" hoststopnotty
    : >"$HS3/sessions.live"
    run hoststopnotty "$HS3"
    check 1 "$rc" "an unconfirmable upgrade with min host stop aborts (BCLI-042)"
    want_ok "the abort names the escape hatch (BCLI-042)" grep -q -- "--force-stop" "$OUT"
    want_err "no host is stopped without consent (BCLI-042)" test -e "$HS3/stop.calls"
    check "stale" "$(cat "$HS3/bin/minimald")" "nothing is installed without consent (BCLI-042)"

    # The box runs on the native host, and `min` selects the VM provider, as
    # it does on Linux where /dev/kvm opens. The VM's own listing has no box,
    # so the installer must ask for the native host's boxes too. It does not
    # ask for those of a VM that is stopped, since that would start the VM.
    HS3P="$root/hs3p"; mkdir -p "$HS3P"
    stage_host_stop_upgrade "$HS3P" hoststopotherprovider
    : >"$HS3P/sessions.live"
    : >"$HS3P/provider.vm"
    : >"$HS3P/hostlist.vm_stopped"
    : >"$HS3P/ls_raw.gone"
    printf 'local\n' >"$HS3P/boxes.provider"
    rm -f "$HS3P/boxlist.providers"
    run hoststopotherprovider "$HS3P"
    check 1 "$rc" "a box on the provider min does not select stops an unconfirmed upgrade (R5.5)"
    # The id alone on its line comes from the box listing. The rows that the
    # question falls back to also show the state.
    want_ok "the box on the other provider is named (R5.5)" grep -qx "  session-alpha" "$OUT"
    want_err "the host of the other provider is not stopped without consent (R5.5)" \
        test -e "$HS3P/stop.calls"
    check "stale" "$(cat "$HS3P/bin/minimald")" \
        "nothing is installed over a box on the other provider (R5.5)"
    check "local" "$(sort -u "$HS3P/boxlist.providers")" \
        "the boxes of a stopped VM are not listed, so it does not start (R5.5)"

    # Both hosts run: the boxes of both providers are listed.
    printf 'local-minvmd0    local-minvmd   running\n' >"$HS3P/hostlist.rows"
    rm -f "$HS3P/hostlist.vm_stopped" "$HS3P/boxlist.providers"
    run hoststopbothproviders "$HS3P"
    check 1 "$rc" "a box on one of two hosts that run stops an unconfirmed upgrade (R5.5)"
    check "local
local-minvmd" "$(sort -u "$HS3P/boxlist.providers")" \
        "the boxes of each provider with a host that runs are listed (R5.5)"

    # Two named VMs run and the default VM is stopped. A box listing of the VM
    # provider without --vm would start the default VM, so each named VM is
    # listed on its own. One has a box: the installer asks, and names it.
    HS3V="$root/hs3v"; mkdir -p "$HS3V"
    stage_host_stop_upgrade "$HS3V" hoststopnamedvm
    : >"$HS3V/hostlist.vm_stopped"
    printf '%s  local-minvmd  running\n' alpha.local-minvmd0 beta.local-minvmd0 \
        >"$HS3V/hostlist.rows"
    : >"$HS3V/sessions.live"
    : >"$HS3V/ls_raw.gone"
    printf 'local-minvmd:beta\n' >"$HS3V/boxes.provider"
    rm -f "$HS3V/boxlist.providers"
    run hoststopnamedvm "$HS3V"
    check 1 "$rc" "a box on a named VM stops an unconfirmed upgrade (R5.5)"
    want_ok "the box on the named VM is named (R5.5)" grep -qx "  session-alpha" "$OUT"
    check "local
local-minvmd:alpha
local-minvmd:beta" "$(sort -u "$HS3V/boxlist.providers")" \
        "each named VM is listed, and the stopped default VM does not start (R5.5)"
    want_err "no host is stopped when a named VM runs a box (R5.5)" \
        test -e "$HS3V/stop.calls"
    check "stale" "$(cat "$HS3V/bin/minimald")" \
        "nothing is installed over a box on a named VM (R5.5)"

    # A named VM does not answer: its boxes are unknown, and a listing with
    # --vm could start it, so none runs.
    printf 'alpha.local-minvmd0  local-minvmd  not responding\n' >"$HS3V/hostlist.rows"
    rm -f "$HS3V/sessions.live" "$HS3V/boxlist.providers"
    run hoststopnamedvmsilent "$HS3V"
    check 1 "$rc" "a named VM that does not answer stops an unconfirmed upgrade (R5.5)"
    want_ok "the warning says its boxes were not listed (R5.5)" \
        grep -q "did not list its boxes" "$OUT"
    check "local" "$(sort -u "$HS3V/boxlist.providers")" \
        "a named VM that does not answer is not listed (R5.5)"
    want_err "no host is stopped when a named VM's boxes are unknown (R5.5)" \
        test -e "$HS3V/stop.calls"

    # The same for a default VM that does not answer: a listing of its
    # provider could start it, so none runs.
    rm -f "$HS3V/hostlist.vm_stopped" "$HS3V/boxlist.providers"
    printf 'local-minvmd0  local-minvmd  not responding\n' >"$HS3V/hostlist.rows"
    run hoststopdefaultvmsilent "$HS3V"
    check 1 "$rc" "a default VM that does not answer stops an unconfirmed upgrade (R5.5)"
    want_ok "the warning says the default VM's boxes were not listed (R5.5)" \
        grep -q "did not list its boxes" "$OUT"
    check "local" "$(sort -u "$HS3V/boxlist.providers")" \
        "a default VM that does not answer is not listed (R5.5)"
    want_err "no host is stopped when the default VM's boxes are unknown (R5.5)" \
        test -e "$HS3V/stop.calls"
    : >"$HS3V/hostlist.vm_stopped"

    # No box runs on the named VMs: the upgrade asks nothing and stops them.
    printf 'alpha.local-minvmd0  local-minvmd  running\n' >"$HS3V/hostlist.rows"
    run hoststopnamedvmidle "$HS3V"
    check 0 "$rc" "an upgrade beside a named VM with no running box exits 0 (R5.5)"
    want_err "no question when no named VM runs a box (R5.5)" grep -q "Continue?" "$OUT"
    want_ok "the named VM is stopped by name (R5.5)" \
        grep -qx "host stop alpha.local-minvmd0" "$HS3V/stop.calls"

    # A box listing that fails proves nothing: the installer asks, and says
    # why, instead of a stop that can end a running box.
    HS4="$root/hs4"; mkdir -p "$HS4"
    stage_host_stop_upgrade "$HS4" hoststopunlisted
    : >"$HS4/boxlist.fail"
    run hoststopunlisted "$HS4"
    check 1 "$rc" "an upgrade whose boxes are not listed aborts without a terminal (BCLI-042)"
    want_ok "the warning says the boxes were not listed (BCLI-042)" \
        grep -q "did not list its boxes" "$OUT"
    want_err "no host is stopped when the boxes are not listed (BCLI-042)" \
        test -e "$HS4/stop.calls"
    want_ok "the unlisted abort reports no executable was replaced (#1143)" \
        grep -qxF "install: aborted: no executables were replaced. The daemon is still running." "$OUT"
    want_err "with no terminal, the unlisted abort adds no rerun line (#1143)" \
        grep -q "run the install again" "$OUT"

    # The same unlisted boxes with a no on the terminal: the abort names
    # --force-stop and says it stops every box that runs (#1143).
    HS4N="$root/hs4n"; mkdir -p "$HS4N"
    stage_host_stop_upgrade "$HS4N" hoststopunlistedno
    : >"$HS4N/boxlist.fail"
    printf 'n\n' >"$root/tty-no-hs4n"
    TTY_FILE="$root/tty-no-hs4n"
    run hoststopunlistedno "$HS4N"
    TTY_FILE=
    check 1 "$rc" "a declined upgrade whose boxes are not listed aborts (#1143)"
    want_ok "the declined unlisted abort reports no executable was replaced (#1143)" \
        grep -qF "install: aborted: no executables were replaced. The daemon is still running." "$OUT"
    want_ok "the declined unlisted abort names --force-stop for every box (#1143)" \
        grep -qxF "to stop the daemon and every box that runs, run the install again with --force-stop." "$OUT"
    want_err "a declined unlisted abort stops no host (#1143)" test -e "$HS4N/stop.calls"

    # --force-stop: the forced host stop at once, with no check and no question.
    HS5="$root/hs5"; mkdir -p "$HS5"
    stage_host_stop_upgrade "$HS5" hoststopforce
    : >"$HS5/sessions.live"
    run hoststopforce "$HS5" --force-stop
    check 0 "$rc" "--force-stop with min host stop exits 0 (BCLI-042)"
    want_err "--force-stop asks nothing (BCLI-042)" grep -q "Continue?" "$OUT"
    check "host stop --force local0" "$(cat "$HS5/stop.calls")" \
        "--force-stop forces the host stop (BCLI-042)"

    # A stopped host: nothing to stop, and no stop runs.
    HS6="$root/hs6"; mkdir -p "$HS6"
    stage_host_stop_upgrade "$HS6" hoststopidle
    rm -f "$HS6/host.running"
    run hoststopidle "$HS6"
    check 0 "$rc" "an upgrade with every host stopped exits 0 (BCLI-042)"
    want_err "a stopped host is not stopped again (BCLI-042)" test -e "$HS6/stop.calls"

    # An older `min`, without `min host stop`, gets bare `min stop`.
    HS7="$root/hs7"; mkdir -p "$HS7"
    stage_host_stop_upgrade "$HS7" hoststopfallback
    write_min_stub "$HS7/bin/min" "previous release"
    run hoststopfallback "$HS7"
    check 0 "$rc" "an upgrade with an older min exits 0 (BCLI-042)"
    check "stop" "$(cat "$HS7/stop.calls")" \
        "an older min falls back to bare min stop (BCLI-042)"

    # A box listing that did not reach a host exits 0, but that host's boxes
    # are not in it. The installer treats it as a failed listing: it asks,
    # and with no terminal it stops nothing.
    HS8="$root/hs8"; mkdir -p "$HS8"
    stage_host_stop_upgrade "$HS8" hoststopunreached
    : >"$HS8/boxlist.unreached"
    run hoststopunreached "$HS8"
    check 1 "$rc" "an upgrade whose listing missed a host aborts without a terminal (BCLI-042)"
    want_ok "the warning says the boxes were not listed (BCLI-042)" \
        grep -q "did not list its boxes" "$OUT"
    want_err "no host is stopped when a host's boxes are not listed (BCLI-042)" \
        test -e "$HS8/stop.calls"
    check "stale" "$(cat "$HS8/bin/minimald")" \
        "nothing is installed when a host's boxes are not listed (BCLI-042)"

    # The only live box is a build box, whose id is null: the graceful stop
    # refuses, and the question cannot name it by id, so it shows the rows of
    # the hosts that run rather than an empty list.
    HS8B="$root/hs8b"; mkdir -p "$HS8B"
    stage_host_stop_upgrade "$HS8B" hoststoponlybuild
    : >"$HS8B/boxlist.only_build_box"
    : >"$HS8B/ls_raw.gone"
    run hoststoponlybuild "$HS8B"
    check 1 "$rc" "an upgrade with only a build box running aborts without a terminal"
    want_ok "the question shows every row when no session id is listed" \
        grep -q '^session-alpha  running$' "$OUT"
    check "stale" "$(cat "$HS8B/bin/minimald")" \
        "nothing is installed when only a build box runs and no one confirms"

    # The build box runs on the native host, and `min` selects the VM, which
    # is stopped. A bare `min ls` would start the VM and leave the box out, so
    # the rows come from the native host alone.
    : >"$HS8B/provider.vm"
    : >"$HS8B/hostlist.vm_stopped"
    printf 'local\n' >"$HS8B/boxes.provider"
    rm -f "$HS8B/boxlist.providers" "$HS8B/ls.called"
    run hoststoponlybuildother "$HS8B"
    check 1 "$rc" "an upgrade with a build box on the other provider aborts without a terminal (R5.5)"
    want_ok "the question shows the build box on the other provider (R5.5)" \
        grep -q '^session-alpha  running$' "$OUT"
    check "local" "$(sort -u "$HS8B/boxlist.providers")" \
        "the question lists no box of the stopped VM, so it does not start (R5.5)"
    want_err "the question runs no bare min ls, which would start the stopped VM (R5.5)" \
        test -e "$HS8B/ls.called"

    # The VM runs too, with no box. Its listing says that there is none, which
    # the question leaves out: the native host's row stands above it.
    rm -f "$HS8B/hostlist.vm_stopped" "$HS8B/boxlist.providers"
    printf 'local-minvmd0    local-minvmd   running\n' >"$HS8B/hostlist.rows"
    run hoststoponlybuildbeside "$HS8B"
    check 1 "$rc" "an upgrade with a build box beside an empty VM aborts without a terminal (R5.5)"
    want_ok "the question shows the build box beside an empty VM (R5.5)" \
        grep -q '^session-alpha  running$' "$OUT"
    check "local
local-minvmd" "$(sort -u "$HS8B/boxlist.providers")" \
        "the question lists the boxes of both hosts that run (R5.5)"
    want_err "the question does not say that there are no boxes (R5.5)" \
        grep -q "No boxes on this machine" "$OUT"

    # A failed `min host list` names no host to stop. The upgrade aborts
    # before it replaces an executable, says why, and stops nothing, with or
    # without --force-stop.
    for _hl_args in "" --force-stop; do
        HS9="$root/hs9${_hl_args}"; mkdir -p "$HS9"
        stage_host_stop_upgrade "$HS9" "hoststopnohosts${_hl_args}"
        : >"$HS9/hostlist.fail"
        # shellcheck disable=SC2086 # empty or one word on purpose
        run "hoststopnohosts${_hl_args}" "$HS9" $_hl_args
        check 1 "$rc" "an upgrade whose hosts are not listed aborts ${_hl_args:-graceful} (BCLI-042)"
        want_ok "the abort says min host list failed ${_hl_args:-graceful} (BCLI-042)" \
            grep -qF "'min host list' failed, so this run cannot find the daemon to stop." "$OUT"
        want_err "no host is stopped when the hosts are not listed ${_hl_args:-graceful} (BCLI-042)" \
            test -e "$HS9/stop.calls"
        want_err "the hosts abort adds no rerun line ${_hl_args:-graceful} (#1143)" \
            grep -q "run the install again" "$OUT"
        want_ok "the hosts abort says it cannot tell whether the daemon runs ${_hl_args:-graceful} (#1143)" \
            grep -qxF "install: aborted: no executables were replaced. This run cannot tell whether the daemon still runs." "$OUT"
        want_err "the hosts abort does not claim the daemon runs ${_hl_args:-graceful} (#1143)" \
            grep -q "The daemon is still running" "$OUT"
        check 1 "$(grep -c "min host list' to see" "$OUT")" \
            "the hosts abort names the min host list check once ${_hl_args:-graceful} (#1143)"
        check "stale" "$(cat "$HS9/bin/minimald")" \
            "nothing is installed when the hosts are not listed ${_hl_args:-graceful} (BCLI-042)"
    done
}

case_shell_integration() {
    # --- Unit 9: shell-init files, rc hook, completions (R9.1-R9.3) -------------
    # A bash-login-shell install generates the three init files, hooks .bashrc
    # (creating it, since none exists in the fresh home), and produces completions
    # by running the installed bin/min itself.
    H7="$root/h7"; mkdir -p "$H7"
    TEST_SHELL=/bin/bash
    run shellinit "$H7"
    check 0 "$rc" "shell-init install exits 0"
    init7="$H7/xdg-data/minimal/shell-init"
    for f in bash.sh zsh.sh fish.fish; do
        want_ok "init file $f generated (R9.1)" test -f "$init7/$f"
    done
    want_ok "init embeds the resolved bin dir (R9.1)" grep -q "$H7/bin" "$init7/bash.sh"
    want_ok "record lists the generated init files (R9.1/R6.1)" \
        grep -q "shell-init-bash" "$H7/xdg-state/minimal/installed"

    # Sourcing the init under plain sh prepends bin to PATH exactly once.
    p1="$(env -i PATH=/usr/bin:/bin HOME="$H7" sh -c ". '$init7/bash.sh'; printf %s \"\$PATH\"")"
    check "$H7/bin:/usr/bin:/bin" "$p1" "sourcing the init prepends bin to PATH (R9.1)"
    p2="$(env -i PATH="$H7/bin:/usr/bin:/bin" HOME="$H7" sh -c ". '$init7/bash.sh'; printf %s \"\$PATH\"")"
    check "$H7/bin:/usr/bin:/bin" "$p2" "init never duplicates an existing PATH entry (R9.1)"

    # rc hook: created .bashrc carries exactly one marker-fenced block sourcing the
    # bash init; a rerun adds nothing (R9.2 idempotence).
    want_ok ".bashrc created with the marker block (R9.2)" grep -q '>>> minimal >>>' "$H7/.bashrc"
    want_ok "rc block sources the bash init (R9.2)" grep -q "shell-init/bash.sh" "$H7/.bashrc"
    run shellinit2 "$H7"
    check 0 "$rc" "shell-init rerun exits 0"
    check 1 "$(grep -c '>>> minimal >>>' "$H7/.bashrc")" "rerun adds no second rc block (R9.2)"

    # Completions, installed by executing the installed mock min (R9.3).
    want_ok "bash completions written for min (R9.3)" \
        grep -q "mock min completions for bash" "$H7/xdg-data/bash-completion/completions/min"
    want_ok "zsh completions written as _min (R9.3)" \
        grep -q "mock min completions for zsh" "$H7/xdg-data/zsh/completions/_min"
    want_ok "fish completions written (R9.3)" \
        grep -q "mock min completions for fish" "$H7/xdg-config/fish/completions/min.fish"
    want_ok "record lists the generated completions (R9.3/R6.1)" \
        grep -q "completions-zsh" "$H7/xdg-state/minimal/installed"
    # The record's path column is the path the binary printed, per shell — the
    # whole contract of the delegation (R9.3).
    want_ok "record row carries the installed zsh path (R9.3)" \
        record_has completions-zsh "$H7/xdg-data/zsh/completions/_min" \
            "$H7/xdg-state/minimal/installed"

    # The record is fed by what the binary PRINTS on stdout, not by a path table
    # the installer keeps: a min that installs somewhere the installer never
    # derives is still recorded (and so still uninstallable). That is the contract
    # between the two halves of R9.3.
    cat >"$mock/versions/v1/minimal-odd" <<'EOF'
#!/bin/sh
# mock min that installs completions where it likes, and says so on stdout
[ "${1:-}" = completions ] || exit 0
mkdir -p "$HOME/odd"
printf '# odd completions for %s\n' "$3" >"$HOME/odd/$3-odd"
printf '%s\n' "$HOME/odd/$3-odd"
EOF
    chmod +x "$mock/versions/v1/minimal-odd"
    h_odd="$(hash_file "$mock/versions/v1/minimal-odd")"
    awk -v h="$h_odd" \
        '$1=="minimal" && $2=="linux" {$5=h; $8="versions/v1/minimal-odd"} {print}' \
        "$root/good-components" >"$mock/versions/v1/components"
    H16="$root/h16"; mkdir -p "$H16"
    run oddpaths "$H16"
    check 0 "$rc" "install exits 0 when min installs completions elsewhere (R9.3)"
    want_ok "the path the binary printed is what gets recorded (R9.3)" \
        record_has completions-zsh "$H16/odd/zsh-odd" "$H16/xdg-state/minimal/installed"
    want_err "the installer records no path of its own devising (R9.3)" \
        grep -q "bash-completion/completions/min" "$H16/xdg-state/minimal/installed"
    cp "$root/good-components" "$mock/versions/v1/components"   # restore

    # Both existing bash rc files are hooked, and user content is preserved.
    HS_B="$root/hs_b"; mkdir -p "$HS_B"
    printf '# my bashrc\n' >"$HS_B/.bashrc"
    printf '# my bash_profile\n' >"$HS_B/.bash_profile"
    run bashboth "$HS_B"
    want_ok "existing .bashrc hooked (R9.2)" grep -q '>>> minimal >>>' "$HS_B/.bashrc"
    want_ok "existing .bash_profile hooked too (R9.2)" grep -q '>>> minimal >>>' "$HS_B/.bash_profile"
    want_ok "user rc content preserved (R9.2)" grep -q '# my bashrc' "$HS_B/.bashrc"

    # zsh and fish get their own rc files (created when missing); an unknown shell
    # falls back to .profile with the POSIX init.
    HS_Z="$root/hs_z"; mkdir -p "$HS_Z"
    TEST_SHELL=/usr/bin/zsh
    run zshinit "$HS_Z"
    want_ok ".zshrc created and hooked (R9.2)" grep -q "shell-init/zsh.sh" "$HS_Z/.zshrc"
    want_ok "zsh init wires fpath completions (R9.1)" \
        grep -q "fpath=" "$HS_Z/xdg-data/minimal/shell-init/zsh.sh"
    want_ok "zsh init self-heals a stale compinit dump (R9.1)" \
        grep -q '_comps\[min\]' "$HS_Z/xdg-data/minimal/shell-init/zsh.sh"
    H10="$root/h10"; mkdir -p "$H10"
    TEST_SHELL=/usr/bin/fish
    run fishinit "$H10"
    want_ok "config.fish created and hooked (R9.2)" \
        grep -q "shell-init/fish.fish" "$H10/xdg-config/fish/config.fish"
    H11="$root/h11"; mkdir -p "$H11"
    TEST_SHELL=/bin/ksh
    run kshinit "$H11"
    want_ok "unknown shell falls back to .profile (R9.2)" grep -q "shell-init/bash.sh" "$H11/.profile"
    TEST_SHELL=

    # Upgrade from the pre-rewrite installer: its rc block used the same markers
    # but sources ~/.minimal/shim/shell-init, so an unreplaced block leaves PATH
    # and completions silently dead. The markers are ours to own (R9.2): a stale
    # block is swapped for the current one, exactly once, preserving the user's
    # own rc content on both sides of it.
    H14="$root/h14"; mkdir -p "$H14"
    {
        printf '# my zshrc\n'
        printf '\n# >>> minimal >>>\n'
        # The old installer wrote a literal $HOME, hence the single quotes.
        # shellcheck disable=SC2016
        printf '[ -f "$HOME/.minimal/shim/shell-init/zsh.sh" ] && . "$HOME/.minimal/shim/shell-init/zsh.sh"\n'
        printf '# <<< minimal <<<\n'
        printf '\n# added after the old install\n'
    } >"$H14/.zshrc"
    # A compinit dump from the old install: its (version, file count) header can
    # keep matching after the completions-dir swap, so compinit would trust it and
    # never see the new _min. The install must drop it when it (re)writes the zsh
    # completions.
    printf '#files: 1 version: 5.9\n' >"$H14/.zcompdump"
    TEST_SHELL=/usr/bin/zsh
    VERBOSE=1
    run oldblock "$H14"
    VERBOSE=
    check 0 "$rc" "upgrade over old rc block exits 0"
    want_ok "the card says the rc line was updated (R9.2)" \
        grep -qx "  Updated the line for Minimal in ~/.zshrc" "$OUT"
    want_err "stale compinit dump dropped on upgrade (R9.3)" test -e "$H14/.zcompdump"
    want_ok "dump drop announced (R9.3)" grep -q "cleared compinit dump cache" "$OUT"
    want_ok "stale block replacement announced (R9.2)" grep -qE "shell-init +replaced" "$OUT"
    check 1 "$(grep -c '>>> minimal >>>' "$H14/.zshrc")" "exactly one marker block after upgrade (R9.2)"
    want_ok "block now sources the current zsh init (R9.2)" grep -q "shell-init/zsh.sh" "$H14/.zshrc"
    want_err "no reference to the old shim path remains (R9.2)" grep -q '\.minimal/shim' "$H14/.zshrc"
    want_ok "user content before the old block preserved (R9.2)" grep -q '# my zshrc' "$H14/.zshrc"
    want_ok "user content after the old block preserved (R9.2)" \
        grep -q '# added after the old install' "$H14/.zshrc"
    run oldblock2 "$H14"
    check 0 "$rc" "rerun after replacement exits 0"
    want_err "rerun rewrites nothing (R9.2)" grep -qE "shell-init +(added|replaced)" "$OUT"
    check 1 "$(grep -c '>>> minimal >>>' "$H14/.zshrc")" "rerun keeps a single marker block (R9.2)"
    want_err "no dump means no drop announcement on rerun (R9.3)" \
        grep -q "cleared compinit dump cache" "$OUT"
    TEST_SHELL=

    # A start marker whose end marker was lost to a hand edit must never cost the
    # user the tail of their rc file: the strip refuses (the naive filter would
    # drop everything from the marker to EOF), the install warns with the manual
    # line, appends nothing, and still exits 0. Uninstall likewise keeps the file.
    H15="$root/h15"; mkdir -p "$H15"
    {
        printf '# my zshrc\n'
        printf '# >>> minimal >>>\n'
        printf '# end marker lost in a hand edit\n'
        printf 'alias important=stuff\n'
    } >"$H15/.zshrc"
    TEST_SHELL=/usr/bin/zsh
    run unterminated "$H15"
    check 0 "$rc" "unterminated marker block is non-fatal on install (R9.2)"
    want_ok "warning names the broken block (R9.2)" \
        grep -q "unterminated minimal block" "$OUT"
    want_ok "manual line still offered (R9.2)" grep -q "shell-init/zsh.sh" "$OUT"
    want_err "nothing appended after the stray marker (R9.2)" \
        grep -q "shell-init/zsh.sh" "$H15/.zshrc"
    want_ok "rc tail survives (R9.2)" grep -q "alias important=stuff" "$H15/.zshrc"
    want_ok "binaries still installed (R9.2)" test -x "$H15/bin/min"
    run untermuninst "$H15" --uninstall
    check 0 "$rc" "uninstall over unterminated block exits 0 (R9.4)"
    want_ok "uninstall warns about the broken block (R9.4)" \
        grep -q "unterminated minimal block" "$OUT"
    want_ok "uninstall keeps the rc tail (R9.4)" grep -q "alias important=stuff" "$H15/.zshrc"
    # The block survived, so the record must survive with it. The record is the only
    # inventory a later run has and `--uninstall` reads a missing one as "nothing to
    # undo", so dropping it here would strand the stray block permanently.
    want_ok "record retained while a shell block remains (R9.4)" \
        test -f "$H15/xdg-state/minimal/installed"
    want_ok "record retention is announced (R9.4)" grep -q "kept install record" "$OUT"
    # ...and the retention is worth something: repair the marker by hand and a second
    # uninstall finishes the job, block and record both.
    {
        printf '# my zshrc\n'
        printf '# >>> minimal >>>\n'
        printf '# end marker restored by hand\n'
        printf '# <<< minimal <<<\n'
        printf 'alias important=stuff\n'
    } >"$H15/.zshrc"
    TEST_SHELL=/usr/bin/zsh
    run untermretry "$H15" --uninstall
    check 0 "$rc" "uninstall retry over a repaired block exits 0 (R9.4)"
    want_err "repaired block is stripped on the retry (R9.4)" \
        grep -q '>>> minimal >>>' "$H15/.zshrc"
    want_ok "retry keeps the rc tail (R9.4)" grep -q "alias important=stuff" "$H15/.zshrc"
    want_err "record removed once the footprint is fully gone (R9.4)" \
        test -f "$H15/xdg-state/minimal/installed"
    TEST_SHELL=


    # A read-only rc file degrades to a warning: the install itself already
    # succeeded and must still exit 0, with the PATH advisory still printed.
    # (Root ignores file modes, so the scenario can't be staged there.)
    if [ "$(id -u)" -ne 0 ]; then
        H12="$root/h12"; mkdir -p "$H12"
        printf '# locked down\n' >"$H12/.bashrc"
        chmod 444 "$H12/.bashrc"
        TEST_SHELL=/bin/bash
        run rcreadonly "$H12"
        check 0 "$rc" "unwritable rc is non-fatal (R9.2)"
        want_ok "warning names the unwritable rc (R9.2)" \
            grep -q "failed to hook minimal shell support" "$OUT"
        want_ok "warning shows the line to add by hand (R9.2)" \
            grep -q "shell-init/bash.sh" "$OUT"
        want_err "read-only rc left untouched (R9.2)" grep -q '>>> minimal >>>' "$H12/.bashrc"
        want_ok "binaries still installed despite rc failure (R9.2)" test -x "$H12/bin/min"
        want_ok "PATH advisory still printed after rc failure (R6.2)" \
            grep -q "is not on your PATH" "$OUT"
        want_err "no raw shell error leaks on rc failure (R9.2)" \
            grep -qi "permission denied" "$OUT"
        TEST_SHELL=

        # An unwritable completion dir (e.g. a root-owned ~/.config/fish/completions
        # left by another tool) degrades to a warning naming the dir: the install
        # still exits 0, the other shells' completions still land, and the shell's
        # own redirection error is not leaked to the user.
        H13="$root/h13"; mkdir -p "$H13/xdg-config/fish/completions"
        chmod 555 "$H13/xdg-config/fish/completions"
        run compreadonly "$H13"
        chmod 755 "$H13/xdg-config/fish/completions"   # restore for later cleanup
        check 0 "$rc" "unwritable completion dir is non-fatal (R9.3)"
        # The binary warns on stderr; the installer relays it in its own voice.
        want_ok "the card names the shell and the unwritable completion dir (R9.3)" \
            grep -qxF "  Shell completions: bash and zsh ready; fish could not be set up (~/xdg-config/fish/completions not writable)" "$OUT"
        want_err "without -v the binary's own warning is not repeated (R9.3)" \
            grep -q "completions: warning" "$OUT"
        want_err "no raw shell error leaks on completion failure (R9.3)" \
            grep -qi "permission denied" "$OUT"
        want_ok "other shells' completions still installed (R9.3)" \
            test -f "$H13/xdg-data/bash-completion/completions/min"
        want_err "nothing written into the unwritable dir (R9.3)" \
            ls "$H13/xdg-config/fish/completions/"* 2>/dev/null
    fi
}

case_darwin_dequarantine() {
    # --- Unit 5 (darwin): dequarantine Mach-O bin/lib components ---------------
    # Force a darwin/arm64 platform (via the uname stub) so this runs on every lane.
    # The applicable rows are then `minimal` (bin) and `rootfs` (data). A bin file
    # must be quarantine-stripped; a data file must not be. Release artifacts are
    # Developer ID signed at build time, so the installer does NO local signing —
    # it places the downloaded bytes verbatim.
    PLAT_S=Darwin
    PLAT_M=arm64
    : >"$root/xattr.calls"
    HD="$root/hd"; mkdir -p "$HD"
    reset_dl
    run darwin1 "$HD"
    check 0 "$rc" "darwin install exits 0"
    want_ok "darwin bin component installed" test -f "$HD/bin/min"
    want_ok "quarantine stripped from bin (xattr)" grep -q "/bin/min\.tmp" "$root/xattr.calls"
    want_err "data component not dequarantined" grep -q "rootfs" "$root/xattr.calls"

    # A darwin `lib` dylib gets the SAME dequarantine treatment as a bin file so the
    # shipped libkrun.1.dylib runs without a Gatekeeper prompt. Isolated home +
    # one-off manifest with a single darwin lib row, so it doesn't perturb the rerun
    # counts below.
    {
        printf '# format: 1\n'
        printf '# c o a v s k d s\n'
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            libkrun darwin arm64 v1 "$h_drootfs" file lib/libkrun.1.dylib versions/v1/rootfs-darwin-arm64.img
    } >"$mock/versions/v1/components"
    : >"$root/xattr.calls"
    HDL="$root/hdl"; mkdir -p "$HDL"
    reset_dl
    run darwinlib "$HDL"
    check 0 "$rc" "darwin lib install exits 0"
    want_ok "darwin lib dylib installed" test -f "$HDL/.local/lib/libkrun.1.dylib"
    want_ok "quarantine stripped from lib dylib (xattr)" \
        grep -q "/lib/libkrun.1.dylib" "$root/xattr.calls"
    cp "$root/good-components" "$mock/versions/v1/components"   # restore
    : >"$root/xattr.calls"

    # The installer places the artifact bytes verbatim, so the on-disk hash equals
    # the manifest hash. A rerun recognizes the component as already installed and
    # downloads nothing (Goal 2 — cheap reruns).
    reset_dl
    run darwin2 "$HD"
    check 0 "$rc" "darwin rerun exits 0"
    check 0 "$(downloads)" "darwin bin: rerun downloads nothing"

    # A NEW release (its manifest sha256 changes) is re-downloaded rather than judged
    # up to date, since the on-disk bytes no longer match the new manifest hash.
    printf 'darwin-arm64-minimal-body-v2\n' >"$mock/versions/v1/minimal-darwin-arm64-v2"
    h_dmin2="$(hash_file "$mock/versions/v1/minimal-darwin-arm64-v2")"
    awk -v h="$h_dmin2" \
        '$1=="minimal" && $2=="darwin" {$5=h; $8="versions/v1/minimal-darwin-arm64-v2"} {print}' \
        "$root/good-components" >"$mock/versions/v1/components"
    reset_dl
    run darwin3 "$HD"
    check 0 "$rc" "darwin new-version rerun exits 0"
    check 1 "$(downloads)" "new manifest hash re-downloads the darwin bin"
    # The v2 artifact is an opaque body, not a runnable script: completion
    # generation must degrade to a warning, not fail the install (R9.3).
    want_ok "unrunnable min degrades to a completions line (R9.3)" \
        grep -qx "  Shell completions: bash, zsh and fish could not be set up" "$OUT"
    cp "$root/good-components" "$mock/versions/v1/components"   # restore
    PLAT_S=Linux
    PLAT_M=x86_64
}

case_uninstall() {
    # --- Units 7-8: uninstall (walk the install record and undo it) ------------
    # Uninstall is offline and driven solely by the record the install wrote (R6.1).
    # Each scenario seeds a fresh home with a normal linux/amd64 install (placing
    # bin/minimald + bin/minimal and the record), then exercises one uninstall path.

    # R7.3/R8.1 — basic uninstall removes every recorded file, the record, and prunes
    # the now-empty owned dirs.
    HU="$root/hu"; mkdir -p "$HU"
    run u_install "$HU"
    check 0 "$rc" "uninstall: seed install exits 0"
    urec="$HU/xdg-state/minimal/installed"
    want_ok "uninstall: seed wrote the record" test -f "$urec"
    run u_basic "$HU" --uninstall
    check 0 "$rc" "uninstall exits 0 (R8.4)"
    want_err "uninstall removed minimald (R7.3)" test -e "$HU/bin/minimald"
    want_err "uninstall removed min (R7.3)" test -e "$HU/bin/min"
    want_err "uninstall removed the git-remote-min symlink (R7.3)" test -L "$HU/bin/git-remote-min"
    want_err "uninstall removed the record (R8.1)" test -e "$urec"
    want_ok "uninstall prints a summary" grep -q "uninstall:" "$OUT"
    want_err "empty bin dir pruned (R8.1)" test -d "$HU/bin"
    want_err "empty state dir pruned (R8.1)" test -d "$HU/xdg-state/minimal"
    # R7.2 — a second uninstall (record now gone) is a clean no-op.
    run u_again "$HU" --uninstall
    check 0 "$rc" "second uninstall is a clean no-op (R7.2)"
    want_ok "no-op names the missing record (R7.2)" grep -q "nothing to uninstall" "$OUT"

    # R7.3/R7.4 — a file modified since install is KEPT (its bytes no longer match the
    # recorded hash), and the record is retained so --force can still reach it.
    HU2="$root/hu2"; mkdir -p "$HU2"
    run u2_install "$HU2"
    urec2="$HU2/xdg-state/minimal/installed"
    printf 'my own build\n' >"$HU2/bin/minimald"      # user replaced a binary
    run u2_keep "$HU2" --uninstall
    check 0 "$rc" "uninstall with a modified file exits 0 (R8.4)"
    want_ok "modified file kept (R7.3)" test -f "$HU2/bin/minimald"
    want_ok "keep is reported (R7.3)" grep -qE "kept +modified since install" "$OUT"
    want_err "unmodified sibling still removed (R7.3)" test -e "$HU2/bin/min"
    want_ok "record retained while entries remain (R8.1)" test -f "$urec2"
    # --force then removes the modified file and, footprint clear, drops the record.
    run u2_force "$HU2" --uninstall --force
    check 0 "$rc" "uninstall --force exits 0"
    want_err "modified file removed under --force (R7.3)" test -e "$HU2/bin/minimald"
    want_err "record removed once footprint is gone (R8.1)" test -e "$urec2"

    # R7.2 — uninstall on a home that never installed anything exits 0, does nothing.
    HU3="$root/hu3"; mkdir -p "$HU3"
    run u3_noop "$HU3" --uninstall
    check 0 "$rc" "uninstall with no record exits 0 (R7.2)"
    want_ok "no-op names the missing record" grep -q "nothing to uninstall" "$OUT"

    # R8.3 — --dry-run removes nothing and leaves the record; a real run still cleans.
    HU4="$root/hu4"; mkdir -p "$HU4"
    run u4_install "$HU4"
    urec4="$HU4/xdg-state/minimal/installed"
    run u4_dry "$HU4" --uninstall --dry-run
    check 0 "$rc" "uninstall --dry-run exits 0 (R8.3)"
    want_ok "dry-run keeps minimald (R8.3)" test -f "$HU4/bin/minimald"
    want_ok "dry-run keeps the record (R8.3)" test -f "$urec4"
    want_ok "dry-run announces itself (R8.3)" grep -q "dry run" "$OUT"
    run u4_real "$HU4" --uninstall
    want_err "real uninstall after dry-run removes minimald" test -e "$HU4/bin/minimald"

    # R8.2 — plain uninstall leaves an unrelated build artifact in the cache tree;
    # --purge removes the whole minimal-owned cache tree.
    HU5="$root/hu5"; mkdir -p "$HU5"
    run u5_install "$HU5"
    stray="$HU5/xdg-cache/minimal/built/deadbeef"
    mkdir -p "$HU5/xdg-cache/minimal/built"; printf 'artifact\n' >"$stray"
    run u5_plain "$HU5" --uninstall
    want_ok "plain uninstall leaves the build cache (R8.2)" test -f "$stray"
    run u5_reinstall "$HU5"
    run u5_purge "$HU5" --uninstall --purge --yes
    check 0 "$rc" "uninstall --purge exits 0"
    want_err "purge removes the cache tree (R8.2)" test -e "$HU5/xdg-cache/minimal"
    want_err "purge removes the data tree (R8.2)" test -e "$HU5/xdg-data/minimal"
    want_err "purge removes the state tree (R8.2)" test -e "$HU5/xdg-state/minimal"

    # R8.2 on macOS — the runtime's cache is ~/Library/Caches/minimal (the
    # platform cache dir), not the XDG path, so --purge removes it too, and the
    # XDG one as before. Another app's cache beside it is never touched.
    HU5D="$root/hu5_darwin"; mkdir -p "$HU5D"
    PLAT_S=Darwin; PLAT_M=arm64
    run u5d_install "$HU5D"
    check 0 "$rc" "darwin: purge seed install exits 0"
    mac_stray="$HU5D/Library/Caches/minimal/built/deadbeef"
    xdg_stray="$HU5D/xdg-cache/minimal/built/deadbeef"
    other_app="$HU5D/Library/Caches/other-app/keep"
    mkdir -p "${mac_stray%/*}" "${xdg_stray%/*}" "${other_app%/*}"
    printf 'artifact\n' >"$mac_stray"
    printf 'artifact\n' >"$xdg_stray"
    printf 'theirs\n' >"$other_app"
    run u5d_dry "$HU5D" --uninstall --purge --dry-run
    check 0 "$rc" "darwin: uninstall --purge --dry-run exits 0"
    want_ok "darwin: dry-run names the platform cache tree" \
        grep -qF "would purge $HU5D/Library/Caches/minimal" "$OUT"
    want_ok "darwin: dry-run keeps the platform cache tree" test -f "$mac_stray"
    run u5d_purge "$HU5D" --uninstall --purge --yes
    check 0 "$rc" "darwin: uninstall --purge exits 0"
    want_err "darwin: purge removes ~/Library/Caches/minimal (R8.2)" \
        test -e "$HU5D/Library/Caches/minimal"
    want_err "darwin: purge removes the XDG cache tree (R8.2)" test -e "$HU5D/xdg-cache/minimal"
    want_ok "darwin: purge leaves another app's cache" test -f "$other_app"
    PLAT_S=Linux; PLAT_M=x86_64

    # R8.2 — a relative XDG_CACHE_HOME is not a cache dir: the runtime ignores
    # it and writes ~/.cache/minimal, so --purge removes that and never the
    # relative path (which would resolve against the current directory). Runs
    # from inside the scenario home, so a regression stays inside it.
    HU5R="$root/hu5_relative"; mkdir -p "$HU5R"
    run u5r_install "$HU5R"
    rel_keep="$HU5R/rel-cache/minimal/keep"
    home_stray="$HU5R/.cache/minimal/built/deadbeef"
    mkdir -p "${rel_keep%/*}" "${home_stray%/*}"
    printf 'not ours\n' >"$rel_keep"
    printf 'artifact\n' >"$home_stray"
    _u5r_cwd="$(pwd)"
    cd "$HU5R" || exit 1
    CACHE_HOME=rel-cache
    run u5r_purge "$HU5R" --uninstall --purge --yes
    CACHE_HOME=
    cd "$_u5r_cwd" || exit 1
    check 0 "$rc" "relative XDG_CACHE_HOME: uninstall --purge exits 0"
    want_err "relative XDG_CACHE_HOME: purge removes ~/.cache/minimal (R8.2)" \
        test -e "$HU5R/.cache/minimal"
    want_ok "relative XDG_CACHE_HOME: purge leaves the relative path" test -f "$rel_keep"

    # R7.3 — a non-regular file now occupying a recorded path is never removed, even
    # with --force (the installer only ever wrote regular files there).
    HU6="$root/hu6"; mkdir -p "$HU6"
    run u6_install "$HU6"
    urec6="$HU6/xdg-state/minimal/installed"
    rm -f "$HU6/bin/minimald"; mkdir -p "$HU6/bin/minimald"   # a dir now sits there
    run u6_foreign "$HU6" --uninstall --force
    check 0 "$rc" "uninstall over a non-regular path exits 0 (R7.3)"
    want_ok "directory at a recorded path is left alone (R7.3)" test -d "$HU6/bin/minimald"
    want_ok "foreign entry is reported (R7.3)" grep -q "not a regular file" "$OUT"
    want_ok "record retained due to the foreign entry (R8.1)" test -f "$urec6"

    # R7.3 — a symlink retargeted since install is the user's edit: kept by default,
    # removed under --force. A regular file now at the recorded symlink path is
    # foreign — kept even with --force.
    HU8="$root/hu8"; mkdir -p "$HU8"
    run u8_install "$HU8"
    urec8="$HU8/xdg-state/minimal/installed"
    rm -f "$HU8/bin/git-remote-min"; ln -s minimald "$HU8/bin/git-remote-min"
    run u8_keep "$HU8" --uninstall
    check 0 "$rc" "uninstall with a retargeted symlink exits 0 (R8.4)"
    want_ok "retargeted symlink kept (R7.3)" test -L "$HU8/bin/git-remote-min"
    want_ok "retarget keep is reported (R7.3)" grep -q "retargeted" "$OUT"
    want_ok "record retained while the link remains (R8.1)" test -f "$urec8"
    run u8_force "$HU8" --uninstall --force
    check 0 "$rc" "uninstall --force over a retargeted symlink exits 0"
    want_err "retargeted symlink removed under --force (R7.3)" test -L "$HU8/bin/git-remote-min"
    want_err "record removed once footprint is gone (R8.1)" test -e "$urec8"

    HU9="$root/hu9"; mkdir -p "$HU9"
    run u9_install "$HU9"
    rm -f "$HU9/bin/git-remote-min"; printf 'a real file now\n' >"$HU9/bin/git-remote-min"
    run u9_foreign "$HU9" --uninstall --force
    check 0 "$rc" "uninstall over a file at a symlink row exits 0 (R7.3)"
    want_ok "regular file at a symlink row kept even with --force (R7.3)" \
        test -f "$HU9/bin/git-remote-min"
    want_ok "foreign symlink row is reported (R7.3)" grep -q "not a symlink" "$OUT"

    # R9.4 — uninstall removes the generated init/completion files (they are plain
    # record rows), strips the marker block from the rc file, prunes the emptied
    # completion dirs, and leaves the user's own rc content untouched.
    HU7="$root/hu7"; mkdir -p "$HU7"
    printf '# keep me\n' >"$HU7/.bashrc"
    TEST_SHELL=/bin/bash
    run u7_install "$HU7"
    check 0 "$rc" "shell-integration seed install exits 0"
    # A dump written after the install (by the user's shells) still holds the min
    # registration; uninstall must drop it or the next `min <tab>` autoload fails.
    printf '#files: 1 version: 5.9\n' >"$HU7/.zcompdump"
    run u7_dry "$HU7" --uninstall --dry-run
    want_ok "dry-run announces the rc strip without editing (R9.4/R8.3)" \
        grep -q "would remove shell-init block" "$OUT"
    want_ok "dry-run leaves the rc block (R8.3)" grep -q '>>> minimal >>>' "$HU7/.bashrc"
    want_ok "dry-run announces the compinit dump drop (R9.4/R8.3)" \
        grep -q "would remove compinit dump cache" "$OUT"
    want_ok "dry-run leaves the compinit dump (R8.3)" test -f "$HU7/.zcompdump"
    run u7_un "$HU7" --uninstall
    check 0 "$rc" "uninstall with shell integration exits 0"
    want_err "compinit dump dropped (R9.4)" test -e "$HU7/.zcompdump"
    want_err "completions removed (R9.4)" test -e "$HU7/xdg-data/bash-completion/completions/min"
    want_err "init files removed (R9.4)" test -e "$HU7/xdg-data/minimal/shell-init"
    want_err "emptied completion dirs pruned (R9.4)" test -d "$HU7/xdg-data/bash-completion"
    want_err "emptied data dir pruned (R9.4)" test -d "$HU7/xdg-data/minimal"
    want_err "rc block stripped (R9.4)" grep -q '>>> minimal >>>' "$HU7/.bashrc"
    want_ok "user rc content survives the strip (R9.4)" grep -q '# keep me' "$HU7/.bashrc"
    TEST_SHELL=

    # R9.4 — a record without a completions-zsh row must NOT cost the user their
    # compinit dump: the cache is only cleared when the installer actually put min
    # into it. Seeds its own data-only install (as the prefix case does), so the
    # case stands alone.
    {
        printf '# format: 1\n'
        printf '# c o a v s k d s\n'
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            rootfs linux amd64 v1 "$h_rootfs" file data/rootfs.img versions/v1/rootfs-amd64.img
    } >"$mock/versions/v1/components"
    HUD="$root/hud"; mkdir -p "$HUD"
    run u_datadump_install "$HUD"
    check 0 "$rc" "data-only seed install exits 0"
    printf '# untouched user cache\n' >"$HUD/.zcompdump"
    run u_datadump "$HUD" --uninstall
    check 0 "$rc" "data-only uninstall exits 0"
    want_ok "dump kept when no zsh completions were installed (R9.4)" \
        grep -q '# untouched user cache' "$HUD/.zcompdump"
    cp "$root/good-components" "$mock/versions/v1/components"   # restore

    # --- Uninstall vs a running daemon --------------------------------------
    # The uninstall walk deletes `min` itself, so the daemon must be stopped
    # before it, while the `min` that matches the daemon is still on disk. A
    # daemon left running through an uninstall+reinstall keeps serving the old
    # build and every daemon-backed command on the fresh install then hits a
    # version skew. Same escalation as the upgrade swap: graceful stop, a
    # consent question when sessions are live, --force-stop after.

    # Live sessions: the installer lists them and asks; answering yes stops the
    # daemon and the uninstall completes.
    HU10="$root/hu10"; mkdir -p "$HU10"
    run u10_install "$HU10"
    check 0 "$rc" "daemon-uninstall: seed install exits 0"
    : >"$HU10/sessions.live"
    rm -f "$HU10/stop.calls"
    printf 'y\n' >"$root/tty-yes10"
    TTY_FILE="$root/tty-yes10"
    run u10_live "$HU10" --uninstall
    TTY_FILE=
    check 0 "$rc" "uninstall with a live daemon exits 0"
    want_ok "the running sessions are listed" grep -q "session-alpha" "$OUT"
    want_ok "the user is asked before sessions die" grep -q "Continue?" "$OUT"
    want_ok "the graceful stop is tried first" grep -qx "stop" "$HU10/stop.calls"
    want_ok "confirmation escalates to --force" grep -qx "stop --force" "$HU10/stop.calls"
    want_err "uninstall removed minimald" test -e "$HU10/bin/minimald"
    want_err "uninstall removed the record" test -e "$HU10/xdg-state/minimal/installed"

    # Declining leaves everything exactly as it was: nothing removed, daemon
    # still up, record intact.
    HU11="$root/hu11"; mkdir -p "$HU11"
    run u11_install "$HU11"
    : >"$HU11/sessions.live"
    rm -f "$HU11/stop.calls"
    printf 'n\n' >"$root/tty-no11"
    TTY_FILE="$root/tty-no11"
    run u11_decline "$HU11" --uninstall
    TTY_FILE=
    check 1 "$rc" "declining aborts the uninstall"
    want_ok "the abort reports nothing was removed" \
        grep -qF "install: aborted: nothing was removed. The daemon is still running." "$OUT"
    want_ok "the declined abort names --force-stop (#1143)" \
        grep -qxF "to end the sessions, run the uninstall again with --force-stop." "$OUT"
    want_err "declining never force-stops" grep -qx "stop --force" "$HU11/stop.calls"
    want_ok "the record survives the abort" test -f "$HU11/xdg-state/minimal/installed"
    want_ok "the binaries survive the abort" test -f "$HU11/bin/minimald"

    # No terminal to ask on: abort naming the escape hatch, remove nothing.
    HU12="$root/hu12"; mkdir -p "$HU12"
    run u12_install "$HU12"
    : >"$HU12/sessions.live"
    rm -f "$HU12/stop.calls"
    run u12_notty "$HU12" --uninstall
    check 1 "$rc" "an unconfirmable uninstall aborts"
    want_ok "the abort names the escape hatch" grep -q -- "--force-stop" "$OUT"
    want_err "nothing is asked without a terminal" grep -q "Continue?" "$OUT"
    want_ok "the unconfirmable abort reports nothing was removed (#1143)" \
        grep -qxF "install: aborted: nothing was removed. The daemon is still running." "$OUT"
    check 1 "$(grep -c -- "--force-stop" "$OUT")" \
        "the unconfirmable abort names --force-stop once (#1143)"
    want_ok "the record survives the abort" test -f "$HU12/xdg-state/minimal/installed"

    # --force-stop skips the question and the graceful stop entirely.
    HU13="$root/hu13"; mkdir -p "$HU13"
    run u13_install "$HU13"
    : >"$HU13/sessions.live"
    rm -f "$HU13/stop.calls"
    run u13_force "$HU13" --uninstall --force-stop
    check 0 "$rc" "uninstall --force-stop exits 0"
    want_err "--force-stop asks nothing" grep -q "Continue?" "$OUT"
    want_err "--force-stop skips the graceful stop" grep -qx "stop" "$HU13/stop.calls"
    want_ok "--force-stop force-stops" grep -qx "stop --force" "$HU13/stop.calls"
    want_err "uninstall removed the binaries" test -e "$HU13/bin/minimald"

    # --dry-run announces the stop of a running daemon and stops nothing.
    HU14="$root/hu14"; mkdir -p "$HU14"
    run u14_install "$HU14"
    : >"$HU14/sessions.live"
    printf 'running\n' >"$HU14/daemon.running"
    rm -f "$HU14/stop.calls"
    run u14_dry "$HU14" --uninstall --dry-run
    check 0 "$rc" "uninstall --dry-run with a live daemon exits 0"
    want_ok "dry-run announces the stop" grep -q "would stop the running daemon" "$OUT"
    want_err "dry-run stops nothing" test -e "$HU14/stop.calls"
    want_ok "dry-run keeps minimald" test -f "$HU14/bin/minimald"

    # With no daemon running, --dry-run claims no stop (#1143).
    HU14N="$root/hu14n"; mkdir -p "$HU14N"
    run u14n_install "$HU14N"
    rm -f "$HU14N/stop.calls" "$HU14N/daemon.running"
    run u14n_dry "$HU14N" --uninstall --dry-run
    check 0 "$rc" "uninstall --dry-run with no daemon exits 0 (#1143)"
    want_err "dry-run with no daemon claims no stop (#1143)" grep -q "would stop" "$OUT"
    want_err "dry-run with no daemon stops nothing (#1143)" test -e "$HU14N/stop.calls"

    # A force stop that fails while the daemon still answers aborts the
    # uninstall before anything is removed: with `min` gone, the user could
    # no longer stop the daemon (#1143).
    HUFS="$root/hufs"; mkdir -p "$HUFS"
    run ufs_install "$HUFS"
    : >"$HUFS/sessions.live"
    : >"$HUFS/stopforce.fail"
    printf 'running\n' >"$HUFS/daemon.running"
    rm -f "$HUFS/stop.calls"
    # $HOME/bin on PATH: the advice names bare `min`.
    BIN_ON_PATH=1
    run ufs_stuck "$HUFS" --uninstall --force-stop
    BIN_ON_PATH=
    check 1 "$rc" "an uninstall whose daemon does not stop aborts (#1143)"
    want_ok "the failed stop is reported (#1143)" \
        grep -qxF "install: aborted: nothing was removed. The daemon is still running." "$OUT"
    want_ok "the failed stop names the force stop (#1143)" \
        grep -qxF "the stop failed. Run 'min stop --force', then run the uninstall again." "$OUT"
    want_ok "min is kept while the daemon runs (#1143)" test -f "$HUFS/bin/min"
    want_ok "the record is kept while the daemon runs (#1143)" \
        test -f "$HUFS/xdg-state/minimal/installed"

    # The same failed force stop with no daemon answering is nothing to stop,
    # and the uninstall goes on.
    HUFN="$root/hufn"; mkdir -p "$HUFN"
    run ufn_install "$HUFN"
    : >"$HUFN/stopforce.fail"
    rm -f "$HUFN/stop.calls" "$HUFN/daemon.running"
    run ufn_nodaemon "$HUFN" --uninstall --force-stop
    check 0 "$rc" "a failed force stop with no daemon running does not stop the uninstall (#1143)"
    want_err "no failure is reported when no daemon runs (#1143)" grep -q "the stop failed" "$OUT"
    want_err "the uninstall removed min (#1143)" test -e "$HUFN/bin/min"

    # A failed force stop whose follow-up host listing fails too proves
    # nothing: the uninstall cannot tell whether the daemon still runs, so it
    # aborts, removes nothing and names the checks (#1143).
    HUFU="$root/hufu"; mkdir -p "$HUFU"
    run ufu_install "$HUFU"
    write_min_stub "$HUFU/bin/min" host-stop
    : >"$HUFU/host.running"
    : >"$HUFU/hoststop.fail"
    : >"$HUFU/probe.fail.after_stop"
    rm -f "$HUFU/stop.calls"
    run ufu_unknown "$HUFU" --uninstall --force-stop
    check 1 "$rc" "an uninstall that cannot tell whether the daemon runs aborts (#1143)"
    check "host stop --force local0" "$(cat "$HUFU/stop.calls")" \
        "the forced host stop was tried once (#1143)"
    want_ok "the unknown abort says nothing was removed (#1143)" \
        grep -qxF "install: aborted: nothing was removed. This run cannot tell whether the daemon still runs." "$OUT"
    # $HOME/bin is not on PATH here, so the advice names the installed min
    # by its path.
    want_ok "the unknown abort names the host listing by the min path (#1143)" \
        grep -qxF "the stop failed. Run '$HUFU/bin/min host list' to see whether the daemon runs." "$OUT"
    want_ok "the unknown abort names the force stop by the min path (#1143)" \
        grep -qxF "run '$HUFU/bin/min host stop --force <host>' to stop it, then run the uninstall again." "$OUT"
    want_ok "min is kept when the daemon state is unknown (#1143)" test -f "$HUFU/bin/min"
    want_ok "the record is kept when the daemon state is unknown (#1143)" \
        test -f "$HUFU/xdg-state/minimal/installed"

    # The same with an older `min`: its `min version` fails after the failed
    # stop, and the abort names `min version` as the check (#1143).
    HUFV="$root/hufv"; mkdir -p "$HUFV"
    run ufv_install "$HUFV"
    : >"$HUFV/stopforce.fail"
    : >"$HUFV/probe.fail.after_stop"
    rm -f "$HUFV/stop.calls"
    # $HOME/bin on PATH: the advice names bare `min`.
    BIN_ON_PATH=1
    run ufv_unknown "$HUFV" --uninstall --force-stop
    BIN_ON_PATH=
    check 1 "$rc" "an older min whose version probe fails aborts the uninstall (#1143)"
    want_ok "the unknown abort names min version (#1143)" \
        grep -qxF "the stop failed. Run 'min version' to see whether the daemon runs." "$OUT"
    want_ok "the unknown abort names min stop --force (#1143)" \
        grep -qxF "run 'min stop --force' to stop it, then run the uninstall again." "$OUT"
    want_ok "min is kept when the older probe fails (#1143)" test -f "$HUFV/bin/min"

    # An older `min` whose `min version` says on stderr that the daemon did
    # not answer in time: a daemon can run and not answer, so the uninstall
    # cannot tell, aborts and keeps `min` (#1143).
    HUFW="$root/hufw"; mkdir -p "$HUFW"
    run ufw_install "$HUFW"
    : >"$HUFW/stopforce.fail"
    printf 'GetVersion: timed out\n' >"$HUFW/minver.unreachable"
    rm -f "$HUFW/stop.calls"
    BIN_ON_PATH=1
    run ufw_unanswered "$HUFW" --uninstall --force-stop
    BIN_ON_PATH=
    check 1 "$rc" "a daemon that does not answer in time aborts the uninstall (#1143)"
    want_ok "the timed-out abort says it cannot tell (#1143)" \
        grep -qxF "install: aborted: nothing was removed. This run cannot tell whether the daemon still runs." "$OUT"
    want_ok "the timed-out abort names min version (#1143)" \
        grep -qxF "the stop failed. Run 'min version' to see whether the daemon runs." "$OUT"
    want_ok "min is kept when the daemon does not answer in time (#1143)" test -f "$HUFW/bin/min"

    # The same with a refused connection: no daemon listens, so nothing
    # runs, and the uninstall goes on (#1143).
    HUFR="$root/hufr"; mkdir -p "$HUFR"
    run ufr_install "$HUFR"
    : >"$HUFR/stopforce.fail"
    printf 'connect to daemon at /x/minimald.sock: Connection refused (os error 111)\n' >"$HUFR/minver.unreachable"
    rm -f "$HUFR/stop.calls"
    run ufr_refused "$HUFR" --uninstall --force-stop
    check 0 "$rc" "a refused connection after a failed stop does not stop the uninstall (#1143)"
    want_err "the uninstall removed min after a refused connection (#1143)" test -e "$HUFR/bin/min"

    # A failed host stop whose listing after it is complete and shows every
    # local host stopped: nothing runs, and the uninstall goes on (#1143).
    HUFC="$root/hufc"; mkdir -p "$HUFC"
    run ufc_install "$HUFC"
    write_min_stub "$HUFC/bin/min" host-stop
    : >"$HUFC/host.running"
    : >"$HUFC/hoststop.fail"
    : >"$HUFC/hoststop.fail.stopped"
    rm -f "$HUFC/stop.calls"
    run ufc_complete "$HUFC" --uninstall --force-stop
    check 0 "$rc" "a complete listing of stopped hosts lets the uninstall go on (#1143)"
    # The stub min differs from the installed one, so the walk keeps it:
    # minimald going shows the walk ran.
    want_err "the uninstall removed minimald after a complete listing (#1143)" test -e "$HUFC/bin/minimald"

    # The same, but the listing after the stop leaves out named VMs it could
    # not read: one of them can still run, so the uninstall cannot tell,
    # aborts and keeps `min` (#1143).
    HUFI="$root/hufi"; mkdir -p "$HUFI"
    run ufi_install "$HUFI"
    write_min_stub "$HUFI/bin/min" host-stop
    : >"$HUFI/host.running"
    : >"$HUFI/hoststop.fail"
    : >"$HUFI/hoststop.fail.stopped"
    : >"$HUFI/hostlist.unlisted.after_stop"
    rm -f "$HUFI/stop.calls"
    BIN_ON_PATH=1
    run ufi_incomplete "$HUFI" --uninstall --force-stop
    BIN_ON_PATH=
    check 1 "$rc" "an incomplete host listing after a failed stop aborts the uninstall (#1143)"
    want_ok "the incomplete-listing abort says it cannot tell (#1143)" \
        grep -qxF "install: aborted: nothing was removed. This run cannot tell whether the daemon still runs." "$OUT"
    want_ok "the incomplete-listing abort names min host list (#1143)" \
        grep -qxF "the stop failed. Run 'min host list' to see whether the daemon runs." "$OUT"
    want_ok "the incomplete-listing abort names the force stop (#1143)" \
        grep -qxF "run 'min host stop --force <host>' to stop it, then run the uninstall again." "$OUT"
    want_ok "min is kept when the listing is incomplete (#1143)" test -f "$HUFI/bin/min"

    # A bindir off PATH whose path holds a space: the advice names the
    # installed min by its shell-quoted path, in double quotes (#1143).
    HUFQ="$root/hu fq"; mkdir -p "$HUFQ"
    run ufq_install "$HUFQ"
    : >"$HUFQ/stopforce.fail"
    printf 'running\n' >"$HUFQ/daemon.running"
    rm -f "$HUFQ/stop.calls"
    run ufq_stuck "$HUFQ" --uninstall --force-stop
    check 1 "$rc" "an uninstall from a bindir with a space aborts on a stuck daemon (#1143)"
    want_ok "the advice names the shell-quoted min path (#1143)" \
        grep -qxF "the stop failed. Run \"'$HUFQ/bin/min' stop --force\", then run the uninstall again." "$OUT"

    # A `min host list` that exits 0 but notes named VMs it could not read
    # may leave out a host that runs. No stop fails here: the stop itself
    # refuses on the incomplete listing, and the uninstall aborts and keeps
    # `min`, with or without --force-stop (#1143).
    for _hl_args in "" --force-stop; do
        HUIL="$root/huil${_hl_args}"; mkdir -p "$HUIL"
        run "uil_install${_hl_args}" "$HUIL"
        write_min_stub "$HUIL/bin/min" host-stop
        : >"$HUIL/hostlist.unlisted"
        rm -f "$HUIL/stop.calls"
        # shellcheck disable=SC2086 # empty or one word on purpose
        run "uil_incomplete${_hl_args}" "$HUIL" --uninstall $_hl_args
        check 1 "$rc" "an incomplete host listing aborts the uninstall ${_hl_args:-graceful} (#1143)"
        want_ok "the incomplete-listing refusal says why ${_hl_args:-graceful} (#1143)" \
            grep -qxF "warning: 'min host list' left out named VMs it could not read, so this run cannot find every daemon to stop." "$OUT"
        want_ok "the incomplete-listing refusal names the listing ${_hl_args:-graceful} (#1143)" \
            grep -qxF "run '$HUIL/bin/min host list' to see why." "$OUT"
        want_ok "the incomplete-listing abort says it cannot tell ${_hl_args:-graceful} (#1143)" \
            grep -qxF "install: aborted: nothing was removed. This run cannot tell whether the daemon still runs." "$OUT"
        want_err "no host is stopped on an incomplete listing ${_hl_args:-graceful} (#1143)" \
            test -e "$HUIL/stop.calls"
        want_ok "min is kept on an incomplete listing ${_hl_args:-graceful} (#1143)" \
            test -f "$HUIL/bin/min"
    done

    # A `min` earlier on PATH shadows the installed one: the advice names the
    # installed `min` by its path, not a bare `min` that runs the other one
    # (#1143). The same run without the shadow names bare `min` (HUFW).
    HUSH="$root/hush"; mkdir -p "$HUSH" "$root/shadow-bin"
    printf '#!/bin/sh\necho "another min" >&2\nexit 1\n' >"$root/shadow-bin/min"
    chmod +x "$root/shadow-bin/min"
    run ush_install "$HUSH"
    : >"$HUSH/stopforce.fail"
    printf 'running\n' >"$HUSH/daemon.running"
    rm -f "$HUSH/stop.calls"
    EXTRA_BIN="$root/shadow-bin"
    BIN_ON_PATH=1
    run ush_shadowed "$HUSH" --uninstall --force-stop
    BIN_ON_PATH=
    EXTRA_BIN=
    check 1 "$rc" "an uninstall with a shadowed min aborts on a stuck daemon (#1143)"
    want_ok "the advice names the installed min by path when another shadows it (#1143)" \
        grep -qxF "the stop failed. Run '$HUSH/bin/min stop --force', then run the uninstall again." "$OUT"

    # A dry run whose host listing fails cannot tell whether a daemon runs,
    # and says so instead of claiming a stop or staying silent (#1143).
    HUFD="$root/hufd"; mkdir -p "$HUFD"
    run ufd_install "$HUFD"
    write_min_stub "$HUFD/bin/min" host-stop
    : >"$HUFD/hostlist.fail"
    rm -f "$HUFD/stop.calls"
    run ufd_dry "$HUFD" --uninstall --dry-run
    check 0 "$rc" "a dry run with a failed host listing exits 0 (#1143)"
    want_ok "the dry run says it cannot tell whether a daemon runs (#1143)" \
        grep -qxF "  would stop the daemon if one is running (this run cannot tell whether one is)" "$OUT"
    want_err "the dry run stops nothing (#1143)" test -e "$HUFD/stop.calls"

    # A host listing that fails before the stop finds no daemon to stop: the
    # uninstall aborts, says it cannot tell whether the daemon runs, and
    # never claims it does (#1143).
    for _hl_args in "" --force-stop; do
        HUHL="$root/huhl${_hl_args}"; mkdir -p "$HUHL"
        run "uhl_install${_hl_args}" "$HUHL"
        write_min_stub "$HUHL/bin/min" host-stop
        : >"$HUHL/host.running"
        : >"$HUHL/hostlist.fail"
        rm -f "$HUHL/stop.calls"
        # shellcheck disable=SC2086 # empty or one word on purpose
        run "uhl_unlisted${_hl_args}" "$HUHL" --uninstall $_hl_args
        check 1 "$rc" "an uninstall whose hosts are not listed aborts ${_hl_args:-graceful} (#1143)"
        want_ok "the uninstall hosts abort says it cannot tell ${_hl_args:-graceful} (#1143)" \
            grep -qxF "install: aborted: nothing was removed. This run cannot tell whether the daemon still runs." "$OUT"
        want_err "the uninstall hosts abort does not claim the daemon runs ${_hl_args:-graceful} (#1143)" \
            grep -q "The daemon is still running" "$OUT"
        check 1 "$(grep -c "min host list' to see" "$OUT")" \
            "the uninstall hosts abort names the min host list check once ${_hl_args:-graceful} (#1143)"
        want_err "no host is stopped when the hosts are not listed ${_hl_args:-graceful} (#1143)" \
            test -e "$HUHL/stop.calls"
        want_ok "min is kept when the hosts are not listed ${_hl_args:-graceful} (#1143)" \
            test -f "$HUHL/bin/min"
    done

    # A daemon with no sessions stops gracefully on a plain uninstall: no
    # question, no --force.
    HU15="$root/hu15"; mkdir -p "$HU15"
    run u15_install "$HU15"
    rm -f "$HU15/stop.calls"
    run u15_plain "$HU15" --uninstall
    check 0 "$rc" "plain uninstall with an idle daemon exits 0"
    want_ok "an idle daemon is stopped gracefully" grep -qx "stop" "$HU15/stop.calls"
    want_err "an idle daemon is never asked about" grep -q "Continue?" "$OUT"
    want_err "an idle daemon is never force-stopped" grep -qx "stop --force" "$HU15/stop.calls"
    want_err "uninstall removed minimald" test -e "$HU15/bin/minimald"

    # --- Uninstall, then reinstall: the post-swap stale-daemon probe ----------
    # The uninstall stops the daemon it finds, but nothing stops the user from
    # having an old-build daemon running again by the time they reinstall
    # (started by hand, autospawned from a stale PATH). That reinstall has no
    # `min` on disk at its first swap, so the pre-swap stop sees nothing; the
    # post-swap probe — the installed `min` comparing its version against the
    # answering daemon's — is what must catch it. minver.server seeds the
    # daemon side of the mock `min version`; no file means no daemon answers.
    HU16="$root/hu16"; mkdir -p "$HU16"
    run u16_install "$HU16"
    check 0 "$rc" "stale-daemon: seed install exits 0"
    run u16_uninstall "$HU16" --uninstall
    check 0 "$rc" "stale-daemon: uninstall exits 0"
    printf 'v9\n' >"$HU16/minver.server"      # an old-build daemon answers
    rm -f "$HU16/stop.calls"
    run u16_reinstall "$HU16"
    check 0 "$rc" "reinstall over a stale daemon exits 0"
    want_ok "the stale daemon is reported" \
        grep -q "stopping a daemon still running from build v9" "$OUT"
    want_ok "the stale daemon is stopped gracefully" grep -qx "stop" "$HU16/stop.calls"
    want_err "nothing consented, so the stale daemon is never force-stopped" \
        grep -qx "stop --force" "$HU16/stop.calls"

    # Matching versions: the probe runs (a component was re-placed) but stops
    # nothing and says nothing — the pre-swap stop already handled the daemon.
    HU17="$root/hu17"; mkdir -p "$HU17"
    run u17_install "$HU17"
    check 0 "$rc" "matching-daemon: seed install exits 0"
    printf 'stale\n' >"$HU17/bin/minimald"    # force a re-placement, so the probe runs
    printf 'v1\n' >"$HU17/minver.server"      # a daemon of this build answers
    rm -f "$HU17/stop.calls"
    run u17_upgrade "$HU17"
    check 0 "$rc" "upgrade with a matching daemon exits 0"
    want_ok "the pre-swap stop still ran" grep -qx "stop" "$HU17/stop.calls"
    want_err "a matching daemon is never force-stopped" \
        grep -qx "stop --force" "$HU17/stop.calls"
    want_err "a matching daemon is never reported" \
        grep -q "stopping a daemon still running" "$OUT"

    # An unreachable daemon (no minver.server) answers nothing: the probe stays
    # silent, the pre-swap stop is all that ran.
    HU18="$root/hu18"; mkdir -p "$HU18"
    run u18_install "$HU18"
    check 0 "$rc" "unreachable-daemon: seed install exits 0"
    printf 'stale\n' >"$HU18/bin/minimald"    # force a component re-placement
    rm -f "$HU18/stop.calls"
    run u18_upgrade "$HU18"
    check 0 "$rc" "upgrade over an unreachable daemon exits 0"
    want_ok "the pre-swap stop still ran" grep -qx "stop" "$HU18/stop.calls"
    want_err "an unreachable daemon is not asked about" grep -q "Continue?" "$OUT"
    want_err "no version probe fires without a server line" \
        grep -q "stopping a daemon still running" "$OUT"

    # #3912 / R8.2 — --purge deletes every box with the state tree, so it
    # lists the trees and asks on the terminal. Without a terminal it refuses
    # unless --yes answers. A refusal or a "no" removes nothing.
    HP1="$root/hp1"; mkdir -p "$HP1"
    run p1_install "$HP1"
    check 0 "$rc" "purge: seed install exits 0"
    mkdir -p "$HP1/xdg-state/minimal/providers/local-minvmd0"
    printf 'volume\n' >"$HP1/xdg-state/minimal/providers/local-minvmd0/data-vol.raw"
    run p1_notty "$HP1" --uninstall --purge
    check 1 "$rc" "purge: no terminal and no --yes is refused (R8.2)"
    want_ok "purge: the refusal names --yes (R8.2)" \
        grep -qxF "There is no terminal to confirm on. Run it again with --yes to delete them." "$OUT"
    want_ok "purge: the refusal says nothing was removed (R8.2)" grep -qxF "Nothing was removed." "$OUT"
    want_err "purge: the refusal words it as a no does (#4181)" grep -q "aborted" "$OUT"
    want_ok "purge: one blank line opens the output, not two (#4181)" \
        test -n "$(sed -n 2p "$OUT")"
    want_ok "purge: it says it deletes every box, and why it cannot name them (R8.2, #4181)" \
        grep -qxF -- "--purge deletes every box and its files. This run cannot name them while Minimal is stopped." "$OUT"
    want_ok "purge: the trees follow the boxes (R8.2)" grep -qxF "It also deletes these directories:" "$OUT"
    want_ok "purge: it lists the state tree (R8.2)" grep -qxF "      ~/xdg-state/minimal" "$OUT"
    want_ok "purge: a refusal keeps min (R8.2)" test -e "$HP1/bin/min"
    want_ok "purge: a refusal keeps the box state (R8.2)" \
        test -f "$HP1/xdg-state/minimal/providers/local-minvmd0/data-vol.raw"

    printf 'n\n' >"$root/tty-purge-n"
    TTY_FILE="$root/tty-purge-n"
    run p1_no "$HP1" --uninstall --purge
    TTY_FILE=
    check 1 "$rc" "purge: answering no aborts (R8.2)"
    want_ok "purge: it asks (R8.2)" grep -qF "Delete every box and these directories? [y/N]" "$OUT"
    # The answer comes from a file, which echoes no newline after the question.
    want_ok "purge: a no says nothing was removed, on a line of its own (#4181)" \
        grep -qxF "Nothing was removed." "$OUT"
    want_ok "purge: the question line ends after the answer read from a file (#4181)" \
        grep -qx "Delete every box and these directories? \[y/N\] " "$OUT"
    want_err "purge: a no is not reported as an error (#4181)" grep -q "aborted" "$OUT"

    # With a daemon running, the question names each box the installed min
    # lists: its name, state and project, the project's folder when it has
    # no name (#4181).
    HP1B="$root/hp1b"; mkdir -p "$HP1B"
    run p1b_install "$HP1B"
    : >"$HP1B/host_stop.enabled"; : >"$HP1B/host.running"
    {
        printf '[\n'
        printf '  {\n    "id": "b1",\n    "name": "web",\n    "project": "%s/proj",\n    "project_name": "proj",\n    "state": "running"\n  },\n' "$HP1B"
        printf '  {\n    "id": "b2",\n    "name": "notes-long-name",\n    "project": "%s/notes",\n    "project_name": null,\n    "state": "stopped"\n  }\n' "$HP1B"
        printf ']\n'
    } >"$HP1B/boxlist.json"
    TTY_FILE="$root/tty-purge-n"
    run p1b_no "$HP1B" --uninstall --purge
    TTY_FILE=
    check 1 "$rc" "purge: answering no with boxes aborts (R8.2)"
    want_ok "purge: it says it deletes every box (R8.2)" \
        grep -qxF -- "--purge deletes every box and its files:" "$OUT"
    want_ok "purge: it names a box with its state and project (#4181)" \
        grep -qxF "      web              running  proj" "$OUT"
    want_ok "purge: a box of a project with no name shows the folder (#4181)" \
        grep -qxF "      notes-long-name  stopped  ~/notes" "$OUT"
    _p1b_boxes="$(grep -n "web  " "$OUT" | cut -d: -f1)"
    _p1b_trees="$(grep -n "It also deletes these directories:" "$OUT" | cut -d: -f1)"
    want_ok "purge: the boxes come before the folders (#4181)" test "$_p1b_boxes" -lt "$_p1b_trees"
    want_ok "purge: a no keeps the boxes (R8.2)" test -e "$HP1B/xdg-state/minimal"

    # A min that cannot list them says so in one line, and the trees follow.
    : >"$HP1B/boxlist.fail"
    rm -f "$HP1B/boxlist.json"
    TTY_FILE="$root/tty-purge-n"
    run p1b_fail "$HP1B" --uninstall --purge
    TTY_FILE=
    want_ok "purge: a listing that fails is one line (#4181)" \
        grep -qxF -- "--purge deletes every box and its files. The installed min could not list them." "$OUT"
    want_ok "purge: the trees still follow a failed listing (R8.2)" grep -qxF "      ~/xdg-state/minimal" "$OUT"
    rm -f "$HP1B/boxlist.fail"

    # A box with no name is listed by its short id, the first 8 characters
    # of its id, as min shows it.
    {
        printf '[\n'
        printf '  {\n    "id": "0199e0a0-0000-7000-8000-000000000001",\n    "name": "web",\n    "project": "%s/proj",\n    "project_name": "proj",\n    "state": "running"\n  },\n' "$HP1B"
        printf '  {\n    "id": "0199e0b1-0000-7000-8000-000000000002",\n    "name": null,\n    "project": "%s/proj",\n    "project_name": "proj",\n    "state": "stopped"\n  }\n' "$HP1B"
        printf ']\n'
    } >"$HP1B/boxlist.json"
    TTY_FILE="$root/tty-purge-n"
    run p1b_unnamed "$HP1B" --uninstall --purge
    TTY_FILE=
    want_ok "purge: a box with no name is listed by its short id (#4181)" \
        grep -qxF "      0199e0b1  stopped  proj" "$OUT"
    want_ok "purge: the named box is still listed (#4181)" grep -qxF "      web       running  proj" "$OUT"

    # Only unnamed boxes: each is listed, and the question never says there
    # are none.
    {
        printf '[\n'
        printf '  {\n    "id": "0199e0c2-0000-7000-8000-000000000003",\n    "name": "",\n    "project": "%s/notes",\n    "project_name": null,\n    "state": "exited"\n  }\n' "$HP1B"
        printf ']\n'
    } >"$HP1B/boxlist.json"
    TTY_FILE="$root/tty-purge-n"
    run p1b_only_unnamed "$HP1B" --uninstall --purge
    TTY_FILE=
    want_ok "purge: an only box with no name is listed (#4181)" \
        grep -qxF "      0199e0c2  exited  ~/notes" "$OUT"
    want_err "purge: it never says there are no boxes while boxes exist (#4181)" \
        grep -q "There are no boxes" "$OUT"

    # A listing whose layout the installer cannot read is a failed listing,
    # never "There are no boxes".
    printf '[{"id":"0199e0d3","name":null,"state":"running"}]\n' >"$HP1B/boxlist.json"
    TTY_FILE="$root/tty-purge-n"
    run p1b_compact "$HP1B" --uninstall --purge
    TTY_FILE=
    want_ok "purge: an unreadable listing is a failed one (#4181)" \
        grep -qxF -- "--purge deletes every box and its files. The installed min could not list them." "$OUT"
    want_err "purge: an unreadable listing never says there are no boxes (#4181)" \
        grep -q "There are no boxes" "$OUT"

    # min box list starts the host it selects when that host is stopped (a
    # VM boot on the VM provider), and only probes the others. With the
    # selected host stopped, the purge does not list, and says which host
    # is stopped.
    : >"$HP1B/hostlist.vm_stopped"; : >"$HP1B/provider.vm"
    printf '[\n]\n' >"$HP1B/boxlist.json"
    : >"$HP1B/min.calls"
    TTY_FILE="$root/tty-purge-n"
    run p1b_vm_stopped "$HP1B" --uninstall --purge
    TTY_FILE=
    want_ok "purge: a stopped selected host skips the listing, with one line (#4181)" \
        grep -qxF -- "--purge deletes every box and its files. This run cannot name them while local-minvmd0 is stopped." "$OUT"
    want_err "purge: a stopped selected host is never started by a listing (#4181)" grep -q " box$" "$HP1B/min.calls"
    want_ok "purge: the trees follow (R8.2)" grep -qxF "      ~/xdg-state/minimal" "$OUT"
    rm -f "$HP1B/provider.vm"

    # A stopped host that min does not select is only probed, so the boxes
    # are listed: the native provider selected beside a stopped VM.
    printf '[\n  {\n    "id": "b1",\n    "name": "web",\n    "project": "%s/proj",\n    "project_name": "proj",\n    "state": "running"\n  }\n]\n' "$HP1B" >"$HP1B/boxlist.json"
    : >"$HP1B/min.calls"
    TTY_FILE="$root/tty-purge-n"
    run p1b_other_stopped "$HP1B" --uninstall --purge
    TTY_FILE=
    want_ok "purge: a stopped host min does not select still lists the boxes (#4181)" \
        grep -qxF "      web  running  proj" "$OUT"
    want_ok "purge: the listing ran (#4181)" grep -q " box$" "$HP1B/min.calls"
    rm -f "$HP1B/hostlist.vm_stopped"

    # The default VM selected and running, beside a stopped named VM, whose
    # boxes the listing gives from its saved records: the boxes are listed.
    # A stopped audit.local-minvmd0 row, the audit-log folder an RC2 min
    # misreads as a host (#4211), is ignored.
    : >"$HP1B/provider.vm"
    {
        printf 'local-minvmd0    local-minvmd   running\n'
        printf 'n113.local-minvmd0 local-minvmd stopped\n'
        printf 'audit.local-minvmd0 local-minvmd stopped\n'
    } >"$HP1B/hostlist.rows"
    printf '[\n  {\n    "id": "b3",\n    "name": "api",\n    "project": "%s/proj",\n    "project_name": "proj",\n    "state": "stopped"\n  }\n]\n' "$HP1B" >"$HP1B/boxlist.json"
    : >"$HP1B/min.calls"
    TTY_FILE="$root/tty-purge-n"
    run p1b_named_stopped "$HP1B" --uninstall --purge
    TTY_FILE=
    want_ok "purge: a stopped named VM beside a running default lists the boxes (#4181)" \
        grep -qxF "      api  stopped  proj" "$OUT"
    want_err "purge: a stopped named VM does not skip the listing (#4181)" grep -q "cannot name them" "$OUT"
    want_err "purge: a stopped audit. row is ignored (#4211)" grep -q "audit" "$OUT"
    rm -f "$HP1B/hostlist.rows" "$HP1B/provider.vm"

    # A selected host that is not responding is not listed either.
    printf 'local-minvmd0    local-minvmd   not responding\n' >"$HP1B/hostlist.rows"
    : >"$HP1B/provider.vm"
    : >"$HP1B/min.calls"
    TTY_FILE="$root/tty-purge-n"
    run p1b_vm_unresponsive "$HP1B" --uninstall --purge
    TTY_FILE=
    want_ok "purge: a selected host that does not respond skips the listing (#4181)" \
        grep -qxF -- "--purge deletes every box and its files. This run cannot name them while local-minvmd0 is not responding." "$OUT"
    want_err "purge: a selected host that does not respond is not listed (#4181)" grep -q " box$" "$HP1B/min.calls"
    rm -f "$HP1B/hostlist.rows" "$HP1B/provider.vm"
    printf '[\n]\n' >"$HP1B/boxlist.json"

    # On Linux min box list covers only the selected provider's hosts, and
    # --purge deletes the other provider's boxes too. After the boxes, one
    # line names each other-provider host whose saved records hold a box,
    # found on disk without starting anything (#4181).
    _p1b_st="$HP1B/xdg-state/minimal"
    mkdir -p "$_p1b_st/providers/local-minvmd0"
    printf '{\n  "version": 1,\n  "boxes": [\n    {\n      "name": "vmbox",\n      "box_id": "0199e0e4-0000-7000-8000-000000000004"\n    }\n  ]\n}\n' \
        >"$_p1b_st/providers/local-minvmd0/box-registry.json"
    printf '[\n  {\n    "id": "b1",\n    "name": "web",\n    "project": "%s/proj",\n    "project_name": "proj",\n    "state": "running"\n  }\n]\n' "$HP1B" >"$HP1B/boxlist.json"
    : >"$HP1B/min.calls"
    TTY_FILE="$root/tty-purge-n"
    run p1b_other_vm "$HP1B" --uninstall --purge
    TTY_FILE=
    want_ok "purge: the boxes min lists are named (#4181)" grep -qxF "      web  running  proj" "$OUT"
    want_ok "purge: a VM whose records hold a box gets a line (#4181)" \
        grep -qxF "Boxes on local-minvmd0 aren't listed here; --purge deletes them too." "$OUT"
    _p1b_web="$(grep -n "      web  running" "$OUT" | cut -d: -f1)"
    _p1b_other="$(grep -n "^Boxes on local-minvmd0" "$OUT" | cut -d: -f1)"
    _p1b_trees="$(grep -n "It also deletes these directories:" "$OUT" | cut -d: -f1)"
    want_ok "purge: the other-provider line follows the listed boxes (#4181)" test "$_p1b_web" -lt "$_p1b_other"
    want_ok "purge: the trees follow the other-provider line (#4181)" test "$_p1b_other" -lt "$_p1b_trees"
    check 1 "$(grep -c " box$" "$HP1B/min.calls")" "purge: only the selected host's boxes are listed, once (#4181)"

    # A VM whose records hold no box, or only a build row, gets no line. A
    # box in the audit-log folder, which RC2 misreads as a VM (#4211), is
    # no VM's.
    printf '{"version":1,"boxes":[]}\n' >"$_p1b_st/providers/local-minvmd0/box-registry.json"
    mkdir -p "$_p1b_st/providers/local-minvmd0/n113" "$_p1b_st/providers/local-minvmd0/audit"
    printf '{"version":1,"boxes":[{"name":"b","box_id":"0199e0f5-0000-7000-8000-000000000005"}]}\n' \
        >"$_p1b_st/providers/local-minvmd0/n113/box-registry.json"
    printf '{"version":1,"build_rows":[{"box_id":"0199e0f5-0000-7000-8000-000000000005"}]}\n' \
        >"$_p1b_st/providers/local-minvmd0/n113/box-build-rows.json"
    printf '{"version":1,"boxes":[{"box_id":"0199e0f6-0000-7000-8000-000000000006"}]}\n' \
        >"$_p1b_st/providers/local-minvmd0/audit/box-kept-boxes.json"
    TTY_FILE="$root/tty-purge-n"
    run p1b_other_vm_empty "$HP1B" --uninstall --purge
    TTY_FILE=
    want_err "purge: a VM whose records hold no box gets no line (#4181)" grep -q "^Boxes on " "$OUT"
    want_ok "purge: the boxes are still listed (#4181)" grep -qxF "      web  running  proj" "$OUT"

    # A named VM's box gets a line under the VM's host name.
    rm -f "$_p1b_st/providers/local-minvmd0/n113/box-build-rows.json"
    TTY_FILE="$root/tty-purge-n"
    run p1b_other_named_vm "$HP1B" --uninstall --purge
    TTY_FILE=
    want_ok "purge: a named VM whose records hold a box gets a line (#4181)" \
        grep -qxF "Boxes on n113.local-minvmd0 aren't listed here; --purge deletes them too." "$OUT"
    want_err "purge: the default VM still gets no line (#4181)" grep -q "^Boxes on local-minvmd0 " "$OUT"
    rm -rf "$_p1b_st/providers"

    # The reverse: the VM provider selected, with a native box on disk. The
    # line names the native host. A box whose delete has begun is none.
    : >"$HP1B/provider.vm"
    printf 'local-minvmd0    local-minvmd   running\n' >"$HP1B/hostlist.rows"
    mkdir -p "$_p1b_st/sessions/a1b2c"
    printf '{}\n' >"$_p1b_st/sessions/a1b2c/record.json"
    TTY_FILE="$root/tty-purge-n"
    run p1b_other_native "$HP1B" --uninstall --purge
    TTY_FILE=
    want_ok "purge: with the VM selected the boxes min lists are named (#4181)" \
        grep -qxF "      web  running  proj" "$OUT"
    want_ok "purge: a native box on disk gets a line naming local0 (#4181)" \
        grep -qxF "Boxes on local0 aren't listed here; --purge deletes them too." "$OUT"

    # An empty listing beside another provider's boxes says which host has
    # none, never that there are no boxes at all.
    printf '[\n]\n' >"$HP1B/boxlist.json"
    TTY_FILE="$root/tty-purge-n"
    run p1b_other_native_empty "$HP1B" --uninstall --purge
    TTY_FILE=
    want_ok "purge: an empty listing beside other boxes names the selected host (#4181)" \
        grep -qxF -- "--purge deletes every box and its files. There are no boxes on local-minvmd0." "$OUT"
    want_ok "purge: the native line still follows (#4181)" \
        grep -qxF "Boxes on local0 aren't listed here; --purge deletes them too." "$OUT"

    : >"$_p1b_st/sessions/.deleting-a1b2c"
    TTY_FILE="$root/tty-purge-n"
    run p1b_other_native_deleting "$HP1B" --uninstall --purge
    TTY_FILE=
    want_err "purge: a native box whose delete has begun gets no line (#4181)" grep -q "^Boxes on " "$OUT"
    rm -rf "$_p1b_st/sessions"
    rm -f "$HP1B/provider.vm" "$HP1B/hostlist.rows"

    # An empty listing with every host up says there are no boxes.
    TTY_FILE="$root/tty-purge-n"
    run p1b_empty "$HP1B" --uninstall --purge
    TTY_FILE=
    want_ok "purge: an empty listing says there are no boxes (R8.2)" \
        grep -qxF -- "--purge deletes every box and its files. There are no boxes." "$OUT"
    rm -f "$HP1B/boxlist.json"
    want_ok "purge: a no keeps the box state (R8.2)" \
        test -f "$HP1/xdg-state/minimal/providers/local-minvmd0/data-vol.raw"
    want_ok "purge: a no keeps min (R8.2)" test -e "$HP1/bin/min"

    printf 'y\n' >"$root/tty-purge-y"
    TTY_FILE="$root/tty-purge-y"
    run p1_yes "$HP1" --uninstall --purge
    TTY_FILE=
    check 0 "$rc" "purge: answering yes purges (R8.2)"
    want_err "purge: the state tree is gone (R8.2)" test -e "$HP1/xdg-state/minimal"
    want_ok "purge: each removed tree is printed (R8.2)" grep -qxF "  purged ~/xdg-state/minimal" "$OUT"
    _p1_listed="$(sed -n 's/^      \(~.*\)$/\1/p' "$OUT" | sort)"
    _p1_purged="$(sed -n 's/^  purged //p' "$OUT" | sort)"
    check "$_p1_listed" "$_p1_purged" "purge: it deletes exactly the trees it listed (R8.2)"

    HP2="$root/hp2"; mkdir -p "$HP2"
    run p2_install "$HP2"
    run p2_yes "$HP2" --uninstall --purge --yes
    check 0 "$rc" "purge: --yes purges without a terminal (R8.2)"
    want_err "purge: --yes asks nothing (R8.2)" grep -q "Delete every box" "$OUT"
    want_ok "purge: --yes still lists the trees (R8.2)" grep -qxF "      ~/xdg-state/minimal" "$OUT"
    want_err "purge: --yes removes the state tree (R8.2)" test -e "$HP2/xdg-state/minimal"

    # A purge root with a line break in it would read back as two paths, and
    # the first here is outside the minimal-owned tree. --purge refuses
    # before it asks or stops anything, and removes nothing.
    HP2N="$root/hp2n"; mkdir -p "$HP2N"
    run p2n_install "$HP2N"
    check 0 "$rc" "purge: seed install for the line-break case exits 0"
    mkdir -p "$HP2N/keep" "$HP2N/cache/minimal"
    printf 'not ours\n' >"$HP2N/keep/file"
    CACHE_HOME="$(printf '%s/keep\n%s/cache' "$HP2N" "$HP2N")"
    run p2n_yes "$HP2N" --uninstall --purge --yes
    CACHE_HOME=
    check 1 "$rc" "purge: a root with a line break is refused (R8.2)"
    want_ok "purge: the refusal names the directory (R8.2)" \
        grep -qxF "uninstall: the path of the Minimal cache directory has a line break in it, so --purge cannot list it safely." "$OUT"
    want_ok "purge: the refusal names the variables (R8.2)" \
        grep -qxF "Set XDG_CACHE_HOME and HOME to paths without a line break, then run the uninstall again." "$OUT"
    want_ok "purge: the line-break refusal says nothing was removed (R8.2)" \
        grep -q "aborted: nothing was removed" "$OUT"
    want_ok "purge: the line-break refusal keeps the other directory (R8.2)" test -f "$HP2N/keep/file"
    want_ok "purge: the line-break refusal keeps min (R8.2)" test -e "$HP2N/bin/min"
    want_ok "purge: the line-break refusal keeps the state tree (R8.2)" test -d "$HP2N/xdg-state/minimal"

    # A dry run asks nothing and removes nothing.
    HP3="$root/hp3"; mkdir -p "$HP3"
    run p3_install "$HP3"
    run p3_dry "$HP3" --uninstall --purge --dry-run
    check 0 "$rc" "purge: a dry run exits 0 without --yes (R8.3)"
    want_err "purge: a dry run asks nothing (R8.3)" grep -q "Delete every box" "$OUT"
    want_ok "purge: a dry run keeps the state tree (R8.3)" test -d "$HP3/xdg-state/minimal"

    # A plain uninstall that has to end live sessions says the boxes are
    # kept before it asks. A --purge run does not say it.
    HP4="$root/hp4"; mkdir -p "$HP4"
    run p4_install "$HP4"
    write_min_stub "$HP4/bin/min"
    : >"$HP4/sessions.live"
    printf 'y\n' >"$root/tty-p4"
    TTY_FILE="$root/tty-p4"
    run p4_plain "$HP4" --uninstall
    TTY_FILE=
    check 0 "$rc" "plain uninstall over live sessions exits 0 when confirmed"
    want_ok "the stop question says the boxes are kept (R8.2)" \
        grep -qxF "The uninstall keeps your boxes and their files. Only --purge deletes them." "$OUT"
    want_ok "the stop question still asks (R5.5)" grep -q "Continue?" "$OUT"

    HP5="$root/hp5"; mkdir -p "$HP5"
    run p5_install "$HP5"
    write_min_stub "$HP5/bin/min"
    : >"$HP5/sessions.live"
    printf 'y\ny\n' >"$root/tty-p5"
    TTY_FILE="$root/tty-p5"
    run p5_purge "$HP5" --uninstall --purge --yes
    TTY_FILE=
    want_err "a purge never says the boxes are kept (R8.2)" grep -q "keeps your boxes" "$OUT"
}

case_gvproxy_rename_migration() {
    # --- gvproxy -> gvproxy-min rename migration --------------------------------

    # The switch binary moved from bin/gvproxy to bin/gvproxy-min (the bin prefix is
    # on PATH and podman/crc ship their own gvproxy). The old dest is in no
    # manifest any more, so nothing would ever revisit it — the install has to undo
    # it explicitly, on the same bytes-still-ours terms as uninstall.
    HG_R="$root/hg_r"; mkdir -p "$HG_R"
    run gvren_seed "$HG_R"
    check 0 "$rc" "rename-migration seed install exits 0"

    # Seed what a pre-rename install left behind: the binary plus its record row.
    gvren_rec="$HG_R/xdg-state/minimal/installed"
    printf 'old-gvproxy-body\n' >"$HG_R/bin/gvproxy"
    gvren_h="$(hash_file "$HG_R/bin/gvproxy")"
    printf 'gvproxy\t%s\t%s\t%s\n' "$HG_R/bin/gvproxy" "$gvren_h" "$gvren_h" >>"$gvren_rec"

    run gvren "$HG_R"
    check 0 "$rc" "rename-migration install exits 0"
    want_err "stale bin/gvproxy removed on upgrade" test -e "$HG_R/bin/gvproxy"
    want_ok "removal announced" grep -q "renamed to gvproxy-min" "$OUT"

    run gvren_rerun "$HG_R"
    check 0 "$rc" "rerun after migration exits 0"
    want_err "rerun says nothing about gvproxy" grep -q "renamed to gvproxy-min" "$OUT"

    # A manifest that STILL ships a `gvproxy` component is not a rename: the file
    # on disk is the one this very run installed, so the migration must not touch
    # it. Channels advance independently, so a post-rename installer WILL be
    # pointed at a pre-rename manifest — deleting there would leave the host with
    # no switch binary at all, on every single run.
    HG_S="$root/hg_s"; mkdir -p "$HG_S"
    run gvship_seed "$HG_S"
    check 0 "$rc" "still-ships-gvproxy seed install exits 0"
    gvship_rec="$HG_S/xdg-state/minimal/installed"
    printf 'shipped-gvproxy-body\n' >"$HG_S/bin/gvproxy"
    gvship_h="$(hash_file "$HG_S/bin/gvproxy")"
    printf 'gvproxy\t%s\t%s\t%s\n' "$HG_S/bin/gvproxy" "$gvship_h" "$gvship_h" >>"$gvship_rec"
    # Make THIS run install a gvproxy component too, as a pre-rename manifest does.
    printf 'shipped-gvproxy-body\n' >"$mock/versions/v1/gvproxy-linux-amd64"
    h_gv="$(hash_file "$mock/versions/v1/gvproxy-linux-amd64")"
    {
        cat "$mock/versions/v1/components"
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            gvproxy linux amd64 v1 "$h_gv" file bin/gvproxy versions/v1/gvproxy-linux-amd64
    } >"$mock/versions/v1/components.new"
    mv "$mock/versions/v1/components.new" "$mock/versions/v1/components"
    run gvship "$HG_S"
    check 0 "$rc" "install against a manifest that still ships gvproxy exits 0"
    want_ok "the just-installed bin/gvproxy survives" test -f "$HG_S/bin/gvproxy"
    want_err "no removal is announced" grep -q "renamed to gvproxy-min" "$OUT"
    write_manifest 1

    # A gvproxy the user replaced (podman's, say) is NOT ours to delete: the hash
    # no longer matches what we recorded writing, so it is kept and reported.
    HG_K="$root/hg_k"; mkdir -p "$HG_K"
    run gvkeep_seed "$HG_K"
    check 0 "$rc" "rename-keep seed install exits 0"
    gvkeep_rec="$HG_K/xdg-state/minimal/installed"
    printf 'ours-when-installed\n' >"$HG_K/bin/gvproxy"
    gvkeep_h="$(hash_file "$HG_K/bin/gvproxy")"
    printf 'gvproxy\t%s\t%s\t%s\n' "$HG_K/bin/gvproxy" "$gvkeep_h" "$gvkeep_h" >>"$gvkeep_rec"
    printf 'the-users-own-gvproxy\n' >"$HG_K/bin/gvproxy"

    run gvkeep "$HG_K"
    check 0 "$rc" "rename-keep install exits 0"
    want_ok "a user-replaced gvproxy is kept" test -f "$HG_K/bin/gvproxy"
    want_ok "kept content is untouched" grep -q 'the-users-own-gvproxy' "$HG_K/bin/gvproxy"
    want_ok "keeping it is announced" grep -q "modified since install" "$OUT"
}

# --- libkrun moved into minvmd: the old library goes on upgrade --------------
case_dropped_libkrun_removed() {
    # A macOS release used to ship lib/libkrun.1.dylib beside minvmd. The row is
    # gone from the manifest, so the install that drops it is the last run that
    # still has the file's recorded hash.
    PLAT_S=Darwin; PLAT_M=arm64
    printf 'mock-minvmd-darwin-body\n' >"$mock/versions/v1/minvmd-darwin-arm64"
    printf 'mock-libkrun-dylib-body\n' >"$mock/versions/v1/libkrun-macos-arm64.dylib"
    dk_row() { # dk_row <component> <dest> <src>
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' "$1" darwin arm64 v1 \
            "$(hash_file "$mock/versions/v1/$3")" file "$2" "versions/v1/$3"
    }
    { cat "$root/good-components"; dk_row minvmd bin/minvmd minvmd-darwin-arm64; } >"$root/dk-new"
    { cat "$root/dk-new"; dk_row libkrun lib/libkrun.1.dylib libkrun-macos-arm64.dylib; } >"$root/dk-old"

    H_DK="$root/h_dk"; mkdir -p "$H_DK"
    cp "$root/dk-old" "$mock/versions/v1/components"
    run dk_old "$H_DK"
    check 0 "$rc" "libkrun: install of a release that ships the library exits 0"
    dk_lib="$(cut -f1,2 "$H_DK/xdg-state/minimal/installed" | sed -n 's/^libkrun	//p')"
    want_ok "libkrun: that release installs the library" test -f "$dk_lib"
    run dk_again "$H_DK"
    check 0 "$rc" "libkrun: a second install of that release exits 0"
    want_ok "libkrun: a release that still ships the library keeps it" test -f "$dk_lib"

    # A manifest with neither row leaves the installed minvmd, so its library too.
    cp "$root/good-components" "$mock/versions/v1/components"
    cp "$H_DK/xdg-state/minimal/installed" "$root/dk-record"
    run dk_no_minvmd "$H_DK"
    check 0 "$rc" "libkrun: install of a release with no minvmd exits 0"
    want_ok "libkrun: with no new minvmd the library stays" test -f "$dk_lib"
    cp "$root/dk-record" "$H_DK/xdg-state/minimal/installed"

    cp "$root/dk-new" "$mock/versions/v1/components"
    run dk_new "$H_DK"
    check 0 "$rc" "libkrun: upgrade to a release without the library exits 0"
    want_err "libkrun: the upgrade removes the library" test -e "$dk_lib"
    want_err "libkrun: the upgrade removes the emptied lib directory" test -e "${dk_lib%/*}"
    want_ok "libkrun: the installer says what it removed" \
        grep -q "libkrun: removed .*/libkrun.1.dylib (minvmd now carries it)" "$OUT"
    want_err "libkrun: the removed file is no longer recorded" \
        record_has libkrun "$dk_lib" "$H_DK/xdg-state/minimal/installed"

    # Another file in lib/ keeps the directory, and a library the user replaced
    # is not ours to delete.
    H_DU="$root/h_du"; mkdir -p "$H_DU"
    cp "$root/dk-old" "$mock/versions/v1/components"
    run dk_user_old "$H_DU"
    check 0 "$rc" "libkrun: install for the replaced-library case exits 0"
    du_lib="$(cut -f1,2 "$H_DU/xdg-state/minimal/installed" | sed -n 's/^libkrun	//p')"
    printf 'the-users-own-library\n' >"$du_lib"
    cp "$root/dk-new" "$mock/versions/v1/components"
    run dk_user_new "$H_DU"
    check 0 "$rc" "libkrun: upgrade over a replaced library exits 0"
    want_ok "libkrun: a library the user replaced is kept" grep -q 'the-users-own-library' "$du_lib"
    want_ok "libkrun: keeping it is announced" grep -q "libkrun: kept .*modified since install" "$OUT"

    H_DS="$root/h_ds"; mkdir -p "$H_DS"
    cp "$root/dk-old" "$mock/versions/v1/components"
    run dk_shared_old "$H_DS"
    check 0 "$rc" "libkrun: install for the shared-directory case exits 0"
    ds_lib="$(cut -f1,2 "$H_DS/xdg-state/minimal/installed" | sed -n 's/^libkrun	//p')"
    printf 'other\n' >"${ds_lib%/*}/other"
    cp "$root/dk-new" "$mock/versions/v1/components"
    run dk_shared_new "$H_DS"
    check 0 "$rc" "libkrun: upgrade with another file in lib exits 0"
    want_err "libkrun: the library goes" test -e "$ds_lib"
    want_ok "libkrun: another program's file in lib stays" test -f "${ds_lib%/*}/other"

    cp "$root/good-components" "$mock/versions/v1/components"   # restore
    PLAT_S=Linux; PLAT_M=x86_64
}

# --- NET-041: the installer verifies the switch binary -----------------------
# An own-IP session is served by a switch binary (gvproxy-min) the daemon
# spawns from exactly the paths this installer writes to, so the install
# confirms the binary is present and executable — and names the path it
# checked — before the gvproxy rename cleanup can delete anything.
case_installer_switch_binary_executable() {
    # -v: this case reads the component table.
    VERBOSE=1
    # A fresh install of the default manifest ships bin/gvproxy-min and must
    # verify it, by path, on stdout.
    HX="$root/hx"; mkdir -p "$HX"
    run sw_fresh "$HX"
    check 0 "$rc" "fresh install exits 0 with the switch binary shipped"
    want_ok "install names the switch binary it verified" \
        grep -qE "switch-binary +verified +[^ ]*bin/gvproxy-min$" "$OUT"
    want_ok "the verified switch binary is executable" test -x "$HX/bin/gvproxy-min"

    # The bytes still match the manifest, so no download repairs the bit: only
    # the executable check catches a file that lost its +x.
    chmod -x "$HX/bin/gvproxy-min"
    run sw_noexec "$HX"
    check 1 "$rc" "install dies when the shipped switch binary is not executable"
    want_ok "the failure names the switch binary path" \
        grep -qE "switch binary .*bin/gvproxy-min .*not.*executable" "$OUT"
    want_err "no closing card on the failed install (R10.4)" \
        grep -qE "Minimal .+ is ready" "$OUT"
    chmod +x "$HX/bin/gvproxy-min"

    # A channel with no switch binary at all says so and still succeeds.
    {
        printf '# format: 1\n'
        printf '# c o a v s k d s\n'
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            rootfs linux amd64 v1 "$h_rootfs" file data/rootfs.img versions/v1/rootfs-amd64.img
    } >"$mock/versions/v1/components"
    HY="$root/hy"; mkdir -p "$HY"
    run sw_noship "$HY"
    check 0 "$rc" "a channel that ships no switch binary still exits 0"
    want_ok "the absent switch binary is reported, not fatal" \
        grep -qE "switch-binary +skipped" "$OUT"
    cp "$root/good-components" "$mock/versions/v1/components"   # restore

    # A pre-rename channel still ships `bin/gvproxy` under the old name: the
    # check falls back to that row, the only switch binary such a host has
    # (and the rename cleanup below it must not leave the host without one).
    printf 'pre-rename-gvproxy-body\n' >"$mock/versions/v1/gvproxy-linux-amd64"
    h_gv_old="$(hash_file "$mock/versions/v1/gvproxy-linux-amd64")"
    {
        printf '# format: 1\n'
        printf '# c o a v s k d s\n'
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            minimald linux amd64 v1 "$h_minimald" file bin/minimald versions/v1/minimald-linux-amd64
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            gvproxy linux amd64 v1 "$h_gv_old" file bin/gvproxy versions/v1/gvproxy-linux-amd64
    } >"$mock/versions/v1/components"
    HZ="$root/hz"; mkdir -p "$HZ"
    run sw_prerename "$HZ"
    check 0 "$rc" "pre-rename channel install exits 0"
    want_ok "the check verifies the old gvproxy row the channel still ships" \
        grep -qE "switch-binary +verified +[^ ]*bin/gvproxy$" "$OUT"
    want_ok "the pre-rename switch binary is executable" test -x "$HZ/bin/gvproxy"
    cp "$root/good-components" "$mock/versions/v1/components"   # restore
    VERBOSE=
}

# --- NET-079: the host classifier tree --------------------------------------
# install-host-classifier.sh is the privileged step that lays out the cgroup
# tree minimald and its boxes are placed in, on a native host. CI cannot mount
# cgroup2, so the case drives the script against a stand-in mount table through
# its MINIMAL_OVERRIDE_CGROUP_MOUNTINFO seam, with stubbed `chown` and `nft`
# recording their own argv, over a tree rooted in a temp dir: what is pinned
# is the decision sequence a root run would take on the real mount — refuse an
# undelegated hierarchy, refuse another namespace's view, delegate the slice
# and every cgroup it lays out whole (each directory plus cgroup.procs,
# cgroup.threads and cgroup.subtree_control, the cohort's two subtrees
# included), leave the cgroup2 mount root above the slice root-owned, refuse
# to render the cohort's two source identities half-done, load exactly one
# packet-filter transaction that replaces the table rather than adding to
# it, remove the presence marker before the load and write it again only
# after, and print the very transaction it loads under --print-ruleset. The
# one fact the stand-in cannot stand in for
# is the kernel: it makes a cgroup's files at mkdir and dissolves them with the
# cgroup at rmdir, so the case drops the modeled ones wherever a real rmdir
# would have taken the cgroup too.
case_host_classifier_tree_installed() {
    command -v bash >/dev/null 2>&1 || {
        echo "install_test: bash not found; skipping host_classifier_tree_installed" >&2
        return 0
    }
    hc="$here/install-host-classifier.sh"
    if [ ! -f "$hc" ]; then bad "install-host-classifier.sh is missing"; return 0; fi

    cg="$root/cg"                      # the stand-in cgroup2 mountpoint
    tree="$cg/minimald.slice"          # the tree the script installs
    me="$(id -u)"

    # Stand-in mount tables. Field 4 is the mount's root within the
    # filesystem: "/" in the host's initial cgroup namespace, something else
    # inside a container that mounts cgroup2 into its own — the case the
    # script must refuse, or the tree would be created inside that namespace.
    printf '38 30 0:25 / %s rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw,nsdelegate\n' "$cg" >"$root/mi-on"
    printf '38 30 0:25 / %s rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw\n' "$cg" >"$root/mi-off"
    printf '38 30 0:25 /inner %s rw,nosuid,nodev,noexec,relatime - cgroup2 cgroup2 rw,nsdelegate\n' "$cg" >"$root/mi-nested"
    printf '38 30 0:26 / %s rw,relatime - ext4 /dev/root rw\n' "$root" >"$root/mi-none"

    # A recording chown stub: delegation is the point of the install, and on
    # the stand-in filesystem the caller owns the files anyway, so the case
    # reads what the script chowned rather than inferring it from their owner.
    # It records and exits 0 without exec'ing the real chown: on the host this
    # script installs on that chown runs as root, which CI's unprivileged
    # lanes cannot stage, and where it lives is host-specific (/usr/bin on
    # Linux, /usr/sbin on macOS), so exec'ing it would break the macOS lane
    # while asserting nothing the case needs — the recorded argv is the whole
    # delegation decision.
    hcbin="$root/hcbin"; mkdir -p "$hcbin"
    chown_calls="$root/chown.calls"; : >"$chown_calls"
    cat >"$hcbin/chown" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >>"$CHOWN_CALLS"
STUB
    chmod +x "$hcbin/chown"

    # A recording nft stub, in the chown stub's image: the step's second half
    # is the packet-filter table, and what CI can pin of it without the
    # capability to load one is the decision sequence — the transaction file
    # that replaces the table, loaded exactly once, and the marker only
    # after. The `-f` argument's file is captured whole: the case and the
    # daemon's own ruleset tests read the transaction the step rendered.
    # NFT_FAIL makes the load die, for the case that a failed re-load must
    # leave no marker behind it. `list ruleset` serves the listing NFT_RULESET
    # names, because the step now reads the ruleset it is about to load over
    # — the scan for a ct-mark user of its bits is a real call, and the
    # fixture is how a conflict is staged. Any other `list` says absent: no
    # stand-in kernel holds a table, so the uninstall probes once, skips its
    # delete, and reports nothing removed.
    nft_calls="$root/nft.calls"; : >"$nft_calls"
    nft_input="$root/nft.input"; : >"$nft_input"
    cat >"$hcbin/nft" <<'STUB'
#!/bin/sh
printf '%s\n' "$*" >>"$NFT_CALLS"
if [ "$1" = "-f" ] && [ -n "${2:-}" ]; then
    cat "$2" >>"$NFT_INPUT"
    exit "${NFT_FAIL:-0}"
fi
if [ "$1" = "list" ] && [ "$2" = "ruleset" ]; then
    cat "${NFT_RULESET:-/dev/null}"
    exit 0
fi
if [ "$*" = "-a --debug=netlink list ruleset" ]; then
    cat "${NFT_RULESET:-/dev/null}"
    exit 0
fi
if [ "$1" = "-j" ] && [ "$2" = "list" ] && [ "$3" = "set" ]; then
    [ -n "${NFT_LEAF_SET:-}" ] || exit 1
    cat "$NFT_LEAF_SET"
    exit 0
fi
[ "$1" = "list" ] && exit 1
exit 0
STUB
    # The helper runs this nft as root, so the install checks that only its
    # owner can write it and its directory. The modes are set here, not left
    # to the umask.
    chmod 0755 "$hcbin" "$hcbin/nft"

    # run_hc <label> <mountinfo> [args...] ; sets rc, captures output in $OUT.
    run_hc() {
        label="$1"; mi="$2"; shift 2
        OUT="$root/hc.$label"
        set +e
        env -i \
            PATH="${HC_PATH_PREFIX:+$HC_PATH_PREFIX:}$hcbin:/usr/bin:/bin" \
            CHOWN_CALLS="$chown_calls" \
            NFT_CALLS="$nft_calls" \
            NFT_INPUT="$nft_input" \
            NFT_FAIL="${NFT_FAIL:-0}" \
            NFT_RULESET="${NFT_RULESET:-}" \
            NFT_LEAF_SET="${NFT_LEAF_SET:-}" \
            MINIMAL_OVERRIDE_CGROUP_MOUNTINFO="$mi" \
            MINIMAL_OVERRIDE_PROC="${HC_PROC:-/proc}" \
            MINIMAL_OVERRIDE_QUIC443_HELPER="${HC_HELPER:-}" \
            MINIMAL_OVERRIDE_QUIC443_SUDOERS="${HC_SUDOERS:-}" \
            bash "$hc" --root "$tree" "$@" </dev/null >"$OUT" 2>&1
        rc=$?
        set -e
    }

    # drop_cgroup_files <cgroup-dir> — what the kernel does at rmdir on the
    # real mount: a cgroup's cgroup.procs, cgroup.threads and
    # cgroup.subtree_control belong to the cgroup and go with it, while the
    # stand-in is a plain directory that keeps them and would make every
    # rmdir below fail for the stand-in's own reason, not the one pinned.
    drop_cgroup_files() {
        rm -f "$1/cgroup.procs" "$1/cgroup.threads" "$1/cgroup.subtree_control"
    }

    # --- Before the install: --check reports the missing tree, makes nothing.
    run_hc pre_check "$root/mi-on" --check --user "$me"
    check 1 "$rc" "check exits 1 before the tree exists"
    want_ok "check names the tree it cannot find" grep -q "does not exist" "$OUT"
    want_ok "check advises the install, not a re-check" grep -q "install it: sudo" "$OUT"
    want_err "the pre-install hint carries no placeholder: an install told no identity is the un-enrolled host's own" \
        grep -q -- "<cohort address>" "$OUT"
    want_err "the pre-install hint carries no node-plane placeholder either" \
        grep -q -- "<node-plane address>" "$OUT"
    want_err "check creates nothing" test -e "$tree"
    # With one identity: the install would refuse it, so the hint drops it.
    run_hc pre_check_lone "$root/mi-on" --check --user "$me" --cohort-address 100.72.0.9
    check 1 "$rc" "check with a lone identity still exits 1 before the tree exists"
    want_ok "the hint is still the install" grep -q "install it: sudo" "$OUT"
    want_err "the hint carries no lone identity the install would refuse" \
        grep -q -- "install it: sudo .*--cohort-address" "$OUT"
    want_ok "the hint keeps the account asked about" grep -q -- "install it: sudo .*--user $me" "$OUT"

    # --- Refusals: every one of them dies before a directory is made.
    run_hc no_nsdelegate "$root/mi-off" --user "$me"
    check 1 "$rc" "install dies on a cgroup2 mount without nsdelegate"
    want_ok "the refusal names nsdelegate" grep -q "nsdelegate" "$OUT"
    want_err "an undelegated hierarchy gets no tree" test -e "$tree"

    run_hc unmounted "$root/mi-none" --user "$me"
    check 1 "$rc" "install dies when no cgroup2 mount covers the tree"
    want_ok "the refusal names the hierarchy it needs" grep -q "cgroup2 mount" "$OUT"

    run_hc nested_ns "$root/mi-nested" --user "$me"
    check 1 "$rc" "install dies inside another cgroup namespace's view"
    want_ok "the refusal names the namespace" grep -q "another cgroup namespace" "$OUT"

    run_hc nested_check "$root/mi-nested" --check --user "$me"
    check 1 "$rc" "check reports the namespace view too"
    want_ok "check names the mount's root within it" grep -q "root /inner" "$OUT"

    run_hc no_owner "$root/mi-on"
    check 1 "$rc" "install dies without an account to delegate to"
    want_ok "the refusal asks for --user" grep -q -- "--user NAME" "$OUT"

    run_hc root_owner "$root/mi-on" --user root
    check 1 "$rc" "install refuses to delegate to root"
    want_ok "the refusal says what delegating to root means" \
        grep -q "same as not delegating" "$OUT"

    run_hc bogus_owner "$root/mi-on" --user no-such-account-net079
    check 1 "$rc" "install dies for an unknown account"
    want_ok "the refusal names the account" grep -q "no such account" "$OUT"
    want_err "a bad account still creates nothing" test -e "$tree"

    # --- The two source identities go together: a table that translates its
    # cohort while the rest of the slice keeps the host's own source identity
    # is half of the classification, so the step refuses to render half of
    # it. Neither given is whole: the un-enrolled host (NET-078), whose two
    # identities are the classify chain's cgroup matches with no source
    # translation, and whose postrouting chain stands empty for an
    # association to fill without a reinstall.
    run_hc half_identity "$root/mi-on" --user "$me" --cohort-address 100.72.0.9
    check 1 "$rc" "install dies with one of the two identities missing"
    want_ok "the refusal says they go together" grep -q "both source identities or neither" "$OUT"
    want_err "half an identity still creates nothing" test -e "$tree"

    run_hc unenrolled_print "$root/mi-on" --print-ruleset
    check 0 "$rc" "--print-ruleset renders with no source identity"
    want_err "no identity renders no source translation" grep -q "snat" "$OUT"
    want_ok "the postrouting chain stands, empty, for an association to fill" \
        grep -q "chain postrouting" "$OUT"
    want_ok "the cohort is still its cgroup subtree's match" \
        grep -q 'socket cgroupv2 level 2 "minimald.slice/boxes"' "$OUT"
    want_ok "the node plane is still the slice's remaining match" \
        grep -q 'ct mark and 0x30000000 == 0 socket cgroupv2 level 1 "minimald.slice"' "$OUT"

    run_hc unenrolled "$root/mi-on" --user "$me"
    check 0 "$rc" "install exits 0 with neither identity"
    want_ok "a parent with no memory controller is noted, and the install goes on" \
        grep -q "parent offers it no memory controller" "$OUT"
    # shellcheck disable=SC2016 # the positional reaches sh unexpanded
    want_ok "no controller is enabled on the slice over such a parent (no file, or no +memory in it)" \
        sh -c '[ ! -e "$1" ] || ! grep -q "+memory" "$1"' _ "$tree/cgroup.subtree_control"
    # shellcheck disable=SC2016 # the positional reaches sh unexpanded
    want_ok "nor on the box cohort below it" \
        sh -c '[ ! -e "$1" ] || ! grep -q "+memory" "$1"' _ "$tree/boxes/cgroup.subtree_control"
    want_ok "the un-enrolled install lays out the tree" test -d "$tree/boxes/deny"
    want_ok "the un-enrolled install lays out the QUIC block leaf" \
        test -d "$tree/boxes/quic443-blocked"
    want_ok "the un-enrolled install writes the marker" test -d "$tree/classifier-table"
    want_err "the un-enrolled transaction carries no SNAT rule" grep -q "snat" "$nft_input"
    want_ok "the un-enrolled install says nothing is translated" \
        grep -q "nothing is translated" "$OUT"
    want_ok "the un-enrolled install names the placement unit, not a per-restart root step alone" \
        grep -q "min finalize-install" "$OUT"
    want_err "the un-enrolled install prints no placeholder" grep -q "<cohort address>" "$OUT"
    # Taken down again so the enrolled install below starts from nothing, and
    # the recorders emptied so its transaction is the only one they hold.
    for _cg in "$tree" "$tree/daemon" "$tree/boxes" "$tree/boxes/deny" "$tree/boxes/allow" \
        "$tree/boxes/quic443-blocked"; do
        drop_cgroup_files "$_cg"
    done
    run_hc unenrolled_uninstall "$root/mi-on" --uninstall
    check 0 "$rc" "the un-enrolled tree uninstalls"
    : >"$nft_input"; : >"$nft_calls"; : >"$chown_calls"

    # --- The install: the slice, its daemon leaf, the cohort's two subtrees,
    # and the whole v2 contract delegated to the account minimald runs as.
    # The QUIC block helper and its sudoers rule go under the scratch root,
    # through the step's own override knobs: a rehearsal writes nothing to
    # /usr/local or /etc.
    # The stand-in mount root now offers the memory controller, as a systemd
    # host's does: the step enables it on the slice, the one cgroup the
    # daemon cannot enable it on itself.
    printf 'cpuset cpu io memory pids\n' >"$cg/cgroup.subtree_control"
    HC_HELPER="$root/hclib/quic443-leaf"
    HC_SUDOERS="$root/hcsudoers/minimal-quic443-leaf"
    run_hc install "$root/mi-on" --user "$me" \
        --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
    unset HC_HELPER HC_SUDOERS
    check 0 "$rc" "install exits 0 on a delegated cgroup2 mount"
    want_ok "the daemon leaf exists" test -d "$tree/daemon"
    want_ok "the box cohort exists"   test -d "$tree/boxes"
    want_ok "the deny subtree exists"  test -d "$tree/boxes/deny"
    want_ok "the allow subtree exists" test -d "$tree/boxes/allow"
    want_ok "the host-address QUIC block leaf exists" test -d "$tree/boxes/quic443-blocked"
    want_ok "the table's marker exists once the transaction succeeded" \
        test -d "$tree/classifier-table"
    want_ok "the memory controller is enabled on the slice for the leaves below" \
        grep -q "^+memory$" "$tree/cgroup.subtree_control"
    want_ok "install says it enabled the memory controller on the slice" \
        grep -q "enabled the memory controller on the slice" "$OUT"
    # The cohort and its two subtrees too, top down after the slice: a daemon that started before the
    # slice offered the controller does not repeat its own cascade until its next start.
    for _cg in boxes boxes/deny boxes/allow; do
        want_ok "the memory controller is enabled on $_cg for the leaves below" \
            grep -q "^+memory$" "$tree/$_cg/cgroup.subtree_control"
    done
    # shellcheck disable=SC2016 # the positional reaches sh unexpanded
    want_ok "the QUIC block leaf, a leaf, gets no controller for children it does not have" \
        sh -c '! grep -q "+memory" "$1"' _ "$tree/boxes/quic443-blocked/cgroup.subtree_control"
    want_ok "install names the cohort's subtrees among the cgroups it enabled the controller on" \
        grep -q "enabled the memory controller on the slice, .*/boxes/allow\. Boxes can read" "$OUT"
    want_ok "install names the tree it laid out"   grep -q "installed the classifier tree" "$OUT"
    want_ok "install names the delegated account" grep -q "delegated to" "$OUT"
    want_ok "install names the contract it delegated" grep -q "v2 contract" "$OUT"
    want_ok "install says what a daemon in the slice does per launch, not on its next start" \
        grep -q "once minimald is in the slice, each box it launches" "$OUT"
    want_ok "install names the loaded table" grep -q "loaded the classifier table" "$OUT"
    want_ok "install names the marker minimald probes" \
        grep -q "presence marker at $tree/classifier-table" "$OUT"
    want_ok "the slice's cgroup.procs is there for the daemon to write" \
        test -e "$tree/cgroup.procs"
    want_ok "the daemon leaf's cgroup.procs is there for --pid to write" \
        test -e "$tree/daemon/cgroup.procs"
    # Delegation handed over each cgroup whole — its directory plus
    # cgroup.procs, cgroup.threads and cgroup.subtree_control, because a
    # migration into a leaf needs write access to the common ancestor's
    # cgroup.procs, and that ancestor is the slice itself — and never
    # reached above the slice: a box runs as the daemon's uid, so a mount
    # root owned by that account is every cgroup on the host. The two
    # subtrees and the QUIC block leaf are delegated like the cohort they
    # live under.
    _o="$(id -u):$(id -g)"
    _want=""
    for _cg in "" "/daemon" "/boxes" "/boxes/deny" "/boxes/allow" "/boxes/quic443-blocked"; do
        for _f in cgroup.procs cgroup.threads cgroup.subtree_control; do
            _want="$_want$_o $tree$_cg/$_f "
        done
        _want="$_want$_o $tree$_cg "
    done
    # One recorded call per line, compared as one line: the file is the stub's
    # ledger, not a shell variable, so fold it rather than word-split it.
    _got="$(awk '{printf "%s%s", sep, $0; sep = " "}' "$chown_calls")"
    check "${_want% }" "$_got" \
        "delegation reached the slice and every leaf whole, never above the slice"
    # The one packet-filter transaction, loaded exactly once, and nothing
    # per-box in it — every rule is keyed on a cgroup path. The daemon's own
    # ruleset tests read the same input in depth; this pins what the step
    # decided, at the layer the installer owns: the transaction replaces the
    # table rather than adding to it, the cohort's two identities, the
    # answerer as the deny subtree's one destination, and the steer that
    # makes the answerer the destination a deny-all box's lookups reach.
    want_ok "the step loaded one transaction, exactly once" \
        [ "$(grep -c '^-f ' "$nft_calls")" -eq 1 ]
    want_ok "the step probes for no previous table: the transaction deletes it in-batch" \
        [ "$(grep -c '^list table' "$nft_calls")" -eq 0 ]
    want_ok "the transaction replaces the table: it declares what it deletes" \
        grep -q '^add table inet minimal_class$' "$nft_input"
    want_ok "the delete travels with the definition, before it" \
        awk '/^delete table inet minimal_class$/ {d = NR}
             /^table inet minimal_class \{/ {t = NR}
             END {exit !(d && t && d < t)}' "$nft_input"
    want_ok "the transaction keys its deny rule on the deny subtree" \
        grep -q 'cgroupv2 level 3 "minimald.slice/boxes/deny" jump deny_out' "$nft_input"
    # deny_out's first rule is pinned as the exact line it must be: the
    # reply leg of a connection someone else opened to the box — the
    # hostname proxy's to its loopback listener — is admitted, and nothing
    # the box itself originates is, so the refusal falls on it.
    check "$(awk '/chain deny_out \{/ {ch = 1; next}
                  ch && /^\}/ {exit}
                  ch && NF {sub(/^[ \t]+/, ""); print; exit}' "$nft_input")" \
          "ct state established,related ct direction reply accept" \
          "deny_out admits the reply direction only as its first rule"
    want_err "the deny chain admits no direction-less flow: what the box \
originates is refused" \
        grep -q 'ct state established,related accept' "$nft_input"
    want_ok "the deny rule admits the answerer by address and port only" \
        grep -q 'ip daddr 127.0.0.1 udp dport 7656 accept' "$nft_input"
    want_ok "the deny subtree's DNS-port lookups are steered onto the answerer" \
        grep -q 'level 3 "minimald.slice/boxes/deny" udp dport 53 dnat ip to 127.0.0.1:7656' "$nft_input"
    want_ok "the steer runs at dstnat's -100, before the filter chain decides" \
        grep -q 'type nat hook output priority -100;' "$nft_input"
    # nft before 1.0.9 refuses a priority name on a hook its matrix does not
    # pair it with (dstnat is prerouting's, srcnat postrouting's), and one
    # refusal fails the whole transaction, so no base chain may spell one.
    want_err "no chain names dstnat off prerouting: nft before 1.0.9 refuses it" \
        grep -qE 'hook (input|forward|output|postrouting) priority dstnat' "$nft_input"
    want_err "no chain names srcnat off postrouting: nft before 1.0.9 refuses it" \
        grep -qE 'hook (prerouting|input|forward|output) priority srcnat' "$nft_input"
    want_ok "the deny rule refuses actively, never a silent drop" \
        grep -q 'reject with icmpx admin-prohibited' "$nft_input"
    # NET-078, translated: classification and translation are two chains,
    # because the kernel admits a socket-cgroup match only before
    # postrouting — a rule keyed on one there has never been loadable. The
    # classify chain runs at output's mangle priority, classes only a
    # connection that is new, and writes only the mask's two bits (the `and
    # ~mask or bit` shape, so bits another component classes with survive);
    # the slice's rule is guarded by the mask so it never re-decides a flow
    # the boxes rule already classed. The postrouting chain reads the mark,
    # never a socket, and gives the two planes their distinct sources.
    want_ok "the classify chain runs at output's mangle priority, ahead of the filter" \
        grep -q 'type filter hook output priority mangle' "$nft_input"
    want_ok "the cohort is classed by its subtree on a new connection, its bit written" \
        grep -q 'ct state new socket cgroupv2 level 2 "minimald.slice/boxes" ct mark set ct mark and 0xcfffffff or 0x10000000' "$nft_input"
    want_ok "the slice's rule is guarded by the mask, so the boxes rule's mark is final" \
        grep -q 'ct state new ct mark and 0x30000000 == 0 socket cgroupv2 level 1 "minimald.slice" ct mark set ct mark and 0xcfffffff or 0x20000000' "$nft_input"
    want_err "no postrouting rule matches a socket: the kernel refuses one there" \
        awk '/chain postrouting \{/ {p = 1; next}
             p && /^\}/ {exit}
             p && /socket/ {found = 1}
             END {exit found ? 0 : 1}' "$nft_input"
    want_ok "the cohort leaves as its own address, translated by its ct-mark bit, loopback excluded" \
        grep -q 'ct mark and 0x30000000 == 0x10000000 oifname != "lo" snat ip to 100.72.0.9' "$nft_input"
    want_ok "the node plane leaves as its own address, translated by its own bit" \
        grep -q 'ct mark and 0x30000000 == 0x20000000 oifname != "lo" snat ip to 100.72.0.1' "$nft_input"
    # The scan is a real decision, not a decoration: the step read the
    # ruleset it was about to load over, and recorded the two bits it chose
    # beside the marker the daemon probes.
    want_ok "the step read the ruleset it loads over, exactly once" \
        [ "$(grep -c '^list ruleset' "$nft_calls")" -eq 1 ]
    want_ok "the install records the ct-mark mask beside the marker" \
        test -d "$tree/ct-mark-mask-0x30000000"

    # BEP-018: a socket keeps the cgroup it was created in, so the table
    # also rejects UDP 443 from a socket whose box leaf is in the
    # blocked-leaves set, declared before the rule that names it.
    want_ok "the table declares the blocked-leaves set of box leaves" \
        awk '/set quic443_blocked_leaves \{/ {s = NR}
             s && NR == s + 1 && /typeof socket cgroupv2 level 4$/ {ok = 1}
             /chain output \{/ {o = NR}
             END {exit !(ok && s < o)}' "$nft_input"
    want_ok "the output chain rejects UDP 443 from a leaf in the set" \
        grep -q 'socket cgroupv2 level 4 @quic443_blocked_leaves udp dport 443 reject with icmpx port-unreachable' "$nft_input"
    hc_helper="$root/hclib/quic443-leaf"
    want_ok "the install writes the QUIC block helper" test -x "$hc_helper"
    want_ok "the sudoers rule lets the account run the helper alone" \
        grep -qx "#$me ALL=(root) NOPASSWD: $hc_helper" "$root/hcsudoers/minimal-quic443-leaf"
    want_ok "the install names the helper it wrote" grep -q "installed $hc_helper" "$OUT"
    # run_helper <label> <verb> <leaf> ; sets rc, output in $OUT.
    run_helper() {
        OUT="$root/helper.$1"
        set +e
        env -i PATH="$hcbin:/usr/bin:/bin" NFT_CALLS="$nft_calls" \
            "$hc_helper" "$2" "$3" </dev/null >"$OUT" 2>&1
        rc=$?
        set -e
    }
    mkdir -p "$tree/boxes/allow/grant"
    : >"$nft_calls"
    run_helper add add "$tree/boxes/allow/grant"
    check 0 "$rc" "the helper adds a box leaf under the allow subtree"
    run_helper remove remove "$tree/boxes/allow/grant"
    check 0 "$rc" "the helper removes a box leaf under the allow subtree"
    check 'add element inet minimal_class quic443_blocked_leaves { "minimald.slice/boxes/allow/grant" }
delete element inet minimal_class quic443_blocked_leaves { "minimald.slice/boxes/allow/grant" }' \
        "$(cat "$nft_calls")" "the helper changes one element of the set"
    : >"$nft_calls"
    for _leaf in "$cg" "/etc" "$tree/daemon" "$tree/boxes/deny" "$tree/boxes/quic443-blocked" \
        "$tree/boxes/allow" "$tree/boxes/allow/../deny" "$tree/boxes/allow/grant/x"; do
        run_helper refused add "$_leaf"
        check 2 "$rc" "the helper refuses $_leaf"
        want_ok "the refusal for $_leaf says so" grep -q "refused" "$OUT"
    done
    rmdir "$tree/boxes/allow/grant"
    want_ok "no refused path reaches nft" [ ! -s "$nft_calls" ]

    # --- --print-ruleset prints the same transaction the install loaded:
    # the daemon's own ruleset tests read this mode, so the two spellings
    # cannot drift.
    run_hc print_ruleset "$root/mi-on" --print-ruleset \
        --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
    check 0 "$rc" "--print-ruleset exits 0"
    check "$(cat "$nft_input")" "$(cat "$OUT")" \
        "print-ruleset prints exactly the transaction the install loaded"

    run_hc installed_check "$root/mi-on" --check --user "$me"
    check 0 "$rc" "check exits 0 once the tree is installed"
    want_ok "check reports the delegation it verified" grep -q "delegated:" "$OUT"
    want_ok "check names the contract it verified" grep -q "cgroup.threads" "$OUT"
    want_ok "check says what stays root-owned" grep -q "stays root-owned" "$OUT"
    want_ok "check reports the table's marker" grep -q "classifier-table" "$OUT"
    want_ok "check reports the recorded ct-mark mask" grep -q "ct-mark:  0x30000000" "$OUT"

    # The write to the slice's cgroup.subtree_control fails for one of two kinds of reason, and the
    # rehearsal stages both by making the file unwritable. With nothing in the slice's cgroup.procs, the
    # note names the write's own error and no standing process. With a pid planted there (a sleep this
    # rehearsal owns), the note names that pid and its command and the condition to rerun on, and
    # claims no daemon by name: the step cannot tell whose process it is. The planted pid is taken out
    # again before the next run, so the tree the later runs read is the first install's. After the
    # section's own checks, so the print-ruleset and --check runs read that tree too. (Root ignores
    # file modes, so neither case can be staged there.)
    if [ "$(id -u)" -ne 0 ]; then
        HC_HELPER="$root/hclib/quic443-leaf"
        HC_SUDOERS="$root/hcsudoers/minimal-quic443-leaf"
        chmod 0444 "$tree/cgroup.subtree_control"
        run_hc install-unwritable "$root/mi-on" --user "$me" \
            --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
        check 0 "$rc" "install exits 0 when the slice's write fails"
        # shellcheck disable=SC2016 # the positional reaches sh unexpanded
        want_ok "an unexplained failure is named as the write's own error, not as a standing process" \
            sh -c 'grep -q "The write failed (" "$1" && ! grep -q "A process stands in the slice" "$1"' _ "$OUT"
        want_err "an unexplained failure promises no rerun that would fail the same way" \
            grep -q "The write failed (.*min finalize-install" "$OUT"

        sleep 300 &
        standing_pid=$!
        procs_before=$(cat "$tree/cgroup.procs")
        printf '%s\n' "$standing_pid" >"$tree/cgroup.procs"
        run_hc install-standing "$root/mi-on" --user "$me" \
            --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
        printf '%s' "$procs_before" >"$tree/cgroup.procs"
        kill "$standing_pid" 2>/dev/null || :
        wait "$standing_pid" 2>/dev/null || :
        chmod 0644 "$tree/cgroup.subtree_control"
        unset HC_HELPER HC_SUDOERS
        check 0 "$rc" "install exits 0 when a process stands in the slice"
        want_ok "a process standing in the slice is named by its pid" \
            grep -q "A process stands in the slice itself rather than in a leaf: pid $standing_pid (" "$OUT"
        if [ -d /proc/self ]; then
            want_ok "and by the command it runs, read from /proc" grep -q "pid $standing_pid (sleep)" "$OUT"
        fi
        want_ok "the note says what to do: rerun once the slice's cgroup.procs is empty" \
            grep -q "Once .*/cgroup.procs is empty (stop each of those processes, or move it into a leaf), run min finalize-install again\." "$OUT"
        want_err "the note names no daemon or host it cannot prove" grep -q "min host stop" "$OUT"
        want_err "a standing process is not reported as an unexplained write failure" \
            grep -q "The write failed (" "$OUT"

        # A refusal on one verdict subtree takes nothing from its sibling: the cohort above both
        # has the controller, so the allow subtree is still tried after the deny subtree refuses,
        # and each is reported. A refusal on the cohort itself still stops the walk, both
        # subtrees below it unwritten.
        HC_HELPER="$root/hclib/quic443-leaf"
        HC_SUDOERS="$root/hcsudoers/minimal-quic443-leaf"
        : >"$tree/boxes/allow/cgroup.subtree_control"
        chmod 0444 "$tree/boxes/deny/cgroup.subtree_control"
        run_hc install-deny-refuses "$root/mi-on" --user "$me" \
            --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
        chmod 0644 "$tree/boxes/deny/cgroup.subtree_control"
        check 0 "$rc" "install exits 0 when the deny subtree refuses the controller"
        want_ok "the deny subtree's refusal is reported with the path that refused" \
            grep -q "could not enable it on $tree/boxes/deny/cgroup.subtree_control\. The write failed (" "$OUT"
        want_ok "the allow subtree is still enabled after its sibling refuses" \
            grep -q "^+memory$" "$tree/boxes/allow/cgroup.subtree_control"
        want_ok "and reported as enabled on its own" \
            grep -q "enabled the memory controller on $tree/boxes/allow too\." "$OUT"
        want_err "a partial install claims no boxes read memory.max across the tree" \
            grep -q "Boxes can read their own memory.max" "$OUT"

        : >"$tree/boxes/deny/cgroup.subtree_control"
        : >"$tree/boxes/allow/cgroup.subtree_control"
        chmod 0444 "$tree/boxes/cgroup.subtree_control"
        run_hc install-cohort-refuses "$root/mi-on" --user "$me" \
            --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
        chmod 0644 "$tree/boxes/cgroup.subtree_control"
        unset HC_HELPER HC_SUDOERS
        check 0 "$rc" "install exits 0 when the cohort refuses the controller"
        want_ok "the cohort's refusal is reported with the path that refused" \
            grep -q "could not enable it on $tree/boxes/cgroup.subtree_control\. The write failed (" "$OUT"
        # shellcheck disable=SC2016 # the positional reaches sh unexpanded
        want_ok "neither subtree is tried below a cohort that refused" \
            sh -c '! grep -q "+memory" "$1" && ! grep -q "+memory" "$2"' _ \
            "$tree/boxes/deny/cgroup.subtree_control" "$tree/boxes/allow/cgroup.subtree_control"
    fi

    # --user takes an account name too, resolved to the same uid and group;
    # only when the caller's uid has a passwd entry to name it by (a cross
    # container runs as the host's uid, which has none).
    if me_name="$(id -un 2>/dev/null)"; then
        run_hc named_check "$root/mi-on" --check --user "$me_name"
        check 0 "$rc" "check by account name verifies the same delegation"
    fi

    # A numeric uid that is neither an account nor the caller has no group
    # to delegate to: refused, never handed the caller's group.
    stranger=4000000000
    if ! id -g "$stranger" >/dev/null 2>&1 && [ "$stranger" != "$(id -u)" ]; then
        run_hc stranger_check "$root/mi-on" --check --user "$stranger"
        check 1 "$rc" "check refuses a numeric uid with no account behind it"
        want_ok "the refusal names the uid" grep -q "no account with uid $stranger" "$OUT"
    fi

    # --- A re-install whose transaction dies leaves no marker: the step
    # removes it before the load and writes it only after, so the daemon
    # reads a host that decides nothing per box rather than a marker that
    # vouches for a table this step did not render. The tree's half is
    # already done, and stays.
    NFT_FAIL=1
    # The pair from the first install is in place. A failed load must leave
    # it as it was: mv replaces a file's inode, so the same inode says the
    # install did not write it again.
    HC_HELPER="$root/hclib/quic443-leaf"
    HC_SUDOERS="$root/hcsudoers/minimal-quic443-leaf"
    _helper_ino="$(ls -i "$HC_HELPER")"
    _sudoers_ino="$(ls -i "$HC_SUDOERS")"
    run_hc reload_failed "$root/mi-on" --user "$me" \
        --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
    check 1 "$rc" "a re-install whose nft transaction dies exits 1"
    check "$_helper_ino" "$(ls -i "$HC_HELPER")" \
        "a failed re-load leaves the existing QUIC block helper as it was"
    check "$_sudoers_ino" "$(ls -i "$HC_SUDOERS")" \
        "a failed re-load leaves the existing sudoers rule as it was"
    # A first install whose load dies writes neither the helper nor its
    # passwordless sudoers rule.
    HC_HELPER="$root/hcfresh/lib/quic443-leaf"
    HC_SUDOERS="$root/hcfresh/sudoers/minimal-quic443-leaf"
    run_hc load_failed_fresh "$root/mi-on" --user "$me" \
        --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
    check 1 "$rc" "an install whose nft transaction dies exits 1"
    want_err "a failed load writes no QUIC block helper" test -e "$HC_HELPER"
    want_err "a failed load writes no sudoers rule for it" test -e "$HC_SUDOERS"
    want_ok "a failed load leaves no staging file for either" \
        [ -z "$(ls -A "$root/hcfresh" 2>/dev/null)" ]
    unset HC_HELPER HC_SUDOERS
    want_err "a failed re-load leaves no marker" test -e "$tree/classifier-table"
    want_err "a failed re-load leaves no ct-mark mask record either" \
        test -e "$tree/ct-mark-mask-0x30000000"
    want_ok "the failure says neither the marker nor its record was written" \
        grep -q "neither the marker nor its ct-mark mask record was written" "$OUT"
    want_ok "the tree itself survives a failed re-load" test -d "$tree/boxes/deny"
    NFT_FAIL=0

    # --- Root runs the helper for the delegated account, so the install
    # refuses a helper directory that another account can write: that
    # account could replace the helper, or plant its staging name.
    mkdir -p "$root/hcopen"
    chmod 0777 "$root/hcopen"
    HC_HELPER="$root/hcopen/quic443-leaf"
    HC_SUDOERS="$root/hcsudoers/minimal-quic443-leaf"
    run_hc open_helper_dir "$root/mi-on" --user "$me" \
        --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
    unset HC_HELPER HC_SUDOERS
    check 1 "$rc" "an install whose helper directory others can write exits 1"
    want_ok "the refusal names the directory and the fix" \
        grep -q "$(cd -P "$root/hcopen" && pwd -P) can be written by accounts other than its owner (mode 777)" "$OUT"
    want_err "no helper is written into a directory others can write" \
        test -e "$root/hcopen/quic443-leaf"
    want_ok "no staging file is left behind either" \
        [ -z "$(ls -A "$root/hcopen")" ]
    rmdir "$root/hcopen"

    run_hc reloaded "$root/mi-on" --user "$me" \
        --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
    check 0 "$rc" "the next good re-install exits 0"
    want_ok "the next good re-install restores the marker" \
        test -d "$tree/classifier-table"
    want_ok "the next good re-install restores the mask record beside it" \
        test -d "$tree/ct-mark-mask-0x30000000"

    # --- The helper runs nft as root for the delegated account, so the
    # install refuses an nft that another account can write, or one in a
    # directory another account can write. It refuses before the load.
    for _open in dir file; do
        _nftdir="$root/hcnft-$_open"
        mkdir -p "$_nftdir"
        cp "$hcbin/nft" "$_nftdir/nft"
        if [ "$_open" = dir ]; then
            chmod 0777 "$_nftdir"; chmod 0755 "$_nftdir/nft"; _named="$_nftdir"
        else
            chmod 0755 "$_nftdir"; chmod 0777 "$_nftdir/nft"; _named="$_nftdir/nft"
        fi
        # The install names the nft by its physical path: on macOS the
        # scratch root sits under /var, a symlink to /private/var.
        _named="$(cd -P "$_nftdir" && pwd -P)${_named#"$_nftdir"}"
        : >"$nft_input"
        HC_PATH_PREFIX="$_nftdir"
        HC_HELPER="$root/hcnftlib/quic443-leaf"
        HC_SUDOERS="$root/hcsudoers/minimal-quic443-leaf"
        run_hc "open_nft_$_open" "$root/mi-on" --user "$me" \
            --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
        unset HC_PATH_PREFIX HC_HELPER HC_SUDOERS
        check 1 "$rc" "an install whose nft $_open others can write exits 1"
        want_ok "the refusal names the writable nft $_open and the fix" \
            grep -q "cannot install the QUIC block helper at $root/hcnftlib/quic443-leaf: $_named can be written by accounts other than its owner (mode 777)" "$OUT"
        want_err "no helper runs an nft $_open others can write" \
            test -e "$root/hcnftlib/quic443-leaf"
        want_ok "a refused nft $_open loads no table" [ ! -s "$nft_input" ]
        rm -rf "$_nftdir"
    done

    # --- A re-install while the daemon runs keeps the leaves in the
    # blocked-leaves set: the set is declared with them in the same
    # transaction that replaces the table. A leaf whose directory is gone,
    # and a path outside the allow subtree, are not carried over.
    mkdir -p "$tree/boxes/allow/grant"
    nft_leaf_set="$root/nft-leaf-set.json"
    printf '%s' '{"nftables": [{"metainfo": {"version": "1.0.6"}}, {"set": {"family": "inet", "name": "quic443_blocked_leaves", "table": "minimal_class", "type": "cgroupsv2", "handle": 4, "elem": ["minimald.slice/boxes/allow/grant", "minimald.slice/boxes/allow/gone", "minimald.slice/boxes/deny"]}}]}' \
        >"$nft_leaf_set"
    : >"$nft_input"
    NFT_LEAF_SET="$nft_leaf_set"
    HC_HELPER="$root/hclib/quic443-leaf"
    HC_SUDOERS="$root/hcsudoers/minimal-quic443-leaf"
    run_hc reload_kept "$root/mi-on" --user "$me" \
        --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
    unset NFT_LEAF_SET HC_HELPER HC_SUDOERS
    check 0 "$rc" "a re-install with a leaf in the blocked-leaves set exits 0"
    # shellcheck disable=SC2016 # $0 is awk's line, not a shell expansion
    want_ok "the re-install declares the set with the leaf still in it" \
        awk '/set quic443_blocked_leaves \{/ {s = NR}
             s && NR == s + 2 && $0 == "        elements = { \"minimald.slice/boxes/allow/grant\" }" {ok = 1}
             END {exit !ok}' "$nft_input"
    want_ok "the leaf is kept in the same transaction that deletes the table" \
        [ "$(grep -c '^delete table inet minimal_class$' "$nft_input")" -eq 1 ]
    want_ok "the re-install names the leaf it kept" \
        grep -q "kept the box leaves that are refused UDP to port 443: minimald.slice/boxes/allow/grant$" "$OUT"
    rmdir "$tree/boxes/allow/grant"

    # --- A set listing that fails while the loaded table declares the set
    # stops the install before the load: rendering the set empty would let
    # a blocked box send UDP to port 443 again. The stub's `-j list set`
    # fails when NFT_LEAF_SET is unset.
    nft_ruleset_with_set="$root/nft-ruleset-with-set"
    printf '%s\n' 'table inet minimal_class {' '	set quic443_blocked_leaves {' \
        '		typeof socket cgroupv2 level 4' '	}' '}' >"$nft_ruleset_with_set"
    : >"$nft_input"
    NFT_RULESET="$nft_ruleset_with_set"
    HC_HELPER="$root/hclib/quic443-leaf"
    HC_SUDOERS="$root/hcsudoers/minimal-quic443-leaf"
    run_hc leaf_set_unreadable "$root/mi-on" --user "$me" \
        --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
    unset HC_HELPER HC_SUDOERS
    NFT_RULESET=
    check 1 "$rc" "an install that cannot list the declared blocked-leaves set exits 1"
    want_ok "the refusal says it cannot read the blocked box leaves" \
        grep -q "cannot read the box leaves that are refused UDP to port 443 from inet minimal_class: nft -j list set inet minimal_class quic443_blocked_leaves failed" "$OUT"
    want_ok "the refusal says the loaded table is unchanged" \
        grep -q "The loaded table is unchanged.$" "$OUT"
    want_ok "an unreadable blocked-leaves set loads no table" [ ! -s "$nft_input" ]

    # --- The ct-mark bits are a shared namespace: a component already
    # classing with one of them would be silently overwritten by the
    # classify chain (and would overwrite it back), so the step reads the
    # ruleset it is about to load over and refuses, naming the rule and the
    # override. The fixture's rule is the stand-in for that component; the
    # escape is --ct-mark-mask naming bits nobody else classes with, and it
    # must be recorded, not just rendered.
    nft_ruleset_fixture="$root/nft-ruleset-conflict"
    printf 'table inet other_component {\n    chain classify {\n        ct mark set ct mark or 0x10000000\n    }\n}\n' \
        >"$nft_ruleset_fixture"
    NFT_RULESET="$nft_ruleset_fixture"
    run_hc conflict "$root/mi-on" --user "$me" \
        --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
    check 1 "$rc" "the install refuses to load over a ct-mark user of its bits"
    want_ok "the refusal names the conflicting rule itself" \
        grep -q 'ct mark set ct mark or 0x10000000' "$OUT"
    want_ok "the refusal names the override it would take instead" \
        grep -q -- "Choose two contiguous bits that no rule above uses and run: min finalize-install --ct-mark-mask <mask>$" "$OUT"
    want_ok "the refusal dies before touching anything: the previous marker \
still vouches for the table it loaded" \
        test -d "$tree/classifier-table"
    run_hc conflict_escaped "$root/mi-on" --user "$me" \
        --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1 \
        --ct-mark-mask 0x03000000
    check 0 "$rc" "an install with non-overlapping bits escapes the conflict"
    want_ok "the escape renders its own bits, both identities on them" \
        grep -q 'ct mark and 0x03000000 == 0x01000000 oifname != "lo" snat ip to 100.72.0.9' "$nft_input"
    want_ok "the escape records the bits it chose" \
        test -d "$tree/ct-mark-mask-0x03000000"
    want_err "the escape left no record of the refused mask" \
        test -e "$tree/ct-mark-mask-0x30000000"
    # --- With no --ct-mark-mask, the next install re-applies the mask the
    # previous install recorded, so a re-run keeps the operator's bits
    # rather than falling back to the default that conflicts.
    : >"$nft_input"
    run_hc conflict_recorded "$root/mi-on" --user "$me" \
        --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
    check 0 "$rc" "an install with no mask re-applies the recorded mask over the conflict"
    want_ok "the install says which recorded mask it uses" \
        grep -q "using the ct-mark mask 0x03000000 that the previous install recorded" "$OUT"
    want_ok "the install renders the recorded bits" \
        grep -q 'ct mark and 0x03000000 == 0x01000000 oifname != "lo" snat ip to 100.72.0.9' "$nft_input"
    want_ok "the recorded mask is still the one record" \
        test -d "$tree/ct-mark-mask-0x03000000"
    want_err "the install wrote no default-mask record" \
        test -e "$tree/ct-mark-mask-0x30000000"
    run_hc conflict_back "$root/mi-on" --user "$me" \
        --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1 \
        --ct-mark-mask 0x30000000
    check 1 "$rc" "an explicit default-mask install refuses again"
    NFT_RULESET=

    # --- A CONNMARK --restore-mark copies the connection mark into the
    # packet mark and never writes the connection mark, so a restore with
    # no mask is no conflict. A stand-in iptables-save serves the listing.
    _iptdir="$root/hc-iptables-save"; mkdir -p "$_iptdir"
    cat >"$_iptdir/iptables-save" <<'STUB'
#!/bin/sh
cat "$(dirname "$0")/listing"
STUB
    chmod 0755 "$_iptdir/iptables-save"
    HC_PATH_PREFIX="$_iptdir"
    printf '*mangle\n:OUTPUT ACCEPT [0:0]\n-A OUTPUT -p udp -j CONNMARK --restore-mark\nCOMMIT\n' \
        >"$_iptdir/listing"
    run_hc restore_mark_nomask "$root/mi-on" --user "$me" \
        --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
    check 0 "$rc" "a --restore-mark with no mask does not block the install"
    unset HC_PATH_PREFIX

    # --- A mask in a range a well-known component classes with is refused
    # even when no loaded rule uses it yet: the component can start after
    # the install. The refusal names the range and the component.
    run_hc well_known_range "$root/mi-on" --user "$me" \
        --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1 \
        --ct-mark-mask 0x0000c000
    check 1 "$rc" "an install with a mask in kube-proxy's range exits 1"
    want_ok "the refusal names the range and the component" \
        grep -q "uses bits in 0x0000c000, the range kube-proxy marks connections with" "$OUT"
    want_ok "the refusal names min finalize-install with another mask" \
        grep -q -- "two contiguous bits outside 0x0000c000 and run: min finalize-install --ct-mark-mask <mask>$" "$OUT"
    want_err "the refused mask is not recorded" \
        test -e "$tree/ct-mark-mask-0x0000c000"

    # --- --ct-mark-mask is validated before anything is made: exactly two
    # contiguous set bits inside the 32 a connection mark holds, nothing
    # else, each refused with the reason. A rule classing on one bit is no
    # classification of two identities, three is a spelling mistake, two
    # that are not adjacent is a mis-typed pair, and a bit the kernel cannot
    # hold is not a mask this step can render. A value that is not
    # hexadecimal at all is refused for that reason, its own.
    for bad_mask in 0x10000000 0x70000000 0x50000000 0x100000000 0x0 0x3000000f; do
        run_hc "bad_mask_$bad_mask" "$root/mi-on" --user "$me" \
            --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1 \
            --ct-mark-mask "$bad_mask"
        check 1 "$rc" "--ct-mark-mask $bad_mask is refused"
        want_ok "the refusal of $bad_mask says what a mask is" \
            grep -q -- "--ct-mark-mask must name" "$OUT"
        want_err "the refused mask $bad_mask made nothing" \
            test -e "$tree/ct-mark-mask-$bad_mask"
    done
    for bad_mask in not-hex 30000000 0xzz; do
        run_hc "bad_mask_$bad_mask" "$root/mi-on" --user "$me" \
            --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1 \
            --ct-mark-mask "$bad_mask"
        check 1 "$rc" "--ct-mark-mask $bad_mask is refused for its spelling"
        want_ok "the refusal of $bad_mask names the spelling it needs" \
            grep -q -- "--ct-mark-mask needs a" "$OUT"
        want_err "the refused mask $bad_mask made nothing" \
            test -e "$tree/ct-mark-mask-$bad_mask"
    done

    # --- Uninstall: the tree comes away whole — the two subtrees and the
    # table's marker with it — but a leaf the script did not place (a live
    # session's) stops it rather than tearing the box down. The kernel
    # dissolves a cgroup's own files with it, so the case drops the modeled
    # ones first and the rmdir rehearsed is the real one.
    drop_cgroup_files "$tree"
    drop_cgroup_files "$tree/daemon"
    drop_cgroup_files "$tree/boxes"
    drop_cgroup_files "$tree/boxes/deny"
    drop_cgroup_files "$tree/boxes/allow"
    drop_cgroup_files "$tree/boxes/quic443-blocked"
    # The probe leaf a daemon stopped mid-probe leaves behind
    # (gominimal/inbox#1206) is the probe's own, so it does not stop the
    # uninstall.
    mkdir "$tree/boxes/deny/filter-probe-4242"
    run_hc uninstall "$root/mi-on" --uninstall
    check 0 "$rc" "uninstall removes the installed tree"
    want_err "uninstall leaves no tree behind" test -e "$tree"

    run_hc reinstalled "$root/mi-on" --user "$me" \
        --cohort-address 100.72.0.9 --node-plane-address 100.72.0.1
    check 0 "$rc" "install after an uninstall exits 0"

    # --- --pid: the daemon's first hop into the slice is the one migration
    # the delegated account cannot make itself — the common ancestor of the
    # cgroup a daemon starts in and the slice is the root-owned hierarchy
    # root — so the installer offers to make it for the running daemon.
    run_hc place "$root/mi-on" --pid "$$"
    check 0 "$rc" "--pid places the running daemon in its leaf"
    want_ok "the daemon leaf holds exactly that pid" \
        grep -qx "$$" "$tree/daemon/cgroup.procs"
    want_ok "the placement names the leaf it wrote" grep -q "placed .* in .*daemon" "$OUT"
    want_ok "the placement says it takes effect on the next launch, not the next start" \
        grep -q "per launch" "$OUT"
    want_ok "the placement says a plain restart loses it" \
        grep -q "Delegate=yes unit" "$OUT"

    run_hc place_dead "$root/mi-on" --pid 999999999
    check 1 "$rc" "--pid dies for a process that does not exist"
    want_ok "the refusal names the pid it could not find" \
        grep -q "no process 999999999" "$OUT"

    run_hc place_nonnumeric "$root/mi-on" --pid not-a-pid
    check 1 "$rc" "--pid dies for a pid that is not one"
    want_ok "the refusal asks for a numeric process id" \
        grep -q "numeric process id" "$OUT"

    # --- --place-listener: the same placement, found from the daemon's own
    # listener so the manager-held placement unit can make it at every start
    # the daemon asks for (no per-restart --pid). Over a stand-in process table:
    # the holder of the socket that runs as the delegated account outside
    # the slice is placed; a holder of another uid, a holder of another
    # socket, a same-uid holder already inside the slice (a box in
    # boxes/deny that bound a socket spelled like the listener), and a
    # holder whose cgroup cannot be read are left alone; a second run is
    # idempotent; and a socket nobody holds is nothing to place rather than
    # a failure.
    fproc="$root/proc"; rm -rf "$fproc"
    lsock="$root/state/providers/local-minimald0/ssh.sock"
    mkdir -p "$fproc/net" "$fproc/4242/fd" "$fproc/4243/fd" "$fproc/4244/fd" \
        "$fproc/4245/fd" "$fproc/4246/fd"
    {
        printf 'Num       RefCount Protocol Flags    Type St Inode Path\n'
        printf '0000 00000002 00000000 00010000 0001 01 777 %s\n' "$lsock"
        printf '0000 00000002 00000000 00010000 0001 01 778 /run/other.sock\n'
    } >"$fproc/net/unix"
    ln -s 'socket:[777]' "$fproc/4242/fd/5"
    printf 'Name:\tminimald\nUid:\t%s\t%s\t%s\t%s\n' "$me" "$me" "$me" "$me" >"$fproc/4242/status"
    ln -s 'socket:[777]' "$fproc/4243/fd/3"
    printf 'Name:\tother\nUid:\t0\t0\t0\t0\n' >"$fproc/4243/status"
    ln -s 'socket:[778]' "$fproc/4244/fd/3"
    printf 'Name:\tother\nUid:\t%s\t%s\t%s\t%s\n' "$me" "$me" "$me" "$me" >"$fproc/4244/status"
    for p in 4242 4243 4244; do
        printf '0::/user.slice/user-%s.slice/session-1.scope\n' "$me" >"$fproc/$p/cgroup"
    done
    # A box: the delegated account, the listener's own path string, but
    # already placed in a deny leaf under the slice.
    ln -s 'socket:[777]' "$fproc/4245/fd/7"
    printf 'Name:\tbash\nUid:\t%s\t%s\t%s\t%s\n' "$me" "$me" "$me" "$me" >"$fproc/4245/status"
    printf '0::/minimald.slice/boxes/deny/box-1\n' >"$fproc/4245/cgroup"
    # A holder whose cgroup cannot be read: unknown, so not moved.
    ln -s 'socket:[777]' "$fproc/4246/fd/7"
    printf 'Name:\tminimald\nUid:\t%s\t%s\t%s\t%s\n' "$me" "$me" "$me" "$me" >"$fproc/4246/status"
    : >"$tree/daemon/cgroup.procs"
    HC_PROC="$fproc"
    run_hc place_listener "$root/mi-on" --user "$me" --place-listener "$lsock"
    check 0 "$rc" "--place-listener exits 0"
    want_ok "the delegated account's holder of the socket is placed" \
        grep -qx 4242 "$tree/daemon/cgroup.procs"
    want_err "a holder of another uid is left alone" grep -qx 4243 "$tree/daemon/cgroup.procs"
    want_ok "the placement says what it left alone and why" grep -q "left 4243 alone" "$OUT"
    want_err "a holder of another socket is not placed" grep -qx 4244 "$tree/daemon/cgroup.procs"
    want_err "a same-uid holder inside boxes/deny is never moved" \
        grep -qx 4245 "$tree/daemon/cgroup.procs"
    want_ok "the placement says the box stands inside the slice" \
        grep -q "left 4245 alone: .*inside the slice at /minimald.slice/boxes/deny/box-1" "$OUT"
    want_err "a holder whose cgroup cannot be read is not moved" \
        grep -qx 4246 "$tree/daemon/cgroup.procs"
    want_ok "the placement says the cgroup could not be read" \
        grep -q "left 4246 alone: .*cgroup could not be read" "$OUT"
    want_ok "exactly one holder was placed" \
        [ "$(grep -c . "$tree/daemon/cgroup.procs")" -eq 1 ]
    # A scan that find reports as failed (an fd table that changed under it,
    # which a live process table does all the time): the holders it printed
    # are still placed and the step still exits 0. The stand-in find prints
    # what the real one does and then fails the way a vanished entry does.
    : >"$tree/daemon/cgroup.procs"
    printf '#!/bin/sh\n/usr/bin/find "$@"\nexit 1\n' >"$hcbin/find"
    chmod +x "$hcbin/find"
    run_hc place_listener_racy "$root/mi-on" --user "$me" --place-listener "$lsock"
    rm -f "$hcbin/find"
    check 0 "$rc" "--place-listener exits 0 when the fd scan reports a failure"
    want_ok "the holder the failed scan still printed is placed" \
        grep -qx 4242 "$tree/daemon/cgroup.procs"
    run_hc place_listener_again "$root/mi-on" --user "$me" --place-listener "$lsock"
    check 0 "$rc" "a second --place-listener exits 0"
    want_ok "the second run finds the daemon already placed" grep -q "already in" "$OUT"
    want_ok "the second run writes the pid no second time" \
        [ "$(grep -cx 4242 "$tree/daemon/cgroup.procs")" -eq 1 ]
    # Only holders that are left alone (the daemon gone, a box on the same
    # path still there): the closing line says so, not that nobody holds it.
    rm -rf "$fproc/4242"
    : >"$tree/daemon/cgroup.procs"
    run_hc place_listener_skipped "$root/mi-on" --user "$me" --place-listener "$lsock"
    check 0 "$rc" "--place-listener over holders it leaves alone exits 0"
    want_ok "the closing line says the holders were left where they stand" \
        grep -q "every holder of .* was left where it stands" "$OUT"
    want_err "and does not claim the socket is unheld" grep -q "no process holds" "$OUT"
    want_err "and places nothing" [ -s "$tree/daemon/cgroup.procs" ]
    printf 'Num       RefCount Protocol Flags    Type St Inode Path\n' >"$fproc/net/unix"
    run_hc place_listener_nobody "$root/mi-on" --user "$me" --place-listener "$lsock"
    check 0 "$rc" "--place-listener over a socket nobody holds exits 0"
    want_ok "nobody holding it is nothing to place, said so" grep -q "no process holds .*: nothing to place" "$OUT"
    want_err "an unbound socket is not scanned twice" grep -q "scanned again" "$OUT"
    # A listed inode whose holder is not in any fd table (it vanished under
    # the scan): one more pass after a moment, then nothing to place, and
    # still not a failure.
    {
        printf 'Num       RefCount Protocol Flags    Type St Inode Path\n'
        printf '0000 00000002 00000000 00010000 0001 01 779 %s\n' "$lsock"
    } >"$fproc/net/unix"
    run_hc place_listener_vanished "$root/mi-on" --user "$me" --place-listener "$lsock"
    check 0 "$rc" "--place-listener over a socket whose holder vanished exits 0"
    want_ok "the vanished holder is looked for once more" grep -q "scanned again" "$OUT"
    want_ok "and then it is nothing to place" grep -q "nothing to place" "$OUT"
    HC_PROC=
    : >"$tree/daemon/cgroup.procs"

    drop_cgroup_files "$tree"
    drop_cgroup_files "$tree/daemon"
    drop_cgroup_files "$tree/boxes"
    drop_cgroup_files "$tree/boxes/deny"
    drop_cgroup_files "$tree/boxes/allow"
    drop_cgroup_files "$tree/boxes/quic443-blocked"
    mkdir "$tree/boxes/deny/a-session"
    run_hc uninstall_live "$root/mi-on" --uninstall
    check 1 "$rc" "uninstall dies while a box leaf survives"
    want_ok "the refusal says what is holding the tree" grep -q "stop minimald" "$OUT"
    want_ok "the live leaf survives the refused uninstall" test -d "$tree/boxes/deny/a-session"
    rm -rf "$tree"   # the sweep this case alone owns; the refused uninstall could not

    # --- --pid with no tree to place into names the step that is missing.
    run_hc place_no_tree "$root/mi-on" --pid "$$"
    check 1 "$rc" "--pid dies when the tree is not installed"
    want_ok "the refusal names the install it still needs" \
        grep -q "is not installed" "$OUT"

    # --- --help prints the script's own header as its usage.
    run_hc help "$root/mi-on" --help
    check 0 "$rc" "--help exits 0"
    want_ok "usage shows the sudo form" grep -q "sudo scripts/install-host-classifier.sh" "$OUT"
    want_ok "usage shows the unprivileged --check" grep -q -- "--check" "$OUT"
    want_ok "usage shows the unprivileged --print-ruleset" grep -q -- "--print-ruleset" "$OUT"
    want_ok "usage shows the --pid step" grep -q -- "--pid PID" "$OUT"
    want_ok "usage shows the --place-listener step" grep -q -- "--place-listener SOCK" "$OUT"
    want_err "the step's own remedies carry no placeholder a person must fill" \
        grep -q "<the account" "$hc"
    want_ok "usage shows the ct-mark mask override" grep -q -- "--ct-mark-mask" "$OUT"

    # --- Without the rehearsal seam the script demands root, like the other
    # privileged loaders; nothing is created either way.
    OUT="$root/hc.rootcheck"
    set +e
    env -i PATH="/usr/bin:/bin" bash "$hc" --root "$tree" --user "$me" </dev/null >"$OUT" 2>&1
    rc=$?
    set -e
    want_err "an unprivileged real-host run creates nothing" test -e "$tree"
    if [ "$(id -u)" -eq 0 ]; then
        ok "root check skipped: this harness already runs as root"
    else
        check 1 "$rc" "an unprivileged real-host run dies"
        want_ok "the refusal asks for sudo" grep -q "must run as root" "$OUT"
    fi
}

# --- NET-048 / NET-050: Linux amd64 and arm64 releases ship the VM stack -----
# The proof is the release components table itself: every Linux architecture
# carries minvmd, the guest kernel, initramfs, rootfs image, and the switch.
# Each architecture installs under the uname stub into its own home, then we
# assert the files land on disk and are recorded.
case_linux_vm_stack() {
    _arch="$1"
    case "$_arch" in
        amd64) _uname_m=x86_64 ;;
        arm64) _uname_m=arm64 ;;
        *) bad "case_linux_vm_stack: unknown arch '$_arch'"; return ;;
    esac

    H_VM="$root/h_vm_$_arch"; mkdir -p "$H_VM"

    # Manifest proof: the release component table must list every VM-stack
    # part for linux/$_arch. If a row is missing the failure names the
    # component and architecture.
    for _comp in minvmd initramfs rootfs vmlinuz gvproxy-min; do
        want_ok "manifest ships $_comp for linux/$_arch" \
            manifest_has "$_comp" linux "$_arch"
    done

    PLAT_M="$_uname_m"
    reset_dl
    # -v: the observability check below reads the component table.
    VERBOSE=1
    run "vm_${_arch}_install" "$H_VM"
    VERBOSE=
    PLAT_M=x86_64
    check 0 "$rc" "$_arch install with VM stack exits 0"

    # The installer must have placed every VM-stack component for this arch.
    want_ok "$_arch minvmd installed and executable" test -x "$H_VM/bin/minvmd"
    want_ok "$_arch initramfs installed to data" test -f "$H_VM/xdg-data/minimal/initramfs.cpio"
    want_ok "$_arch rootfs installed to data" test -f "$H_VM/xdg-data/minimal/rootfs.img"
    want_ok "$_arch vmlinuz installed to data" test -f "$H_VM/xdg-data/minimal/vmlinuz"
    want_ok "$_arch switch binary installed and executable" test -x "$H_VM/bin/gvproxy-min"

    # Each one appears in the install record so --uninstall can remove it.
    _rec="$H_VM/xdg-state/minimal/installed"
    for _comp in minvmd initramfs rootfs vmlinuz gvproxy-min; do
        want_ok "$_arch install record lists $_comp" \
            record_has_comp "$_comp" "$_rec"
    done

    # Observability: with -v the installer output names every component it found.
    for _comp in minvmd initramfs rootfs vmlinuz; do
        want_ok "$_arch installer printed $_comp status" \
            grep -qE "^  $_comp +(installed|current)" "$OUT"
    done
    want_ok "$_arch installer verified the switch binary" \
        grep -qE "^  switch-binary +(verified|current)" "$OUT"
}

# --- #2498: the Box Egress Proxy installs beside minvmd ----------------------
# minvmd starts `bep` from beside its own binary, so an installed minvmd finds
# the proxy only when both land in the same directory. The proof reads the
# release's own component table (scripts/stage-release.sh), then installs a
# darwin manifest with those two rows and checks where they land.
case_bep_installs_beside_minvmd() {
    # -v: this case reads the component table.
    VERBOSE=1
    _table="$here/stage-release.sh"
    _row() {
        awk -F'|' -v c="$1" '$1 ~ "\"" c "$" && $2 == "darwin" && $3 == "arm64" {print $4 "|" $5 "|" $6}' "$_table"
    }
    # bin/bep is a link to the program inside bin/bep.app, whose provisioning
    # profile carries the program's keychain entitlement (#2812).
    check 'symlink|bin/bep|bep.app/Contents/MacOS/bep"' "$(_row bep)" \
        "the release links bin/bep to the program in bin/bep.app"
    check 'file|bin/bep.app/Contents/MacOS/bep|bep-macos-arm64"' "$(_row bep-program)" \
        "the release stages the bep program inside bin/bep.app"
    check "bin/minvmd" "$(_row minvmd | cut -d'|' -f2)" "the release stages minvmd for darwin/arm64 at bin/minvmd"
    # Linux ships bep as a plain file beside minvmd: its keys live in the TPM
    # or Secret Service, which need no bundle.
    for _arch in amd64 arm64; do
        check "file|bin/bep|bep-linux-$_arch\"" \
            "$(awk -F'|' -v a="$_arch" '$1 ~ /"bep$/ && $2 == "linux" && $3 == a {print $4 "|" $5 "|" $6}' "$_table")" \
            "the release stages bep for linux/$_arch at bin/bep"
        check "bin/minvmd" \
            "$(awk -F'|' -v a="$_arch" '$1 ~ /"minvmd$/ && $2 == "linux" && $3 == a {print $5}' "$_table")" \
            "the release stages minvmd for linux/$_arch at bin/minvmd"
    done

    printf 'darwin-arm64-minvmd-body\n' >"$mock/versions/v1/minvmd-macos-arm64"
    printf 'darwin-arm64-bep-body\n'    >"$mock/versions/v1/bep-macos-arm64"
    h_dminvmd="$(hash_file "$mock/versions/v1/minvmd-macos-arm64")"
    h_dbep="$(hash_file "$mock/versions/v1/bep-macos-arm64")"
    # _bep_components SRC — the manifest, with the bep program fetched from
    # SRC. The link row comes after the program row, as in the release table.
    _bep_components() {
        printf '# format: 1\n'
        printf '# c o a v s k d s\n'
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            minvmd darwin arm64 v1 "$h_dminvmd" file bin/minvmd versions/v1/minvmd-macos-arm64
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            bep-program darwin arm64 v1 "$h_dbep" file bin/bep.app/Contents/MacOS/bep "$1"
        printf '%-12s %-7s %-7s %-9s %-64s %-6s %-20s %s\n' \
            bep darwin arm64 v1 - symlink bin/bep bep.app/Contents/MacOS/bep
    }
    want_ok "the release table links bin/bep after every bep.app file" \
        test "$(grep -E '^    "bep[-a-z]*\|darwin\|' "$_table" | tail -n1 | cut -d'|' -f1)" = '    "bep'

    PLAT_S=Darwin; PLAT_M=arm64
    : >"$root/xattr.calls"
    H_BEP="$root/h_bep_darwin"; mkdir -p "$H_BEP/bin"
    # A host that ran an earlier release has bin/bep as a plain file.
    printf 'old-bep\n' >"$H_BEP/bin/bep"

    # A bundle download that fails leaves that bin/bep in place.
    _bep_components versions/v1/bep-not-there >"$mock/versions/v1/components"
    reset_dl
    run bep_darwin_failed_install "$H_BEP"
    want_err "darwin install with an unreachable bep program fails" test "$rc" -eq 0
    want_err "bin/bep is not yet a link" test -L "$H_BEP/bin/bep"
    check "old-bep" "$(cat "$H_BEP/bin/bep")" "the earlier bin/bep is still in place"

    _bep_components versions/v1/bep-macos-arm64 >"$mock/versions/v1/components"
    : >"$root/xattr.calls"
    reset_dl
    run bep_darwin_install "$H_BEP"
    check 0 "$rc" "darwin install with the bep rows exits 0"
    want_ok "minvmd installs in the same bin directory" test -f "$H_BEP/bin/minvmd"
    want_ok "bin/bep replaces the earlier plain file with a link" test -L "$H_BEP/bin/bep"
    check "bep.app/Contents/MacOS/bep" "$(readlink "$H_BEP/bin/bep")" "bin/bep links to the program in the bundle"
    check "$h_dbep" "$(hash_file "$H_BEP/bin/bep")" "bin/bep resolves to the program the manifest hashes"
    want_ok "the bep program is executable like every bin row" test -x "$H_BEP/bin/bep.app/Contents/MacOS/bep"
    want_ok "quarantine stripped from the bep program (xattr)" \
        grep -q "/bin/bep\.app/Contents/MacOS/bep\.tmp" "$root/xattr.calls"
    want_ok "bin/bep is recorded at its user-prefix path" \
        record_has bep "$H_BEP/bin/bep" "$H_BEP/xdg-state/minimal/installed"
    want_ok "the bep program is recorded at its user-prefix path" \
        record_has bep-program "$H_BEP/bin/bep.app/Contents/MacOS/bep" "$H_BEP/xdg-state/minimal/installed"
    want_ok "the installer printed the bep link status" \
        grep -qE "^  bep +linked" "$OUT"

    run bep_darwin_uninstall "$H_BEP" --uninstall
    check 0 "$rc" "darwin uninstall with the bep rows exits 0"
    want_err "uninstall removed the bin/bep link" test -L "$H_BEP/bin/bep"
    want_err "uninstall removed the bep program" test -e "$H_BEP/bin/bep.app/Contents/MacOS/bep"
    want_err "uninstall removed the emptied bin/bep.app directories" test -e "$H_BEP/bin/bep.app"
    want_err "uninstall removed minvmd beside it" test -e "$H_BEP/bin/minvmd"
    cp "$root/good-components" "$mock/versions/v1/components"   # restore
    PLAT_S=Linux; PLAT_M=x86_64
    VERBOSE=
}

case_linux_amd64_manifest_ships_vm_stack() { case_linux_vm_stack amd64; }
case_linux_arm64_manifest_ships_vm_stack() { case_linux_vm_stack arm64; }

# --- NET-122: the answerer ships beside min on every platform (on macOS
# inside the app bundle bin/Minimal.app), as the copy
# source the session advisory's privileged step copies from. The installer
# places it with the same rules as the other binaries and writes no unit or
# plist naming the user-prefix path — the advisory's one privileged command is
# the only thing that ever installs the answerer service.
case_answerer_source_installed() {
    # -v: this case reads the component table.
    VERBOSE=1
    # linux/amd64: beside min, executable, byte-exact, recorded.
    H_A1="$root/h_ans_amd64"; mkdir -p "$H_A1"
    run ans_amd64_install "$H_A1"
    check 0 "$rc" "amd64 install with the answerer row exits 0"
    want_ok "amd64: the answerer installs beside min" test -f "$H_A1/bin/minzoned"
    want_ok "amd64: beside the installed min itself" test -f "$H_A1/bin/min"
    want_ok "amd64: the answerer is executable like every bin row" test -x "$H_A1/bin/minzoned"
    check "$h_answerer" "$(hash_file "$H_A1/bin/minzoned")" \
        "amd64: installed answerer matches the manifest hash"
    want_ok "amd64: the installer printed the answerer status" \
        grep -qE "^  minzoned +(installed|current)" "$OUT"
    _rec="$H_A1/xdg-state/minimal/installed"
    want_ok "amd64: the answerer is recorded at its user-prefix path" \
        record_has minzoned "$H_A1/bin/minzoned" "$_rec"
    # The installed copy is only the copy source: no unit or plist was
    # written, and no record row names a service-manager path or the
    # root-owned program path.
    # shellcheck disable=SC2016  # $1 is expanded by the inner sh, not here
    want_err "no unit or plist file was written" \
        sh -c 'find "$1" \( -name "*.plist" -o -name "*.service" -o -name "*.socket" \) -print | grep -q .' sh "$H_A1"
    # shellcheck disable=SC2016  # $2 is awk's second field, not a shell parameter
    want_ok "no record row names a unit, plist, or root-owned answerer path" \
        awk '$2 ~ /(systemd|launchd|PrivilegedHelperTools|lib\/minimal\/minzoned|dev\.gominimal\.zone)/ {bad=1} END{exit bad ? 1 : 0}' "$_rec"

    # An upgrade replaces it like the other binaries: a new release's answerer
    # bytes alone re-download and land.
    printf 'linux-amd64-answerer-body-v2\n' >"$mock/versions/v1/minzoned-linux-amd64-v2"
    h_answerer2="$(hash_file "$mock/versions/v1/minzoned-linux-amd64-v2")"
    awk -v h="$h_answerer2" \
        '$1=="minzoned" && $2=="linux" && $3=="amd64" {$5=h; $8="versions/v1/minzoned-linux-amd64-v2"} {print}' \
        "$root/good-components" >"$mock/versions/v1/components"
    reset_dl
    run ans_amd64_upgrade "$H_A1"
    check 0 "$rc" "answerer upgrade install exits 0"
    check 1 "$(downloads)" "a new manifest hash re-downloads the answerer alone"
    check "$h_answerer2" "$(hash_file "$H_A1/bin/minzoned")" \
        "the upgraded answerer replaced the installed copy"
    cp "$root/good-components" "$mock/versions/v1/components"   # restore

    # linux/arm64: its own row and bytes.
    PLAT_M=arm64
    H_A2="$root/h_ans_arm64"; mkdir -p "$H_A2"
    run ans_arm64_install "$H_A2"
    check 0 "$rc" "arm64 install with the answerer row exits 0"
    check "$h_answerer_arm" "$(hash_file "$H_A2/bin/minzoned")" \
        "arm64: the answerer installs beside min"
    PLAT_M=x86_64

    # darwin/arm64: inside the app bundle beside min, one row per bundle
    # file, dequarantined like every other bin row, recorded at the user
    # prefix.
    PLAT_S=Darwin; PLAT_M=arm64
    : >"$root/xattr.calls"
    H_A3="$root/h_ans_darwin"; mkdir -p "$H_A3"
    _app="bin/Minimal.app/Contents"
    run ans_darwin_install "$H_A3"
    check 0 "$rc" "darwin install with the answerer row exits 0"
    check "$h_danswerer" "$(hash_file "$H_A3/$_app/MacOS/minzoned")" \
        "darwin: the answerer installs inside the app bundle beside min"
    want_ok "darwin: the answerer is executable like every bin row" test -x "$H_A3/$_app/MacOS/minzoned"
    check "$h_dinfo" "$(hash_file "$H_A3/$_app/Info.plist")" \
        "darwin: the bundle's other files install at their paths inside it"
    want_err "darwin: no bare answerer is installed beside the bundle" test -e "$H_A3/bin/minzoned"
    want_ok "darwin: quarantine stripped from the answerer bin (xattr)" \
        grep -q "/$_app/MacOS/minzoned\.tmp" "$root/xattr.calls"
    want_ok "darwin: the answerer is recorded at its user-prefix path" \
        record_has minzoned "$H_A3/$_app/MacOS/minzoned" "$H_A3/xdg-state/minimal/installed"
    run ans_darwin_uninstall "$H_A3" --uninstall
    check 0 "$rc" "darwin uninstall exits 0"
    want_err "darwin: uninstall leaves no bundle directory behind" test -e "$H_A3/bin/Minimal.app"

    # A release from before the bundle placed the answerer at bin/minzoned.
    # Upgrading to a release with the bundle removes that file, so it does
    # not stay on PATH as a second copy source; and a channel that points
    # back at the older release leaves no half bundle.
    H_A4="$root/h_ans_darwin_moved"; mkdir -p "$H_A4"
    # shellcheck disable=SC2016  # $1.. are awk's fields, not shell parameters
    awk '$1=="minzoned-info" && $2=="darwin" {next}
         $1=="minzoned" && $2=="darwin" {$7="bin/minzoned"} {print}' \
        "$root/good-components" >"$root/pre-bundle-components"
    cp "$root/pre-bundle-components" "$mock/versions/v1/components"
    run ans_darwin_pre_bundle "$H_A4"
    check 0 "$rc" "darwin install from a release before the bundle exits 0"
    want_ok "darwin: that release installs the bare answerer" test -f "$H_A4/bin/minzoned"
    cp "$root/good-components" "$mock/versions/v1/components"   # restore
    run ans_darwin_moved "$H_A4"
    check 0 "$rc" "darwin upgrade to the bundle exits 0"
    want_ok "darwin: the upgrade installs the bundle" test -f "$H_A4/$_app/MacOS/minzoned"
    want_err "darwin: the upgrade removes the answerer's old path" test -e "$H_A4/bin/minzoned"
    want_ok "darwin: the installer says what it removed" \
        grep -q "minzoned: removed .*/bin/minzoned (the release now places it elsewhere)" "$OUT"
    want_err "darwin: the removed path is no longer recorded" \
        record_has minzoned "$H_A4/bin/minzoned" "$H_A4/xdg-state/minimal/installed"
    cp "$root/pre-bundle-components" "$mock/versions/v1/components"
    run ans_darwin_back "$H_A4"
    check 0 "$rc" "darwin install back to the release before the bundle exits 0"
    want_ok "darwin: the bare answerer is back" test -f "$H_A4/bin/minzoned"
    want_err "darwin: no half bundle is left behind" test -e "$H_A4/bin/Minimal.app"
    cp "$root/good-components" "$mock/versions/v1/components"   # restore
    PLAT_S=Linux; PLAT_M=x86_64
    VERBOSE=
}

# --- inbox#1197: the profile installer on a host whose parser has no abi/4.0 --
# The shipped loader decides by the kernel's switch, as `min finalize-install`
# does: with the switch off it installs nothing and says so, with it on it
# fails and names the remedy, and --check reports a skip either way. Driven
# over a scratch policy directory and a stub apparmor_parser, under bash,
# the loader's own shell.
case_apparmor_profile_installer() {
    aa_loader="$here/install-apparmor-profile.sh"
    aa_stub="$root/aa-stub"; mkdir -p "$aa_stub"
    # shellcheck disable=SC2016 # the $1 is the stub's own, read when it runs
    printf '#!/bin/sh\ncase "$1" in --version) echo "AppArmor parser version 3.0.8";; esac\nexit 0\n' >"$aa_stub/apparmor_parser"
    chmod +x "$aa_stub/apparmor_parser"
    aa_old="$root/aa-old"; mkdir -p "$aa_old/abi"          # no abi/4.0
    aa_new="$root/aa-new"; mkdir -p "$aa_new/abi"; : >"$aa_new/abi/4.0"
    aa_sw="$root/aa-switch"
    run_aa() {
        _label="$1"; _d="$2"; _sw="$3"; shift 3
        OUT="$root/out.$_label"
        set +e
        env -i PATH="$aa_stub:/usr/bin:/bin" HOME="$root" \
            MINIMAL_APPARMOR_D="$_d" MINIMAL_APPARMOR_RESTRICT_FILE="$_sw" \
            bash "$aa_loader" "$@" >"$OUT" 2>&1
        rc=$?
        set -e
    }
    # The switch off: nothing to install, said in sentences, exit 0, no root needed.
    printf '0\n' >"$aa_sw"
    run_aa aa_off "$aa_old" "$aa_sw"
    check 0 "$rc" "an old parser on a kernel that does not restrict userns installs nothing and exits 0"
    want_ok "the note says the kernel does not restrict user namespaces" \
        grep -q "does not restrict unprivileged user namespaces" "$OUT"
    want_ok "the note says nothing was installed" grep -q "Nothing was installed" "$OUT"
    want_err "the note says nothing false about the parser mediating" grep -q "does not mediate" "$OUT"
    # The switch on: the profile is needed and this parser cannot load it; fail, with the remedy.
    printf '1\n' >"$aa_sw"
    run_aa aa_on "$aa_old" "$aa_sw"
    check 1 "$rc" "an old parser on a kernel that restricts userns fails"
    want_ok "the failure names the switch and the remedy" \
        grep -q "apparmor_restrict_unprivileged_userns=1" "$OUT"
    want_ok "the failure names min finalize-install" grep -q "run min finalize-install again" "$OUT"
    # The switch file absent (a kernel without the knob): as off.
    run_aa aa_noknob "$aa_old" "$root/no-such-switch"
    check 0 "$rc" "a kernel without the switch is one that does not restrict"
    # --check on the old parser: a skip line, exit 0, whatever the switch says.
    run_aa aa_check_old "$aa_old" "$aa_sw" --check
    check 0 "$rc" "--check exits 0 on an old parser"
    want_ok "--check says it skipped the parse" grep -q "Check skipped" "$OUT"
    # --check with abi/4.0 present: the parser runs (the stub exits 0) and the profile parses.
    run_aa aa_check_new "$aa_new" "$aa_sw" --check
    check 0 "$rc" "--check parses with abi/4.0 present"
    want_ok "--check reports the parse" grep -q "profile parses" "$OUT"
}

# --- Box state across the 0.8 line (R5.7, R2.6, R10.5) ----------------------

# The mock bucket serves 0.7.3, 0.8.0 and 9b763dd5 (a nightly named by its
# commit hash) as copies of the v1 manifest. The installer reads a semver
# version only from the pointer or --version, so the component rows can stay
# the v1 ones. It places 9b763dd5 from the downloaded `min version`, which
# reports $HOME/minver.download.
seed_0_8_versions() {
    for _sv in 0.7.3 0.8.0 9b763dd5; do
        mkdir -p "$mock/versions/$_sv"
        cp "$mock/versions/v1/components" "$mock/versions/$_sv/components"
    done
}

# tilde_of <home> <path> — <path> as the installer prints it for a run with
# HOME=<home>: a ~ in place of <home>, or of <home>'s physical path, when
# <path> is under it.
tilde_of() {
    _to_p="$(cd -P "$1" 2>/dev/null && pwd -P)" || _to_p=
    case "$2" in
        "$1"/*)    printf '~%s\n' "${2#"$1"}" ;;
        "$_to_p"/*) printf '~%s\n' "${2#"$_to_p"}" ;;
        *)         printf '%s\n' "$2" ;;
    esac
}

# stage_0_7_upgrade <home> <label> — a completed install whose on-disk `min`
# reports 0.7.3, one stale executable so the next run swaps, and box state
# in the state directory: an index without format_version and a record.
stage_0_7_upgrade() {
    run "$2_seed" "$1"
    check 0 "$rc" "$2: seed install exits 0"
    printf 'stale\n' >"$1/bin/minimald"
    write_min_stub "$1/bin/min"
    printf '0.7.3\n' >"$1/minver.client"
    mkdir -p "$1/xdg-state/minimal/sessions/abc"
    printf '{"short_to_id":{},"name_to_id":{}}\n' >"$1/xdg-state/minimal/sessions/index.json"
    printf '{"id":"abc"}\n' >"$1/xdg-state/minimal/sessions/abc/record.json"
}

# Space stubs. `cp` refuses a copy-on-write clone (as on ext4 or tmpfs) and
# runs the real cp otherwise. `df` reports $STUB_DF_FREE KB free.
space_bin="$root/space-bin"
mkdir -p "$space_bin"
real_cp="$(command -v cp)"
cat >"$space_bin/cp" <<STUB
#!/bin/sh
for _a in "\$@"; do
    case "\$_a" in --reflink*|-c) exit 1 ;; esac
done
exec "$real_cp" "\$@"
STUB
cat >"$space_bin/df" <<'STUB'
#!/bin/sh
printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n'
printf 'stubfs 999999999 0 %s 1%% /\n' "$(cat "$HOME/df.free")"
STUB
chmod +x "$space_bin/cp" "$space_bin/df"
# A `cp` that fails every copy into a state copy, after it leaves a partial
# file behind. Other copies (the mock download) run the real cp.
cpfail_bin="$root/cpfail-bin"
mkdir -p "$cpfail_bin"
cat >"$cpfail_bin/cp" <<STUB
#!/bin/sh
for _a in "\$@"; do _last="\$_a"; done
case "\$_last" in
    */minimal.0.7.*) ;;
    *) exec "$real_cp" "\$@" ;;
esac
[ -d "\$_last" ] && : >"\$_last/partial"
echo "cp: some earlier line" >&2
echo "cp: cannot create regular file: Permission denied" >&2
exit 1
STUB
chmod +x "$cpfail_bin/cp"

case_state_archive_on_upgrade_from_0_7() {
    seed_0_8_versions

    # 0.7.3 -> 0.8.0: the state is copied beside itself, byte for byte, and
    # the card names the box commands and the copy.
    HSA="$root/sa1"; mkdir -p "$HSA"
    stage_0_7_upgrade "$HSA" sa1
    cp -Rp "$HSA/xdg-state/minimal" "$root/sa1.before"
    run sa1 "$HSA" --version 0.8.0
    check 0 "$rc" "an upgrade from 0.7.3 to 0.8.0 exits 0 (R5.7)"
    want_ok "the upgrade leaves a state copy beside the state directory (R5.7)" \
        test -d "$HSA/xdg-state/minimal.0.7.3"
    want_ok "the state copy is byte-identical to the state before the upgrade (R5.7)" \
        diff -r "$root/sa1.before" "$HSA/xdg-state/minimal.0.7.3"
    want_err "without -v the card, not a table row, names the copy (R10.2)" \
        grep -q "box state  *saved" "$OUT"
    want_ok "the card says the boxes are kept, and where the copy is (R10.5)" \
        grep -qxF "  Your 0.7.3 boxes are kept  (backup: ~/xdg-state/minimal.0.7.3)" "$OUT"
    want_ok "the card names min ls for the boxes (R10.5)" grep -qE "^    min ls +your boxes$" "$OUT"
    want_err "an upgrade is not told to run min init (R10.5)" grep -q "min init" "$OUT"
    check "$h_minimald" "$(hash_file "$HSA/bin/minimald")" "the upgrade still swaps the binaries (R5.7)"
    want_card_last "the card is still the last block (R10.4)"

    # 0.8.0 -> 0.8.0 with a stale binary: install.toml and the on-disk `min`
    # both say 0.8, so nothing is copied and the card has no box rows.
    printf 'stale\n' >"$HSA/bin/minimald"
    write_min_stub "$HSA/bin/min"
    printf '0.8.0\n' >"$HSA/minver.client"
    run sa1_noop "$HSA" --version 0.8.0
    check 0 "$rc" "an upgrade within 0.8 exits 0 (R5.7)"
    check 1 "$(find "$HSA/xdg-state" -maxdepth 1 -name 'minimal.0.7.3*' | wc -l | tr -d ' ')" \
        "an upgrade within 0.8 makes no second copy (R5.7)"
    want_err "an upgrade within 0.8 names no copy (R10.5)" grep -q "backup:" "$OUT"
    want_err "an upgrade within 0.8 says nothing about kept boxes (R10.5)" grep -q "are kept" "$OUT"

    # The on-disk `min` alone decides when install.toml names no 0.8 version.
    HSB="$root/sa2"; mkdir -p "$HSB"
    stage_0_7_upgrade "$HSB" sa2
    printf '0.8.1\n' >"$HSB/minver.client"
    run sa2 "$HSB" --version 0.8.0
    check 0 "$rc" "an upgrade from a min that reports 0.8.1 exits 0 (R5.7)"
    want_err "a min that reports 0.8.1 gets no state copy (R5.7)" \
        test -e "$HSB/xdg-state/minimal.0.8.1"
    want_err "a min that reports 0.8.1 gets no boxes line (R10.5)" grep -q "boxes are kept" "$OUT"

    # --skip-state-archive, and its environment form, upgrade without the copy.
    HSC="$root/sa3"; mkdir -p "$HSC"
    stage_0_7_upgrade "$HSC" sa3
    run sa3 "$HSC" --version 0.8.0 --skip-state-archive
    check 0 "$rc" "--skip-state-archive upgrades from 0.7.3 (R5.7)"
    want_err "--skip-state-archive makes no copy (R5.7)" test -e "$HSC/xdg-state/minimal.0.7.3"
    want_ok "--skip-state-archive still says the boxes are kept (R10.5)" \
        grep -qx "  Your 0.7.3 boxes are kept" "$OUT"
    want_err "--skip-state-archive names no copy (R10.5)" grep -q "backup:" "$OUT"
    check "$h_minimald" "$(hash_file "$HSC/bin/minimald")" "--skip-state-archive swaps the binaries"

    HSD="$root/sa4"; mkdir -p "$HSD"
    stage_0_7_upgrade "$HSD" sa4
    SKIP_ARCHIVE=1
    run sa4 "$HSD" --version 0.8.0
    SKIP_ARCHIVE=
    check 0 "$rc" "MINIMAL_INSTALL_SKIP_STATE_ARCHIVE upgrades from 0.7.3 (R5.7)"
    want_err "MINIMAL_INSTALL_SKIP_STATE_ARCHIVE makes no copy (R5.7)" \
        test -e "$HSD/xdg-state/minimal.0.7.3"

    # A version named by a commit hash is placed from the downloaded `min`:
    # one that reports 0.8.0 gets the copy and the box rows.
    HSE="$root/sa5"; mkdir -p "$HSE"
    stage_0_7_upgrade "$HSE" sa5
    printf '0.8.0\n' >"$HSE/minver.download"
    run sa5 "$HSE" --version 9b763dd5
    check 0 "$rc" "an upgrade from 0.7.3 to a hash-named 0.8.0 exits 0 (R5.7)"
    want_ok "a hash-named 0.8 version gets the state copy (R5.7)" \
        test -d "$HSE/xdg-state/minimal.0.7.3"
    want_ok "a hash-named 0.8 version gets the boxes line (R10.5)" grep -q "Your 0.7.3 boxes are kept" "$OUT"

    # A hash-named version that the downloaded `min` cannot place counts as
    # 0.8 or later: an extra copy is safe.
    HSF="$root/sa6"; mkdir -p "$HSF"
    stage_0_7_upgrade "$HSF" sa6
    : >"$HSF/minver.download"
    cp -Rp "$HSF/xdg-state/minimal" "$root/sa6.before"
    run sa6 "$HSF" --version 9b763dd5
    check 0 "$rc" "an upgrade to a version that cannot be placed exits 0 (R5.7)"
    want_ok "a version that cannot be placed gets the state copy (R5.7)" \
        diff -r "$root/sa6.before" "$HSF/xdg-state/minimal.0.7.3"

    # A symlinked state directory: the copy is a real directory beside the
    # link's target, it holds the data, and the link is left as it was.
    HSG="$root/sa7"; mkdir -p "$HSG"
    stage_0_7_upgrade "$HSG" sa7
    mv "$HSG/xdg-state/minimal" "$HSG/real-state"
    ln -s ../real-state "$HSG/xdg-state/minimal"
    _sa7_real="$(cd -P "$HSG/real-state" && pwd -P)"
    cp -Rp "$HSG/real-state" "$root/sa7.before"
    run sa7 "$HSG" --version 0.8.0
    check 0 "$rc" "an upgrade with a symlinked state directory exits 0 (R5.7)"
    want_ok "the copy of a symlinked state is beside the target (R5.7)" test -d "$HSG/real-state.0.7.3"
    want_err "the copy of a symlinked state is not a link (R5.7)" test -L "$HSG/real-state.0.7.3"
    want_err "no copy is made beside the link (R5.7)" test -e "$HSG/xdg-state/minimal.0.7.3"
    want_ok "the copy of a symlinked state holds the target's files (R5.7)" \
        diff -r "$root/sa7.before" "$HSG/real-state.0.7.3"
    check "../real-state" "$(readlink "$HSG/xdg-state/minimal")" \
        "the link to the state is unchanged (R5.7)"
    want_ok "the card says the copy is beside the target (R10.5)" \
        grep -qF "(backup: $(tilde_of "$HSG" "$_sa7_real.0.7.3"))" "$OUT"

    # A copy from an earlier run is left alone: the new copy gets a suffix.
    HSH="$root/sa8"; mkdir -p "$HSH"
    stage_0_7_upgrade "$HSH" sa8
    mkdir -p "$HSH/xdg-state/minimal.0.7.3"
    printf 'earlier\n' >"$HSH/xdg-state/minimal.0.7.3/marker"
    cp -Rp "$HSH/xdg-state/minimal" "$root/sa8.before"
    cp -Rp "$HSH/xdg-state/minimal.0.7.3" "$root/sa8.earlier"
    run sa8 "$HSH" --version 0.8.0
    check 0 "$rc" "an upgrade beside an earlier copy exits 0 (R5.7)"
    want_ok "the earlier copy is left untouched (R5.7)" \
        diff -r "$root/sa8.earlier" "$HSH/xdg-state/minimal.0.7.3"
    _sa8_new="$(find "$HSH/xdg-state" -maxdepth 1 -name 'minimal.0.7.3.*' | head -n 1)"
    want_ok "the new copy gets a suffix (R5.7)" test -n "$_sa8_new"
    want_ok "the suffixed copy is byte-identical (R5.7)" diff -r "$root/sa8.before" "$_sa8_new"
}

case_state_archive_refuses_short_space() {
    seed_0_8_versions

    # No clone, and less free space than the state uses: the run stops
    # before the first executable swap and names the skip flag.
    HSS="$root/ss1"; mkdir -p "$HSS"
    stage_0_7_upgrade "$HSS" ss1
    printf '1\n' >"$HSS/df.free"
    EXTRA_BIN="$space_bin"
    run ss1 "$HSS" --version 0.8.0
    check 1 "$rc" "short space refuses the upgrade (R5.7)"
    want_ok "the refusal says the space is short (R5.7)" \
        grep -qF "install: not enough free space to save a copy of the box state before the upgrade." "$OUT"
    want_ok "the refusal says what the state uses and what is free (R5.7)" \
        grep -q "^~/xdg-state/minimal uses .*, and 1 KB is free beside it\.$" "$OUT"
    want_ok "the refusal says no executable was replaced (R5.7)" \
        grep -qF "No executables were replaced. Free some space, then run this installer again." "$OUT"
    want_ok "the refusal names --skip-state-archive (R5.7)" \
        grep -qF "To upgrade without the copy, run this installer with --skip-state-archive." "$OUT"
    want_ok "the refusal says the daemon stays stopped (R5.7)" \
        grep -qxF "This run stopped the daemon, if one was running. It did not start it again." "$OUT"
    check stale "$(cat "$HSS/bin/minimald")" "short space replaces no executable (R5.7)"
    want_err "short space leaves no partial copy (R5.7)" test -e "$HSS/xdg-state/minimal.0.7.3"
    check 0 "$(find "$HSS/bin" -name '*.tmp.*' | wc -l | tr -d ' ')" \
        "short space leaves no temp file (R5.7)"

    # The flag gets past the refusal.
    run ss1_skip "$HSS" --version 0.8.0 --skip-state-archive
    check 0 "$rc" "--skip-state-archive upgrades past short space (R5.7)"
    check "$h_minimald" "$(hash_file "$HSS/bin/minimald")" "--skip-state-archive swaps the binaries"
    want_err "--skip-state-archive makes no copy on short space (R5.7)" \
        test -e "$HSS/xdg-state/minimal.0.7.3"

    # No clone and enough space: the plain copy is made and is identical.
    HST="$root/ss2"; mkdir -p "$HST"
    stage_0_7_upgrade "$HST" ss2
    printf '99999999\n' >"$HST/df.free"
    cp -Rp "$HST/xdg-state/minimal" "$root/ss2.before"
    run ss2 "$HST" --version 0.8.0
    EXTRA_BIN=
    check 0 "$rc" "enough space upgrades without a clone (R5.7)"
    want_ok "the plain copy is byte-identical (R5.7)" \
        diff -r "$root/ss2.before" "$HST/xdg-state/minimal.0.7.3"

    # Every copy fails: the partial copy is removed, nothing is replaced,
    # and the refusal says what cp said.
    HSU="$root/ss3"; mkdir -p "$HSU"
    stage_0_7_upgrade "$HSU" ss3
    EXTRA_BIN="$cpfail_bin"
    run ss3 "$HSU" --version 0.8.0
    EXTRA_BIN=
    check 1 "$rc" "a failed copy refuses the upgrade (R5.7)"
    want_ok "the refusal says the copy failed (R5.7)" \
        grep -qxF "install: could not save a copy of ~/xdg-state/minimal before the upgrade." "$OUT"
    check "cp said: cp: cannot create regular file: Permission denied" \
        "$(awk '/^install: could not save a copy/ {getline; print; exit}' "$OUT")" \
        "the refusal prints the last line of cp's error after its first sentence (R5.7)"
    want_ok "the refusal says no executable was replaced (R5.7)" \
        grep -qxF "No executables were replaced." "$OUT"
    want_ok "a failed copy says the daemon stays stopped (R5.7)" \
        grep -qxF "This run stopped the daemon, if one was running. It did not start it again." "$OUT"
    check stale "$(cat "$HSU/bin/minimald")" "a failed copy replaces no executable (R5.7)"
    want_err "a failed copy leaves no partial copy (R5.7)" test -e "$HSU/xdg-state/minimal.0.7.3"
}

case_refuses_0_7_over_0_8_state() {
    seed_0_8_versions

    # install.toml names 0.8.0: --version 0.7.3 is refused before a download.
    HRA="$root/rd1"; mkdir -p "$HRA"
    run rd1_seed "$HRA" --version 0.8.0
    check 0 "$rc" "a 0.8.0 install exits 0"
    h_before="$(hash_file "$HRA/bin/min")"
    reset_dl
    run rd1 "$HRA" --version 0.7.3
    check 1 "$rc" "0.7.3 over install.toml from 0.8.0 is refused (R2.6)"
    check 0 "$(downloads)" "the refusal downloads nothing (R2.6)"
    check "install: refused to install Minimal 0.7.3 over the box state in ~/xdg-state/minimal." \
        "$(grep '^install: refused' "$OUT")" "the refusal says what was refused (R2.6)"
    want_ok "the refusal says why (R2.6)" \
        grep -qxF "Minimal 0.8 or later wrote that state, and 0.7.3 cannot read it." "$OUT"
    want_ok "the refusal says to stop the hosts first (R2.6)" \
        grep -qxF "Stop every Minimal host first, so that no daemon writes to the state while it moves." "$OUT"
    want_ok "the refusal names the stop by the min on disk (R2.6)" \
        grep -qxF "      '$HRA/bin/min' stop" "$OUT"
    want_ok "the refusal says the next step (R2.6)" \
        grep -qxF "Then move the state aside, and run this installer again:" "$OUT"
    want_ok "the refusal prints the move (R2.6)" \
        grep -qxF "      mv '$HRA/xdg-state/minimal' '$HRA/xdg-state/minimal.0.8'" "$OUT"
    want_err "with no saved copy the refusal names none (R2.6)" grep -q "saved the earlier state" "$OUT"
    check "$h_before" "$(hash_file "$HRA/bin/min")" "the refusal replaces nothing (R2.6)"

    # A move target an earlier refusal left is never reused: `mv` would nest
    # the state inside it.
    mkdir -p "$HRA/xdg-state/minimal.0.8"
    run rd1_taken "$HRA" --version 0.7.3
    check 1 "$rc" "0.7.3 is refused with the move target taken (R2.6)"
    _rd_mv="$(awk '/^      mv / {sub(/^      /, ""); print; exit}' "$OUT")"
    want_err "the printed move skips the taken target (R2.6)" \
        test "$_rd_mv" = "mv '$HRA/xdg-state/minimal' '$HRA/xdg-state/minimal.0.8'"
    want_ok "the printed move runs (R2.6)" sh -c "$_rd_mv"
    want_ok "the moved state is not nested in the taken target (R2.6)" \
        test ! -e "$HRA/xdg-state/minimal.0.8/minimal"

    # The box index alone is enough: no install.toml, format_version 1.
    HRB="$root/rd2"; mkdir -p "$HRB/xdg-state/minimal/sessions"
    printf '{"format_version": 1, "short_to_id": {}}\n' >"$HRB/xdg-state/minimal/sessions/index.json"
    reset_dl
    run rd2 "$HRB" --version 0.7.3
    check 1 "$rc" "0.7.3 over an index from 0.8 is refused (R2.6)"
    check 0 "$(downloads)" "the index-only refusal downloads nothing (R2.6)"
    want_err "the index-only refusal installs nothing (R2.6)" test -e "$HRB/bin/min"
    want_ok "with no min on disk the refusal starts at the move (R2.6)" \
        grep -qxF "Move the state aside, then run this installer again:" "$OUT"
    want_err "with no min on disk the refusal names no stop (R2.6)" grep -q "Stop every Minimal host" "$OUT"

    # An index with no format_version is 0.7 state: 0.7.3 installs.
    HRC="$root/rd3"; mkdir -p "$HRC/xdg-state/minimal/sessions"
    printf '{"short_to_id": {}}\n' >"$HRC/xdg-state/minimal/sessions/index.json"
    run rd3 "$HRC" --version 0.7.3
    check 0 "$rc" "0.7.3 over 0.7 state installs (R2.6)"

    # 0.7.3 -> 0.8.0 saves a copy. Back to 0.7.3 is refused and names the
    # copy. The printed restore runs, and then 0.7.3 installs.
    HRD="$root/rd4"; mkdir -p "$HRD"
    stage_0_7_upgrade "$HRD" rd4
    run rd4_up "$HRD" --version 0.8.0
    check 0 "$rc" "rd4: the upgrade to 0.8.0 exits 0"
    run rd4 "$HRD" --version 0.7.3
    check 1 "$rc" "0.7.3 after the 0.8.0 upgrade is refused (R2.6)"
    want_ok "the refusal names the saved copy (R2.6)" \
        grep -qxF "An upgrade to 0.8 saved the earlier state in ~/xdg-state/minimal.0.7.3." "$OUT"
    _rd_restore="$(awk '/^      mv .*&&/ {sub(/^      /, ""); l=$0} END {print l}' "$OUT")"
    want_ok "the printed restore runs (R2.6)" sh -c "$_rd_restore"
    want_ok "the restore puts the 0.7 state back (R2.6)" \
        test -f "$HRD/xdg-state/minimal/sessions/abc/record.json"
    run rd4_restored "$HRD" --version 0.7.3
    check 0 "$rc" "0.7.3 over the restored 0.7 state installs (R2.6)"

    # A relative XDG_STATE_HOME: install.toml goes to the relative directory,
    # and the box state is ~/.local/state/minimal. The refusal's move clears
    # the refusal, because the key outside the box state does not count.
    HRE="$root/rd5"; mkdir -p "$HRE/cwd" "$HRE/.local/state/minimal/sessions"
    printf '{"format_version": 1, "short_to_id": {}}\n' >"$HRE/.local/state/minimal/sessions/index.json"
    _rd_cwd="$(pwd)"
    cd "$HRE/cwd"
    STATE_HOME=rel-state run rd5_seed "$HRE" --version 0.8.0
    check 0 "$rc" "rd5: a 0.8.0 install with a relative XDG_STATE_HOME exits 0"
    want_ok "rd5: install.toml is outside the box state" test -f "$HRE/cwd/rel-state/minimal/install.toml"
    STATE_HOME=rel-state run rd5 "$HRE" --version 0.7.3
    check 1 "$rc" "rd5: 0.7.3 over the 0.8 index is refused (R2.6)"
    _rd_mv="$(awk '/^      mv / {sub(/^      /, ""); print; exit}' "$OUT")"
    want_ok "rd5: the printed move runs (R2.6)" sh -c "$_rd_mv"
    STATE_HOME=rel-state run rd5_moved "$HRE" --version 0.7.3
    check 0 "$rc" "rd5: 0.7.3 installs after the printed move (R2.6)"
    cd "$_rd_cwd"

    # A 0.8 daemon runs at refusal time: the printed steps stop its host
    # before any move, with the min on disk named by its path.
    HRF="$root/rd6"; mkdir -p "$HRF"
    run rd6_seed "$HRF" --version 0.8.0
    check 0 "$rc" "rd6: a 0.8.0 install exits 0"
    write_min_stub "$HRF/bin/min" host-stop
    : >"$HRF/host.running"
    run rd6 "$HRF" --version 0.7.3
    check 1 "$rc" "rd6: 0.7.3 with a 0.8 daemon running is refused (R2.6)"
    awk '/^      / {sub(/^      /, ""); print}' "$OUT" >"$root/rd6.steps"
    check "'$HRF/bin/min' host list" "$(sed -n 1p "$root/rd6.steps")" \
        "rd6: the first step lists the hosts (R2.6)"
    check "'$HRF/bin/min' host stop <host>" "$(sed -n 2p "$root/rd6.steps")" \
        "rd6: the second step stops each host (R2.6)"
    check "mv '$HRF/xdg-state/minimal' '$HRF/xdg-state/minimal.0.8'" "$(sed -n 3p "$root/rd6.steps")" \
        "rd6: the move comes after the stop (R2.6)"
    want_err "rd6: the refusal itself stops nothing (R2.6)" test -e "$HRF/stop.calls"
    BIN_ON_PATH=1
    run rd6_path "$HRF" --version 0.7.3
    BIN_ON_PATH=
    want_ok "rd6: with the bin dir on PATH the step names min (R2.6)" \
        grep -qxF "      min host list" "$OUT"

    # Two saved copies: the newest by modification time is named, not the
    # first in glob order, and one line says where the other one is.
    HRG="$root/rd7"; mkdir -p "$HRG"
    run rd7_seed "$HRG" --version 0.8.0
    check 0 "$rc" "rd7: a 0.8.0 install exits 0"
    mkdir -p "$HRG/xdg-state/minimal.0.7.2" "$HRG/xdg-state/minimal.0.7.3"
    touch -t 202001010000 "$HRG/xdg-state/minimal.0.7.2"
    run rd7 "$HRG" --version 0.7.3
    check 1 "$rc" "rd7: 0.7.3 beside two copies is refused (R2.6)"
    want_ok "rd7: the refusal names the newest copy (R2.6)" \
        grep -qxF "An upgrade to 0.8 saved the earlier state in ~/xdg-state/minimal.0.7.3." "$OUT"
    want_ok "rd7: one line says where the other copy is (R2.6)" \
        grep -qxF "1 older copy is beside it, in ~/xdg-state/minimal.0.7.*." "$OUT"
    want_ok "rd7: the restore puts back the newest copy (R2.6)" \
        grep -qF "mv '$HRG/xdg-state/minimal.0.7.3' '$HRG/xdg-state/minimal'" "$OUT"

    # A symlinked state: 0.7.3 -> 0.8.0 saves the copy beside the target.
    # Back to 0.7.3 is refused. The printed steps move the target, the
    # restore runs, and the link points at the restored 0.7 state.
    HRJ="$root/rd10"; mkdir -p "$HRJ"
    stage_0_7_upgrade "$HRJ" rd10
    mkdir -p "$HRJ/other"
    mv "$HRJ/xdg-state/minimal" "$HRJ/other/minimal"
    ln -s ../other/minimal "$HRJ/xdg-state/minimal"
    _rd10_real="$(cd -P "$HRJ/other/minimal" && pwd -P)"
    run rd10_up "$HRJ" --version 0.8.0
    check 0 "$rc" "rd10: the upgrade over a symlinked state exits 0"
    want_ok "rd10: the copy is beside the target (R5.7)" test -d "$HRJ/other/minimal.0.7.3"
    reset_dl
    run rd10 "$HRJ" --version 0.7.3
    check 1 "$rc" "rd10: 0.7.3 over a symlinked 0.8 state is refused (R2.6)"
    check 0 "$(downloads)" "rd10: the refusal downloads nothing (R2.6)"
    check "install: refused to install Minimal 0.7.3 over the box state in ~/xdg-state/minimal." \
        "$(grep '^install: refused' "$OUT")" "rd10: the refusal names the state the user knows (R2.6)"
    want_ok "rd10: the refusal says the state is a link (R2.6)" \
        grep -qxF "$(tilde_of "$HRJ" "$HRJ/xdg-state/minimal") is a link to $(tilde_of "$HRJ" "$_rd10_real"). The steps below move $(tilde_of "$HRJ" "$_rd10_real") and keep the link." "$OUT"
    want_ok "rd10: the refusal prints the move of the target (R2.6)" \
        grep -qxF "      mv '$_rd10_real' '$_rd10_real.0.8'" "$OUT"
    want_ok "rd10: the refusal names the copy beside the target (R2.6)" \
        grep -qxF "An upgrade to 0.8 saved the earlier state in $(tilde_of "$HRJ" "$_rd10_real.0.7.3")." "$OUT"
    _rd_restore="$(awk '/^      mv .*&&/ {sub(/^      /, ""); l=$0} END {print l}' "$OUT")"
    check "mv '$_rd10_real' '$_rd10_real.0.8' && mv '$_rd10_real.0.7.3' '$_rd10_real'" "$_rd_restore" \
        "rd10: the restore moves the target and the copy beside it (R2.6)"
    want_ok "rd10: the printed restore runs (R2.6)" sh -c "$_rd_restore"
    check "../other/minimal" "$(readlink "$HRJ/xdg-state/minimal")" \
        "rd10: the restore keeps the link (R2.6)"
    want_ok "rd10: the link points at the restored 0.7 state (R2.6)" \
        test -f "$HRJ/xdg-state/minimal/sessions/abc/record.json"
    want_ok "rd10: the 0.8 state is moved aside beside the target (R2.6)" \
        test -d "$HRJ/other/minimal.0.8"
    run rd10_restored "$HRJ" --version 0.7.3
    check 0 "$rc" "rd10: 0.7.3 over the restored 0.7 state installs (R2.6)"

    # HOME runs through a link (/home -> /var/home on Fedora Atomic), so the
    # link's resolved target starts with the physical HOME, not with $HOME.
    # The table, the card and the refusal still print it from ~.
    mkdir -p "$root/rd12-real"
    ln -s rd12-real "$root/rd12"
    HRL="$root/rd12"
    stage_0_7_upgrade "$HRL" rd12
    mkdir -p "$HRL/other"
    mv "$HRL/xdg-state/minimal" "$HRL/other/minimal"
    ln -s ../other/minimal "$HRL/xdg-state/minimal"
    run rd12_up "$HRL" --version 0.8.0
    check 0 "$rc" "rd12: the upgrade with HOME through a link exits 0 (R5.7)"
    want_ok "rd12: the card names the copy from ~ (R10.5)" \
        grep -qF "(backup: ~/other/minimal.0.7.3)" "$OUT"
    reset_dl
    run rd12 "$HRL" --version 0.7.3
    check 1 "$rc" "rd12: 0.7.3 over the 0.8 state is refused (R2.6)"
    # shellcheck disable=SC2088 # the installer's printed ~, matched literally
    want_ok "rd12: the refusal names the link's target from ~ (R2.6)" \
        grep -qxF "~/xdg-state/minimal is a link to ~/other/minimal. The steps below move ~/other/minimal and keep the link." "$OUT"

    # A copy that an earlier installer saved beside the link, not beside the
    # target. The restore copies it back to the target, and keeps the link.
    HRK="$root/rd11"; mkdir -p "$HRK"
    run rd11_seed "$HRK" --version 0.8.0
    check 0 "$rc" "rd11: a 0.8.0 install exits 0"
    mkdir -p "$HRK/other"
    mv "$HRK/xdg-state/minimal" "$HRK/other/minimal"
    ln -s ../other/minimal "$HRK/xdg-state/minimal"
    _rd11_real="$(cd -P "$HRK/other/minimal" && pwd -P)"
    mkdir -p "$HRK/xdg-state/minimal.0.7.3/sessions/abc"
    printf '{"short_to_id":{},"name_to_id":{}}\n' >"$HRK/xdg-state/minimal.0.7.3/sessions/index.json"
    printf '{"id":"abc"}\n' >"$HRK/xdg-state/minimal.0.7.3/sessions/abc/record.json"
    run rd11 "$HRK" --version 0.7.3
    check 1 "$rc" "rd11: 0.7.3 over a symlinked 0.8 state is refused (R2.6)"
    want_ok "rd11: the refusal names the copy beside the link (R2.6)" \
        grep -qxF "An upgrade to 0.8 saved the earlier state in ~/xdg-state/minimal.0.7.3." "$OUT"
    _rd_restore="$(awk '/^      mv .*&&/ {sub(/^      /, ""); l=$0} END {print l}' "$OUT")"
    check "mv '$_rd11_real' '$_rd11_real.0.8' && cp -Rp '$HRK/xdg-state/minimal.0.7.3' '$_rd11_real'" \
        "$_rd_restore" "rd11: the restore copies the copy beside the link to the target (R2.6)"
    want_ok "rd11: the printed restore runs (R2.6)" sh -c "$_rd_restore"
    check "../other/minimal" "$(readlink "$HRK/xdg-state/minimal")" \
        "rd11: the restore keeps the link (R2.6)"
    want_ok "rd11: the link points at the restored 0.7 state (R2.6)" \
        test -f "$HRK/xdg-state/minimal/sessions/abc/record.json"
    want_ok "rd11: the copy beside the link stays (R2.6)" \
        test -f "$HRK/xdg-state/minimal.0.7.3/sessions/abc/record.json"
    run rd11_restored "$HRK" --version 0.7.3
    check 0 "$rc" "rd11: 0.7.3 over the restored 0.7 state installs (R2.6)"

    # A version named by a commit hash is placed from the downloaded `min`.
    # One that reports 0.7.3 is refused before any component is replaced.
    HRH="$root/rd8"; mkdir -p "$HRH"
    run rd8_seed "$HRH" --version 0.8.0
    check 0 "$rc" "rd8: a 0.8.0 install exits 0"
    # The min on disk is another build, so the shipped one is downloaded.
    write_min_stub "$HRH/bin/min"
    printf '0.8.0\n' >"$HRH/minver.client"
    h_before="$(hash_file "$HRH/bin/min")"
    printf '0.7.3\n' >"$HRH/minver.download"
    reset_dl
    run rd8 "$HRH" --version 9b763dd5
    check 1 "$rc" "rd8: a hash-named 0.7.3 over 0.8 state is refused (R2.6)"
    check "install: refused to install Minimal 9b763dd5 over the box state in ~/xdg-state/minimal." \
        "$(grep '^install: refused' "$OUT")" "rd8: the refusal names the version as given (R2.6)"
    check 1 "$(downloads)" "rd8: only the version probe is downloaded (R2.6)"
    check "$h_before" "$(hash_file "$HRH/bin/min")" "rd8: the refusal replaces nothing (R2.6)"

    # A hash-named version that cannot be placed is not refused on that
    # version alone.
    HRI="$root/rd9"; mkdir -p "$HRI/xdg-state/minimal/sessions"
    printf '{"format_version": 1, "short_to_id": {}}\n' >"$HRI/xdg-state/minimal/sessions/index.json"
    : >"$HRI/minver.download"
    run rd9 "$HRI" --version 9b763dd5
    check 0 "$rc" "rd9: a version that cannot be placed is not refused (R2.6)"

    # #3876: a nightly installed by its commit hash writes the hash as the
    # install.toml key. With the VM provider the box index is inside the
    # VM's volume, so the host has none. The `min` that install placed says
    # 0.8, so 0.7.3 over that state is refused before any download.
    HRL="$root/rd13"; mkdir -p "$HRL"
    printf '0.8.0-dev.748.gf0ccb306\n' >"$HRL/minver.client"
    run rd13_seed "$HRL" --version 9b763dd5
    check 0 "$rc" "rd13: a hash-named 0.8 install exits 0"
    check 'key = "9b763dd5"' "$(grep '^key = ' "$HRL/xdg-state/minimal/install.toml")" \
        "rd13: the install records the hash as its key"
    want_err "rd13: the state has no box index" test -e "$HRL/xdg-state/minimal/sessions/index.json"
    write_min_stub "$HRL/bin/min"
    h_before="$(hash_file "$HRL/bin/min")"
    reset_dl
    run rd13 "$HRL" --version 0.7.3
    check 1 "$rc" "rd13: 0.7.3 over a hash-named 0.8 install is refused (R2.6)"
    check 0 "$(downloads)" "rd13: the refusal downloads nothing (R2.6)"
    check "install: refused to install Minimal 0.7.3 over the box state in ~/xdg-state/minimal." \
        "$(grep '^install: refused' "$OUT")" "rd13: the refusal says what was refused (R2.6)"
    check "$h_before" "$(hash_file "$HRL/bin/min")" "rd13: the refusal replaces nothing (R2.6)"
    # A hash-named install whose `min` reports 0.7 is 0.7 state. It is
    # seeded on its own: a hash install of a 0.7 build leaves no state
    # version marker, and the one above left a 0.8 marker (#3911).
    HRM="$root/rd13s"; mkdir -p "$HRM"
    printf '0.7.3\n' >"$HRM/minver.client"
    run rd13s_seed "$HRM" --version 9b763dd5
    check 0 "$rc" "rd13: a hash-named 0.7 install exits 0"
    want_err "rd13: a hash-named 0.7 install leaves no marker (R2.6)" \
        test -e "$HRM/xdg-state/minimal/state-version"
    write_min_stub "$HRM/bin/min"
    run rd13_seven "$HRM" --version 0.7.3
    check 0 "$rc" "rd13: 0.7.3 over a hash-named 0.7 install installs (R2.6)"
}

case_refuses_0_7_after_uninstall() {
    # #3911: --uninstall removes install.toml and min, and with the VM
    # provider the box index is inside the VM's data volume. The marker an
    # install of 0.8 or later leaves in the box state directory is not in
    # the install record, so it outlives the uninstall and the R2.6 guard
    # still refuses 0.7 over that state.
    seed_0_8_versions
    HUA="$root/ru1"; mkdir -p "$HUA"
    run ru1_seed "$HUA" --version 0.8.0
    check 0 "$rc" "ru1: a 0.8.0 install exits 0"
    check 0.8.0 "$(cat "$HUA/xdg-state/minimal/state-version" 2>/dev/null)" \
        "ru1: the install leaves the state's version marker (R2.6)"
    want_err "ru1: the marker is not in the install record (R2.6)" \
        grep -q 'state-version' "$HUA/xdg-state/minimal/installed"
    # Box state as the VM provider keeps it: no index on the host.
    mkdir -p "$HUA/xdg-state/minimal/providers/local-minvmd0"
    printf 'volume\n' >"$HUA/xdg-state/minimal/providers/local-minvmd0/data-vol.raw"
    run ru1_uninstall "$HUA" --uninstall
    check 0 "$rc" "ru1: the uninstall exits 0"
    want_err "ru1: the uninstall removed min" test -e "$HUA/bin/min"
    want_err "ru1: the uninstall removed install.toml" test -e "$HUA/xdg-state/minimal/install.toml"
    want_ok "ru1: the uninstall keeps the marker beside box state (R2.6)" \
        test -f "$HUA/xdg-state/minimal/state-version"
    reset_dl
    run ru1 "$HUA" --version 0.7.3
    check 1 "$rc" "ru1: 0.7.3 after an uninstall of 0.8.0 is refused (R2.6)"
    check 0 "$(downloads)" "ru1: the refusal downloads nothing (R2.6)"
    want_err "ru1: the refusal installs nothing (R2.6)" test -e "$HUA/bin/min"
    check "install: refused to install Minimal 0.7.3 over the box state in ~/xdg-state/minimal." \
        "$(grep '^install: refused' "$OUT")" "ru1: the refusal says what was refused (R2.6)"
    want_ok "ru1: the box state is untouched (R2.6)" \
        test -f "$HUA/xdg-state/minimal/providers/local-minvmd0/data-vol.raw"
    # Installing 0.8 again is not refused, and the marker stays.
    run ru1_again "$HUA" --version 0.8.0
    check 0 "$rc" "ru1: 0.8.0 over its own state installs (R2.6)"

    # A nightly installed by its commit hash: the marker takes the version
    # the installed min reports.
    HUB="$root/ru2"; mkdir -p "$HUB"
    printf '0.8.0-dev.748.gf0ccb306\n' >"$HUB/minver.client"
    run ru2_seed "$HUB" --version 9b763dd5
    check 0 "$rc" "ru2: a hash-named 0.8 install exits 0"
    check 0.8.0 "$(cat "$HUB/xdg-state/minimal/state-version" 2>/dev/null)" \
        "ru2: the marker names the version min reports (R2.6)"
    mkdir -p "$HUB/xdg-state/minimal/providers/local-minvmd0"
    printf 'volume\n' >"$HUB/xdg-state/minimal/providers/local-minvmd0/data-vol.raw"
    run ru2_uninstall "$HUB" --uninstall
    check 0 "$rc" "ru2: the uninstall exits 0"
    reset_dl
    run ru2 "$HUB" --version 0.7.3
    check 1 "$rc" "ru2: 0.7.3 after an uninstall of a hash-named 0.8 is refused (R2.6)"
    check 0 "$(downloads)" "ru2: the refusal downloads nothing (R2.6)"

    # A 0.8 install from before the marker has none. The uninstall reads the
    # version from install.toml, or from the `min` on disk for a hash key,
    # and writes the marker before it removes them.
    HUD="$root/ru4"; mkdir -p "$HUD"
    run ru4_seed "$HUD" --version 0.8.0
    check 0 "$rc" "ru4: a 0.8.0 install exits 0"
    rm -f "$HUD/xdg-state/minimal/state-version"
    mkdir -p "$HUD/xdg-state/minimal/providers/local-minvmd0"
    printf 'volume\n' >"$HUD/xdg-state/minimal/providers/local-minvmd0/data-vol.raw"
    run ru4_uninstall "$HUD" --uninstall
    check 0 "$rc" "ru4: the uninstall of a marker-less 0.8.0 exits 0"
    check 0.8.0 "$(cat "$HUD/xdg-state/minimal/state-version" 2>/dev/null)" \
        "ru4: the uninstall writes the marker from install.toml (R2.6)"
    reset_dl
    run ru4 "$HUD" --version 0.7.3
    check 1 "$rc" "ru4: 0.7.3 after that uninstall is refused (R2.6)"
    check 0 "$(downloads)" "ru4: the refusal downloads nothing (R2.6)"

    HUE="$root/ru5"; mkdir -p "$HUE"
    printf '0.8.0-dev.748.gf0ccb306\n' >"$HUE/minver.client"
    run ru5_seed "$HUE" --version 9b763dd5
    check 0 "$rc" "ru5: a hash-named 0.8 install exits 0"
    rm -f "$HUE/xdg-state/minimal/state-version"
    mkdir -p "$HUE/xdg-state/minimal/providers/local-minvmd0"
    printf 'volume\n' >"$HUE/xdg-state/minimal/providers/local-minvmd0/data-vol.raw"
    run ru5_uninstall "$HUE" --uninstall
    check 0 "$rc" "ru5: the uninstall of a marker-less hash-named 0.8 exits 0"
    check 0.8.0 "$(cat "$HUE/xdg-state/minimal/state-version" 2>/dev/null)" \
        "ru5: the uninstall writes the marker from the min on disk (R2.6)"
    reset_dl
    run ru5 "$HUE" --version 0.7.3
    check 1 "$rc" "ru5: 0.7.3 after that uninstall is refused (R2.6)"

    # A relative XDG_STATE_HOME puts install.toml outside the box state. The
    # uninstall reads the key where the installer wrote it, so a marker-less
    # install whose `min` is already gone still gets its marker.
    HUG="$root/ru7"; mkdir -p "$HUG/cwd"
    _ru_cwd="$(pwd)"
    cd "$HUG/cwd"
    STATE_HOME=rel-state run ru7_seed "$HUG" --version 0.8.0
    check 0 "$rc" "ru7: a 0.8.0 install with a relative XDG_STATE_HOME exits 0"
    want_ok "ru7: install.toml is outside the box state" test -f "$HUG/cwd/rel-state/minimal/install.toml"
    rm -f "$HUG/.local/state/minimal/state-version" "$HUG/bin/min"
    mkdir -p "$HUG/.local/state/minimal/providers/local-minvmd0"
    printf 'volume\n' >"$HUG/.local/state/minimal/providers/local-minvmd0/data-vol.raw"
    STATE_HOME=rel-state run ru7_uninstall "$HUG" --uninstall
    check 0 "$rc" "ru7: the uninstall exits 0"
    check 0.8.0 "$(cat "$HUG/.local/state/minimal/state-version" 2>/dev/null)" \
        "ru7: the marker comes from install.toml outside the box state (R2.6)"
    cd "$_ru_cwd"

    # An upgrade that stopped after it replaced `min` can leave install.toml
    # naming 0.7. The uninstall asks `min` then too.
    HUH="$root/ru8"; mkdir -p "$HUH"
    printf '0.8.0\n' >"$HUH/minver.client"
    run ru8_seed "$HUH" --version 0.8.0
    check 0 "$rc" "ru8: a 0.8.0 install exits 0"
    rm -f "$HUH/xdg-state/minimal/state-version"
    sed 's/^key = .*/key = "0.7.3"/' "$HUH/xdg-state/minimal/install.toml" >"$HUH/install.toml.tmp"
    mv "$HUH/install.toml.tmp" "$HUH/xdg-state/minimal/install.toml"
    mkdir -p "$HUH/xdg-state/minimal/providers/local-minvmd0"
    printf 'volume\n' >"$HUH/xdg-state/minimal/providers/local-minvmd0/data-vol.raw"
    run ru8_uninstall "$HUH" --uninstall --force
    check 0 "$rc" "ru8: the uninstall exits 0"
    check 0.8.0 "$(cat "$HUH/xdg-state/minimal/state-version" 2>/dev/null)" \
        "ru8: a 0.7 key with a 0.8 min still gets the marker (R2.6)"
    reset_dl
    run ru8 "$HUH" --version 0.7.3
    check 1 "$rc" "ru8: 0.7.3 after that uninstall is refused (R2.6)"

    # 0.7 state that carries a 0.8 marker: an uninstall kept it, and an
    # installer from before the marker check then put 0.7 on it. The upgrade
    # to 0.8 saves a copy of that state, without the marker, so the restore
    # that the 0.7 refusal prints is not refused again.
    HUI="$root/ru9"; mkdir -p "$HUI"
    stage_0_7_upgrade "$HUI" ru9
    printf '0.8.0\n' >"$HUI/xdg-state/minimal/state-version"
    run ru9_up "$HUI" --version 0.8.0
    check 0 "$rc" "ru9: the upgrade to 0.8.0 exits 0"
    want_ok "ru9: the upgrade saved a copy (R5.7)" test -d "$HUI/xdg-state/minimal.0.7.3"
    want_err "ru9: the saved 0.7 copy has no 0.8 marker (R2.6, R5.7)" \
        test -e "$HUI/xdg-state/minimal.0.7.3/state-version"
    run ru9_back "$HUI" --version 0.7.3
    check 1 "$rc" "ru9: 0.7.3 over the 0.8 state is refused (R2.6)"
    _ru_restore="$(awk '/^      mv .*&&/ {sub(/^      /, ""); l=$0} END {print l}' "$OUT")"
    want_ok "ru9: the printed restore runs (R2.6)" sh -c "$_ru_restore"
    run ru9_restored "$HUI" --version 0.7.3
    check 0 "$rc" "ru9: 0.7.3 installs over the restored copy (R2.6)"

    # A marker that cannot be written ends the uninstall before anything is
    # stopped or removed, so install.toml and min still say 0.8. The write
    # target is a directory here, which no write can replace.
    HUJ="$root/ru10"; mkdir -p "$HUJ"
    run ru10_seed "$HUJ" --version 0.8.0
    check 0 "$rc" "ru10: a 0.8.0 install exits 0"
    rm -f "$HUJ/xdg-state/minimal/state-version"
    mkdir -p "$HUJ/xdg-state/minimal/state-version.tmp" "$HUJ/xdg-state/minimal/providers/local-minvmd0"
    printf 'volume\n' >"$HUJ/xdg-state/minimal/providers/local-minvmd0/data-vol.raw"
    rm -f "$HUJ/stop.calls"
    run ru10_uninstall "$HUJ" --uninstall
    check 1 "$rc" "ru10: an unwritable marker ends the uninstall (R2.6)"
    want_ok "ru10: it names the file it could not write (R2.6)" \
        grep -qxF "uninstall: could not write ~/xdg-state/minimal/state-version." "$OUT"
    want_ok "ru10: it says what to do (R2.6)" \
        grep -qxF "Free some space or fix the permissions of ~/xdg-state/minimal, then run the uninstall again." "$OUT"
    want_ok "ru10: min stays (R2.6)" test -e "$HUJ/bin/min"
    want_ok "ru10: install.toml stays (R2.6)" test -f "$HUJ/xdg-state/minimal/install.toml"
    want_err "ru10: no daemon stop ran (R2.6)" test -e "$HUJ/stop.calls"
    rmdir "$HUJ/xdg-state/minimal/state-version.tmp"
    run ru10_retry "$HUJ" --uninstall
    check 0 "$rc" "ru10: the uninstall runs once the marker can be written (R2.6)"
    check 0.8.0 "$(cat "$HUJ/xdg-state/minimal/state-version" 2>/dev/null)" \
        "ru10: the retry writes the marker (R2.6)"

    # A dry run writes nothing.
    HUF="$root/ru6"; mkdir -p "$HUF"
    run ru6_seed "$HUF" --version 0.8.0
    rm -f "$HUF/xdg-state/minimal/state-version"
    run ru6_dry "$HUF" --uninstall --dry-run
    check 0 "$rc" "ru6: the dry run exits 0"
    want_err "ru6: a dry run writes no marker (R2.6)" test -e "$HUF/xdg-state/minimal/state-version"

    # With no box state beside it the marker guards nothing: the uninstall
    # removes it, the emptied state directory is pruned, and 0.7.3 installs.
    HUC="$root/ru3"; mkdir -p "$HUC"
    run ru3_seed "$HUC" --version 0.8.0
    check 0 "$rc" "ru3: a 0.8.0 install exits 0"
    run ru3_uninstall "$HUC" --uninstall
    check 0 "$rc" "ru3: the uninstall exits 0"
    want_err "ru3: a marker alone is removed with the state dir (R2.6, R8.1)" \
        test -d "$HUC/xdg-state/minimal"
    run ru3 "$HUC" --version 0.7.3
    check 0 "$rc" "ru3: 0.7.3 over no box state installs (R2.6)"

    # A 0.7 install writes no marker.
    want_err "ru3: a 0.7.3 install leaves no marker (R2.6)" \
        test -e "$HUC/xdg-state/minimal/state-version"
}

case_shim_links_removed() {
    # R9.5 — the pre-rewrite installer linked `minimal` and `minctl` in the
    # bin dir into ~/.minimal/shim/. Install and uninstall remove such a link
    # only while it points there; a link to anywhere else is the user's.
    HSL="$root/hsl"; mkdir -p "$HSL/bin"
    ln -s "$HSL/.minimal/shim/bin/minimal" "$HSL/bin/minimal"
    ln -s /usr/bin/true "$HSL/bin/minctl"
    run sl_install "$HSL"
    check 0 "$rc" "sl: install with shim links exits 0"
    want_err "sl: dangling shim link to minimal removed on install (R9.5)" test -L "$HSL/bin/minimal"
    want_ok "sl: removal announced (R9.5)" grep -qE "old minimal link +removed" "$OUT"
    want_ok "sl: minctl linked elsewhere is kept (R9.5)" test -L "$HSL/bin/minctl"
    check /usr/bin/true "$(readlink "$HSL/bin/minctl")" "sl: kept link keeps its target (R9.5)"
    want_err "sl: nothing announced for the kept link (R9.5)" grep -q "old minctl link" "$OUT"
    run sl_rerun "$HSL"
    check 0 "$rc" "sl: rerun exits 0"
    want_err "sl: rerun announces no removal (R9.5)" grep -q "old minimal link" "$OUT"

    # Uninstall: --dry-run announces and keeps the link, the real run removes it.
    ln -s "$HSL/.minimal/shim/bin/minimal" "$HSL/bin/minimal"
    run sl_uninstall_dry "$HSL" --uninstall --dry-run
    check 0 "$rc" "sl: uninstall --dry-run exits 0"
    want_ok "sl: dry run announces the shim link (R9.5)" grep -qE "old minimal link +would remove" "$OUT"
    want_ok "sl: dry run keeps the shim link (R9.5)" test -L "$HSL/bin/minimal"
    run sl_uninstall "$HSL" --uninstall
    check 0 "$rc" "sl: uninstall exits 0"
    want_err "sl: uninstall removes the shim link (R9.5)" test -L "$HSL/bin/minimal"
    want_ok "sl: uninstall announces the removal (R9.5)" grep -qE "old minimal link +removed" "$OUT"
    want_ok "sl: uninstall keeps minctl linked elsewhere (R9.5)" test -L "$HSL/bin/minctl"

    # A relative target is read from the bin dir, and `..` is folded before
    # the match: a link that only spells the shim path but leaves it is kept.
    HSR="$root/hsr"; mkdir -p "$HSR/bin"
    ln -s ../.minimal/shim/bin/minimal "$HSR/bin/minimal"
    ln -s "$HSR/.minimal/shim/../../outside/minctl" "$HSR/bin/minctl"
    run sl_relative "$HSR"
    check 0 "$rc" "sl: install with a relative shim link exits 0"
    want_err "sl: relative link into the shim removed (R9.5)" test -L "$HSR/bin/minimal"
    want_ok "sl: link that leaves the shim through .. is kept (R9.5)" test -L "$HSR/bin/minctl"
    want_err "sl: nothing announced for the escaping link (R9.5)" grep -q "old minctl link" "$OUT"

    # $HOME spelled through a symlink: a link that names the physical home
    # still points into the shim.
    # The target is built from the physical path: $root itself can sit
    # under a symlinked ancestor (macOS /var -> /private/var).
    mkdir -p "$root/hsp-real/bin"
    ln -s "$root/hsp-real" "$root/hsp"
    _hsp_phys="$(cd "$root/hsp-real" && pwd -P)"
    ln -s "$_hsp_phys/.minimal/shim/bin/minimal" "$root/hsp-real/bin/minimal"
    run sl_physical "$root/hsp"
    check 0 "$rc" "sl: install with HOME behind a symlink exits 0"
    want_err "sl: link naming the physical home removed (R9.5)" test -L "$root/hsp-real/bin/minimal"

    # A bin dir that is itself a symlink: a relative target climbs from where
    # the bin dir really is. Read from the spelled path, ../.minimal/shim
    # would land in this home's shim; read physically, it lands outside it,
    # so the link is kept.
    HSB="$root/hsb"; mkdir -p "$HSB" "$root/hsb-elsewhere/tools/bin"
    ln -s "$root/hsb-elsewhere/tools/bin" "$HSB/bin"
    ln -s ../.minimal/shim/bin/minimal "$root/hsb-elsewhere/tools/bin/minimal"
    run sl_symlinked_bin "$HSB"
    check 0 "$rc" "sl: install with a symlinked bin dir exits 0"
    want_ok "sl: relative link read from the physical bin dir is kept (R9.5)" \
        test -L "$root/hsb-elsewhere/tools/bin/minimal"

    # Uninstall with no install record still handles the links: they are in
    # no record. A run with no such link stays the plain no-op.
    HSN="$root/hsn"; mkdir -p "$HSN/bin"
    ln -s "$HSN/.minimal/shim/bin/minimal" "$HSN/bin/minimal"
    run sl_norecord_dry "$HSN" --uninstall --dry-run
    check 0 "$rc" "sl: no-record uninstall --dry-run exits 0"
    want_ok "sl: no-record dry run announces the link (R9.5)" grep -qE "old minimal link +would remove" "$OUT"
    want_ok "sl: no-record dry run keeps the link (R9.5)" test -L "$HSN/bin/minimal"
    run sl_norecord "$HSN" --uninstall
    check 0 "$rc" "sl: no-record uninstall exits 0"
    want_err "sl: no-record uninstall removes the link (R9.5)" test -L "$HSN/bin/minimal"
    want_ok "sl: no-record uninstall says nothing else is left (R9.5)" \
        grep -q "so nothing else to uninstall" "$OUT"
    run sl_norecord_again "$HSN" --uninstall
    want_ok "sl: with the link gone it is the plain no-op (R7.2)" grep -q "nothing to uninstall (no install record" "$OUT"
}

# --- Case dispatch -----------------------------------------------------------
# Every scenario group above is one named case. No argument runs them all, in
# the order the linear script used to have; one argument runs exactly that
# case (`just test-installer <case>`) for a tight loop on the case being
# edited. Each case seeds its own homes and restores whatever manifest state
# it mutates, so any one of them is runnable alone.
case_for() {
    case "$1" in
        install)                            case_install ;;
        apparmor)                           case_apparmor ;;
        apparmor_uninstall)                 case_apparmor_uninstall ;;
        apparmor_profile_installer)         case_apparmor_profile_installer ;;
        finalize_install_uninstall)         case_finalize_install_uninstall ;;
        installer_offers_finalize_install_on_a_tty) case_installer_offers_finalize_install_on_a_tty ;;
        installer_prints_the_pointer_when_declined_or_without_tty)
            case_installer_prints_the_pointer_when_declined_or_without_tty ;;
        installer_does_not_prompt_on_a_finished_host) case_installer_does_not_prompt_on_a_finished_host ;;
        installer_offers_finalize_install_for_a_stale_answerer)
            case_installer_offers_finalize_install_for_a_stale_answerer ;;
        installer_offers_finalize_install_for_out_of_date_box_rules)
            case_installer_offers_finalize_install_for_out_of_date_box_rules ;;
        checksum_mismatch)                  case_checksum_mismatch ;;
        target_validation)                  case_target_validation ;;
        help_and_usage_errors)              case_help_and_usage_errors ;;
        prefix_resolution)                  case_prefix_resolution ;;
        install_record)                     case_install_record ;;
        origin_line_is_written_to_the_install_record)
            case_origin_line_is_written_to_the_install_record ;;
        bad_origin_is_not_written)
            case_bad_origin_is_not_written ;;
        installer_contacts_only_the_release_bucket)
            case_installer_contacts_only_the_release_bucket ;;
        installer_requests_carry_no_origin)
            case_installer_requests_carry_no_origin ;;
        installer_off_switch_keeps_the_origin_under_opt_in)
            case_installer_off_switch_keeps_the_origin_under_opt_in ;;
        closing_card_lists_the_origin)
            case_closing_card_lists_the_origin ;;
        preview_install)                    case_preview_install ;;
        daemon_stop)                        case_daemon_stop ;;
        shell_integration)                  case_shell_integration ;;
        darwin_dequarantine)                case_darwin_dequarantine ;;
        uninstall)                          case_uninstall ;;
        gvproxy_rename_migration)           case_gvproxy_rename_migration ;;
        dropped_libkrun_removed)            case_dropped_libkrun_removed ;;
        installer_switch_binary_executable) case_installer_switch_binary_executable ;;
        host_classifier_tree_installed)  case_host_classifier_tree_installed ;;
        answerer_source_installed)      case_answerer_source_installed ;;
        linux_amd64_manifest_ships_vm_stack) case_linux_amd64_manifest_ships_vm_stack ;;
        linux_arm64_manifest_ships_vm_stack) case_linux_arm64_manifest_ships_vm_stack ;;
        bep_installs_beside_minvmd)         case_bep_installs_beside_minvmd ;;
        state_archive_on_upgrade_from_0_7)  case_state_archive_on_upgrade_from_0_7 ;;
        state_archive_refuses_short_space)  case_state_archive_refuses_short_space ;;
        refuses_0_7_over_0_8_state)         case_refuses_0_7_over_0_8_state ;;
        refuses_0_7_after_uninstall)        case_refuses_0_7_after_uninstall ;;
        shim_links_removed)                 case_shim_links_removed ;;
        *)
            echo "install_test: unknown case '$1' (known cases listed in the dispatch)" >&2
            exit 2
            ;;
    esac
}
case "${1:-}" in
    "")
        for _c in install apparmor apparmor_uninstall apparmor_profile_installer \
            finalize_install_uninstall \
            installer_offers_finalize_install_on_a_tty \
            installer_prints_the_pointer_when_declined_or_without_tty \
            installer_does_not_prompt_on_a_finished_host \
            installer_offers_finalize_install_for_a_stale_answerer \
            installer_offers_finalize_install_for_out_of_date_box_rules checksum_mismatch \
            target_validation help_and_usage_errors prefix_resolution install_record \
            origin_line_is_written_to_the_install_record \
            bad_origin_is_not_written \
            installer_contacts_only_the_release_bucket \
            installer_requests_carry_no_origin \
            installer_off_switch_keeps_the_origin_under_opt_in \
            closing_card_lists_the_origin \
            preview_install \
            daemon_stop \
            shell_integration darwin_dequarantine uninstall \
            gvproxy_rename_migration dropped_libkrun_removed installer_switch_binary_executable \
            host_classifier_tree_installed answerer_source_installed \
            linux_amd64_manifest_ships_vm_stack linux_arm64_manifest_ships_vm_stack \
            bep_installs_beside_minvmd state_archive_on_upgrade_from_0_7 \
            state_archive_refuses_short_space refuses_0_7_over_0_8_state \
            refuses_0_7_after_uninstall \
            shim_links_removed; do
            # Each case's wall time, so a CI log shows which case is slow.
            _c_start="$(date +%s)"
            case_for "$_c"
            printf '# case %s: %ss\n' "$_c" "$(( $(date +%s) - _c_start ))"
        done
        ;;
    # A case can be named with its function's case_ prefix too.
    *)  case_for "${1#case_}" ;;
esac

# ===========================================================================
echo "# ---"
printf '# %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
