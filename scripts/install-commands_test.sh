#!/bin/sh
#
# install-commands_test.sh — the install commands the docs and the README
# show, and the telemetry page's list of what the update check sends.
#
# Pins the install-attribution requirements that live in this repository's
# docs (gominimal/webapp docs/specs/03-spec-install-attribution): the install
# commands on the docs install and getting-started pages carry `/preview/docs`
# (INA-054), the README's carry `/stable/gh` (INA-055), the uninstall,
# force-stop and update commands on the install page, the upgrade page and the
# telemetry page carry the bare `/preview`, and the README's uninstall command
# the bare `/stable` (INA-056), every install command is https only (INA-088),
# and the telemetry page lists the origin and names the install commands'
# paths (INA-066).
#
# An install command is a `curl` line that fetches a `go.minimal.dev`
# channel and pipes it to a bare `sh`. A line that passes the script arguments
# (`| sh -s -- --uninstall`, `--force-stop`, `--skip-state-archive`,
# `--version`) is not one: it removes, stops, updates or pins an install. The
# update command on the telemetry page is the install command run again, so
# that page shows only bare commands.
#
# Usage:
#   sh scripts/install-commands_test.sh           # every check
#   sh scripts/install-commands_test.sh <check>   # the one named check

set -eu

here="$(cd "$(dirname "$0")" && pwd)"
repo="${INSTALL_COMMANDS_REPO:-$here/..}"
readme="$repo/README.md"
install_page="$repo/docs/guide/install.md"
getting_started_page="$repo/docs/guide/getting-started.md"
telemetry_page="$repo/docs/reference/telemetry.md"
upgrade_page="$repo/docs/guide/upgrade-from-0-7.md"

pass=0 fail=0
ok()  { pass=$((pass + 1)); printf 'ok   - %s\n' "$*"; }
bad() { fail=$((fail + 1)); printf 'FAIL - %s\n' "$*"; }

# commands <file> — every line of the file that runs a go.minimal.dev script,
# leading space removed.
commands() {
    grep -E 'curl .*go\.minimal\.dev' "$1" | sed 's/^[[:space:]]*//' || true
}

# install_commands <file> — the install commands: piped to a bare sh.
install_commands() {
    commands "$1" | grep -E '\| sh$' || true
}

# argument_commands <file> — the commands that pass the script arguments.
argument_commands() {
    commands "$1" | grep -E '\| sh -s -- ' || true
}

# want_every <label> <regex> <lines> — every line matches, and there is one.
want_every() {
    if [ -z "$3" ]; then
        bad "$1 (no command found)"
        return
    fi
    _we_miss="$(printf '%s\n' "$3" | grep -vE "$2" || true)"
    if [ -z "$_we_miss" ]; then
        ok "$1"
    else
        bad "$1: $_we_miss"
    fi
}

# The URL, and what follows it, of a command.
url_docs="https://go\.minimal\.dev/preview/docs'? \| sh$"
url_gh="https://go\.minimal\.dev/stable/gh'? \| sh$"
url_bare="https://go\.minimal\.dev/preview'? \| sh( -s -- .*)?$"
url_bare_stable="https://go\.minimal\.dev/stable'? \| sh( -s -- .*)?$"

check_docs_install_commands_carry_docs() {
    want_every "every install command on the docs install page uses /preview/docs (INA-054)" \
        "$url_docs" "$(install_commands "$install_page")"
    want_every "every install command on the getting-started page uses /preview/docs (INA-054)" \
        "$url_docs" "$(install_commands "$getting_started_page")"
}

check_readme_install_commands_carry_gh() {
    want_every "every install command in the README uses /stable/gh (INA-055)" \
        "$url_gh" "$(install_commands "$readme")"
}

check_uninstall_and_update_commands_are_bare() {
    want_every "the README's uninstall command uses the bare /stable (INA-056)" \
        "$url_bare_stable" "$(argument_commands "$readme" | grep -e '--uninstall' || true)"
    want_every "the docs install page's uninstall command uses the bare /preview (INA-056)" \
        "$url_bare" "$(argument_commands "$install_page" | grep -e '--uninstall' || true)"
    want_every "the docs install page's force-stop command uses the bare /preview (INA-056)" \
        "$url_bare" "$(argument_commands "$install_page" | grep -e '--force-stop' || true)"
    want_every "every command with arguments on the docs install page uses the bare /preview (INA-056)" \
        "$url_bare" "$(argument_commands "$install_page")"
    want_every "every command with arguments on the upgrade page uses the bare /preview (INA-056)" \
        "$url_bare" "$(argument_commands "$upgrade_page")"
    want_every "every command with arguments in the README uses the bare path (INA-056)" \
        "https://go\.minimal\.dev/[a-z]+'? \| sh -s -- " "$(argument_commands "$readme")"
    want_every "the telemetry page's update command uses the bare /preview (INA-056)" \
        "$url_bare" "$(commands "$telemetry_page")"
}

check_install_commands_allow_only_https() {
    _cmds="$(install_commands "$install_page")
$(install_commands "$readme")"
    want_every "every install command allows only https (INA-088)" \
        "^curl --proto \"=https\" --tlsv1\.2 -fsSL '?https://go\.minimal\.dev/" "$_cmds"
    if grep -qE 'http://go\.minimal\.dev' "$install_page" "$readme"; then
        bad "no plain-http go.minimal.dev URL on the docs install page or in the README (INA-088)"
    else
        ok "no plain-http go.minimal.dev URL on the docs install page or in the README (INA-088)"
    fi
}

# The origin item's content, as the closing card and min's disclosure give it.
origin_item_item="where the install command was copied from"
origin_item_example="(for example, the docs)"
origin_item_scope="names a page or a file, not a person or a machine."

# want_origin_item <label> <text> — the text gives the item's whole content.
want_origin_item() {
    for _part in "$origin_item_item" "$origin_item_example" "$origin_item_scope"; do
        if printf '%s\n' "$2" | tr '\n' ' ' | grep -qiF "$_part"; then
            ok "$1 gives \"$_part\" (INA-066)"
        else
            bad "$1 lacks \"$_part\" (INA-066)"
        fi
    done
}

check_telemetry_page_lists_the_origin() {
    _row="$(grep -E '^\| origin \|' "$telemetry_page" || true)"
    if [ -n "$_row" ]; then
        ok "the fields table has an origin row (INA-066)"
    else
        bad "the fields table has an origin row (INA-066)"
    fi
    want_origin_item "the fields table's origin row" "$_row"
    want_origin_item "the page's text" "$(grep -vE '^\|' "$telemetry_page")"
    if tr '\n' ' ' <"$telemetry_page" |
        grep -qF "ends in \`/preview/docs\`, and the one in the README ends in \`/stable/gh\`"; then
        ok "the page names the paths of the install page's and the README's install commands (INA-066)"
    else
        bad "the page names the paths of the install page's and the README's install commands (INA-066)"
    fi
    if grep -qF "Minimal receives" "$telemetry_page"; then
        ok "the page states what Minimal receives from the update check (INA-066)"
    else
        bad "the page states what Minimal receives from the update check (INA-066)"
    fi
    if tr '\n' ' ' <"$telemetry_page" | grep -qiE 'not send (any )?telemetry to its authors'; then
        bad "the page does not say that Minimal sends no telemetry to its authors (INA-066)"
    else
        ok "the page does not say that Minimal sends no telemetry to its authors (INA-066)"
    fi
}

all_checks="docs_install_commands_carry_docs readme_install_commands_carry_gh
uninstall_and_update_commands_are_bare install_commands_allow_only_https
telemetry_page_lists_the_origin"

case "${1:-}" in
    "")
        for _c in $all_checks; do
            "check_$_c"
        done
        ;;
    *)
        case " $(printf '%s' "$all_checks" | tr '\n' ' ') " in
            *" $1 "*) "check_$1" ;;
            *)
                echo "install-commands_test: unknown check '$1'. The checks are: $(printf '%s' "$all_checks" | tr '\n' ' ')" >&2
                exit 2
                ;;
        esac
        ;;
esac

echo "# ---"
printf '# %d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
