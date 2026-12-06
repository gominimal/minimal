#!/usr/bin/env bash
#
# kani-covers_test.sh — test harness for the cover check in scripts/kani.sh.
#
# The netcore lanes pass only when each harness the harness list marks
# `cover` reports exactly one cover summary with all of its covers satisfied,
# and each harness marked `-` reports none. A lane's green run shows only that
# path, so this feeds `scripts/kani.sh covers <log> <want-file>` small logs,
# one for each branch of the check, and holds each to its exit status. No
# cargo, no Kani: the check reads text. Run directly or via `just test-shell`.

set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
script="$here/kani.sh"

root="$(mktemp -d 2>/dev/null || mktemp -d -t minimal-kanicovers)"
trap 'rm -rf "$root"' EXIT

pass=0 fail=0
ok()  { pass=$((pass + 1)); printf 'ok   - %s\n' "$*"; }
bad() { fail=$((fail + 1)); printf 'FAIL - %s\n' "$*"; }

# Two harnesses with covers and one without, as scripts/kani-netcore-harnesses.txt
# marks them; the heavy lane's want-file has one line.
printf 'cover m::x\ncover m::y\n- m::z\n' >"$root/want"
printf 'cover m::h\n' >"$root/want-one"

# check <want-file> <0|1> <description> <log text, printf %b> [words] — the exit the
# check must give, and for a failure the words its report must hold, so each case
# is refused by the branch it is written for and not by another one that happens
# to fail too.
check() {
    local want="$1" code="$2" what="$3" words="${5:-}" got=0
    printf '%b' "$4" >"$root/log"
    "$script" covers "$root/log" "$want" >"$root/out" 2>&1 || got=$?
    if [ "$got" != "$code" ]; then
        bad "$what: exit $got, want $code: $(cat "$root/out")"
    elif [ -n "$words" ] && ! grep -qF -- "$words" "$root/out"; then
        bad "$what: exit $got, but the report does not say '$words': $(cat "$root/out")"
    else
        ok "$what"
    fi
}

# Under --jobs a thread's lines start "Thread <n>: " where a harness's output
# starts, and a result follows as one block: each summary belongs to the
# harness its thread was last checking, whatever another thread checked since.
interleaved='Thread 0: Checking harness m::x...
Thread 1: Checking harness m::y...
Thread 2: Checking harness m::z...
Thread 1:
SUMMARY:
 ** 2 of 2 cover properties satisfied
Thread 0:
SUMMARY:
 ** 1 of 1 cover properties satisfied
Thread 2:
VERIFICATION:- SUCCESSFUL
'
check "$root/want" 0 "interleaved threads, each summary on its own thread, pass" "$interleaved"
check "$root/want" 0 "a summary on the thread's own first line passes" \
    'Thread 0: Checking harness m::x...\nThread 1: Checking harness m::y...\nThread 1:  ** 3 of 3 cover properties satisfied\nThread 0:  ** 1 of 1 cover properties satisfied\n'
check "$root/want" 0 "a CRLF log passes" \
    'Checking harness m::x...\r\n ** 1 of 1 cover properties satisfied\r\nChecking harness m::y...\r\n ** 2 of 2 cover properties satisfied\r\n'
check "$root/want" 0 "a summary with Kani's trailing note passes" \
    'Checking harness m::x...\n ** 1 of 1 cover properties satisfied (1 unreachable)\nChecking harness m::y...\n ** 1 of 1 cover properties satisfied\n'
check "$root/want-one" 0 "the heavy lane's unprefixed log passes" \
    'Checking harness m::h...\nSUMMARY:\n ** 4 of 4 cover properties satisfied\nVERIFICATION:- SUCCESSFUL\n'

# Misattribution: both summaries printed on thread 0 belong to m::x, so m::x
# has two and m::y none. A check that took the last "Checking harness" line of
# any thread would hand the second to m::y and pass.
check "$root/want" 1 "two summaries on one thread are not shared with another thread's harness" \
    'Thread 0: Checking harness m::x...\nThread 1: Checking harness m::y...\nThread 0:  ** 1 of 1 cover properties satisfied\nThread 0:  ** 1 of 1 cover properties satisfied\n' 'm::x: a second cover summary'
check "$root/want" 1 "a harness marked cover with no summary fails" \
    'Checking harness m::x...\n ** 1 of 1 cover properties satisfied\nChecking harness m::y...\nVERIFICATION:- SUCCESSFUL\n' 'm::y: the file marks it cover, and Kani reported no cover summary'
check "$root/want-one" 1 "an empty log fails (the END loop's no-summary check)" '' \
    'm::h: the file marks it cover, and Kani reported no cover summary'
check "$root/want" 1 "a second summary for one harness fails" \
    'Checking harness m::x...\n ** 1 of 1 cover properties satisfied\n ** 1 of 1 cover properties satisfied\nChecking harness m::y...\n ** 1 of 1 cover properties satisfied\n' 'm::x: a second cover summary'
check "$root/want-one" 1 "0 of 1 satisfied fails" 'Checking harness m::h...\n ** 0 of 1 cover properties satisfied\n' 'm::h: 0 of 1 cover properties satisfied; the file marks it cover'
check "$root/want-one" 1 "2 of 3 satisfied fails" 'Checking harness m::h...\n ** 2 of 3 cover properties satisfied\n' 'm::h: 2 of 3 cover properties satisfied; the file marks it cover'
check "$root/want-one" 1 "0 of 0 fails" 'Checking harness m::h...\n ** 0 of 0 cover properties satisfied\n' 'm::h: 0 of 0 cover properties satisfied; the file marks it cover'
check "$root/want" 1 "a summary for a harness marked - fails" \
    'Checking harness m::x...\n ** 1 of 1 cover properties satisfied\nChecking harness m::y...\n ** 1 of 1 cover properties satisfied\nChecking harness m::z...\n ** 1 of 1 cover properties satisfied\n' 'm::z: the file marks it -'
check "$root/want-one" 1 "a malformed summary (no leading space) fails" \
    'Checking harness m::h...\n** 1 of 1 cover properties satisfied\n' 'a cover summary not of the form'
check "$root/want-one" 1 "a malformed summary (a word for a count) fails" \
    'Checking harness m::h...\n ** one of 1 cover properties satisfied\n ** 1 of 1 cover properties satisfied\n' 'a cover summary not of the form'
check "$root/want-one" 1 "a summary with words after it but not Kani's note fails" \
    'Checking harness m::h...\n ** 1 of 1 cover properties satisfied, and more\n' 'a cover summary not of the form'
check "$root/want-one" 1 "an orphan summary before any harness fails" \
    ' ** 1 of 1 cover properties satisfied\nChecking harness m::h...\n ** 1 of 1 cover properties satisfied\n' 'a cover summary for no harness this run checks (none named)'
check "$root/want-one" 1 "a summary on a thread that named no harness fails" \
    'Checking harness m::h...\n ** 1 of 1 cover properties satisfied\nThread 3:  ** 1 of 1 cover properties satisfied\n' 'a cover summary for no harness this run checks (none named)'
check "$root/want-one" 1 "a summary for a harness this run does not check fails" \
    'Checking harness m::h...\n ** 1 of 1 cover properties satisfied\nChecking harness m::other...\n ** 1 of 1 cover properties satisfied\n' 'a cover summary for no harness this run checks (m::other)'

# An empty want-file names nothing to check. Read by line number, the log's own
# first line would be taken for the want-file's and its lines for harnesses.
: >"$root/want-none"
check "$root/want-none" 1 "an empty want-file fails, with a log of summaries" \
    'cover m::h\n- m::z\nChecking harness m::h...\n ** 1 of 1 cover properties satisfied\n' \
    'the want-file names no harness'
check "$root/want-none" 1 "an empty want-file fails, with an empty log" '' 'the want-file names no harness'

got=0
"$script" covers "$root/log" >/dev/null 2>&1 || got=$?
if [ "$got" = 2 ]; then ok "covers without a want-file is a usage error"; else bad "covers without a want-file: exit $got, want 2"; fi

printf '%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
