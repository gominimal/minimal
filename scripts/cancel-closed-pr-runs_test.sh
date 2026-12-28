#!/usr/bin/env bash
#
# cancel-closed-pr-runs_test.sh — test harness for cancel-closed-pr-runs.sh.
#
# `gh` is stubbed by prepending a temp dir to PATH. The stub answers the open
# pull request query from $STUB_OPEN, each runs query from
# $STUB_DIR/runs-<status>.json, and each cancel from $STUB_ENDED and
# $STUB_DENIED. A run in $STUB_STUCK reports in_progress and any other run
# reports completed. It fails each runs query whose status is in $STUB_FAIL_RUNS, and
# logs every call to $STUB_DIR/calls. Run directly or via `just test-shell`.

set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
script="$here/cancel-closed-pr-runs.sh"

root="$(mktemp -d 2>/dev/null || mktemp -d -t minimal-cancelrunstest)"
trap 'rm -rf "$root"' EXIT

mkdir -p "$root/bin"
cat >"$root/bin/gh" <<'EOF'
#!/usr/bin/env bash
echo "$*" >>"$STUB_DIR/calls"
args="$*"
case "$args" in
*" repos/"*"/pulls "*)
    printf '%s\n' "$STUB_OPEN"
    ;;
*"/actions/runs "*)
    status="${args##*status=}"
    status="${status%% *}"
    case " $STUB_FAIL_RUNS " in *" $status "*) echo "gh: Server Error (HTTP 502)" >&2; exit 1 ;; esac
    if [ -f "$STUB_DIR/runs-$status.json" ]; then
        cat "$STUB_DIR/runs-$status.json"
    else
        echo '{"workflow_runs":[]}'
    fi
    ;;
*"/cancel")
    id="${args%/cancel}"
    id="${id##*/}"
    case " $STUB_ENDED " in *" $id "*) echo "gh: Cannot cancel a workflow run that is completed. (HTTP 409)" >&2; exit 1 ;; esac
    case " $STUB_DENIED " in *" $id "*) echo "gh: Resource not accessible by integration (HTTP 403)" >&2; exit 1 ;; esac
    echo '{}'
    ;;
*"/actions/runs/"*)
    id="${args##*/actions/runs/}"
    id="${id%% *}"
    case " $STUB_STUCK " in *" $id "*) echo in_progress ;; *) echo completed ;; esac
    ;;
*)
    echo "unexpected gh call: $args" >&2
    exit 99
    ;;
esac
EOF
chmod +x "$root/bin/gh"
export PATH="$root/bin:$PATH"

pass=0 fail=0
ok()  { pass=$((pass + 1)); printf 'ok   - %s\n' "$*"; }
bad() { fail=$((fail + 1)); printf 'FAIL - %s\n' "$*"; }

# run_case — a fresh stub directory, with no open pull request and no runs.
fresh() {
    STUB_DIR="$(mktemp -d "$root/case.XXXXXX")"
    export STUB_DIR STUB_OPEN='[]' STUB_ENDED='' STUB_DENIED='' STUB_STUCK='' STUB_FAIL_RUNS=''
}

# run <args...> — run the script, keeping its output and exit status.
run() {
    status=0
    output="$("$script" "$@" 2>&1)" || status=$?
}

cancels() { grep -c '/cancel$' "$STUB_DIR/calls" || true; }

run_json() {
    # run_json <id> <name> <head-repo> — one run object.
    printf '{"id":%s,"name":"%s","head_repository":{"full_name":"%s"}}' "$1" "$2" "$3"
}

# 1. Cancels the head repository's queued and in-progress runs, once each.
fresh
printf '{"workflow_runs":[%s,%s]}\n' \
    "$(run_json 11 'CI (macOS)' acme/app)" "$(run_json 12 'CI (macOS)' fork/app)" >"$STUB_DIR/runs-queued.json"
printf '{"workflow_runs":[%s,%s]}\n' \
    "$(run_json 13 'CI (Linux KVM)' acme/app)" "$(run_json 11 'CI (macOS)' acme/app)" >"$STUB_DIR/runs-in_progress.json"
run acme/app acme/app fix/thing
if [ "$status" -eq 0 ] && [ "$(cancels)" -eq 2 ] &&
    grep -q 'actions/runs/11/cancel' "$STUB_DIR/calls" &&
    grep -q 'actions/runs/13/cancel' "$STUB_DIR/calls" &&
    ! grep -q 'actions/runs/12/cancel' "$STUB_DIR/calls"; then
    ok "cancels each matching run once and leaves a fork's run with the same branch"
else
    bad "matching runs: status=$status cancels=$(cancels) output=$output"
fi

# 2. Leaves every run alone while another open pull request has the same head.
fresh
STUB_OPEN='[{"number":7}]'
printf '{"workflow_runs":[%s]}\n' "$(run_json 21 'CI (macOS)' acme/app)" >"$STUB_DIR/runs-queued.json"
run acme/app acme/app fix/thing
if [ "$status" -eq 0 ] && [ "$(cancels)" -eq 0 ] && [[ "$output" == *"Another open pull request"* ]]; then
    ok "cancels nothing while another open pull request shares the head"
else
    bad "shared head: status=$status cancels=$(cancels) output=$output"
fi
if grep -q 'head=acme:fix/thing' "$STUB_DIR/calls"; then
    ok "asks for open pull requests by owner:branch"
else
    bad "open pull request query: $(cat "$STUB_DIR/calls")"
fi

# 3. A run that ended before the cancel is not a failure.
fresh
printf '{"workflow_runs":[%s]}\n' "$(run_json 31 'CI (macOS)' acme/app)" >"$STUB_DIR/runs-in_progress.json"
STUB_ENDED='31'
run acme/app acme/app fix/thing
if [ "$status" -eq 0 ] && [[ "$output" == *"Run 31 (CI (macOS)) had already ended."* ]]; then
    ok "a run that already ended exits 0"
else
    bad "ended run: status=$status output=$output"
fi

# 4. A refused cancel exits 1 and still tries the other runs.
fresh
printf '{"workflow_runs":[%s,%s]}\n' \
    "$(run_json 41 'CI (macOS)' acme/app)" "$(run_json 42 CI acme/app)" >"$STUB_DIR/runs-queued.json"
STUB_DENIED='41'
run acme/app acme/app fix/thing
if [ "$status" -eq 1 ] && [ "$(cancels)" -eq 2 ] && [[ "$output" == *"Could not cancel run 41"* ]]; then
    ok "a refused cancel exits 1 after trying every run"
else
    bad "refused cancel: status=$status cancels=$(cancels) output=$output"
fi

# 4b. A 409 on a run that is still unfinished is a failure.
fresh
printf '{"workflow_runs":[%s,%s]}\n' \
    "$(run_json 43 'CI (macOS)' acme/app)" "$(run_json 44 CI acme/app)" >"$STUB_DIR/runs-queued.json"
STUB_ENDED='43'
STUB_STUCK='43'
run acme/app acme/app fix/thing
if [ "$status" -eq 1 ] && [ "$(cancels)" -eq 2 ] && [[ "$output" == *"Could not cancel run 43"* ]]; then
    ok "a 409 on an unfinished run exits 1 after trying every run"
else
    bad "stuck run: status=$status cancels=$(cancels) output=$output"
fi

# 4c. A deleted head repository cancels nothing and says so.
fresh
run acme/app "" fix/thing
if [ "$status" -eq 0 ] && [ ! -e "$STUB_DIR/calls" ] && [[ "$output" == *"was deleted"* ]]; then
    ok "an empty head repository exits 0 without querying"
else
    bad "deleted head repo: status=$status output=$output"
fi

# 5. No unfinished runs.
fresh
run acme/app acme/app fix/thing
if [ "$status" -eq 0 ] && [ "$(cancels)" -eq 0 ] && [[ "$output" == *"has no unfinished pull_request runs"* ]]; then
    ok "no unfinished runs exits 0"
else
    bad "no runs: status=$status output=$output"
fi

# 6. A failed runs query exits 1, whichever status it was for, and cancels nothing.
for failing in queued pending; do
    fresh
    printf '{"workflow_runs":[%s]}\n' "$(run_json 61 'CI (macOS)' acme/app)" >"$STUB_DIR/runs-in_progress.json"
    STUB_FAIL_RUNS="$failing"
    run acme/app acme/app fix/thing
    if [ "$status" -eq 1 ] && [ "$(cancels)" -eq 0 ] && [[ "$output" == *"Could not list $failing runs"* ]]; then
        ok "a failed $failing runs query exits 1 and cancels nothing"
    else
        bad "failed $failing query: status=$status cancels=$(cancels) output=$output"
    fi
done

# 7. A run name cannot add a run id. A fork sets the names of its own runs.
fresh
printf '{"workflow_runs":[%s,%s]}\n' \
    "$(run_json 71 'CI\n99999' fork/app)" "$(run_json 72 'CI\t88888\n77777\tCI' fork/app)" >"$STUB_DIR/runs-queued.json"
run acme/app fork/app fix/thing
if [ "$status" -eq 0 ] && [ "$(cancels)" -eq 2 ] &&
    grep -q 'actions/runs/71/cancel' "$STUB_DIR/calls" &&
    grep -q 'actions/runs/72/cancel' "$STUB_DIR/calls"; then
    ok "a newline or a tab in a run name adds no run id"
else
    bad "run name with a newline or a tab: status=$status cancels=$(cancels) output=$output"
fi

# 8. Usage.
fresh
run acme/app acme/app
if [ "$status" -eq 2 ]; then
    ok "a missing argument exits 2"
else
    bad "usage: status=$status output=$output"
fi

printf '\n%d passed, %d failed\n' "$pass" "$fail"
[ "$fail" -eq 0 ]
