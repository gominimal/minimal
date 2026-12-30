#!/usr/bin/env bash
#
# cancel-closed-pr-runs.sh — cancel the unfinished pull_request runs of a pull
# request that was merged or closed.
#
# Usage: cancel-closed-pr-runs.sh <repo> <head-repo> <head-ref>
#
# A CI workflow's concurrency group cancels a run only when a newer run of the
# same pull request replaces it. A run that started before the pull request
# closed keeps its runner until it ends. This cancels those runs.
#
# A pull request whose head repository was deleted has no head repository name.
# Its runs are left to finish and the script exits 0. Only same-repository
# branches use the self-hosted runners, so those runs hold up no queue.
#
# A run whose head comes from another repository with the same branch name is
# left alone. Nothing is cancelled while another open pull request has the
# same head, because that pull request's runs carry the same branch.
#
# Exits 0 when every matching run was cancelled or had already ended, 1 when a
# query or a cancel request failed, or a run that refused to cancel is not
# completed, and 2 on a usage error.

set -euo pipefail

if [ "$#" -ne 3 ]; then
    echo "usage: $0 <repo> <head-repo> <head-ref>" >&2
    exit 2
fi
repo=$1
head_repo=$2
head_ref=$3

if [ -z "$head_repo" ]; then
    echo "The head repository of $head_ref was deleted. Its runs are left to finish."
    exit 0
fi

open="$(gh api -X GET "repos/$repo/pulls" -f state=open -f "head=${head_repo%%/*}:$head_ref" | jq length)"
if [ "$open" -gt 0 ]; then
    echo "Another open pull request has $head_repo:$head_ref as its head. No run was cancelled."
    exit 0
fi

# The runs API filters by one status at a time. A failed query ends the script
# with status 1, so an API error never reads as "no runs". A fork chooses the
# names of its runs, and @tsv escapes a newline or a tab in a name, so each run
# stays on one line and its first field is its id.
runs=""
for status in queued in_progress waiting requested pending; do
    page="$(gh api -X GET --paginate "repos/$repo/actions/runs" \
        -f event=pull_request -f "status=$status" -f "branch=$head_ref" -F per_page=100)" || {
        echo "Could not list $status runs of $head_repo:$head_ref." >&2
        exit 1
    }
    found="$(printf '%s' "$page" | jq -r --arg head_repo "$head_repo" \
        '.workflow_runs[] | select(.head_repository.full_name == $head_repo) | [.id, .name] | @tsv')" || {
        echo "Could not read the $status runs of $head_repo:$head_ref." >&2
        exit 1
    }
    runs+="$found"$'\n'
done
runs="$(printf '%s' "$runs" | sed '/^$/d' | sort -u)"

if [ -z "$runs" ]; then
    echo "$head_repo:$head_ref has no unfinished pull_request runs."
    exit 0
fi

failed=0
while IFS=$'\t' read -r id name; do
    if out="$(gh api -X POST "repos/$repo/actions/runs/$id/cancel" 2>&1)"; then
        echo "Cancelled run $id ($name)."
    elif printf '%s' "$out" | grep -q 'HTTP 409' &&
        [ "$(gh api -X GET "repos/$repo/actions/runs/$id" --jq .status 2>/dev/null)" = completed ]; then
        echo "Run $id ($name) had already ended."
    else
        echo "Could not cancel run $id ($name): $out" >&2
        failed=1
    fi
done <<<"$runs"
exit "$failed"
