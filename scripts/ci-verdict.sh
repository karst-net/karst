#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# What a commit's CI says, with infrastructure told apart from code.
#
#   scripts/ci-verdict.sh <commit-sha | pull-request-number>
#
# GitHub reports a job as failed, cancelled or still queued, and "cancelled"
# covers very different things: a newer push superseding the run, someone
# pressing cancel, a job that ran past its `timeout-minutes`, and a job that
# never got a runner at all. Only some of those say anything about the code.
# macOS runners are scarce enough that the difference matters daily, so this
# names each job that did not pass as one of:
#
#   failed      ran, and a step failed: the code, or a flaky test
#   timed out   ran past its timeout-minutes: a hang, or a slow runner
#   superseded  cancelled because a newer run of the same workflow started
#   no runner   never started: still queued, or cancelled while waiting
#   cancelled   started and was cancelled for some other reason
#   running     has a runner and has not finished
#
# Exit status: 0 everything that ran passed; 1 something failed or timed
# out; 2 nothing failed, but something never ran or was cancelled (an
# infrastructure verdict, not a code one); 3 still running.
#
# Needs gh (authenticated) and jq.
set -euo pipefail

repo=${KARST_REPO:-karst-net/karst}
target=${1:?usage: ci-verdict.sh <commit-sha | pull-request-number>}

if [[ $target =~ ^[0-9]+$ ]]; then
  sha=$(gh pr view "$target" --repo "$repo" --json headRefOid -q .headRefOid)
else
  sha=$(gh api "repos/$repo/commits/$target" -q .sha)
fi

runs=$(gh api "repos/$repo/actions/runs?head_sha=$sha&per_page=100" \
  -q '.workflow_runs[] | [.id, .workflow_id, .event, .head_branch, .run_number, .name] | @tsv')
[ -n "$runs" ] || { echo "no workflow runs for $sha"; exit 3; }

# Exit statuses rank by how much they say about the code: a failure (1)
# outranks still running (3), which outranks infrastructure (2).
rank() { case $1 in 1) echo 3 ;; 3) echo 2 ;; 2) echo 1 ;; *) echo 0 ;; esac; }
verdict=0
note() { [ "$(rank "$1")" -gt "$(rank "$verdict")" ] && verdict=$1; return 0; }

passed=0
while IFS=$'\t' read -r run_id workflow_id event branch run_number name; do
  # A newer run of the same workflow for the same branch and event is what
  # a concurrency group cancels in favour of.
  newer=$(gh api "repos/$repo/actions/workflows/$workflow_id/runs?branch=$branch&event=$event&per_page=20" \
    -q "[.workflow_runs[] | select(.run_number > $run_number)] | length")
  jobs=$(gh api --paginate "repos/$repo/actions/runs/$run_id/jobs?per_page=100" \
    -q '.jobs[] | [.id, .name, .status, (.conclusion // "-"), (.runner_name // ""),
        ([.steps[]? | select(.conclusion == "failure")] | length),
        ([.steps[]? | select(.status != "queued")] | length),
        (.started_at // ""), (.completed_at // "")] | map(tostring) | join("\u001f")')
  # A unit separator, not a tab: tabs are whitespace to `read`, and runs of
  # them collapse, so an empty field (a job with no runner) would shift the
  # rest.
  while IFS=$'\x1f' read -r id job status conclusion runner failed_steps started_steps started completed; do
    [ -n "$id" ] || continue
    ran=$([ -n "$runner" ] && [ "$started_steps" -gt 0 ] && echo yes || echo no)
    case "$status/$conclusion" in
      completed/success | completed/skipped | completed/neutral) passed=$((passed + 1)); continue ;;
    esac
    if [ "$status" != completed ]; then
      if [ "$ran" = yes ]; then kind=running; note 3; else kind="no runner"; note 2; fi
    elif [ "$ran" = no ]; then
      if [ "$newer" -gt 0 ]; then kind=superseded; else kind="no runner"; fi
      note 2
    elif gh api "repos/$repo/check-runs/$id/annotations" -q '.[].message' 2>/dev/null |
        grep -q "exceeded the maximum execution time"; then
      kind="timed out"; note 1
    elif [ "$conclusion" = failure ] || [ "$failed_steps" -gt 0 ]; then
      kind=failed; note 1
    elif [ "$newer" -gt 0 ]; then
      kind=superseded; note 2
    else
      kind=cancelled; note 2
    fi
    took=""
    if [ -n "$started" ] && [ -n "$completed" ] && [ "$ran" = yes ]; then
      took=" ($(( ($(date -u -j -f %Y-%m-%dT%H:%M:%SZ "$completed" +%s 2>/dev/null || date -u -d "$completed" +%s) \
        - $(date -u -j -f %Y-%m-%dT%H:%M:%SZ "$started" +%s 2>/dev/null || date -u -d "$started" +%s)) / 60 )) min)"
    fi
    printf '%-11s %s / %s%s\n' "$kind" "$name" "$job" "$took"
  done <<< "$jobs"
done <<< "$runs"

case $verdict in
  0) echo "all $passed jobs passed or were skipped" ;;
  1) echo "FAILED: a job failed or timed out" ;;
  2) echo "NOT A CODE FAILURE: nothing failed, but some jobs never ran or were cancelled ($passed passed)" ;;
  3) echo "still running ($passed passed so far)" ;;
esac
exit "$verdict"
