#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
#
# Re-run a failed workflow run when the only thing wrong with it is that
# GitHub never found a runner for some of its jobs.
#
#   scripts/rerun-runner-misses.sh <run-id>
#
# macOS arm64 runners have capacity limits. When none frees up, GitHub
# cancels the waiting job with no step run and the annotation "The job was
# not acquired by Runner of type hosted even after multiple attempts", and
# the run as a whole concludes `failure` even when every other job passed.
# That says nothing about the code, and a re-run of the cancelled jobs has
# passed every time it was tried. `.github/workflows/rerun-runner-misses.yml`
# calls this when a run on main fails, so main goes back to green on its own.
#
# It re-runs only when **every** job that did not pass or get skipped is such
# a miss: cancelled, no runner, no step started, and that annotation. Any job
# that ran and failed, or ran past its `timeout-minutes` (which GitHub also
# reports as cancelled, but with a runner and steps), leaves the run alone,
# so a real macOS failure stays red.
#
# A push run is re-run only while its commit is still the tip of its branch.
# CI and the deliverables cancel in-progress runs in the same concurrency
# group, and the Swift workflows keep a single pending run per group, so a
# re-run of an older commit could cancel or displace the run for a newer one.
# The newer run checks the newer code anyway.
#
# Set DRY_RUN=1 to print the decision without re-running anything.
#
# Exit status: 0 re-run requested, or nothing to do; non-zero on an API error.
# Needs gh (authenticated) and jq.
set -euo pipefail

repo=${GITHUB_REPOSITORY:-karst-net/karst}
run_id=${1:?usage: rerun-runner-misses.sh <run-id>}
[[ $run_id =~ ^[0-9]+$ ]] || { echo "::error::not a run id: $run_id"; exit 64; }

run=$(gh api "repos/$repo/actions/runs/$run_id")
name=$(jq -r .name <<<"$run")
event=$(jq -r .event <<<"$run")
branch=$(jq -r .head_branch <<<"$run")
sha=$(jq -r .head_sha <<<"$run")
attempt=$(jq -r .run_attempt <<<"$run")
conclusion=$(jq -r '.conclusion // "-"' <<<"$run")

skip() { echo "not re-running $name run $run_id (attempt $attempt): $*"; exit 0; }

[ "$conclusion" = failure ] || skip "concluded $conclusion, not failure"

if [ "$event" = push ]; then
  tip=$(gh api "repos/$repo/git/ref/heads/$branch" -q .object.sha)
  [ "$tip" = "$sha" ] || skip "$branch has moved on from ${sha:0:7} to ${tip:0:7}"
fi

# The attempt's own jobs, not the latest attempt's: they are the same here,
# but naming the attempt keeps the decision about the run that failed.
jobs='[]'
page=1
while :; do
  batch=$(gh api "repos/$repo/actions/runs/$run_id/attempts/$attempt/jobs?per_page=100&page=$page" -q .jobs)
  jobs=$(jq -s 'add' <(printf '%s' "$jobs") <(printf '%s' "$batch"))
  [ "$(jq length <<<"$batch")" -eq 100 ] || break
  page=$((page + 1))
done

# Every job that did not pass: id, name, conclusion, runner, steps started.
not_passed=$(jq -r '.[]
  | select((.conclusion // "-") as $c | ["success", "skipped", "neutral"] | index($c) | not)
  | [.id, .name, (.conclusion // .status), (.runner_name // ""),
     ([.steps[]? | select(.status != "queued")] | length)]
  | map(tostring) | join("\u001f")' <<<"$jobs")
[ -n "$not_passed" ] || skip "no job failed (the run failed for another reason)"

misses=0
while IFS=$'\x1f' read -r id job job_conclusion runner started_steps; do
  [ -n "$id" ] || continue
  if [ "$job_conclusion" != cancelled ] || [ -n "$runner" ] || [ "$started_steps" -gt 0 ]; then
    skip "'$job' ran and ended $job_conclusion"
  fi
  # Read whole before matching: `grep -q` stops early, and under pipefail
  # the writer's broken pipe would read as "no such annotation".
  annotations=$(gh api "repos/$repo/check-runs/$id/annotations" -q '.[].message')
  if ! grep -q "was not acquired by Runner" <<<"$annotations"; then
    skip "'$job' was cancelled before it ran, but not for want of a runner"
  fi
  echo "no runner: $job"
  misses=$((misses + 1))
done <<< "$not_passed"

if [ "${DRY_RUN:-0}" = 1 ]; then
  echo "would re-run $name run $run_id (attempt $attempt): $misses job(s) never got a runner"
  exit 0
fi
gh api -X POST "repos/$repo/actions/runs/$run_id/rerun-failed-jobs" >/dev/null
echo "::notice::re-running $name run $run_id (attempt $attempt): $misses job(s) never got a runner"
