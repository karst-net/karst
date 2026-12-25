#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright the Karst contributors.
#
# Holds .gitleaksignore to the one shape it exists for: a reviewed finding in
# prose under docs/, in one named commit. gitleaks itself accepts more than
# that, and the extra forms are exactly the ones that would hide a real
# secret later:
#
#   - a *global* fingerprint (`file:rule:line`, no commit) matches that rule
#     on that line in every commit and in the working tree, so a key pasted
#     onto that line next month would be skipped too;
#   - a fingerprint for any path outside docs/ suppresses a finding in code,
#     where a hit is never prose and is never waved through.
#
# A commit fingerprint names one commit by its full SHA, so it can only ever
# match content that has already been reviewed. New commits are scanned as
# before. See the header of .gitleaksignore for when to use it.
#
# Usage: scripts/check-gitleaksignore.sh [path]   (default: .gitleaksignore)
set -euo pipefail

file="${1:-.gitleaksignore}"
[ -f "$file" ] || { echo "no $file; nothing to check"; exit 0; }

fail=0
n=0
lineno=0
while IFS= read -r raw || [ -n "$raw" ]; do
  lineno=$((lineno + 1))
  # Same trimming and comment rule gitleaks applies (detect.AddGitleaksIgnore).
  line="${raw#"${raw%%[![:space:]]*}"}"
  line="${line%"${line##*[![:space:]]}"}"
  case "$line" in ''|'#'*) continue ;; esac
  n=$((n + 1))
  # commit:file:rule-id:start-line, with the file under docs/. File paths
  # here contain no colon, so four fields is the whole fingerprint.
  if [[ "$line" =~ ^[0-9a-f]{40}:docs/[^:]+:[A-Za-z0-9_.-]+:[0-9]+$ ]]; then
    continue
  fi
  echo "::error file=$file,line=$lineno::not a commit fingerprint under docs/: $line"
  fail=1
done < "$file"

if [ "$fail" -ne 0 ]; then
  echo "Only 'commit:docs/<path>:rule-id:line' entries are accepted. See the header of $file." >&2
  exit 1
fi
echo "$file: $n fingerprint(s), all commit-scoped under docs/"
