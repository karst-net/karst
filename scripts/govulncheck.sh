#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright the Karst contributors.
#
# Run govulncheck over the control plane and gate on the vulnerabilities that
# reach our build, at two levels.
#
# The stock action cannot express an exception, so this script names each
# exception individually instead of dropping the check in the component that
# holds every per-pair PSK.
#
# govulncheck sorts every finding into one of three levels:
#
#   * called    a vulnerable function is reachable from our code.
#   * imported  a vulnerable package is compiled into our binaries, but no
#               path to the vulnerable function was found.
#   * required  the module is in go.mod, but the vulnerable package is not
#               part of the build at all.
#
# Properties, all deliberate:
#
#   * Called and imported findings fail the build. Imported is the level that
#     used to pass silently: the code ships, and "not called" rests on
#     govulncheck's static call graph, which cannot see reflection, plugins or
#     a call added next week. These are actionable: the package is ours to
#     upgrade.
#
#   * Required-only findings are reported, as warnings and in the job summary,
#     but do not fail. The vulnerable package is not in any binary we build,
#     and in a 240-line go.mod inherited from upstream most of them sit in
#     modules nobody here can move. A gate that always fails is a gate that
#     gets switched off.
#
#   * A stale exception is itself a failure. When upstream fixes one of these,
#     the entry stops matching and CI says so, instead of carrying a
#     now-pointless exemption forever. An allowlist nobody revisits is how a
#     real vulnerability ends up permanently suppressed. An imported exception
#     that becomes called fails too: it needs its own, stronger entry.
#
# Usage: scripts/govulncheck.sh [dir]

set -uo pipefail

dir="${1:-server}"

# Vulnerability IDs we accept, each with the reason it cannot be fixed here.
# Keep one ID per line in a comment above the variable, with its reason.
#
# ALLOWED_CALLED: accepted even though our code calls the vulnerable symbol.
#
# (none right now — GO-2026-7067, a Moby Swarm overlay frame-injection flaw
# reached only through testcontainers-go's management/server/testutil use,
# stopped being reported as called and was removed 2026-12-16;
# GO-2026-4887/GO-2026-4883, Moby AuthZ-plugin flaws reached the same way,
# were removed 2026-11-27. Both per this script's own "a stale exception is
# itself a failure" rule above; if govulncheck flags any of them again, re-add
# with the reasoning in git history.)
ALLOWED_CALLED=""

# ALLOWED_IMPORTED: accepted while the vulnerable package is compiled in but
# no call path reaches it. Must not also be called.
#
# (none right now)
ALLOWED_IMPORTED=""

report="$(mktemp)"
trap 'rm -f "$report"' EXIT

( cd "$dir" && govulncheck -format json ./... ) > "$report"
status=$?
if [ "$status" -ne 0 ]; then
    echo "::error::govulncheck exited $status"
    tail -20 "$report"
    exit 1
fi
if [ ! -s "$report" ]; then
    echo "::error::govulncheck produced no output — nothing was scanned"
    exit 1
fi

ALLOWED_CALLED="$ALLOWED_CALLED" ALLOWED_IMPORTED="$ALLOWED_IMPORTED" \
    python3 - "$report" <<'PY'
import json, os, sys

decoder = json.JSONDecoder()
raw = open(sys.argv[1]).read().strip()
objs, i = [], 0
while i < len(raw):
    obj, i = decoder.raw_decode(raw, i)
    objs.append(obj)
    while i < len(raw) and raw[i] in " \n\t\r":
        i += 1

osv = {o["osv"]["id"]: o["osv"] for o in objs if "osv" in o}

# govulncheck emits a finding per level it reaches. The first frame of the
# trace says which: a function means called, a package means imported, a
# module alone means required.
RANK = {"required": 0, "imported": 1, "called": 2}
level, where = {}, {}
for o in objs:
    f = o.get("finding")
    if not f:
        continue
    top = (f.get("trace") or [{}])[0]
    if top.get("function"):
        lvl = "called"
    elif top.get("package"):
        lvl = "imported"
    else:
        lvl = "required"
    vid = f["osv"]
    if RANK[lvl] >= RANK.get(level.get(vid), -1):
        level[vid] = lvl
    mod = top.get("module", "?")
    found = top.get("version") or "?"
    fixed = f.get("fixed_version") or "none"
    where.setdefault(vid, set()).add((mod, found, fixed))

def ids(name):
    return set(os.environ[name].split())

allowed_called = ids("ALLOWED_CALLED")
allowed_imported = ids("ALLOWED_IMPORTED")
called = {v for v, l in level.items() if l == "called"}
imported = {v for v, l in level.items() if l == "imported"}
required = {v for v, l in level.items() if l == "required"}

def summary(vid):
    return (osv.get(vid, {}).get("summary") or "").strip()

def details(vid):
    for mod, found, fixed in sorted(where[vid]):
        print(f"    module: {mod}@{found} (fixed in: {fixed})")
    print(f"    https://pkg.go.dev/vuln/{vid}")

failed = False

for vid in sorted(called - allowed_called):
    failed = True
    note = (" It was allowlisted as imported only; called needs its own "
            "ALLOWED_CALLED entry." if vid in allowed_imported else "")
    print(f"::error::{vid} is called by our code — "
          f"{summary(vid).rstrip('.')}.{note}")
    details(vid)

for vid in sorted(imported - allowed_imported - allowed_called):
    failed = True
    print(f"::error::{vid} is in a package compiled into the control plane "
          f"(not called) — {summary(vid)}")
    details(vid)

for vid in sorted(required):
    print(f"::warning::{vid} is in a required module, but its package is not "
          f"built — {summary(vid)}")
    details(vid)

for vid in sorted(allowed_called - called):
    failed = True
    print(f"::error::{vid} is in ALLOWED_CALLED in scripts/govulncheck.sh but "
          "is no longer reported as called. Remove the exception.")

for vid in sorted(allowed_imported - imported):
    if vid in called:
        continue  # already reported above
    failed = True
    print(f"::error::{vid} is in ALLOWED_IMPORTED in scripts/govulncheck.sh "
          "but is no longer reported as imported. Remove the exception.")

summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
if summary_path:
    with open(summary_path, "a") as out:
        out.write("### govulncheck\n\n")
        out.write(f"Called: {len(called)} · imported: {len(imported)} · "
                  f"required only: {len(required)} · exceptions: "
                  f"{len(allowed_called) + len(allowed_imported)}\n\n")
        if level:
            out.write("| ID | Level | Module | Fixed in | Summary |\n")
            out.write("|---|---|---|---|---|\n")
            for vid in sorted(level, key=lambda v: (-RANK[level[v]], v)):
                for mod, found, fixed in sorted(where[vid]):
                    out.write(f"| [{vid}](https://pkg.go.dev/vuln/{vid}) | "
                              f"{level[vid]} | {mod}@{found} | {fixed} | "
                              f"{summary(vid).replace('|', '/')} |\n")

if failed:
    sys.exit(1)

print(f"govulncheck: no called or imported vulnerabilities outside the "
      f"{len(allowed_called) + len(allowed_imported)} documented exceptions; "
      f"{len(required)} in required-only modules (warnings above).")
PY
