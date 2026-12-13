<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0079: The NOC keeps a day of CPU, memory and network samples for min/max/mean trends

- **Status:** Accepted
- **Date:** 2026-12-12
- **Related:** ADR-0047 (NOC telemetry time-series and delivery — narrowed by
  this ADR), ADR-0078 (the channel the samples arrive on), #241 (NOC view)

---

## Context

ADR-0047 assigned history to an operator's own Prometheus, reached through a
proxy, and left the NOC with the latest snapshot only. In practice the
snapshot alone is not enough to tell a spike from a steady load, and the
Prometheus proxy is not built. ADR-0078 already delivers CPU, memory and a
byte counter from every estavelle and aven on every tick.

## Decision

The control plane keeps the last **24 hours** of those samples in its own
database (`karst_metric_samples`) and the NOC reports **min, max and mean**
of CPU, memory and network rate over **5 minutes, 30 minutes, 4 hours and
1 day**, ending now.

- One row per report per component, stamped with the **server's receipt
  time**, never a time the reporter claims. Expired rows are deleted
  opportunistically (at most every five minutes); no downsampling is needed
  at this volume.
- Network rate is derived from the cumulative byte counter as bytes/second
  between consecutive samples. The first sample, a counter that went
  backwards (a restart) and a zero interval produce no rate rather than a
  wrong one.
- A metric with no sample in a window is absent from the response, never 0.
  Each statistic carries its sample count `n`, so a window that has barely
  filled can be told from a full one.
- An aven group served by several routes merges its routes' series: CPU and
  memory take the element-wise maximum (they are per machine, like the live
  figure), the network rate is summed (like the group's byte counter).
- The **control plane** has no peer to report for it, so it samples its own
  process from `/proc` once a minute under a deployment-wide account, and the
  marker reports itself confirmed because it is answering the request.
  **Bedrock** is not a separate process, so it has no CPU or memory of its
  own. It reports its own state instead: mode, quorum against the number of
  authorities, ledger head, covered and uncovered devices, as label/value
  `details`, plus an `alert` that raises its marker -- warning when it is on
  with no ledger or fewer authorities than the quorum, or has uncovered
  devices while advisory; critical when it is enforcing with uncovered
  devices, who would be cut off. Switched off, its health is `off` (shown as
  "Off", grey, never "Unknown") and it never alerts, but it still lists its
  ledger and how many devices enforcing would cut off. The NOC table shows
  its CPU and memory as running in the control plane rather than as missing.
- Components declared at the same place are fanned out on a small circle
  (sized in screen pixels, redrawn on zoom) so each shows and can be clicked,
  instead of only the top marker being reachable.
- The map's marker colour is the worst of the component's admission health,
  its own alert and its CPU and memory level (green below 70%, yellow from 70%, red from
  90%). Network has no capacity to measure against, so it is displayed but
  never colours a marker.

## Consequences

- Trends survive control restarts and deploys, which an in-memory ring would
  not.
- The database grows by one small row per component per minute, bounded at a
  day. A deployment that wants longer history or rate queries still uses its
  own Prometheus; this ADR does not replace that plan, only stops the NOC
  waiting on it for the headline gauges.
