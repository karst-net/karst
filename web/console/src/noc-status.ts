// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import type { NocComponent } from "@karst-net/api-client";

// Traffic-light thresholds for the resource gauges, in percent of this
// process's own CPU / the host's memory. Network has no capacity to measure
// against yet (ADR-0047 §3), so it is shown as a figure but never colours a
// marker.
export const warnAtPercent = 70;
export const dangerAtPercent = 90;

export type Level = "healthy" | "warning" | "danger" | "unknown";
const levelRank: Record<Level, number> = { unknown: -1, healthy: 0, warning: 1, danger: 2 };

export const loadLevel = (value?: number | null): Level | undefined =>
  value == null ? undefined : value >= dangerAtPercent ? "danger" : value >= warnAtPercent ? "warning" : "healthy";

// One colour per component: the worst of its admission health and its
// CPU/memory level. A signal that is missing (no health, no sample) is left
// out rather than counted as bad; only a component with no signal at all is
// grey.
export function componentLevel(component: NocComponent): Level {
  const signals: Level[] = [];
  if (component.health === "confirmed") signals.push("healthy");
  else if (component.health === "stale") signals.push("warning");
  // An alert is the component saying its own state is wrong even though it
  // answers (Bedrock enforcing with devices it would cut off).
  if (component.alert === "critical") signals.push("danger");
  else if (component.alert === "warning") signals.push("warning");
  for (const value of [component.cpu_percent, component.mem_percent]) {
    const level = loadLevel(value);
    if (level) signals.push(level);
  }
  return signals.reduce<Level>((worst, level) => levelRank[level] > levelRank[worst] ? level : worst, "unknown");
}
