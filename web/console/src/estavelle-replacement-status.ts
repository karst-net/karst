// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import type { StatusState } from "@karst-net/ui";
import type { EstavelleAllocation } from "@karst-net/api-client";

/** Issue #560's zero-downtime version replacement, rendered the same plain-
 * label way estavelle-allocation-status.ts renders the main state machine --
 * null means no replacement is in flight, which the caller treats as
 * "nothing extra to show" rather than rendering an empty badge. */
export function replacementStatus(allocation: EstavelleAllocation): { state: StatusState; label: string } | null {
  switch (allocation.replacement_state) {
    case undefined:
      return null;
    case "provisioning": return { state: "unknown", label: `Creating replacement (${allocation.desired_image})` };
    case "admitting": return { state: "unknown", label: "Waiting for replacement to admit" };
    case "advertising": return { state: "unknown", label: "Moving clients to the replacement" };
    case "confirming": return { state: "unknown", label: `Moving clients to the replacement${progress(allocation)}` };
    case "retiring": return { state: "warning", label: `Retiring previous instance${stragglers(allocation)}` };
    case "draining": return { state: "warning", label: "Draining previous instance" };
    case "destroying": return { state: "warning", label: "Removing previous instance" };
    case "failed": return { state: "danger", label: `Replacement failed${allocation.replacement_failed_step ? ` at ${allocation.replacement_failed_step}` : ""}: ${allocation.replacement_failure_reason || "no reason reported"}` };
    default: return { state: "unknown", label: allocation.replacement_state };
  }
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** ADR-0080's confirming step: what is left on the previous instance, and how
 * far its retirement has reached. Nothing is said about either until it has
 * been read, so a missing reading never shows as zero. */
function progress(allocation: EstavelleAllocation): string {
  const parts: string[] = [];
  if (allocation.replacement_clients_remaining !== undefined) {
    parts.push(`${plural(allocation.replacement_clients_remaining, "client", "clients")} remaining`);
  }
  if (allocation.replacement_devices_online !== undefined) {
    parts.push(`${allocation.replacement_devices_reached ?? 0} of ${plural(allocation.replacement_devices_online, "online device", "online devices")} updated`);
  }
  return parts.length ? `: ${parts.join(", ")}` : "";
}

/** A replacement that ran out its confirm deadline retires the previous
 * instance anyway; say who was still on it rather than hide them. */
function stragglers(allocation: EstavelleAllocation): string {
  const left = allocation.replacement_clients_remaining ?? 0;
  return left > 0 ? ` (${plural(left, "client", "clients")} had not moved)` : "";
}
