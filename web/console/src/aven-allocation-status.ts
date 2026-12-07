// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import type { StatusState } from "@karst-net/ui";
import type { AvenAllocation } from "@karst-net/api-client";

/** ADR-0071's state machine as a plain status label, the way
 * estavelle-allocation-status.ts renders an estavelle allocation's. */
export function avenAllocationStatus(allocation: AvenAllocation): { state: StatusState; label: string } {
  switch (allocation.state) {
    case "ready": return { state: "healthy", label: "Ready" };
    case "degraded": return { state: "danger", label: `Offline: ${allocation.failure_reason || "the aven's peer is not connected"}` };
    case "rekeying": return { state: "warning", label: `Re-keying (attempt ${allocation.rekey_attempts ?? 1} of 3) — restarting the node with a fresh identity` };
    case "requested": return { state: "unknown", label: "Requested" };
    case "provisioning": return { state: "unknown", label: "Launching — waiting for the node to enroll" };
    case "routing": return { state: "unknown", label: "Enrolled — offering routes" };
    case "revoking": return { state: "warning", label: "Withdrawing routes" };
    case "deprovisioning": return { state: "warning", label: "Destroying the instance" };
    case "deprovisioned": return { state: "unknown", label: "Deprovisioned" };
    case "failed": return { state: "danger", label: `Failed${allocation.failed_step ? ` at ${allocation.failed_step}` : ""}: ${allocation.failure_reason || "no reason reported"}` };
    default: return { state: "unknown", label: allocation.state ?? "Unknown" };
  }
}

/** What the aven offers, in the words the Avens page already uses. */
export function avenCapabilities(allocation: Pick<AvenAllocation, "exit_v4" | "exit_v6" | "subnets">): string {
  const parts: string[] = [];
  if (allocation.exit_v4) parts.push("IPv4 exit");
  if (allocation.exit_v6) parts.push("IPv6 exit");
  for (const subnet of allocation.subnets ?? []) parts.push(subnet);
  return parts.join(", ") || "—";
}

/** Splits the subnet field (commas, spaces or newlines) into CIDRs. Format is
 * checked by the server, which also refuses a default route here. */
export function parseSubnets(text: string): string[] {
  return text.split(/[\s,]+/).map(part => part.trim()).filter(Boolean);
}
