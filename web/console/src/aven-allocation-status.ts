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

/** #687's make-before-break version replacement, as a second status line.
 * null means none is in flight. Nothing is said about a confirming reading
 * until it has been taken, so a missing one never shows as zero. */
export function avenReplacementStatus(allocation: AvenAllocation): { state: StatusState; label: string } | null {
  const target = allocation.desired_image ? ` to ${allocation.desired_image.split(":").pop()}` : "";
  switch (allocation.replacement_state) {
    case undefined: return null;
    case "provisioning": return { state: "unknown", label: `Changing version${target}: launching the new node` };
    case "enrolling": return { state: "unknown", label: `Changing version${target}: waiting for the new node to enroll` };
    case "admitting": return { state: "unknown", label: `Changing version${target}: waiting for the new node to forward — clients still use the current one` };
    case "advertising": return { state: "unknown", label: `Changing version${target}: moving clients to the new node` };
    case "confirming": return { state: "unknown", label: `Changing version${target}: moving clients to the new node${confirming(allocation)}` };
    case "retiring": return { state: "warning", label: `Changing version${target}: removing the previous node` };
    case "destroying": return { state: "warning", label: `Changing version${target}: destroying the previous instance` };
    case "failed": return { state: "danger", label: `Version change failed${allocation.replacement_failed_step ? ` at ${allocation.replacement_failed_step}` : ""}: ${allocation.replacement_failure_reason || "no reason reported"}. The current node keeps serving.` };
    default: return { state: "unknown", label: allocation.replacement_state };
  }
}

function confirming(allocation: AvenAllocation): string {
  const parts: string[] = [];
  if (allocation.replacement_traffic_quiet !== undefined) {
    parts.push(allocation.replacement_traffic_quiet ? "previous node idle" : "previous node still carrying traffic");
  }
  if (allocation.replacement_devices_online !== undefined) {
    const online = allocation.replacement_devices_online;
    parts.push(`${allocation.replacement_devices_reached ?? 0} of ${online} online ${online === 1 ? "device" : "devices"} updated`);
  }
  return parts.length ? ` (${parts.join(", ")})` : "";
}

/** #688: what a version change does to the exit's egress IP. Where the
 * allocation owns its egress address (an Elastic IP on AWS), it moves to
 * the new node and stays the same; anywhere else the new node has its own,
 * and anything keyed on the current IP (a pinned_egress_ip, a remote
 * allowlist) has to be updated. */
export function avenEgressChange(allocation: Pick<AvenAllocation, "egress_address">): { keeps: boolean; text: string } {
  if (allocation.egress_address) {
    return { keeps: true, text: `The exit keeps its egress IP, ${allocation.egress_address}: it moves to the new node when clients do. Connections through the current node are reset once at that moment.` };
  }
  return { keeps: false, text: "This exit's egress IP will change: the new node gets a public address of its own. Update any pinned egress IP or remote allowlist that names the current one." };
}
