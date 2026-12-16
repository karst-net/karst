// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { expect, test } from "vitest";
import type { AvenAllocation } from "@karst-net/api-client";
import { avenAllocationStatus, avenCapabilities, avenEgressChange, avenReplacementStatus, parseSubnets } from "./aven-allocation-status";

const allocation = (state: AvenAllocation["state"], extra: Partial<AvenAllocation> = {}): AvenAllocation => ({ name: "oregon", state, ...extra });

test("only ready is healthy; in-flight steps are unknown and teardown is a warning", () => {
  expect(avenAllocationStatus(allocation("ready")).state).toBe("healthy");
  for (const state of ["requested", "provisioning", "routing", "deprovisioned"] as const) {
    expect(avenAllocationStatus(allocation(state)).state).toBe("unknown");
  }
  expect(avenAllocationStatus(allocation("revoking")).state).toBe("warning");
  expect(avenAllocationStatus(allocation("deprovisioning")).state).toBe("warning");
});

test("a degraded aven is danger and says why", () => {
  const status = avenAllocationStatus(allocation("degraded", { failure_reason: "aven peer p1 has been offline since 2026-12-06T10:00:00Z" }));
  expect(status.state).toBe("danger");
  expect(status.label).toContain("offline since");
});

test("re-keying is a warning that counts its attempt", () => {
  const status = avenAllocationStatus(allocation("rekeying", { rekey_attempts: 2 }));
  expect(status.state).toBe("warning");
  expect(status.label).toContain("attempt 2 of 3");
});

test("a failure names its step and reason", () => {
  const status = avenAllocationStatus(allocation("failed", { failed_step: "provisioning", failure_reason: "did not enroll" }));
  expect(status.state).toBe("danger");
  expect(status.label).toContain("provisioning");
  expect(status.label).toContain("did not enroll");
});

test("capabilities read as the Avens page names them", () => {
  expect(avenCapabilities({ exit_v4: true, subnets: ["10.0.0.0/16"] })).toBe("IPv4 exit, 10.0.0.0/16");
  expect(avenCapabilities({})).toBe("—");
});

test("subnets split on commas, spaces and newlines", () => {
  expect(parseSubnets(" 10.0.0.0/16,10.1.0.0/16\nfd00::/64  ")).toEqual(["10.0.0.0/16", "10.1.0.0/16", "fd00::/64"]);
  expect(parseSubnets("")).toEqual([]);
});

test("no replacement in flight shows nothing extra", () => {
  expect(avenReplacementStatus(allocation("ready"))).toBeNull();
});

test("a replacement names its target and, while confirming, only what has been read", () => {
  const target = { desired_image: "ghcr.io/karst-net/karstd:v0.9.0" };
  expect(avenReplacementStatus(allocation("ready", { ...target, replacement_state: "admitting" }))?.label).toContain("to v0.9.0");
  expect(avenReplacementStatus(allocation("ready", { ...target, replacement_state: "confirming" }))?.label).not.toContain("(");
  const status = avenReplacementStatus(allocation("ready", { ...target, replacement_state: "confirming", replacement_traffic_quiet: false, replacement_devices_reached: 3, replacement_devices_online: 4 }));
  expect(status?.label).toContain("still carrying traffic");
  expect(status?.label).toContain("3 of 4 online devices updated");
});

test("a failed replacement is danger, names its step, and says the current node still serves", () => {
  const status = avenReplacementStatus(allocation("ready", { replacement_state: "failed", replacement_failed_step: "admitting", replacement_failure_reason: "did not forward" }));
  expect(status?.state).toBe("danger");
  expect(status?.label).toContain("at admitting: did not forward");
  expect(status?.label).toContain("keeps serving");
});

test("a version change keeps an egress address the allocation owns, and warns where there is none", () => {
  const kept = avenEgressChange({ egress_address: "203.0.113.7" });
  expect(kept.keeps).toBe(true);
  expect(kept.text).toContain("203.0.113.7");
  const changed = avenEgressChange({});
  expect(changed.keeps).toBe(false);
  expect(changed.text).toContain("egress IP will change");
});
