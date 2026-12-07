// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { expect, test } from "vitest";
import type { AvenAllocation } from "@karst-net/api-client";
import { avenAllocationStatus, avenCapabilities, parseSubnets } from "./aven-allocation-status";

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
