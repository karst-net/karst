// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { expect, test } from "vitest";
import type { InfrastructureConnection, InfrastructureConnectionPlacement } from "@karst-net/api-client";
import { placementAllows, placementSummary } from "./placements";

const placement = (location: string, aven: boolean): InfrastructureConnectionPlacement => ({
  location, region: "us-west-2", cluster_arn: "c", execution_role_arn: "r", cpu: "256", memory: "512", log_group: "l",
  subnet_id: "s", security_group_ids: ["sg"], compute_type: aven ? "ec2" : "fargate", aven_capable: aven, created_at: "2026-12-06T00:00:00Z",
});
const aws = (...placements: InfrastructureConnectionPlacement[]): InfrastructureConnection =>
  ({ id: "c1", type: "aws", mode: "read_write", created_at: "2026-12-06T00:00:00Z", supports_allocation: true, placements });

test("an AWS connection offers only its placements' locations, and avens only where the server says it can place one", () => {
  const connection = aws(placement("us-west-2-den-1", true), placement("us-east-1", false));
  expect(placementAllows(connection, "us-west-2-den-1", true)).toBe(true);
  expect(placementAllows(connection, "us-west-2", false)).toBe(false);
  expect(placementAllows(connection, "us-east-1", false)).toBe(true);
  expect(placementAllows(connection, "us-east-1", true)).toBe(false);
  expect(placementSummary(connection, false)).toBe(", us-west-2-den-1, us-east-1");
  expect(placementSummary(connection, true)).toBe(", us-west-2-den-1");
});

test("an unresolved placement serves any location; no placement serves none", () => {
  expect(placementAllows(aws(placement("", true)), "eu-west-1", true)).toBe(true);
  expect(placementAllows(aws(), "us-west-2", false)).toBe(false);
  expect(placementSummary(aws(), true)).toBe(", no placement for avens");
});

test("a Fargate placement takes an aven when the server says so (#768)", () => {
  const fargate: InfrastructureConnectionPlacement = { ...placement("us-east-1", true), compute_type: "fargate" };
  expect(placementAllows(aws(fargate), "us-east-1", true)).toBe(true);
  expect(placementSummary(aws(fargate), true)).toBe(", us-east-1");
});

test("other connection types are not filtered", () => {
  const nomad = { id: "n", type: "nomad", mode: "read_write", created_at: "", supports_allocation: true } as InfrastructureConnection;
  expect(placementAllows(nomad, "anywhere", true)).toBe(true);
  expect(placementSummary(nomad, true)).toBe("");
});
