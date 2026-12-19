// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import type { InfrastructureConnection } from "@karst-net/api-client";

/** Whether an allocation may be requested at location on this connection
 *  (ADR-0072), as the server's own Create check decides: an AWS connection
 *  needs a placement there (or an unresolved one, which serves any
 *  location), and an aven needs that placement to take one, which every
 *  placement does since avens became EC2 instances of their own (#768).
 *  Other types have no placements and are not filtered here. */
export function placementAllows(connection: InfrastructureConnection | undefined, location: string, aven: boolean): boolean {
  if (connection?.type !== "aws") return true;
  const placements = connection.placements ?? [];
  const placement = placements.find((p) => p.location === location) ?? placements.find((p) => !p.location);
  return Boolean(placement && (!aven || placement.aven_capable));
}

/** The locations a connection launches in, for its picker label: ", us-east-1, us-west-2". */
export function placementSummary(connection: InfrastructureConnection, aven: boolean): string {
  if (connection.type !== "aws") return "";
  const placements = (connection.placements ?? []).filter((p) => !aven || p.aven_capable);
  if (placements.length === 0) return aven ? ", no placement for avens" : ", no placements";
  return ", " + placements.map((p) => p.location || "unresolved").join(", ");
}
