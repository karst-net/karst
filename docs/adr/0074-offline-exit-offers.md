<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0074: Keep offering an exit whose avens are offline, marked offline

- **Status:** Proposed
- **Date:** 2026-12-08
- **Deciders:** Project owner (issue #629)
- **Related:** [#629](https://github.com/karst-net/karst/issues/629), [#626](https://github.com/karst-net/karst/issues/626) / #628, [#609](https://github.com/karst-net/karst/issues/609) / #614, ADR-0068

---

## Context

A client that selects an exit expects its traffic to leave through that
exit or not at all. #614 (macOS) and #628 (Linux) made that true while the
exit is **offered** but its session is not up yet: the exit's default route
goes into the tunnel at selection, and traffic is dropped until the session
is up.

One path still leaks. When every aven behind an exit route loses its control
session (a crash, lost network, a deleted instance), control drops them from
the route's candidates (`excludeOfflineGateways` in
`control/routes.go`), and with no candidates left the offer disappears from
every recipient's netmap. A recipient that selected the exit then finds no
matching offer, and:

- **Linux:** `reconcile_exit` calls `policy.disable()`;
- **macOS:** `selectedExitPrefixes` returns nothing and the provider removes
  the default route.

Traffic leaves from the host's own address until the offer returns, while
the user still has the exit selected. For a user who picked an exit to hide
their egress address, that is exactly the failure they chose the exit to
avoid.

Constraints:

- **Control does not know who selected what, and must not.** Exit consent is
  client-owned and local (the recovery table in
  `docs/subnet-routers-and-exit-nodes.md`, §3.2's consent boundary). The
  netmap request carries no selection, and adding one would publish every
  user's exit choice to control.
- **The wire cannot tell "offline for now" from "gone for good".** Today a
  withdrawn offer is how an operator's *delete* or *disable* reaches
  recipients, and also how an offline aven does. Any client-only rule that
  fails closed on absence also fails closed on deletion.
- **Older clients must not misread a new signal.** An offer they do not
  understand as offline would look like an ordinary, available exit.

## Decision

Control keeps offering an exit route whose candidates are all offline, with
a new flag saying so, to nodes that declare they understand it. Clients treat
an offline exit like any other offered exit: a selected one fails closed. An
operator's delete or disable still withdraws the offer, as today.

### 1. Wire

`KarstRouteOffer` gains:

```proto
// True when every aven behind this route currently holds no control
// session. Only ever set on a KARST_ROUTE_KIND_EXIT offer with role
// RECIPIENT, and only to a node declaring exit_availability_schema >= 1.
bool aven_offline = 11;
```

`KarstNetmapRequest` gains an additive declaration, the same pattern as
`dns_zone_affinity_schema`:

```proto
// 1 means this node understands KarstRouteOffer.aven_offline. A server MUST
// NOT send an offline offer to a node declaring less than 1; such a node
// keeps today's behavior (the offer is withdrawn).
uint32 exit_availability_schema = 14;
```

### 2. Control

In the netmap build, for a recipient that declares
`exit_availability_schema >= 1`:

- For each **exit** route (prefix `/0`), if at least one candidate aven holds
  a live control session, behave exactly as today: offer only the connected
  candidates.
- If **no** candidate is connected, keep every candidate in the offer with
  `aven_offline = true`, instead of withdrawing it.
- Subnet routes are unchanged: offline candidates are still excluded.
- A disabled or deleted route is never offered, offline or not. That remains
  how an operator withdraws an exit.

For a node declaring less than 1, nothing changes.

### 3. Clients

- **Selection and routing.** An offline exit offer counts as offered.
  A selected one keeps its default route in the tunnel, so traffic fails
  closed until an aven reconnects. No other routing change is needed: Linux
  already activates the policy without waiting for the session (#628), and
  the macOS provider keys on the offer being present (#614).
- **Status.** `exit_route_active` stays `false`, since no peer is
  established. The routing report and `karst aven exit list` show the offer
  as `offline`, and the macOS menu labels it the same way, so a user can see
  why nothing flows and choose `karst aven exit disable`.
- **Consent is unchanged.** An offline offer is inert for a client that has
  not selected it. Selecting an offline exit is allowed and fails closed at
  once; the CLI says it is offline.
- **Withdrawal is unchanged.** When the offer disappears (deleted or
  disabled), the selection goes dormant and traffic leaves directly, as
  today. That is now only ever the result of an operator's action.

### Alternatives rejected

- **Fail closed whenever a selection exists but its offer is absent
  (client-only).** No wire change, but deleting or disabling an exit route
  would then block every user who had selected it until each ran
  `karst aven exit disable`, and the console cannot even say who they are.
  A routine operator action should not cut users off.
- **Keep the current behavior and make it loud.** Status, menu and console
  could say "exit unavailable, traffic is leaving directly", but the traffic
  still leaks. A warning after the fact does not protect a user who picked
  the exit to hide their address.
- **Report each node's selection to control, and keep offering only the
  selected exit.** Narrower on the wire, but it publishes every user's exit
  choice to control and breaks the client-owned consent boundary.
- **Keep offering for a grace period, then withdraw.** A bounded leak is
  still a leak, just later. Any fixed period is wrong for someone.
- **Extend the same treatment to subnet routes.** Out of scope: a subnet's
  traffic has no direct path that exposes the user the way a default route
  does, and keeping offline subnet offers would change HA behavior that
  ADR-0068 and the failover row rely on.

---

## Consequences

### Positive

- A selected exit no longer leaks when its avens go offline, on Linux or
  macOS. With #614 and #628 that closes every path except an operator
  deliberately withdrawing the exit.
- Control learns nothing new about users: the flag goes to every recipient
  of the route, selected or not.
- Less churn: an aven that flaps no longer makes the offer disappear and
  reappear in every recipient's netmap.
- Users can see the difference between "my exit is offline" and "my exit was
  removed".

### Negative

- **A wire and schema change** on both sides (proto, control, karstd, the
  macOS menu), and a compatibility declaration to carry forever.
- **Old clients keep leaking** until they upgrade: they never get the flag,
  so the offer is still withdrawn for them.
- **An exit whose avens are gone for good but whose route was never deleted
  blocks its users** until an operator deletes the route or each user
  disables the exit. Aven deprovisioning already deletes its routes
  (ADR-0071), so this needs a route pointing at hand-managed avens that were
  removed without cleaning up.
- Deleting or disabling an exit route still sends its users' traffic
  direct. That is deliberate, but the console should say so when an operator
  does it.

### Reconsider if

- Clients start reporting their selection to control for some other reason;
  then keeping only the selected exit offered would be narrower.
- Users need deletion to fail closed too, which would mean distinguishing
  "disabled" from "deleted" on the wire.
- Subnet routes grow a leak of the same shape.
