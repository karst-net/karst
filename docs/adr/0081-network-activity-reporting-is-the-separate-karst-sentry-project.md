<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0081: Network-activity reporting is the separate karst-sentry project, not a Karst feature

- **Status:** Accepted
- **Date:** 2026-12-20
- **Deciders:** Project owner
- **Related:** [ADR-0023](0023-declining-device-activity-visibility-for-account-owners.md)
  (declines account-owner activity visibility in Karst; unchanged by this
  ADR), [ADR-0024](0024-exit-node-routing-reconsiders-adr-0023.md) (exit-node
  recipe for SC-05), [ADR-0025](0025-dns-scoped-filtering-resolves-sc-06.md)
  (DNS-scoped filtering for SC-06), [ADR-0031](0031-managed-device-mode-reconsiders-adr-0024.md)
  (managed-device mode), [ADR-0055](0055-device-compliance-and-resource-access.md)
  (device compliance), `docs/CUSTOMER-SCENARIOS.md` SC-05, GitHub issue #150,
  [karst-net/karst-sentry](https://github.com/karst-net/karst-sentry)

---

## Context

ADR-0023 declined an account-owner activity-visibility feature in Karst,
and its Negative consequences say plainly what that leaves open: "A parent
who specifically wants a *report* of what a child visited, rather than a
filtering/logging resolver they configure themselves, does not get that
from Karst." ADR-0024 and ADR-0025 cover most of SC-05 and SC-06 by
combining features Karst already ships: an exit node the device's local
operator runs, and a filtering resolver scoped to a distribution group.
The SC-05 recipe has a second gap. Its visibility comes from the exit
node, so it needs a working PHREATIC tunnel. On a network that actively
blocks VPN traffic (school Wi-Fi filtering is the motivating case), the
tunnel cannot come up. The device then either fails closed (managed mode,
ADR-0031) or reaches the Internet without going through the exit node.
Either way, the exit node sees nothing.

**karst-sentry** is a separate prototype, built to cover both gaps
outside Karst:

- a macOS agent made of two Network Extensions (an `NEDNSProxyProvider`
  and an `NEFilterDataProvider`) plus a visible menu bar app. It
  correlates each flow with the DNS answer for its remote address on the
  device, and reports domain, remote address, port, protocol, bytes and
  duration. It never reports payloads, URLs or paths;
- a small collector (Go, SQLite) that takes batched reports over plain
  HTTPS with a bearer token for each device, and serves a dashboard to an
  administrator only.

It does not depend on Karst at all. The agent has no Karst library
dependency and does not route its reports through a tunnel. The collector
runs on its own Docker network, with its own administrator credential,
and does not depend on Karst's Keycloak, console or control-plane
network.

The question this ADR answers is where that work lives and how Karst's
documentation refers to it.

## Decision

**karst-sentry stays a separate project in its own repository
([karst-net/karst-sentry](https://github.com/karst-net/karst-sentry)),
with its own release cadence and its own threat model. Karst's
documentation points to it for the reporting gap ADR-0023 names. It is
not a Karst component, dependency or feature.**

Concretely:

1. **ADR-0023's decision stands.** This ADR does not reconsider it.
   Karst still does not surface a device's browsing or connection
   activity to its account owner. `karstd`, KarstDNS, the audit log
   (UC-10) and the compliance evidence path (ADR-0055) gain no new
   observation point, and no Karst role gains a new capability.
2. **Karst's docs point to it plainly and stay neutral.** SC-05,
   ADR-0023 and THREAT-MODEL §7 name karst-sentry as the separate
   project for someone who wants a report. They state its status
   honestly: an unreviewed prototype, macOS only, not maintained or
   supported as part of Karst, and not covered by Karst's security
   claims or review.
3. **No shared code, credentials or network.** Neither project depends
   on the other at build time or at run time. Running the collector on
   the same host as Karst's control plane (as a separate Nomad job) is
   an operator's deployment choice, not an integration.
4. **Any future integration gets its own ADR.** Examples: letting the
   collector accept a device assertion signed by Karst instead of its
   own bearer token, or shipping its extensions inside `Karst.app`. That
   ADR must meet ADR-0023's "Reconsider if" bar first: a guardian
   account model separate from the enterprise administrator role, with
   disclosure and consent designed in.

### Why karst-sentry does not meet ADR-0023's bar

karst-sentry's own threat model says the device's user cannot see the
collected data on the device. The app shows only that reporting is
active, never what was reported. Its transparency comes from publishing
the source and the threat model, not from disclosure inside the product.
That is a defensible choice for a standalone tool its operator chooses to
deploy. It is exactly the asymmetry ADR-0023 kept out of Karst's identity
model. Keeping the projects separate means each one makes the call that
fits its own premise. Karst does not inherit a monitoring capability, and
karst-sentry does not inherit Karst's enterprise administrator role as
its consent model.

### Alternatives rejected

- **Move karst-sentry into the Karst monorepo as a component.**
  Rejected. It would add, by repository and release, the capability
  ADR-0023 declined, without the guardian model that ADR requires. It
  would tie Karst's beta, its pending external cryptographic review and
  its privacy positioning to an unreviewed monitoring agent. It would
  also put a 2k-line prototype behind Karst's full CI matrix, and Karst
  behind the prototype's churn. The two codebases share nothing today.
- **Build the observation into `karstd` or `KarstPacketTunnel`.**
  Rejected for ADR-0023's reasons. It would also fail the motivating
  case: an agent that relies on Karst's tunnel or its process lifetime
  gives nothing on a network that blocks the tunnel.
- **Carry activity reports over Karst's audit log or compliance
  evidence path.** Rejected. ADR-0023 already rejected reusing the audit
  log because it would silently change what "audit access" means
  account-wide. Compliance evidence (ADR-0055) is a posture signal the
  server evaluates for access decisions. Activity history in that pipe
  would change what it means in the same way.
- **Keep it separate and don't mention it in Karst's docs.** Rejected.
  `docs/CUSTOMER-SCENARIOS.md` commits to stating honestly whether a
  scenario is a decline, a recipe or a gap. Once a separate project
  exists for the gap, leaving it out would hide something a reader asking
  SC-05 wants to know.

---

## Consequences

### Positive

- The SC-05 gap that ADR-0023 says it leaves open now has a named place
  to go, including the networks that block VPNs, where ADR-0024's recipe
  doesn't work.
- Karst's authority model, observation surface and Apple entitlements
  are unchanged: no content-filter or DNS-proxy entitlement for
  `Karst.app`.
- Each project's threat model is about one thing and can be reviewed on
  its own.

### Negative

- **A reference is still an association.** karst-sentry lives in the
  same GitHub org and carries the `karst-` prefix, and Karst's docs now
  link to it. Readers may assume Karst reviews or vouches for it. The
  docs say plainly that it doesn't, but the prefix still suggests
  otherwise.
- **Running both on one Mac is untested.** karst-sentry's DNS proxy and
  KarstDNS's host DNS integration can both be active on the same Mac.
  Whether they coexist correctly (precedence, split domains, the mesh
  zone) hasn't been checked. Until it is, the docs can't promise the two
  work together.
- **Duplicate machinery.** karst-sentry does its own device enrollment,
  token handling and administrator authentication, which Karst already
  does more carefully. That's accepted to keep the two decoupled.

### Reconsider if

- Karst adopts the guardian account model ADR-0023 describes. Merging,
  or integrating more closely, would then need its own ADR.
- karst-sentry changes premise in a way that makes the reference
  misleading. For example, it starts depending on Karst, or it starts
  capturing more than its threat model states. Karst's docs should then
  drop the reference or change it.
- karst-sentry is abandoned. The docs should then go back to describing
  SC-05's reporting case as an open gap.
