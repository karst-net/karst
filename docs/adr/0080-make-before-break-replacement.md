<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0080: Replace Estavelles and Avens make-before-break: stand up, health-check, advertise, confirm, then tear down

- **Status:** Proposed
- **Date:** 2026-12-13
- **Deciders:** Project owner
- **Related:** #560 / #563 (Estavelle version replacement), ADR-0063,
  ADR-0067, ADR-0071 (Aven allocation; "Version replacement" deferred),
  ADR-0074 (offline exit offers, consent boundary), #591 (exit selection by
  route), `spec/ponor-v1.md` §7.6. Implementation issues: #681, #682, #683,
  #684, #685, #686, #687, #688, #690, #691.

---

## Context

Estavelles and Avens run on elastic cloud capacity. Replacing one (for a
version upgrade, a host change or a re-key) can always add the new instance
before removing the old one. The current flows don't take full advantage of
that.

**Estavelles (#563).** "Change version" stands up a new instance and admits
it (registered, fresh telemetry, one 25 s roster cycle), then **drains the old
instance by stopping it**, then destroys and deenrolls it. Stopping sends
Ponor `Restarting(reconnect_in_ms = 2000, try_for_ms = 60000)`
(`bins/karst-estavelle/src/server.rs`), which tells homed clients to come back
to the *same* address. karstd doesn't hold failures against a restarting
relay for that window (`home::Restart::in_grace`), its backoff keeps doubling
toward `RELAY_BACKOFF_MAX` (60 s) during it, and it leaves only after
`HOME_RELAY_ATTEMPTS` (3) counted failures or once the registry stops listing
the relay. The relay is deenrolled only after it's destroyed, and nodes poll
the netmap every 60 s (`control.rs` `REFRESH`). Reading the code, clients
homed on the old instance lose relayed delivery for an estimated **1–3
minutes**. That hasn't been measured; #563 was never run against real
infrastructure. There's no gap in Estavelles accepting clients, but there is
a gap in client traffic, and #560 asked for none.

`Restarting` is correct for an **in-place** restart, such as a Nomad job
update on a single host, where the relay comes back at the same address in
seconds. It's wrong for an instance that won't come back.

**Avens (ADR-0071).** There's no replacement. An allocation's image is fixed
at creation. Upgrading means allocating a second Aven and deprovisioning the
first. Each allocation's routes are created on its own peer group
(`avenalloc` `routeStep`: `peerGroupIDs = [allocation.GroupID]`, metric
9999), so a second allocation is a second, distinct exit (#591). Deleting the
old one withdraws its route, and a node that had selected it disables its
exit: traffic leaves from the host's own address until the user picks the new
exit. ADR-0074 makes a selected exit fail closed only while its Avens are
*offline*, not when the route is *deleted*.

**Constraints:**

- **Control must not learn exit selections** (ADR-0074 §Context; the consent
  boundary in `docs/subnet-routers-and-exit-nodes.md`). So "all clients have
  moved off this Aven" can't be computed by asking who selected it.
- **One owner per prefix.** `AllowedIps` admits one peer per prefix, so a
  node can't split flows between an old and a new Aven for the same exit.
  Flows masqueraded through the old Aven reset once at cutover, whatever we
  do.
- **Old clients must not misread new signals.** The same rule ADR-0074
  follows: a node that doesn't understand a new flag must not see a
  resource as gone, or as fine when it isn't.
- **Devices sleep.** A laptop that is offline for a week can't be allowed to
  block an upgrade. It picks up the current netmap when it wakes.
- **Timing today:** netmap poll 60 s; Estavelle telemetry 60 s
  (`default_telemetry_interval_secs`); roster refresh 25 s and lease 90 s
  (`docs/estavelle-services.md`); control gRPC keepalive 5 s ping and 2 s
  timeout; `ConnectedGracePeriod` 15 s.

## Decision

Every replacement of an Estavelle or an Aven follows one sequence:

1. **Stand up** the new instance alongside the old one.
2. **Health-check** it as a client would see it, not just whether its
   process started. If it never passes within a bounded window, destroy the
   new instance and leave the old one untouched (as #563 already does).
3. **Advertise.** Mark the old instance **retiring** in the netmap and push
   a netmap refresh to affected nodes. A retiring resource still serves.
   Nodes prefer anything else and move off it make-before-break.
4. **Confirm** the cutover from signals control already has, or can have
   without learning selections. Stop waiting at a deadline (default 10
   minutes), and report stragglers instead of blocking on them.
5. **Tear down.** Remove the old instance from the registry or route group
   *first*, then stop it with a **retirement** notice (not `Restarting`), then
   destroy it.

### Shared building blocks

- **Push on change (#681).** Control already has `KindPush`. It must fire
  when an Estavelle is enrolled, deenrolled or marked retiring, and when a
  route candidate's eligibility or session state changes, coalesced so one
  fleet event doesn't become a push per change per node.
- **`retiring` on the wire (#682).** A flag on `KarstEstavelle` and on route
  candidates, sent only to nodes that declare a schema version that
  understands it, following ADR-0074's `exit_availability_schema` pattern. In
  karstd, a retiring Estavelle is never chosen as home. A node homed on one
  connects to its next home, publishes it, then closes the old connection. A
  retiring route candidate ranks below every eligible one in
  `select_effective`/`exit_owners`, and the route ID doesn't change, so a
  user's exit selection survives. Retiring is a preference, not a
  withdrawal: with no alternative, the retiring resource stays in use.
- **Netmap generation acknowledgement (#683).** Control records the
  monotonic netmap generation it last delivered to each device. The netmap
  content hash can't be ordered, so it isn't enough. "Have the online
  recipients of route R received generation G or later?" is a fact about
  delivery, not about selection, so it keeps ADR-0074's boundary.

### Estavelles (#684, #685, #686)

- **Health-check (#686):** in addition to #563's checks, a real Ponor
  connection to the new instance's advertised address, authenticated by its
  `identity_key`, has to complete before it's admitted. This catches a
  wrong security group, port or certificate before cutover instead of
  after.
- **Confirm (#684):** the old instance's telemetry reports
  `local_clients == 0` and the advert has reached online devices, or the
  deadline passes. The telemetry interval is shortened, or reports are
  requested on demand, while a drain is running.
- **Tear down (#684, #685):** deenroll, then stop with a Ponor **retirement
  notice** (new in §7.6). A client receiving it moves its home immediately,
  with jitter but no grace window or backoff. `Restarting` stays the notice
  for an in-place restart.

### Avens (#687, #688)

- **Stand up (#687)** the new instance **inside the existing allocation's
  group**, so it becomes a candidate of the *same* route. No new route
  appears and none is deleted, so no node's exit goes dormant at any point.
- **Health-check:** control keeps the new candidate out of offers until its
  per-Aven health (`ReadinessReported`, `ForwardingActive`,
  `ObservedEgressIP` in `routetelemetry.StoredAvenHealth`) is reported and
  fresh. Without this, the smallest-Aven-ID tie-break could hand it the route
  the moment it joins.
- **Confirm:** the old Aven's forwarded traffic is near zero for two reports
  **and** the route's online recipients have the advert's generation, or the
  deadline passes.
- **Egress address (#688):** where the driver allows it (AWS Elastic IP
  first), the egress address belongs to the allocation rather than the
  instance and moves to the new instance at cutover. Drivers that can't move
  it say so, and the console warns that the exit's egress IP will change.

### Clients that are offline during a replacement

A device that is asleep, powered off or out of coverage during a replacement
misses all of steps 3–5: the `retiring` advert, the push and the retirement
notice. It comes back holding a netmap, from memory or the encrypted
`cache_file`, that names resources that no longer exist. The design must hold
for it without counting on it, which is why the confirm step counts only
online devices and stops at a deadline.

What such a device needs, and where it stands:

- **To be admitted by the new Estavelle.** The roster is built from every
  enrolled identity the Estavelle's access grants allow, not from those
  currently online (`roster.NodeSource`, `ScopedSource`), so a returning
  device is admitted without having seen the replacement.
- **Not to be misled by the old instance's address.** Its cached registry
  still lists the old Estavelle. Dialing that address fails, or reaches
  whatever now holds the address, which Ponor rejects because it
  authenticates the relay by `identity_key`. Both are failures, not hijacks.
- **To fail closed on its exit.** With the Aven swapped inside the same route
  (#687), the device's selection still names a route that exists. Until it
  refreshes, its config routes the default prefix to the old Aven's peer,
  which no longer answers, so traffic is dropped, not leaked. Under today's
  new-allocation-per-version flow, the returning device instead finds its
  selected route deleted and disables its exit: the leak ADR-0074 accepts
  for deletion, hitting exactly the users least likely to notice.
- **A fresh netmap promptly (#690).** The wake detector re-probes paths but
  doesn't refresh the netmap. The refresh timer is an `Instant`, which
  doesn't advance while suspended, and the held control session is usually
  dead after a sleep (`SYNC_TIMEOUT`, #610). A returning device can therefore
  act on its stale netmap for up to about 90 s. On wake, and whenever every
  relay it knows is unreachable, karstd fetches the netmap immediately.
- **Not to send peers to the dead relay (#691).** A returning device reports
  its old home Estavelle on its first request, and control redistributes it
  to peers unchecked. Control treats a home that is no longer registered as
  no home.

The netmap is full state, not a sequence of deltas, so a device that slept
through several replacements in a row needs nothing extra: one fetch brings
it to the current state. Control's own address and pins are the exception.
A device that misses a *control* replacement may be unable to fetch at all.
That case belongs to ADR-0076, not here.

### Alternatives rejected

- **Faster drain-then-replace** (shorter `try_for_ms`, smaller backoff, an
  earlier deenroll). This shrinks the gap without closing it, and still
  relies on clients finding out that something failed. Parts of it ship
  anyway as the retirement notice (#685), which is still needed for clients
  that miss the advert.
- **Tell control each node's exit selection** so it can count who has moved
  off an Aven. Rejected by ADR-0074's consent boundary: it publishes every
  user's exit choice to control.
- **A new route per replacement Aven, with clients re-selected
  automatically.** This needs either control to know selections (rejected
  above) or clients to guess that a new route "replaces" an old one, a
  relationship the netmap has no way to express safely. Keeping the route
  and swapping its candidates gives the same result with existing semantics.
- **Wait for every client with no deadline.** A sleeping or abandoned device
  would block upgrades indefinitely. It loses nothing by finding the new
  netmap when it wakes, because the old resource is gone and the netmap no
  longer lists it.
- **Rely on telemetry alone for confirmation.** `local_clients` falling to
  0 on a 60 s report can lag, and for Avens near-zero traffic can just mean
  idle users. Pairing it with delivery acknowledgement distinguishes "they
  moved" from "they are quiet".

---

## Consequences

### Positive

- No interruption to relayed traffic during an Estavelle upgrade, and no
  window where a selected exit leaks during an Aven upgrade.
- An Aven allocation with two candidates during replacement shows that
  same-route failover (`excludeOfflineGateways`) works for allocated Avens.
  An operator could keep two candidates permanently.
- The push from #681 also cuts the time to notice an unplanned failure (an
  Aven crash today takes up to about 80 s to reach recipients) to a few
  seconds.

### Negative

- **Two instances run at once** for every replacement, for up to the
  confirm deadline: double cost during that window, and capacity must be
  available, including connection limits such as `max_concurrent`.
- **One TCP reset per flow at Aven cutover** is unavoidable (one owner per
  prefix). Moving the egress address makes reconnecting transparent to
  remote services, but doesn't stop the reset.
- **Wire and protocol changes:** a new netmap flag and schema version, a new
  Ponor notice, and per-device generation tracking. Each needs compatibility
  handling for older nodes, which simply don't move early and are covered by
  the retirement notice and, after that, the existing failure handling.
- **More orchestrator state** (advertising, confirming, retiring) and more
  console surface to explain it.
- **Devices that are offline during a replacement come back to an outage of
  their own,** up to about 90 s today and seconds once #690 lands, failing
  closed throughout. Nothing in this design can move a device that isn't
  running.
- **Egress-address portability is per driver.** Where a driver can't move
  the address, an Aven upgrade still changes the exit's egress IP.

### Reconsider if

- Nodes gain a server push for every netmap change, not only these events.
  #681's event list then becomes unnecessary.
- ADR-0074's consent boundary is revisited, which would allow counting
  selections directly.
- A data-plane health signal for Avens lands. Health-checking and confirming
  should then use it instead of control-session liveness and byte counters.
