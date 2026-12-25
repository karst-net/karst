<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0082: Aven and Estavelle traffic/usage audit logging

- **Status:** Accepted
- **Date:** 2026-12-24
- **Deciders:** Project owner (issue #779)
- **Related:** ADR-0008 (relay infrastructure — the self-hosted,
  firewalled deployment model §3's pull-vs-push rejection reasons from),
  ADR-0023 (declines device-activity visibility as an account-owner
  feature — this ADR must distinguish itself from it, not reopen it),
  ADR-0024 (exit-node routing — the existing disclosure this ADR builds
  first-class tooling for), ADR-0025 (DNS-scoped filtering — the
  split-DNS/admin-operated-resolver mechanism §2 gates DNS-query capture
  behind), ADR-0032 (hierarchical mesh domains and admin-assigned names —
  the destination-naming layer §4 deliberately keeps out of the stored
  record), ADR-0035 (per-account audit-log partitioning — the
  architectural precedent this ADR's audit trail should imitate), ADR-0037
  (admin console cross-tenant access — the pattern §6's operator access
  reuses), ADR-0038 (per-aquifer/per-node relay capacity fairness — the
  existing byte-accounting this ADR may extend rather than duplicate),
  ADR-0045/ADR-0071 (cost-aware geographic scaling and Aven allocation —
  the ephemeral Aven infrastructure that rules out local-only storage in
  §3), ADR-0047 (NOC telemetry delivery — the "no fleet-scale measurement
  yet" bar §2's Reconsider-if borrows for event-driven delivery), ADR-0050
  (account-attributed usage metering — explicitly excludes "device-pair
  traffic histories" from the billing ledger; this ADR stays clear of that
  boundary by building a separate store, per Decision §1, while reusing
  its account-mapping and KRUS batch-delivery machinery in §3–§6),
  ADR-0057 (gateway/Aven local policy and health), ADR-0058 (form-managed
  group and resource access), ADR-0064 (destination-scoped Gateway
  ingress — `dst_cidrs` schema, directly reusable for attributing *what*
  was reached), ADR-0021/ADR-0078/ADR-0079 (existing relay/Aven telemetry
  channel and philosophy — including ADR-0079's `karst_metric_samples`
  shape, which §1 below borrows), ADR-0081 (network-activity reporting
  stays the separate karst-sentry project, not a Karst feature — this ADR
  must distinguish its own trust boundary from that decision, not read as
  reopening it by a different door), `spec/karst-control-v1.md`,
  `docs/subnet-routers-and-exit-nodes.md` §3, `docs/USE-CASE-ANALYSIS.md`
  (UC-03/UC-10 administrator authority and audit), `docs/THREAT-MODEL.md`
  §7 (items 1, 9), asset A9

---

## Context

Three distinct product asks, all converging on "Karst should produce
structured records of traffic through infrastructure an administrator
operates":

1. **Aven as a subnet router into a local network.** An administrator who
   points an Aven at a LAN (an office network, a datacenter segment) wants
   to audit which enrolled node reached which host/port on that network,
   and how much traffic it carried — e.g. "who on the overlay touched the
   payroll database subnet, and when."
2. **Aven as an Internet exit node.** An administrator operating an exit
   Aven wants to know what sites/destinations traffic actually went to —
   not just that an exit route is active, but a record of destinations
   (and, for TLS, the SNI hostname) per overlay node.
3. **General Aven/Estavelle resource-usage audit.** Independent of
   destination detail: who is consuming how much of the infrastructure an
   administrator runs, and when — a utilization/audit question, not
   necessarily a "where did it go" one.

### Why this is not ADR-0023 reopened

ADR-0023 declined to let an account owner see **a device's own browsing or
connection activity**, reasoning from `docs/USE-CASE-ANALYSIS.md`'s actor
table: an administrator's authority is over infrastructure and policy, not
over a person's behavior; watching another enrolled user's device is a
surveillance capability wearing a fleet-management label.

All three asks here are different in the one way that matters to that
reasoning: the subject being recorded is **traffic through infrastructure
the administrator already operates and that the traffic's own sender has
already, locally, and explicitly consented to route through**
(`docs/subnet-routers-and-exit-nodes.md` §3 — exit/subnet routing requires
local consent that "the control server can offer... never activate").
This is structurally the same thing as any enterprise's own gateway/proxy
audit log, not a third party silently instrumenting someone else's
personal device. ADR-0024 already established the destination-visibility
disclosure for the exit case ("sees cleartext destinations... exactly how
ordinary network-level parental-control appliances work today") and
pointed administrators at ad hoc host-side tooling (`DNS query logs, TLS
SNI inspection, or a full logging/filtering proxy`) as "the honest
alternative" rather than committing to build it. This ADR is the decision
ADR-0024 left on the table: should Karst ship that tooling as a first-class
feature instead of leaving every Aven operator to bolt on their own.

**What stays true, and must not quietly change:**

- Exit/subnet route **consent** is unaffected — still local, durable, and
  un-forceable from the control plane (ADR-0024). This ADR only concerns
  what is *recorded* once traffic is already, consensually, flowing
  through an Aven.
- This is not a path to the thing ADR-0023 declined. A device that has not
  consented to route through a given Aven produces no record under this
  ADR, by construction — there is no new way to compel visibility into a
  device that has not opted into a specific Aven's routing.
- Ponor/Estavelle's **payload-opacity** invariant (`spec/ponor-v1.md`
  §13.3, formally verified) is untouched. Nothing here asks an Estavelle
  to decrypt; use case 3's Estavelle-side data is the same aggregate
  byte/connection accounting the relay already computes for other
  purposes (ADR-0021, ADR-0038), attributed and exposed, not new packet
  inspection.

### Why this is not karst-sentry reopened either

ADR-0081, merged four days before this draft, decided that **network-
activity reporting** — domain, remote address, port, protocol, bytes,
duration, correlated per flow — stays out of Karst entirely, as a
separate, unreviewed, device-side project (karst-sentry: a macOS Network
Extension agent on the device itself, reporting to an administrator-only
dashboard the device's own user cannot see into). Its own reasoning is
explicit about why: that shape — an agent watching a device's own traffic,
disclosed only by the existence of a public threat model, not inside the
product — "is exactly the asymmetry ADR-0023 kept out of Karst's identity
model," even run by a project that isn't Karst at all.

This ADR's data looks superficially similar on the wire (5-tuple, bytes,
duration, optionally SNI) and a reviewer will reasonably ask whether it is
the same thing arriving through a different door. It is not, for the same
reason use cases 1–3 are not ADR-0023 reopened: **vantage point and
consent, not data shape, is what ADR-0023/ADR-0081 actually turn on.**
karst-sentry observes from *on* the device, regardless of whether that
device ever goes near any Aven or Estavelle — it exists specifically to
cover the case where no Karst tunnel is even up. This ADR observes only
traffic that has already, consensually, entered infrastructure the
administrator themselves runs (an Aven a device chose to route through,
an Estavelle a device chose to relay through); it produces no record for
a device that isn't using that infrastructure, and it cannot be pointed at
an arbitrary device the way a karst-sentry agent can be installed on one.
Put differently: karst-sentry answers "what did this device do, wherever
it went"; this ADR answers "what happened to traffic that is already,
by the sender's own choice, inside infrastructure I operate" — the second
question is the one ADR-0024 already answered for the exit-node case
specifically, and this ADR is the first-class-tooling follow-through on
that answer, not a reach for the first question through a side door.

### Checked against the tree

- **`bins/karstd/src/flow.rs`** already parses the 5-tuple (`protocol`,
  local/remote address, local/remote port) for every permitted flow, for
  ACL reverse-path bookkeeping. It tracks no byte counts and persists/
  exports nothing. This is the closest existing code to use cases 1/2, but
  it runs on every node, not only an Aven, and was built for a different
  purpose (stateful ACL, not audit).
- **`bins/karst-estavelle/src/hub.rs`** already tracks `ConnStats.bytes_in`/
  `bytes_out` per connection, keyed by node/aquifer — but a relay connection
  is a mesh/client session, not an inner flow; the relay cannot see past
  PHREATIC ciphertext to a real destination at all. This is relevant to use
  case 3 only, never to use cases 1/2.
- **ADR-0064**'s `dst_cidrs` ingress schema already gives the control plane
  and the Aven a structured notion of "this grant authorizes source X to
  reach destination network Y" for the subnet-router case — the natural
  place to hang a "did reach" record next to the existing "may reach" grant.
- **ADR-0050**'s usage ledger explicitly states "No packet content,
  destinations, device-pair traffic histories... are introduced" and "Device
  generation IDs are internal lifecycle evidence, not per-device traffic
  statistics." Use cases 1 and 2 are squarely the thing that sentence rules
  out of the *billing* ledger. **Decision §1 resolves this: a new,
  separate store, not an extension of that ledger.**

---

## Decision

§1–§7 below are the accepted design. Use case 3 is implemented
(`estavelle_usage` and `aven_usage`: per-node bytes and times, no destination
data), use case 1 (`aven_subnet_flow`), with §2's optional DNS query names, and use
case 2 (`aven_exit_flow`).

These details were refined while implementing it:

- **The mapping version is carried per row, not per batch.** One Estavelle can
  serve several accounts, each with its own mapping, so one version per batch
  cannot attribute every row.
- **The digest covers the exact message bytes and is returned in the
  acknowledgment, rather than being a field over the row list.** Protobuf has
  no canonical encoding, so a digest over re-encoded rows would depend on the
  encoder. For the same reason `reporter_id` is not a field: the reporter is
  the identity the channel authenticated.
- **`estavelle_usage` rows carry no first/last-seen times and no connection
  count.** An Estavelle's counters are read once per window, so the window's own
  bounds are the only times it can state honestly.
- **The roster publishes the account reference in a new `audit_mapping` field,
  not in ADR-0050's `usage_mapping`.** An Estavelle that enforces spending caps
  drops traffic whose `usage_mapping` has no authorized credit, so publishing
  that one for auditing could have cut traffic.
- **`aven_usage` is counted in `karstd`'s own datapath, not from conntrack.** It
  needs no destinations, so it needs neither conntrack accounting nor root's
  view of the host's flows. It is turned on for the whole Aven, not per route.
- **An Aven learns its account reference, and that it may report, from the
  netmap.** The server records each such offer, and accepts batches from a node
  only for accounts it was offered. Ordinary nodes share that channel and are
  refused.
- **`aven_subnet_flow` is recorded in `karstd`'s own datapath too, not from
  conntrack as §2 recommends.** `/proc/net/nf_conntrack` exists only on kernels
  built with `CONFIG_NF_CONNTRACK_PROCFS`, and Ubuntu's 6.8 kernel is not. The
  datapath already sees every packet with its authenticated source, so this
  needs no conntrack mark, no sysctl and no polling, and misses no short
  connection. The cost is a table lookup per packet, for audited traffic only.
- **An administrator asks for destinations on a policy grant** (`"audit": true`
  with `networks`, ADR-0064). The Aven's operator must also have configured
  `[traffic_audit]`; neither can turn it on alone. The Aven learns the audited
  scopes from the netmap, never from its cache.
- **An exit is audited through the grant that permits it, not through its route
  offer.** One mechanism then serves both use cases, and an administrator can
  limit it to some groups or ports. A grant for `0.0.0.0/0` covers subnets too.
  The kind of route decides the kind of record.
- **The host name is read in the same datapath, from TLS over TCP on any port.**
  The Aven puts the start of each audited connection back together until the
  `ClientHello` is complete, at most 8 KiB, because one with a post-quantum key
  share seldom fits a packet. It keeps nothing else of it. QUIC is not read: its
  handshake is encrypted with a key anyone can derive, but taking that apart is
  more than §2's "one inspected packet". Those connections are recorded without
  a name.
- **An administrator says which resolvers are theirs, on the nameserver group
  (§2's DNS query names).** Karst cannot tell a resolver that an administrator
  operates from a public one, so `record_query_names` on a nameserver group
  says so. It cannot be set on DNS-over-TLS nameservers. The control server
  asks an Aven for names only for resolvers inside an audited grant network
  that is not a default route, whose port that grant covers, and only for the
  grant's sources that are also in the group's distribution groups; the Aven
  then names only subnet-route traffic, never an exit's. The name is the
  question of a plain DNS query over UDP, read from the query or its answer,
  and rides an `aven_subnet_flow` row as `dns_name`; TCP queries stay unnamed.
  Each affected node is told the resolver, and shows it in `karst status`.
- **Only destinations the node contacted are recorded.** A connection opened
  from the subnet is counted in `aven_usage`, but its other end is not a
  destination the node chose, and the node's replies must not make it look like
  one. Who opened a connection is known only if its first packet was seen.
- **Karst's own path probes to the Aven are not recorded.** A node looks for a
  direct path at every address the Aven advertises, and its routes may send
  those probes through the Aven. UDP to the Aven's own socket is therefore left
  out of the destinations, though it still counts in `aven_usage`. An address
  that only a peer reported does not qualify: a node could use one to hide a
  destination. Probes to other nodes, sent through an exit, are still recorded.
- **The number of destinations is bounded, and the excess is declared.** An Aven
  keeps 4,096 per node and 65,536 in all; beyond that the window carries a
  `destinations_omitted` gap. Forwarding and `aven_usage` are unaffected.
- **The device is told, not only the documentation (§7).** The netmap names the
  networks and routes where a node's destinations may be recorded. `karst
  status` shows the networks, and `karst aven exit list` says it of each exit
  before the user consents to one.

### 1. A separate, purpose-built audit store — not an extension of ADR-0050's ledger

**Recommendation: build one new, dedicated table for this data
(`karst_traffic_audit_samples`), distinct from both ADR-0050's billing
ledger and ADR-0035's audit log table.**

ADR-0050 is not silent on this by omission — it is explicit: "No packet
content, destinations, device-pair traffic histories... are introduced,"
and its whole accounting model (half-open enrollment intervals,
successful-write byte boundaries, KRUS batch replay — KRUS being the
4-byte magic header of the signed batch envelope
`server/management/internals/karst/estavelleusage` parses and
`bins/karst-estavelle/src/usage.rs` produces) is built to answer one
question, "how much do we bill this account," not "which node reached
which destination." Carrying use cases 1/2's destination-level detail into
that ledger would mean either reopening an Accepted, merged (#276),
in-production decision to widen its scope, or quietly attaching unrelated
data to a billing record under cover of a schema addition. Neither is
sound: a future change to how usage is billed should not have to reason
about whether it also breaks an audit feature riding the same table.

It is equally wrong to append flow-level records into ADR-0035's existing
audit log table. That log is deliberately low-volume and permanent — one
hash-chained entry per administrative action (policy change, enrollment,
revocation), verified end to end, kept forever. A single busy subnet-router
Aven can produce many distinct source/destination pairs per telemetry
window; folding that volume into the chain `Verify`/`VerifyFrom` already
walks in full would make routine chain verification scale with traffic
volume instead of with administrative activity, and would make the audit
log's "kept forever, never pruned" posture — correct for rare admin
actions — wrong for what would become its dominant row type.

**What the new store borrows from each precedent, without being either:**

- **Account scoping and read authorization, from ADR-0035.** Every row
  carries `account_id`; every read is account-scoped and authenticated.
  This is the one place the two systems connect: *reading* this store is
  itself recorded as an entry in ADR-0035's real audit log ("administrator
  X queried Aven traffic audit data for account Y, this time range, at
  this time"). The traffic data is not that log's business; looking at it
  is exactly the kind of rare, security-relevant administrative action
  that log already exists for.
- **Bounded, rolling retention with opportunistic expiry, no hash chain,
  from ADR-0079's `karst_metric_samples`.** One row per observed pair per
  reporting window, stamped with the server's own receipt time — never a
  time the reporter claims, ADR-0079's rule, for the same reason — and
  expired rows deleted opportunistically. Unlike ADR-0079's 24-hour window
  (sized for a live dashboard), this is a genuine audit/compliance window:
  **90 days proposed as the default, operator-configurable within a
  bounded maximum.** Still a rolling window, not a permanent chain — the
  volume this store takes on (every distinct flow an opted-in Aven
  observes, not one row per component per minute) makes permanent
  hash-chained retention both expensive and, past the point tamper-evidence
  actually matters, pointless: an audit log's value is in being
  trustworthy, not in being infinite.
- **A per-kind discriminator in one table, from ADR-0079's own design**
  (which already unifies control-plane, Bedrock, Estavelle, and Aven rows
  with different field sets in `karst_metric_samples`). One table, a `kind`
  column (`aven_subnet_flow` / `aven_exit_flow` / `aven_usage` /
  `estavelle_usage`), and destination fields (`dst_ip`, `dst_port`,
  `sni_host`) that are simply absent on the two `*_usage` kinds — so use
  case 3's "who, how much, when" is a query over the same table with
  destination columns ignored, not a second schema to keep in sync.

**Row granularity: coalesced per reporting window, not raw per-connection.**
A row is one `(source node, destination identity, protocol)` tuple's summed
bytes and first/last-seen timestamps *within one reporting window*
(proposed: the same cadence as the existing netmap-tick/telemetry push,
tens of seconds) — not one row per individual TCP connection. This answers
the actual audit question (did node X reach host Y, when, how much) at
bounded volume — proportional to distinct active pairs per window, not raw
connection count — and matches the resolution ADR-0078/ADR-0079 already
settled on for every other field on these messages. Raw per-connection
logging is a named escalation (see Reconsider if), not built now, because
none of the three stated use cases asked for sub-connection timing.

#### Alternatives rejected (§1)

- **Extend ADR-0050's usage ledger with destination/device-pair fields.**
  Rejected per the rationale above: different consumer, different
  sensitivity, and an explicit prior decision not to carry this data there.
- **Append flow records into ADR-0035's existing hash-chained audit log.**
  Rejected: a volume mismatch with a log sized for rare administrative
  events, and no real tamper-evidence benefit once retention is bounded and
  rolling rather than permanent.
- **Raw per-connection logging (one row per TCP/UDP flow).** Rejected for
  now: materially higher storage/transport cost for no stated requirement —
  all three use cases ask "who reached what, how much, when" at window
  granularity, not "show me every individual connection."

### 2. Capture point and data shape, per use case — Linux conntrack accounting for Aven flows; SNI is the always-on exit baseline, DNS is an opt-in enrichment

**Platform scope is not actually an open question.** `bins/karstd/src/aven.rs`'s
own module doc already states Aven forwarding is "Linux forwarding policy
for authenticated subnet and exit-route grants," and its nftables-missing
error is explicit: "only a Linux machine can forward an exit or subnet
route." There is no macOS/Windows Aven-forwarding capability today for a
capture mechanism to have parity with. This feature inherits exactly the
platform scope Aven forwarding already has — nothing new to design for
other OSes until Aven itself grows them (see Reconsider if).

**Recommendation: read Linux connection-tracking (`nf_conntrack`)
accounting, via `/proc/net/nf_conntrack` — no new binary dependency or
netlink client crate.** This matches the codebase's existing precedent for
exactly this kind of problem: ADR-0078's CPU/mem sampling reads
`/proc/self/stat`/`/proc/self/status` by hand rather than take on a client
library, "matching `metrics.rs`'s own stated dependency-aversion." Conntrack
is not new infrastructure this ADR introduces — the existing return-leg
rules already key off it (`aven.rs` line 218: `ct state
established,related`), so every Karst-forwarded flow is already tracked by
the kernel; this only adds *reading* what already exists, plus enabling
accounting (`net.netfilter.nf_conntrack_acct=1`), one more sysctl next to
the `ip_forward`/per-interface-forwarding ones `aven.rs` already toggles.

**Attribution without a new per-rule tagging scheme in the kernel.** To
avoid counting a multi-purpose host's unrelated forwarded traffic, tag
Karst-forwarded connections with a single conntrack mark on the *same*
accept rules that already carry a route-id `comment` (`aven.rs` lines
180/218: today `counter accept comment {route_id}`; this ADR proposes `ct
mark set 0x4b415253 accept comment {route_id}`), then only read conntrack
rows carrying that mark. The mark itself does not need to encode *which*
grant — `karstd` already holds every current `Grant`'s source/destination
prefixes in memory (`aven.rs::Ruleset`), so a marked row's `(src, dst)` is
matched against that in-memory list the same way the nftables rule itself
already matched it to forward the packet in the first place.

**Polled, not streamed, on §5's reporting cadence.** `karstd` reads
`/proc/net/nf_conntrack` on the same tens-of-seconds cadence as the
telemetry/netmap tick, diffs against its previous read, and for each
marked flow either folds it into the current window's coalesced row (still
open) or finalizes it (no longer present — closed or conntrack-expired). A
flow that opens and closes between two polls is attributed to whichever
single poll observed it, at that poll's resolution rather than its true
start/end — a named limit of polling, not hidden (see Reconsider if).

- **Use case 1 (subnet-router Aven):** per coalesced window: source
  overlay node ID (cryptographically authenticated — only an admitted
  peer's traffic reaches the Aven's forwarding path at all), destination
  IP:port, protocol, bytes in/out, first/last-seen — read straight off the
  marked conntrack rows above, attributed to the grant whose prefixes
  contain `(src, dst)`.
- **Use case 2 (exit Aven):** the same conntrack-derived record for the
  default route, **plus the TLS SNI hostname where the ClientHello exposes
  one** as the always-on baseline — not new inspection, but the first
  implementation of what ADR-0024 already disclosed as visible ("sees the
  SNI hostname in the unencrypted `ClientHello`... exactly how ordinary
  network-level parental-control appliances work today"). SNI needs one
  narrow, protocol-scoped read (the first bytes of a new TCP flow, parsed
  only far enough to find the SNI extension), never full payload
  inspection.
  - **DNS query-name capture is in scope only as a gated enrichment, never
    as generic device-side snooping.** It is attached *only* to the case
    where the relevant distribution group's nameserver already points at
    infrastructure the administrator themselves operates — ADR-0025's
    existing split-DNS recipe (a KarstDNS-forwarded or Aven-hosted
    resolver), not a public/unrelated resolver the device happens to use.
    This is the same test the rest of this ADR uses to distinguish itself
    from ADR-0023: SNI/IP capture needs no additional configuration
    because it is inherent to the exit path itself (any exit-audited route
    has it), but capturing DNS queries regardless of where they resolve
    would mean instrumenting the device's own `karstd` generically — the
    exact side door back into the device-activity visibility ADR-0023
    declined, just routed through DNS instead of a generic activity
    report.
  - **Neither signal is sold as complete, and this ADR does not claim
    otherwise.** SNI/IP misses non-TLS and ECH-protected connections (ECH
    deployment is growing, so this gap will widen, not shrink); DNS-name
    capture misses split-horizon and direct-IP access, and produces
    nothing at all unless the admin has separately pointed DNS at
    infrastructure they operate. Both are offered; neither alone is "what
    sites were visited," and the audit UI/export must say so rather than
    imply completeness.
- **Use case 3 (general Aven/Estavelle usage):** no destination detail at
  all — who (node/account), how much (bytes, connection count), when
  (time-bucketed), reusing/extending the counters ADR-0038 (Estavelle) and
  the Aven's own forwarding stats already compute, attributed per node
  rather than only per-aquifer/per-group aggregate. This is the
  lowest-risk piece and could ship as a first slice ahead of use cases 1/2,
  since it does not touch destination data at all, needs no conntrack
  work, and needs only the `aven_usage`/`estavelle_usage` rows §1 already
  scopes for it.

#### Alternatives rejected (§2)

- **A new `conntrack` (conntrack-tools) subprocess, or a netlink client
  crate.** Rejected: `/proc/net/nf_conntrack` gives the same data with no
  new runtime dependency, matching the project's existing hand-rolled
  `/proc`-reading precedent (ADR-0078) and small-dependency-surface stance
  (`metrics.rs`).
- **Device-side (`karstd`) DNS query logging regardless of resolver.**
  Rejected: this is the side door back into ADR-0023's declined feature.
  DNS capture is scoped to admin-operated resolver infrastructure only,
  per above.
- **Event-driven conntrack netlink subscription instead of polling.**
  Plausible future escalation for lower latency and better short-flow
  fidelity; not required by any of the three stated use cases, which are
  all retrospective "who did what" audit questions, not live monitoring —
  left as a Reconsider-if, matching the "no fleet-scale measurement yet"
  bar ADR-0047 already set before building a push mechanism for a
  different feature.
- **Full payload inspection/application-protocol reconstruction** beyond
  SNI/DNS. Out of scope regardless — restated from the general
  Alternatives-rejected section, since it's the natural thing to reach for
  once conntrack-level capture exists and must be named again here.

### 3. Storage and retention: control-plane-reported, via a durable local spool and signed batch upload — not local-only

**Recommendation: report to the control plane.** Local-only storage does
not actually satisfy any of the three stated use cases, so this is a
narrower recommendation than it looks: use the delivery pattern ADR-0050
§4 already built, extended to a new record type, rather than inventing a
second one.

**Why local-only fails the actual ask:**

- All three use cases are phrased as *audit* — "we need data to audit who
  is accessing what." A record that lives only on the box being audited,
  readable only by whoever already has root on that box, is not an audit
  control against the threat that matters most here: `THREAT-MODEL.md` §3
  already lists `T6` (malicious insider with admin rights) and `T8`
  (endpoint compromise) as in-scope capabilities that can read, edit, or
  erase local state. A local operator who wants to hide what their Aven
  carried can edit or delete a local log; a record that never leaves the
  Aven cannot audit that operator.
- Aven infrastructure is not necessarily durable. ADR-0045 (cost-aware
  geographic scaling) and ADR-0071 (Aven allocation) describe Avens
  provisioned and torn down on cloud infrastructure. A local-only record
  is gone when the instance is — exactly the moment an administrator is
  most likely to go looking for it. "What did the Aven we just
  decommissioned carry" is a real instance of use cases 1/2, not an edge
  case.
- Fleet-wide audit ("did anyone touch the payroll subnet, across any
  Aven, in the last quarter") is unanswerable from N independent local
  logs without building a second, bespoke aggregation mechanism anyway —
  at which point the control plane already *is* that aggregation point for
  every other fleet-visible feature (roster, telemetry, usage), and
  building a parallel one specifically for this data is the worse design.

**How it gets there: the ADR-0050 §4 pattern, not live streaming.**
Synchronous, per-flow delivery to the control plane is rejected for the
same reason ADR-0050 rejected "synchronously contact the control plane for
each forwarded packet": it would couple forwarding availability to
accounting/audit availability and add per-packet latency to the datapath.
The Aven instead seals §1's coalesced per-window rows into an immutable
batch in a local persistent spool and uploads it asynchronously,
authenticated and replay-safe, over `KARST-CONTROL-v1`, following the exact
shape ADR-0078 already established for resource telemetry (reusing the
channel session the Aven already holds) rather than a second signed HTTPS
endpoint. A crash between sealing a batch and delivering it loses that
batch's audit coverage for the gap — reported as an explicit coverage gap,
per ADR-0050's own rule ("missing producers... must not look like zero
usage"), never silently treated as "nothing happened."

**Opt-in, scoped, and disclosed — not a default-on expansion of what Karst
collects.** This ADR does not turn every Aven into a traffic logger by
default. Collection is:

- **Off by default**, enabled per Aven by its operator, matching
  `[telemetry]` (ADR-0021), the per-aquifer budget table (ADR-0038), and
  ADR-0050's own "explicitly enabled by the operator" activation model.
- **Scoped to the grants that opt in**, not every flow an Aven happens to
  forward: use case 1's subnet audit attaches to a specific ADR-0064
  `dst_cidrs` grant (an administrator enabling audit on that grant, not
  blanket-enabling it for the Aven as a whole); use case 2's exit audit
  attaches to a specific exit-route offer.
- **Disclosed.** §7's addendum to `docs/subnet-routers-and-exit-nodes.md`
  §3 applies here directly: a device consenting to route through an Aven
  that has audit logging enabled sees that stated, the same way it already
  sees "this Aven sees cleartext destinations" — turning a transient
  capability into a durable, centrally-queryable record is a material
  enough change to that disclosure to say so explicitly.

**Retention is bounded (§1's proposed 90-day default) and deletable.**
Disabling collection on a grant closes coverage going forward; it does not
retroactively delete already-uploaded records — matching ADR-0050's own
"disabling collection closes coverage, not device enrollment" precedent for
the analogous billing case.

**This widens the control plane's blast radius — named plainly, not
hidden.** A control-plane compromise (`T5`) now yields destination-level
traffic history for any Aven grant that opted in, strictly more than any
currently-Accepted ADR puts there. `THREAT-MODEL.md` needs a new
residual-risk entry alongside R9/R10 saying exactly this, and asset A9's
wording ("partially exposed by design") needs to name this new, explicit,
opt-in exposure rather than leave it implicit.

#### Alternatives rejected (§3)

- **Local-only storage, queried by SSH/CLI on the Aven itself.** Rejected
  per the analysis above: fails against the exact adversary (a local
  operator who wants to hide what passed through their own box) an audit
  feature exists to check, and does not survive ephemeral Aven
  infrastructure.
- **Live, synchronous streaming of every flow to the control plane.**
  Rejected for the same reason ADR-0050 rejected synchronous per-packet
  accounting: couples forwarding availability to control-plane
  reachability and adds latency to the datapath, for no benefit this
  use case needs — all three are retrospective "who did what" queries,
  none need real-time delivery.
- **A pull model** (the control plane scraping each Aven's local store).
  Rejected for the same reachability reason ADR-0021 already rejected pull
  for relay telemetry: it requires the control plane to have inbound
  network reachability to every Aven, a materially stronger assumption
  than "an Aven can reach the control plane outbound," and breaks for
  exactly the self-hosted, firewalled deployments ADR-0008 optimizes for.

### 4. Attribution — the Aven/Estavelle resolves local identity only; the control plane resolves node → account

**Recommendation: a strict two-stage split. The reporting component (Aven
or Estavelle) never resolves or asserts an account; it reports only the
raw identity it already cryptographically authenticates. The control
plane, and only the control plane, resolves that identity to an account,
using the mapping it already authoritatively owns.**

**Stage 1 — overlay address → node ID, local, free, already solved.** A
packet reaching an Aven's forwarding path has already passed the same
admission the existing return-leg rules depend on: its source address is
necessarily an overlay (mesh) address — `100.64.0.0/10` by default
(ADR-0070) for IPv4, with an IPv6 equivalent — not an arbitrary spoofable
IP, because only traffic that has "already crossed the encrypted datapath"
(`aven.rs`'s own module doc) reaches this chain at all. `karstd` already
holds the overlay-address→node-ID mapping for every peer in its current
netmap, for ordinary routing and for `bins/karstd/src/flow.rs`'s own ACL
bookkeeping — this is the same invariant `flow.rs`'s module doc states for
a different purpose ("nothing an attacker sends can create one"). No new
identity mechanism is introduced at this stage; §2's conntrack-derived
flow rows are attributed to a node ID using data `karstd` already has in
memory.

**Stage 2 — node ID → account, control-plane-only, versioned, never
locally asserted.** Resolving *which account* a node ID currently belongs
to is exactly the question ADR-0050 §1 already answers, and already
warns against answering twice: "do not infer an account by parsing an
arbitrary prefix or trust an account ID supplied without authorization."
An Aven or Estavelle does not carry account-membership state — it has no
business holding it, and if it did, that copy would go stale exactly the
way a locally-cached permission always does. So the batch a reporting
component uploads (§5) carries **node IDs and an `account_mapping_version`
stamp, never a resolved account ID**; the control plane resolves node
ID → account at ingestion time, against the same historically-versioned
aquifer→account mapping ADR-0050 §1 built and §6 already reuses for reads.
An id that resolves ambiguously is quarantined — not silently assigned —
identical to ADR-0050's own rule for usage attribution, reused rather than
re-derived a second time for this feature.

**This also gives attribution a cryptographic-strength guarantee most
flow-accounting systems don't get for free.** An ordinary NetFlow/IPFIX
exporter trusts whatever source IP a packet claims; forging one is
trivial on networks that don't police source addresses. Here, a flow
cannot be attributed to a node ID it didn't actually authenticate as, by
construction — not because this ADR verifies anything new, but because
`flow.rs`'s existing rule ("a flow is recorded only when a rule permits a
packet... nothing an attacker sends can create one") already means no
packet reaches the Aven's forwarding path at all without having passed
that authentication. Spoofing the audit record would require spoofing
admission to the overlay itself, a materially harder bar than spoofing a
flow log entry.

**Destinations stay raw at write time; friendly names are a read-time
join, never baked in.** A `dst_ip`/`dst_port` row is stored as-is, never
resolved against a currently-configured named resource (ADR-0032's
hierarchical mesh domains, an admin-assigned route name) at capture time.
Resource naming is mutable operator configuration; an immutable audit
record's meaning must not shift retroactively because an administrator
later renamed or reassigned a destination. §6's query/export path may join
against *current* naming for display, clearly presented as a
point-in-time lookup over raw IP:port ground truth, not as part of the
stored record.

#### Alternatives rejected (§4)

- **Have the Aven/Estavelle independently resolve and report an account
  ID.** Rejected: exactly the "trust an account ID supplied without
  authorization" anti-pattern ADR-0050 §1 already forbids, and it would
  require pushing account-membership data down to every reporting
  component — new attack surface, new staleness, for a resolution the
  control plane already does correctly today.
- **Resolve destinations to named resources at capture time.** Rejected
  per above: couples an immutable record to mutable naming config.
  Enrichment belongs at query/display time, against current state,
  not baked into the stored row.
- **Trust a self-reported node ID in the flow report, distinct from the
  session's own authenticated identity.** Rejected: the same "self can
  only report what it currently authenticates as" rule ADR-0078 already
  established for `route_observations` applies unchanged — a report's
  node ID is always the channel's own authenticated identity, never a
  field the reporter can set independently.

### 5. Transport/protocol — a new batched message kind on the existing KARST-CONTROL-v1 session, not a netmap-tick field and not a second HTTPS endpoint

**Recommendation: a new, distinct message kind dispatched over the channel
session the reporting component already holds — `KarstTrafficAuditBatch`,
sent as its own `KarstEnvelope` kind, not a new field on
`KarstNetmapRequest` and not a new HTTP(S) endpoint.** Both existing
precedents in this codebase solve an adjacent but different problem, and
neither fits this data as-is.

**Why not ADR-0078's pattern (a new field on the existing per-tick
request)?** ADR-0078 added `KarstResourceObservation resource_observation
= 15` directly to `KarstNetmapRequest`, reported "every netmap tick,"
because CPU/mem/byte-total are *gauges*: only the latest value matters,
and losing an intermediate sample to a missed tick is harmless — the next
tick simply reports current state again. A traffic-audit row is the
opposite: it is not a current value to overwrite, it **is** the audit
record for that window. Treating it as a field on a latest-wins request
would silently discard history the moment two ticks happen before a
previous one's data is durably stored — exactly the failure mode ADR-0050
§4 designed its whole batch/spool/sequence apparatus to prevent for usage
data, for the identical reason. This data needs that apparatus; bending
ADR-0078's simpler mechanism to carry it would be reimplementing §4's
problem badly instead of reusing the solution that already exists for it.

**Why not a new HTTPS endpoint (ADR-0021's original, now-superseded
pattern)?** Rejected for exactly the reason ADR-0078 already rejected it
for resource telemetry: a second outbound dependency, a second signing
scheme, and (for Aven specifically) no need at all, since an Aven — unlike
the pre-ADR-0078 Estavelle — is an ordinary mesh node and already holds a
full KARST-CONTROL-v1 session with a netmap. There is less justification
for a second transport here than ADR-0078 found for Estavelle's telemetry,
which at least started from *no* existing channel.

**Message shape**, following the KRUS batch envelope's (ADR-0050 §4)
existing batch-identity discipline rather than inventing a second one:

- `account_mapping_version` — the mapping version in effect when the rows
  were observed, so §4's control-plane resolution uses the mapping that
  was actually authoritative at observation time, not whatever is current
  when the batch happens to arrive.
- `reporter_id` — the Aven's or Estavelle's own already-authenticated
  channel identity (`node_id` for an Aven's ordinary session; the
  `estavelle_id`-as-`node_id` handle ADR-0078 established for Estavelle's
  minimal channel client).
- `epoch`, `sequence` — identical role to KRUS's: a fresh
  epoch marks a new spool history (process restart), sequence orders
  batches within one epoch, gaps stay visible rather than inferred as
  complete.
- `window_start`, `window_end` — the reporting window's UTC bounds.
- `rows[]` — §1's coalesced per-window records: `kind`
  (`aven_subnet_flow`/`aven_exit_flow`/`aven_usage`/`estavelle_usage`),
  `source_node_id`, optional `dst_ip`/`dst_port`/`sni_host` (absent on the
  two `*_usage` kinds), `protocol`, `bytes_in`, `bytes_out`, `first_seen`,
  `last_seen`.
- `content_digest` — SHA-256 over the encoded row list, the same
  tamper-evident role ADR-0050 §4's KRUS batch digest already plays.

**No second, bespoke signature.** Because this rides the already
mutually-authenticated channel (ML-KEM-768-derived session material, ML-DSA-65-signed
handshake transcript), the batch itself needs no independent signature —
the same reasoning ADR-0078 already used for `KarstEstavelleReport`
("the ML-DSA-65 *channel* signature already proves possession of it...
carries no second, bespoke signature of its own, unlike ADR-0021's
80/136-byte signing-input scheme"). This also means none of ADR-0050 §5's
KRUS-specific HTTP-transport signing machinery (nonce, nonce-freshness
window, nonce persistence, nonce-vs-batch-time separation) is needed here
at all: that machinery exists only because KRUS rides a separate
unauthenticated-at-the-transport HTTP POST. A channel-borne batch has
nothing equivalent to re-derive.

**Dispatch**, matching ADR-0078's own precedent exactly: a new kind byte
(`control.KindTrafficAuditUpload`) and handler
(`control.TrafficAuditUploadHandler`) alongside the existing
`KindLogin`/`KindNetmap`/`KindBedrock`/`KindEstavelleReport` switch in
`bootstrap.go` — no new RPC method, no new gRPC service, for the same
reason ADR-0078 gave: the kind-byte dispatch "already generalizes over
exactly this kind of addition."

**Durable local spool before transmission, reused verbatim from ADR-0050
§4.** Each window's coalesced rows are sealed into an immutable batch on
local disk *before* the batch is ever sent — the channel session being
already open and authenticated does not remove the need for this, because
the session itself can still drop or reconnect mid-batch, and a resend on
reconnect needs the sealed batch to still exist on disk to resend from.
Same idempotency rule as KRUS: identical `(reporter_id, epoch, sequence)`
with identical content is an idempotent accept; identical identity with
different content is rejected and flagged for investigation, never
silently merged.

**Estavelle's per-node usage (use case 3) rides this same new message, not
a modification of `KarstEstavelleReport`.** `KarstEstavelleReport`
(ADR-0078) is, and stays, aggregate-only by explicit design — ADR-0021's
reasoning for why the *local, unauthenticated* Prometheus endpoint never
names individual nodes does not actually apply to an authenticated,
account-scoped, opt-in control-plane channel, but retrofitting per-node
breakdown into a message whose documented contract is "relay-wide totals...
never per-node data" would quietly change what that existing, Accepted
message means. Estavelle instead sends `KarstTrafficAuditBatch` rows with
`kind=estavelle_usage` over the same minimal channel client ADR-0078 built
for it, via a second new kind byte next to `KindEstavelleReport` — new,
separately-named capability, old message's contract untouched.

**Failure never blocks forwarding or the datapath**, restated explicitly
because it is the first thing a reviewer should ask about an *audit*
feature specifically: per ADR-0050 §4's rule ("metering failures do not
block forwarding"), a spool or upload failure degrades this feature to an
explicit, reported coverage gap — never to a blocked or slowed packet.
Audit completeness is not purchased at the cost of availability, the same
tradeoff this codebase already made once for billing data and is not
revisiting here for a different consumer.

#### Alternatives rejected (§5)

- **Add the data as a new field on `KarstNetmapRequest`** (ADR-0078's
  pattern). Rejected: wrong persistence semantics — gauge/latest-value vs.
  durable per-window audit record — as detailed above.
- **A new, dedicated HTTPS endpoint** (ADR-0021's superseded pattern).
  Rejected for the same reason ADR-0078 already rejected it for Estavelle
  resource telemetry, with even less justification here since an Aven
  already has a full channel session.
- **A full independent signature over each batch**, mirroring ADR-0050
  §5's KRUS HTTP signing discipline. Rejected: that machinery authenticates
  a batch arriving over an otherwise-unauthenticated transport; a
  channel-borne batch already has that property and gains nothing by
  duplicating it.
- **A new gRPC service/RPC dedicated to audit upload.** Rejected per
  ADR-0078's own reasoning verbatim: the existing kind-byte dispatch
  already generalizes over exactly this kind of addition without
  duplicating the channel-opening machinery.
- **Reuse KRUS's existing HTTP transport** (`POST
  /karst/v1/relays/{id}/usage`-style) instead of the channel. Rejected:
  precisely the "second HTTPS POST" ADR-0078 already moved resource
  telemetry away from — there is even less reason to invent a second
  transport for an Aven, which already holds a full session, than ADR-0078
  found for a pre-upgrade Estavelle, which held none.
- **Retrofit per-node breakdown directly into `KarstEstavelleReport`.**
  Rejected: would silently widen an existing, Accepted message's
  documented aggregate-only contract. A new kind byte keeps the old
  message's meaning intact.

### 6. Access control for reading audit data — a new, dedicated permission; a query becomes a second `audit.Append` call site

**Recommendation: a new permission (`traffic_audit:read`), not folded into
whatever already gates ADR-0035's audit log.** Reusing the existing
audit-read grant would silently hand every current auditor-role holder a
materially more sensitive capability than the one they were actually
granted — exactly the mistake ADR-0023 already named and rejected once,
for a different proposed reuse of the same log ("extend UC-10's audit log
to include device DNS/connection events... would quietly change what
'audit access' means account-wide, affecting every existing auditor-role
grant, not just the household case that motivated the request"). A new
permission means an account *chooses* who additionally gets this, rather
than it arriving as a side effect of a role granted for a lower-sensitivity
purpose.

**Never exposed to the traffic's own originating device's user as a
query/monitoring surface.** That device's user gets §7's disclosure that
logging is happening, not read access to the records. Giving the device's
own user access to their own history might sound like a safe middle
ground, but it is a distinct, plausible feature with its own consent/
revocation design questions — exactly the shape of compromise ADR-0023
already considered and declined to design on the spot ("a consenting adult
device owner choosing to share their own activity... needs its own product
decision... not a checkbox bolted onto this one"). Not decided here; left
as a future, separately-scoped idea if anyone wants it.

**Every read is itself a new audit-log entry — a second `Append` call
site, not a restatement of existing behavior.** ADR-0035's own
"Checked against the tree" section found exactly **one** production
`audit.Append` call site, firing only on a console-API *mutation*
(`auditMutations` middleware, `server/management/internals/karst/api/nodes.go`).
A query against this new store is a GET, not a mutation, so it needs its
own explicit call: the traffic-audit query/export handler calls
`audit.Append` itself, under `audit.WithAccount(ctx, user.AccountId)`. This
is not unprecedented — `karst.noc.view`, `karst.noc.drilldown`, and the
`karst.demand.*.view`/`karst.scaler.*.view` handlers already make exactly
this explicit `audit.Append` call on a GET, in the same file — but it is
not what `AddSink`/`ListSinks` do: those two only share `Append`'s
account-from-context resolution helper, never call `Append` itself, and
neither does the one call site ADR-0035 found (`auditMutations`, which
fires on non-GET methods only). The traffic-audit handler follows the
`*.view` call sites' convention, not theirs, recording the actor, a
`traffic_audit.query`/`traffic_audit.export` action, and the query's scope
(time range, source/destination filters) as `Detail`. ADR-0035 explicitly
anticipated this moment ("the eventual addition of such a call site does
not silently regress into an unscoped entry... design its `AccountID`
handling then, against the actual shape of that call site"); this is that
call site.

**Cross-tenant/operator access follows ADR-0037, unchanged.** Platform
staff debugging another tenant's deployment use the same authenticated,
logged cross-account path every other account-scoped feature already
does — the identical sentence ADR-0050 §5 used for its own usage data
("Operator cross-account access follows ADR-0037 and is audited") applies
here without modification.

**Account-mapping discipline carries over from ADR-0050 §1 — the
machinery, not the billing semantics.** A query resolves through the same
historically-versioned aquifer→account mapping ADR-0050 already maintains;
an id that could resolve to more than one account is quarantined from
every account's view rather than silently assigned to whichever account
asked, exactly ADR-0050's own rule for usage attribution.

**Historical records outlive the device or node they came from.** A query
must be answerable for a node that has since been revoked or deleted —
"did a since-departed employee's device reach the payroll subnet last
month" is precisely the kind of question this feature exists to answer —
so reads are not filtered to currently-enrolled nodes. This is the same
tension ADR-0050's R9 residual risk already names, at a larger scope
("usage history exposes past account/device enrollment after live records
are deleted"), and it carries the same mitigation: scoped, authenticated,
audited access, not a technical guarantee that the data cannot exist.

**Bulk export exists, scoped and audited identically to query access.** An
administrator needs to pull this into their own SIEM/GRC tooling — that is
the actual point of an audit feature — matching ADR-0035's existing
`/audit/export` precedent rather than leaving export as a later add-on.

#### Alternatives rejected (§6)

- **Reuse the existing audit-read permission.** Rejected per above: it
  silently widens every current grant of a permission issued for a
  different, lower-sensitivity purpose.
- **Let the device's own user read their own records, as a middle ground
  between ADR-0023's decline and this ADR's administrator access.**
  Rejected for this pass: a real, different feature needing its own
  consent/revocation design, not a checkbox on this one — the same
  reasoning ADR-0023 already used to decline exactly this shape of
  compromise.
- **Treat a query as an ordinary, unaudited read**, the default for most
  read endpoints in this codebase. Rejected: the data is sensitive enough,
  and the feature's whole point is auditability, that "who looked at this"
  must be answerable with the same rigor "who did what" already has for
  administrative actions.

### 7. Disclosure

`docs/subnet-routers-and-exit-nodes.md` §3 already discloses that an Aven
"sees cleartext destinations." That disclosure needs an explicit addendum
once this ADR ships: that destinations are not merely *seen in transit* but,
per §3's recommendation, *durably recorded and centrally queryable* when an
operator opts in, since "visible to an intermediary in the moment" and
"permanently logged and reachable by an administrator later" are materially
different privacy postures even when the same party is already disclosed as
able to see the data.

#### Alternatives rejected (§7)

- **Leave the existing §3 disclosure text unchanged and rely on this ADR
  document alone to describe the new behavior.** Rejected: an administrator
  or device user who reads only `docs/subnet-routers-and-exit-nodes.md`
  §3 — the exact document ADR-0024 itself pointed to as "the honest
  alternative" — would not learn that logging is now durable and
  centrally queryable, which is the one fact that actually changes for
  them. An ADR is not a substitute for the disclosure a user is actually
  expected to read.

### Alternatives rejected (general)

Each decision point (§1–§7) carries its own "Alternatives rejected"
subsection for the choices specific to it. Two broader alternatives apply
across the whole ADR, not to any single section:

- **Point every Aven operator at their own host-side tooling** (nftables
  logging, conntrackd, a syslog pipe to their own SIEM), per ADR-0024's
  "honest alternative." Rejected as the complete answer: it is a
  reasonable fallback on Linux today — which, per §2, is the only
  platform this feature needs to cover regardless — but it is a per-OS,
  per-operator DIY recipe, not the Karst-native, fleet-wide, auditable
  tooling all three use cases actually ask for.
- **Full payload inspection/DPI at the Aven**, as a more complete
  alternative to §2's SNI/DNS-only visibility. Out of scope unconditionally
  — this ADR is about flow metadata (5-tuple, volume, SNI/DNS where already
  cleartext), never payload content beyond what a plaintext exit hop
  already discloses today, however incomplete that leaves "what sites were
  visited" (§2 already states that limit plainly rather than reach for DPI
  to close it).
- **Build this capability inside karst-sentry instead of Karst**, now that
  ADR-0081 has established a separate project for network-activity
  reporting. Rejected: karst-sentry observes from a device-side agent
  regardless of whether Karst infrastructure is involved at all, and has
  no relationship to an Aven's conntrack state or an Estavelle's
  connection accounting — it could not produce this data even if asked to,
  since the vantage point is entirely different (the device, not the
  infrastructure it may or may not be routed through). The two projects
  answer different questions for different trust relationships (see
  "Why this is not karst-sentry reopened either," above); one is not a
  substitute implementation of the other.

---

## Consequences

### Positive

- Gives administrators a real, Karst-native answer to all three use cases
  instead of the "go build your own tooling" non-answer ADR-0024 left
  standing.
- Reuses existing attribution (roster), existing grant structure (ADR-0064's
  `dst_cidrs`), and existing channel/signing precedent (ADR-0078, ADR-0050)
  rather than inventing new cryptographic or identity machinery.
- Cleanly distinguishable from ADR-0023 on the actual axis that ADR used
  (infrastructure-the-administrator-operates vs. a third party's personal
  device), so it does not require reopening that decision.

### Negative

- Reporting to the control plane (§3) means it gains exactly the data class
  ADR-0050 named as a line it deliberately did not cross — a strictly
  larger confidentiality/retention surface than anything accepted so far,
  opt-in or not. `THREAT-MODEL.md` asset A9, §7 item 9 and residual risk R12
  record it.
- Destination-level logging (use cases 1/2) is a durable, centrally-held
  record of exactly what ADR-0024 relied on being ephemeral/host-local when
  it declined to build this centrally. Shipping it changes the honest
  answer to "does Karst keep a history of where my traffic went" from no to
  yes for any device that has consented to route through an Aven grant
  with audit enabled.
- The control plane gains a new, potentially high-volume table (§1) with
  its own retention/expiry job, batch-ingestion endpoint, and
  reconciliation surface — real new operational surface, not a free read
  on data already collected elsewhere, mirroring ADR-0050's own "relays
  need disk-backed accounting state" tradeoff.
- This feature is Linux-only, full stop — not a gap to close later but an
  inherited scope, since Aven forwarding itself is Linux-only today
  (`aven.rs`). If Aven ever ships on another OS, this ADR's conntrack-based
  capture does not generalize and needs its own platform-specific design.
- Polling conntrack at tens-of-seconds resolution (§2) means a flow's
  recorded start/end is accurate only to poll granularity, and a very
  short-lived flow is attributed to whichever single poll observed it —
  real, named imprecision, not exact per-connection timing.
- SNI and DNS-name coverage (§2) is partial and uneven by construction: SNI
  misses non-TLS and ECH-protected connections, a gap that grows as ECH
  deployment grows; DNS-name capture produces nothing unless the admin has
  separately pointed the relevant group's DNS at infrastructure they
  operate. The feature must not be presented as a complete "what sites
  were visited" answer.
- A new `traffic_audit:read` permission (§6) is not inherited by any
  existing auditor-role grant — deliberately, but it is an extra
  per-account admin step on upgrade before anyone can use the feature at
  all.
- Estavelle's per-node usage breakdown (§5) is a real, if narrow,
  expansion of ADR-0021's "aggregate only" posture: per-node attribution
  now exists over the authenticated control-plane channel, even though
  the *local, unauthenticated* Prometheus endpoint ADR-0021 was actually
  worried about is untouched. The distinction is real but subtle enough
  that it needs to be stated plainly here rather than discovered later by
  someone reading ADR-0021 and assuming it still holds without
  qualification.
- A reporting component (Aven/Estavelle) now carries a local persistent
  spool and batch-sequencing state (§5) it did not need before — one more
  piece of durable local state to size, monitor, and reason about on
  restart, mirroring ADR-0050's own "relays need disk-backed accounting
  state" tradeoff a second time for a second feature.

### Reconsider if

- The 90-day default retention or per-window coalesced granularity (§1)
  proves insufficient for a real compliance requirement a customer actually
  names — revisit granularity/retention against that specific standard,
  not speculatively now.
- Per-connection (not per-window-coalesced) granularity turns out to be
  genuinely required by a real audit request — only then build the
  higher-volume raw log §1 declined, against that concrete demand.
- Retention/deletion requirements that emerge from a real compliance use
  case (e.g. a specific audit standard an enterprise customer needs to
  meet) turn out to be incompatible with what this ADR settles on — design
  against that standard directly rather than the generic policy drafted
  here.
- Event-driven conntrack delivery becomes necessary once a real complaint
  about short-flow fidelity or poll-latency shows up — revisit with that
  measurement in hand, the same empirical bar ADR-0047 already set before
  escalating a different feature's delivery mechanism.
- Aven forwarding ever ships on a non-Linux host — design that platform's
  capture mechanism then; nothing in §2 generalizes past Linux's conntrack
  subsystem.
- ADR-0021's "aggregate only" rationale is ever revisited for the *local*
  Prometheus endpoint itself (not this channel) — re-examine whether §5's
  precedent for per-node data over an authenticated channel has any
  bearing on that separate, still-live concern; this ADR does not assume
  it does.
