<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0078: Estavelle/aven resource telemetry rides the KARST-CONTROL-v1 channel, not a second HTTPS POST

- **Status:** Accepted
- **Date:** 2026-12-11
- **Deciders:** Resolves #662.
- **Related:** #662 (the question this ADR answers), #241 (NOC view),
  ADR-0011 (KARST-CONTROL-v1), ADR-0021 (relay/estavelle telemetry —
  partially superseded by this ADR), ADR-0046 (NOC location/visibility),
  ADR-0047 (NOC telemetry time-series and delivery), issues #281/#371
  (route telemetry, the precedent this ADR follows for estavelle)

---

## Context

#662 asks whether "Karst-to-Karst HTTPS" — specifically estavelle telemetry
(ADR-0021's `POST /karst/v1/relays/{id}/telemetry`) and the control
channel's own outer TLS hop — must *require* hybrid post-quantum key
exchange rather than merely offer it. Both `bins/karst-estavelle/src/tls.rs`'s
`provider()` and `crates/karst-control-client/src/tls.rs` check that
`X25519MLKEM768` is *available*, never that it was *negotiated*: a
classical-only peer is not refused.

Auditing what actually carries confidentiality for each of these two
connections finds they are not in the same situation at all.

**The control channel (KARST-CONTROL-v1, ADR-0011) already has no classical
component to downgrade to.** `crates/karst-control-client/src/channel.rs`
(Rust) and `server/management/internals/karst/channel/channel.go` (Go) key
every session from an **ML-KEM-768 encapsulation**, authenticated by an
**ML-DSA-65 signature** over the handshake transcript — there is no
Diffie-Hellman step anywhere in this construction to begin with. The outer
TLS hop this is then carried over (`karst-control-client/src/tls.rs`)
deliberately does **not** validate the server's certificate (`AcceptAny`):
the module doc says why — "a validated TLS certificate would duplicate a
check the channel already makes... this verifier accepts whatever
certificate the server presents... leaves the actual authentication to the
pins." Because the inner envelope is independently encrypted under the
ML-KEM-768-derived key regardless of what the outer TLS hop negotiates, an
attacker who harvests this connection's classical ECDHE traffic today and
breaks it with a future quantum computer recovers only a still-opaque,
already-quantum-safe inner ciphertext. **Requiring the outer TLS hop's group
would add no confidentiality this channel does not already have.**

**ADR-0021's telemetry POST has no such inner layer.** It is plain WebPKI
HTTPS (`bins/karst-estavelle/src/telemetry.rs`, `tls::webpki_client_config`):
TLS *is* the whole confidentiality guarantee for that hop, and the hybrid
group is merely offered. This is the one piece of "Karst-to-Karst HTTPS"
#662 is right to worry about — and it exists only because, per ADR-0021's
own words in 2026-09, "there is no existing channel to reuse either way":
`karst-estavelle` held no control-channel session; only `karstd` did. Issue
#281's route telemetry avoided inventing this exact problem for aven by
riding `karstd`'s existing netmap session instead of a second signed
endpoint (`routetelemetry.go`'s own package doc says so explicitly). This
ADR applies the same fix to estavelle.

## Decision

**Estavelle and aven resource telemetry — including the CPU/memory fields
this ADR adds — rides the KARST-CONTROL-v1 channel. No second HTTPS
endpoint is created or hardened for it. The channel's existing ML-KEM-768
construction already answers #662 for everything carried over it: hybrid
negotiation on the outer TLS hop is not required, because it is not where
confidentiality comes from.**

### Aven: extend the session it already has

`KarstNetmapRequest` gains `KarstResourceObservation
resource_observation = 15`, reported by `karstd` every netmap tick exactly
like `route_observations` (field 7, #281) already is — same validation
posture (`recordRouteObservations`' "self can only report what it currently
authenticates as"), same latest-snapshot-only storage style
(`routetelemetry`'s own).

### Estavelle: close the 2026-09 gap instead of working around it

`karst-estavelle` gains a minimal KARST-CONTROL-v1 client (reusing
`crates/karst-control-client`'s existing `channel`/`transport` modules
as-is — no new crypto). It is **not** a mesh node: it never logs in, never
receives a netmap, and needs no peer/DNS registration. It opens a
`ChannelInit` presenting its **existing** `estavelle_id` as `node_id` — the
same 32-byte SHA-256 handle `estavellereg` already stores it under — and its
existing ML-DSA-87 identity key as the signer.

Server-side, the `channel.IdentityLookup` passed to `control.New`
(`bootstrap.go`) is composed: it tries the ordinary node lookup
(`node.Store.LookupFunc()`) first, and on a miss, tries
`estavellereg.Store.FindByID` against the same `node_id` bytes
(base64url-encoded, matching `StoredEstavelle.ID`'s existing encoding). An
id can only resolve to a real registered relay's key this way — the
ML-DSA-65 *channel* signature already proves possession of it, so the new
`KarstEstavelleReport` message carries no second, bespoke signature of its
own, unlike ADR-0021's 80/136-byte signing-input scheme. A new request kind
byte (`control.KindEstavelleReport`) and handler
(`control.EstavelleReportHandler`) dispatch it, alongside
`KindLogin`/`KindNetmap`/`KindBedrock` in `bootstrap/bootstrap.go`'s
existing kind-byte switch — no new RPC method, no new gRPC service.

This also fixes ADR-0021's own named complaint about its HTTP path: "the
account-agnostic `FindByID` lookup... a relay authenticates by proving
control of the key a `relayreg` entry names, [which] could in principle be
registered under more than one account." A report over this channel still
fans out to every account row `FindByID` returns for the id (an id is
`SHA-256(identity_pk)`, so every row sharing it necessarily shares the same
key) — identical fan-out to the HTTP path today, just without a second,
separate signature check per row, since `Accept()` already checked the one
key that id can possibly resolve to.

### New fields: CPU and memory, process-scoped

CPU was not tracked anywhere before this ADR, not even on `karst-relay`'s
own local, opt-in Prometheus endpoint. This ADR adds **process CPU%** and
**process RSS memory%** (own process, not the whole host — consistent with
`metrics.rs`'s existing aggregate/non-disclosure posture, and more
meaningful than host-wide figures on a shared or containerized host).
Sampled by reading `/proc/self/stat` and `/proc/self/status` twice, an
interval apart — hand-rolled, matching `metrics.rs`'s own stated
dependency-aversion ("a client library would bring... a transitive
dependency tree... the argument for a small dependency surface is
strongest"). Linux-only: absent (never a default) on any other OS, the same
"neither source has one" posture ADR-0048's location fields already take.

**Network** is not a new concept: the existing cumulative byte counters
(`bytes_total` for estavelle, route bytes for aven) are simply wired into
the NOC map's marker payload, where they were computed but never surfaced.
*Rate* and *history* remain ADR-0047's job (the operator's own Prometheus,
via its proxy) — this ADR adds only a current-snapshot value, matching
every other field on these messages.

### Aven stays a group-level NOC marker

The NOC view already represents aven as a **group**-level `"route"`
component (one marker per gateway group; bytes summed across whichever
nodes currently hold that group's `GATEWAY` role) — there is no per-aven-node
location mechanism today (ADR-0046 has per-relay and per-group locations
only). This ADR aggregates CPU/mem the same way routes already aggregate
bytes: **max** across a group's currently-reporting gateways, since CPU
is not meaningfully additive the way bytes are. A true per-aven-node marker
is a larger, separately-scoped follow-up (it would need a new
location-declaration mechanism), not part of this ADR.

### The HTTP endpoint is deprecated, not removed

`POST /karst/v1/relays/{id}/telemetry` keeps working for one upgrade
window, so a rolling upgrade is never a hard cutover: an old
`karst-estavelle` binary keeps reporting over HTTP, a new one reports over
the channel exclusively. Location (ADR-0048) and RTT-histogram (ADR-0045
§4a) fields are carried on the new channel message too, so once no binary
in a deployment still speaks the old path, the HTTP endpoint and
`estavelletelemetry` package can be deleted outright — tracked as later,
separate cleanup, not blocking this ADR.

### What #662 still leaves open

Bootstrap/first-contact HTTPS that must happen *before* any channel
identity exists (`karst-estavelle` enroll) has no inner KEM layer to fall
back on and genuinely needs #662's original fix: `tls::provider()` changed
to *require*, not merely offer, `X25519MLKEM768`, with a test proving a
classical-only server is refused. This is a small, separately-landed
change — it does not need this ADR's channel work to land first, and is
tracked as the remainder of #662.

### Alternatives rejected

- **Just require the hybrid group on ADR-0021's existing HTTPS POST.**
  Rejected: it would answer #662's literal question but leave standing the
  endpoint ADR-0021 itself already named as a wart (account-agnostic
  lookup, a second bespoke signature scheme, a second outbound dependency)
  — a configuration fix to a design gap that has a real fix available.
- **A new, dedicated gRPC service/RPC for estavelle reporting.** Rejected:
  `KarstControlService.Session`'s existing kind-byte dispatch
  (`bootstrap.go`'s `handler.Handle`) already generalizes over exactly this
  kind of addition (`KindCompliance`/`KindCompliancePermit` were added the
  same way); a second RPC would duplicate the channel-opening machinery for
  no benefit.
- **A full node/peer login for the estavelle**, so it gets an ordinary
  `node_id` through the existing `KarstLoginRequest` flow. Rejected: an
  estavelle is not a mesh peer and has no netmap, DNS label, or peer
  identity to register — `estavellereg` already gives it everything a
  "login" would, under its own id.
- **Per-aven-node map markers now.** Rejected: needs a new
  location-declaration mechanism ADR-0046 does not have today; the
  group-level aggregation this ADR uses already answers "CPU/network per
  aven" at the granularity the NOC view's aven representation actually has.

---

### Provisioning: how a new estavelle learns the pins

A self-enrolling estavelle (the container drivers: Fargate, Kubernetes, Nomad,
VM boot) does not get the control server's two public pins from its
environment, which would mean plumbing them through every infrastructure
driver. `POST /karst/v1/estavelles/enroll` returns them (`control_kem_pin`,
`control_verify_pin`, hex) in its already-authenticated response, and the
estavelle fills its `[telemetry]` from them: `control_url` is the enroll
base's origin (the same trimming a console invitation applies), and an
operator-written `[telemetry]` is kept, with only absent pins filled in. A
server that omits the pins leaves the estavelle on the legacy transport.

An aven needs no `[telemetry]` section: it reports resource observations over
the netmap session it already holds, whose `[control]` pins the invitation
(`avenalloc.Invitation`) already delivers.

The estavelle persists what it learned: `[telemetry]` is appended to its config
and an `enrolled` marker is written next to it, so a restart (no bundle, spent
token) keeps reporting over the channel instead of failing to re-enroll.
`deploy/nomad/prod` exposes this as an optional self-enroll mode.

An operator-run estavelle (`deploy/compose`) is not enrolled through that
endpoint and still carries its `[telemetry]` by hand.

## Consequences

### Positive

- #662 is resolved for everything that matters: the channel never had a
  classical downgrade exposure to begin with, so there is nothing to
  require.
- ADR-0021's own named complaints (account-agnostic lookup, a second
  outbound HTTPS dependency, a bespoke signing scheme) go away for every
  estavelle that upgrades, without a breaking cutover.
- CPU and memory become visible on the NOC map for the first time, for
  both estavelle and aven, with no new signed wire format to maintain
  alongside the existing one — one channel, one place new fields are added.

### Negative

- `karst-estavelle` gains a new in-workspace dependency
  (`karst-control-client`) it did not have before — a deliberate, scoped
  relaxation of that crate's otherwise strict dependency-aversion, because
  this removes a dependency *class* (a second, hand-rolled HTTPS/TLS client
  path) more than it adds one, and the dependency is an existing,
  already-audited sibling crate, not a new external one.
- Aven's CPU/mem is a **max across a group's gateways**, not a per-machine
  figure — an operator who wants to know *which* box in a group is hot
  cannot tell from the NOC map alone until a per-aven-node marker exists.
- The HTTP telemetry endpoint and its `estavelletelemetry` package persist
  as deprecated-but-live code until every deployment's estavelles have
  upgraded — a real maintenance tail, not removed by this ADR.
- CPU/mem sampling is Linux-only; a non-Linux estavelle or aven host (none
  exist in production today, but the code does not assert the platform)
  reports no CPU/mem field at all, same as a relay with no declared
  location reports none today.

### Reconsider if

- An operator actually needs per-aven-node (not per-group) attribution —
  design the location mechanism ADR-0046 would need, then revisit the
  group-level aggregation here.
- Every estavelle in the field upgrades past this ADR — remove the HTTP
  endpoint and `estavelletelemetry` package outright.
