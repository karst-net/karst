# Karst — Threat Model

- **Status:** Draft for review · Phase 0 artifact
- **Date:** 2026-08-09
- **Scope:** Karst v1 — self-hosted, single-tenant coordination server
- **Related:** PLAN.md §1, ADR-0001 through ADR-0010

---

## 1. Purpose

This document states what Karst defends, against whom, and what it deliberately
does not defend. It is the reference against which design decisions are judged,
and it is intended to be read by external reviewers as the first document
before the protocol specification.

Two rules govern it:

1. **Every mitigation names where it was decided** (an ADR) and **how it is
   validated** (a test, a model, or a review). A mitigation with neither is an
   aspiration.
2. **Accepted risks are stated as plainly as defended ones.** A threat model
   that only lists victories is marketing.

---

## 2. Assets

Ranked by consequence of loss.

| # | Asset | Consequence if lost |
|---|---|---|
| A1 | Traffic confidentiality, **including retroactively** | Total product failure — this is the reason Karst exists |
| A2 | Node static KEM and identity keys | Impersonation; decryption of that node's sessions |
| A3 | Bedrock root keys | Adversary can authorize arbitrary nodes into the network |
| A4 | PSK derivation master | Removes the diversity hedge; with a lattice break, total compromise |
| A5 | Netmap contents (PSKs, TURN credentials, packet filters) | Per-pair secrets and full network topology |
| A6 | Access-control policy integrity | Silent lateral movement inside the network |
| A7 | Identity-provider trust path | Unauthorized enrollment of users and devices |
| A8 | Availability of the datapath | Denial of service; not a confidentiality loss |
| A9 | Communication metadata (who talks to whom, when, volume) | Partially exposed by design — see §7; a further, opt-in, administrator-facing exposure is Accepted (ADR-0082); its per-node Estavelle and Aven usage records and its subnet and exit destination records, the latter with TLS host names, and DNS query names asked of resolvers an administrator marks as their own, are implemented — see R12 |

---

## 3. Adversaries

| Tier | Adversary | Capability | In scope |
|---|---|---|---|
| T1 | **Passive global collector** | Records all traffic indefinitely; decrypts later with a CRQC | **Yes — primary** |
| T2 | **Active network attacker** | Spoofs, injects, drops, replays, MITMs; classical compute only | **Yes** |
| T3 | **Malicious peer** | Holds valid credentials inside the network | **Yes** |
| T4 | **Compromised estavelle operator** | Controls a Ponor estavelle or TURN provider | **Yes** |
| T5 | **Compromised coordination server** | Full control of the control plane | **Yes** |
| T6 | **Malicious insider with admin rights** | Legitimate console access | **Partially** — auditable, not prevented |
| T7 | **Supply-chain attacker** | Compromises a dependency or build | **Yes** |
| T8 | **Endpoint compromise / root on a node** | Owns the device | **No** |
| T9 | **Real-time quantum adversary** | CRQC available *during* the connection | **No for v1 auth** |

**T1 is the design driver.** Harvest-now-decrypt-later is the only threat here
with a deadline that has already passed — traffic recorded today is already at
risk. Everything else can be patched; recorded ciphertext cannot be recalled.

**T9 is the honest limit.** Karst authenticates with ML-DSA and encapsulates
with ML-KEM, so a CRQC-in-the-moment adversary is not trivially successful —
but v1 does not claim resistance to an active adversary who already has a CRQC.

---

## Component ownership

[ADR-0056](adr/0056-four-component-families.md) groups components into node
agent, transport infrastructure, control services and trust tooling. Aven
is a node capability combining subnet and exit routes. Estavelle is one component
with Ponor and TURN modes; a managed coturn/external-provider adapter and
unified operations are pending #404. This grouping changes no crypto claim.

## 4. Trust boundaries

```mermaid
flowchart TD
    IdP[IdP] -->|B5| Control["Control services: signed Bedrock chain distribution"]
    Admin[admin / console] -->|B4| Control
    Control -->|B2: netmap, PSKs, filters, credentials| Node[karstd]
    Host["host OS: TUN, DNS, keys"] -->|B6| Node
    Node -->|B1: PHREATIC datapath| Peer[peer]
    Node -->|B3: ciphertext transit| Estavelle["Estavelle: Ponor and TURN backend"]
    Node -->|B8: Aven inner-packet forwarding| External["LAN, VPC or Internet"]
    Supply["B7: supply chain"] -. crosses every component .-> Control
    Supply -.-> Node
    Supply -.-> Estavelle
```

| ID | Boundary | Trust assumption |
|---|---|---|
| B1 | node ↔ node | Peer is authenticated but **not trusted** — ACLs enforced at both ends |
| B2 | node ↔ control server | Server is authorized to distribute policy, **not** to read traffic |
| B3 | node ↔ estavelle/TURN | Fully untrusted; carries ciphertext only |
| B4 | admin ↔ console | Authenticated, role-limited, fully audited |
| B5 | control server ↔ IdP | IdP is authoritative for user identity only |
| B6 | node ↔ host OS | Trusted (T8 is out of scope) |
| B7 | build/supply chain | Verified, not trusted |
| B8 | Aven ↔ non-overlay destination | Overlay encryption ends at Aven; destination metadata and unencrypted payload are exposed; application encryption can remain |

---

## 5. What a compromise actually yields

The most useful summary in this document — what each adversary gets, assuming
everything else holds.

| Compromise | Yields | Does **not** yield |
|---|---|---|
| Estavelle Ponor process or TURN backend | Transport endpoint/peer metadata, timing, volume | Overlay plaintext |
| Aven for an approved route | Inner packet destinations and unencrypted payload for forwarded traffic | Decryption of application encryption merely from forwarding; unrelated peer-session plaintext |
| Coordination server | Policy control, netmap contents incl. PSKs, ability to misroute or deny | **Cannot decrypt traffic** (no KEM secrets); **cannot inject a node** if Bedrock is enabled (ADR-0005, §4.5) |
| Coordination server **+** full lattice break | **Everything** | — |
| PSK master alone | Removes the diversity hedge | Nothing decryptable while ML-KEM holds |
| One node's static keys | That node's sessions and impersonation of it | Other nodes' sessions (per-pair PSKs, per-session KEM) |
| Bedrock quorum (k of n roots) | Authorize arbitrary nodes | Retroactive decryption |
| Retroactive ML-KEM break, recorded traffic | Nothing, absent the PSK (ADR-0002, §2.6) | — |
| Retroactive ML-KEM break **+** netmap | Session plaintext; identity as **pseudonym only** (ADR-0005) | Raw identity keys |

The row that matters most for operators: **compromising the coordination
server does not decrypt traffic.** That property is what makes self-hosting a
meaningful security posture rather than a deployment preference, and it is why
ADR-0007 chose AGPL — so a modified server must be published.

---

## 6. Threats and mitigations

### B1 — Datapath and handshake

| Threat | Mitigation | Decided | Validated by |
|---|---|---|---|
| Harvest-now-decrypt-later (T1) | ML-KEM-1024; PSK mixed last | ADR-0001, ADR-0002 | ProVerif model; KATs |
| ML-KEM cryptanalytic break | Private per-pair PSK; no classical hedge (ADR-0018) | ADR-0002, ADR-0004 | Verifpal KEM-broken model; ProVerif result separately tracked |
| ML-KEM *implementation* flaw (KyberSlash class) | Hybrid; verified `libcrux-ml-kem`; differential testing vs PQClean | ADR-0001 | CI KATs, differential tests |
| Handshake DoS via reassembly state | Per-fragment MACs; mandatory cookie under load; zero pre-validation state; 4-fragment cap; bounded per-source budget | ADR-0004 | Spoofed-source flood tests; `kani` on reassembler |
| Amplification | Never act on partial reassembly; never emit more than received; msg1 (3210 B) > msg2 (3164 B) | ADR-0004 | Asserted ratio tests in CI |
| Suite downgrade | Suite ID bound into transcript; server-published minimum suite enforced **at the node** | ADR-0006 | ProVerif downgrade case |
| PSK downgrade to all-zero fallback | Fallback modeled explicitly; lattice-only sessions flagged in console | ADR-0004, §8.1 | Verifpal + ProVerif no-downgrade property |
| Replay | No state change before a transport message authenticates (PHREATIC §12.6); cookies under load (§9); session indices; 64-bit counters. The `HandshakeInit` timestamp is not a mitigation (§13.17) | §2.2 | Protocol tests |
| Roster-membership oracle | Hint misses dropped silently, never answered | ADR-0005 | Prober test |
| Identity exposure to passive observer | `peer_id_hint` inside AEAD; degrades to pseudonymity, not identity | ADR-0005 | Model + review |
| Parser memory corruption | Rust; `#![forbid(unsafe_code)]` outside TUN/GSO with `// SAFETY:` justifications | ADR-0003 | `cargo-fuzz`, OSS-Fuzz |

### B2 — Node ↔ control server

| Threat | Mitigation | Decided | Validated by |
|---|---|---|---|
| Malicious server injects a rogue node (T5) | **Bedrock**: SLH-DSA-192s roots, k-of-n quorum countersigning; nodes refuse peers not covered by the chain | §4.5, ADR-0001 | Injection test with hostile server |
| Server equivocates about history | Hash-chained signed log replicated and verified by every node | §4.5 | Equivocation test |
| Netmap secrets at rest (A5) | Encrypted cache sealed to OS keystore; excluded from logs, traces, `karst bugreport` | §2.6 | **Phase 3 exit criterion** — automated log scan in CI |
| PSK master extraction (A4) | HSM/KMS custody where available; documented software fallback, sealed at rest under the data-store encryption key (ADR-0054 addendum); O(1) derived, not stored | ADR-0004 | Key-custody review |
| Control-channel interception | TLS 1.3 with `X25519MLKEM768` | ADR-0001 | Config tests |
| Stale netmap → silent connectivity loss (A8) | Netmap age surfaced in `karst status`; `karst doctor` diagnoses hint misses | ADR-0005 | Phase 3 |
| Control-plane telemetry reveals direct endpoints and peer topology (A9) | Nodes report authenticated, bounded last-known path observations only; data is account-scoped, never includes credentials, and is restricted to authorized admin/auditor views, including the NOC map (ADR-0046) | Phase 5 control API | Route × role secret/authorization scan |
| An autoscaling decision provisions a new control replica, reaching T5's yield (full control-plane compromise) without first compromising any existing server | **Not yet mitigated; mitigation proposed.** Every control replica is symmetric and full-trust — ADR-0045 §7b: replicas "carry the signing keys and roster" — and there is no partial-trust replica tier today. Replica count and placement remain a fixed, operator-chosen, manually-provisioned decision (`docs/operations/ha.md`); no driver exists that can create or destroy one. ADR-0054 proposes a Bedrock-quorum-gated admission check before `karst_server_keys` is released to any new replica | ADR-0045 §7b (named the gap); ADR-0054 (Proposed mitigation, not implemented) | N/A today — enforced only by the absence of any such driver, not by a control. See §7 item 10 and R11 |

### B3 — Estavelle and TURN

| Threat | Mitigation | Decided | Validated by |
|---|---|---|---|
| Estavelle reads traffic (T4) | Carries PHREATIC ciphertext only; hybrid-PQ transport as second layer | §5, ADR-0008 | Design review |
| Estavelle abuse / open-relay conduit | Signed-roster admission; **mandatory** strict mode for pool estavelles; per-key rate limits and byte accounting | ADR-0008 | Estavelle tests |
| Free-riding on foreign infrastructure | No DERP compatibility mode; registry rejects `derp://` | ADR-0008 | Registry validation test |
| TURN credential theft | Ephemeral HMAC credentials, time-limited, netmap-delivered; never static | ADR-0008 | Credential-expiry tests |
| Estavelle operator learns metadata (A9) | **Not mitigated** — disclosed at point of configuration | ADR-0008 | §7 |
| Estavelle reaches a new network target (cloud instance metadata, for NOC-map location) beyond the mesh/control-plane reachability ADR-0039 assumes | Opt-in (`detect_location`, default off); bounded ~1s probe to the link-local `169.254.169.254` only; any failure/timeout/unrecognized region yields no location, never a guess | ADR-0048 | Config default test; prober timeout test |
| Estavelle telemetry authenticated only by a timestamped signature, account-agnostic (same identity could in principle be registered under more than one account) | Reports over a live, ML-KEM-768-keyed KARST-CONTROL-v1 session once configured — presenting `estavelle_id` resolves the one registry entry the server already authenticated the session against, replacing a bare signature check with the same per-account identity binding every other control-channel report already has; the plain-HTTPS path (ADR-0021) is kept only as an upgrade-compatibility fallback | ADR-0078 | Control-channel estavelle report tests |

### B4/B5 — Console, admin, identity

| Threat | Mitigation | Decided | Validated by |
|---|---|---|---|
| Privilege escalation via console | Table-driven RBAC matrix, centrally enforced | §4.4 | Exhaustive RBAC matrix tests |
| Deprovisioned user retains access (A7) | IdP removal expires node keys and drops sessions **within 60 s** | §4.4 | Dedicated integration test |
| Malicious admin (T6) | Not prevented; append-only hash-chained audit log, SIEM export | §4.4 | Audit-log integrity tests |
| ACL misconfiguration (A6) | Policy unit tests; console dry-run diff of affected flows; versioned history and rollback | §4.3 | Table-driven ACL suite |
| IdP compromise | Out of scope for v1 — the IdP is authoritative by construction | — | §7 |
| NOC map presents account topology/metadata more legibly than table rows did | Client nodes shown only as per-region/per-aquifer aggregates, never a per-device marker or location; dedicated read-only NOC role; every view load and drill-down audit-logged | ADR-0046 | Route × role authorization scan (extended to NOC endpoints) |

### B6 — Host integration

| Threat | Mitigation | Decided | Validated by |
|---|---|---|---|
| DNS leak to LAN resolver | Platform-local stub resolver with mesh-scoped host integration; per-platform integration | §7 | Per-platform leak tests |
| Stale resolver config after VPN flap | Explicit teardown paths; `karst doctor` | §7 | Flap tests |
| Node key theft at rest | OS keystore or passphrase-derived sealing; `Zeroizing<>` in memory | ADR-0001 | Review |

### B7 — Supply chain (T7)

| Threat | Mitigation | Decided | Validated by |
|---|---|---|---|
| Malicious or vulnerable dependency | `cargo deny`, `govulncheck`, `osv-scanner` (web lockfile), license allowlist, Dependabot, quarterly review | LICENSING.md, §11 | CI gates |
| **NetBird fork inherits upstream vulnerabilities** | Fork enters the dependency review cycle as a **first-class component, not a library** | ADR-0009 | Quarterly review; rebase discipline |
| Build tampering | Reproducible builds, signed artifacts, SBOM per release, transparency-logged releases | §11 | Release pipeline |

### B8 — Aven forwarding beyond the overlay

Control distributes approved specific/default-prefix offers; agents enforce
packet policy and local default-route consent. Aven forwarding requires
supported host privileges, bounded forwarding grants, NAT or explicit return
routes, and tunnel-underlay escape routes. Reuse of a consented route ID must
not expand reachability silently. DNS paths need separate review. Co-locating
Estavelle and Aven does not give Estavelle tunnel keys or forwarding permissions.
Bedrock membership approval does not authorize arbitrary packet destinations.

---

## 7. Accepted risks and non-goals

Stated plainly, because a reviewer will find them anyway.

1. **Metadata is not protected.** Estavelle operators, TURN providers, and on-path
   observers learn who communicates with whom, when, and how much. Only
   fixed-size padding buckets are applied. Traffic analysis is a stated
   non-goal for v1.
2. **Endpoint compromise is total.** Root on a node yields that node's keys and
   plaintext. No mitigation is claimed.
3. **Control-server compromise plus a full lattice break is a total break**,
   because the server derives the PSKs. Server compromise alone is not. This is
   the price of recovering assumption diversity at zero wire cost, and the
   alternative (Classic McEliece) was rejected for operational reasons in
   ADR-0004.
4. **A real-time quantum adversary is out of scope for v1 authentication.**
5. **The IdP is a trusted root.** Compromise of the identity provider yields
   the ability to enroll users. Bedrock limits what a *server* compromise can
   do, but does not constrain a legitimately-authenticated enrollment.
6. **A malicious admin is auditable, not prevented.** Bedrock's k-of-n quorum
   raises the bar for node injection specifically; it does not constrain
   policy changes.
7. **No FIPS 140-3 validated boundary.** Validated implementations are used
   where available (`aws-lc-rs`); no validation of our own module is pursued.
8. **No WireGuard interoperability** (ADR-0003).
9. **An account owner does not get visibility into a device's own browsing
   or connection activity *as a Karst account feature*.** `karstd` is
   architecturally capable of observing this — nothing here is a
   cryptographic limit — but the client-user/administrator authority
   boundary deliberately does not include it.
   [ADR-0023](adr/0023-declining-device-activity-visibility-for-account-owners.md).
   A device's *local operator* (whoever holds administrator rights on that
   specific machine, which need not be its enrolled Karst user) can still
   route it through an exit node they control and observe it there — that is
   UC-07's existing, disclosed exit-node behavior, not a control-plane
   capability, and the control plane still cannot force a device onto an
   exit route without that local operator's consent. The separate
   karst-sentry project covers activity reporting outside Karst
   ([ADR-0081](adr/0081-network-activity-reporting-is-the-separate-karst-sentry-project.md)).
   It is outside this threat model: Karst neither depends on it nor
   reviews it.
   [ADR-0024](adr/0024-exit-node-routing-reconsiders-adr-0023.md).
   A further, **Accepted, partly implemented** decision
   ([ADR-0082](adr/0082-aven-estavelle-traffic-and-usage-audit-logging.md))
   gives administrators opt-in audit logging for traffic already,
   consensually, inside Aven/Estavelle infrastructure *they themselves
   operate* — a different vantage point from both this item's declined
   device-activity visibility and karst-sentry's device-side agent: it
   produces no record for a device that has not routed through an
   administrator-operated Aven or Estavelle. What exists today records how
   much each node sent and received through an Estavelle or Aven whose
   operator turned it on, and which addresses, ports and, through an exit,
   TLS host names it reached where a policy grant also asks for that
   ([traffic audit](operations/traffic-audit.md)). The latter is the first
   Karst-native control-plane store of destination-level traffic history;
   see R12. DNS query names are not recorded.
10. **Control-replica count and placement are not autoscaled, and that is
    deliberate, not an oversight.** A control replica carries the signing
    keys and the full roster/netmap (ADR-0045 §7b) — scaling it the way
    ADR-0045 scales estavelles would hand an autoscaling *decision*
    the same reach as T5 (compromised coordination server), without an
    attacker needing to compromise anything that already exists, because a
    freshly created replica starts fully trusted on day one. The closest
    existing residual risk, R2, covers compromise of an existing server; it
    does not cover an attacker-influenced placement decision minting a new
    one. [ADR-0045](adr/0045-cost-aware-geographic-scaling-across-providers.md)
    §7b named this and deferred it to this document; this entry, §6/B2's new
    row, and R11 below are that deferral being paid off.
    [ADR-0054](adr/0054-control-replica-placement-authorization.md) now
    proposes a mitigation (Bedrock-quorum-signed replica admission,
    deliberately not an automated key) — Proposed, not implemented, and only
    ever protective for Bedrock-enabled deployments. Resolving
    placement-authorization remains a **prerequisite** for any control-replica
    driver, not a parallel workstream to one.

---

## 8. Residual risk register

| # | Risk | Severity | Status |
|---|---|---|---|
| R1 | Fragmentation opens an unforeseen DoS vector on the pre-auth path | High | Mitigated; **external review required before GA** |
| R2 | Server compromise + lattice break = total | High | Accepted; documented in §7 and the whitepaper |
| R3 | NAT traversal underperforms, pushing more traffic through metadata-visible estavelles | Medium | Tracked as a KPI; ≥90% direct target |
| R4 | NetBird fork inherits an upstream vulnerability | Medium | Quarterly review; first-class dependency |
| R5 | Netmap secrets leak via logs or diagnostics | Medium | CI log scan, **continuous not one-time** |
| R6 | Metadata exposure via community estavelles | Medium | Opt-in with disclosure at configuration |
| R7 | Lattice cryptanalysis advances | Low / catastrophic | Hybrid + PSK + SLH-DSA root; agility layer for rapid swap |
| R8 | Agility layer itself becomes attack surface | Low | Closed allowlist; downgrade case in ProVerif |
| R9 | Usage history exposes past account/device enrollment after live records are deleted | Medium | ADR-0050 collection defaults off. Usage reports require account owner/admin access, derive scope from authenticated context, audit every read, and prohibit caching. Retention and deletion policy remain activation prerequisites. |
| R10 | An uninstrumented membership writer or database administrator invalidates usage accounting | Medium | Transactional membership hooks, coverage gaps, and explicit reconciliation; all replicas must run hooks before activation. Operator CLI authority comes from server configuration/database access, not its supplied actor label. Configuration and audit records commit atomically. No claim of tamper resistance against a compromised database/control server. |
| R11 | An autoscaler, if one is ever built for control replicas, places a new full-trust replica somewhere adversary-favorable (a provider account, region, or network position the operator does not fully control), reaching T5's yield without compromising an existing server | High if ever built | **Design proposed, not implemented.** [ADR-0054](adr/0054-control-replica-placement-authorization.md) proposes gating replica admission behind a new Bedrock-quorum-signed `replica-sign`/`replica-revoke` pair, at authority weight — the same ceremony `node-sign` already uses, deliberately *not* an always-on automated key (ADR-0016's anchor-tier reasoning does not transfer: minting admission is T5-equivalent, not one-directional like anchoring). Protects only Bedrock-enabled deployments; a deployment with Bedrock off has no mitigation. §9's gate stands until ADR-0054 is implemented |
| R12 | An administrator-operated Aven or Estavelle grant that opts into traffic-audit logging ([ADR-0082](adr/0082-aven-estavelle-traffic-and-usage-audit-logging.md), Accepted) gives a control-plane compromise (T5) destination-level traffic history — which node reached what, when, how much — for that grant's traffic, strictly more than any currently-Accepted ADR places in the control plane | High, scoped to opted-in grants only | **Per-node Estavelle and Aven usage (which node, how much, when) subnet destinations (address, port, protocol, bytes, times) and Internet destinations through an exit (the same, and the TLS server name), and on a subnet route the names asked of a resolver whose nameserver group sets `record_query_names`: implemented.** An exit Aven reads the server name from the first bytes of a connection, which the audited node chooses: the reader is bounded in memory, fuzzed, and passes on only host-name characters, and the name itself is a claim, not evidence. The same holds for a DNS query name, read only from a single plain UDP DNS message with no compression pointers; the control plane, not the Aven, decides which resolvers are the administrator's, so a compromised one can name any resolver inside an audited subnet grant. Off unless `[traffic_audit]` is configured, and for destinations also unless a policy grant sets `audit`; readable by account owners and administrators only, every read audited, 90 days by default and 365 at most, unattributable rows quarantined. ADR-0082 commits to: off by default and scoped per grant, never a blanket per-Aven default; a dedicated `traffic_audit:read` permission, not folded into the existing audit-log grant; every read of the data itself becomes a new audit-log entry; a bounded, rolling retention window (90 days proposed); and account-mapping quarantine for ambiguous attribution, reusing ADR-0050's existing versioned-mapping discipline rather than a second one. Protects only grants an operator has explicitly enabled; a deployment that never opts in has no new exposure from this entry. Distinct from karst-sentry ([ADR-0081](adr/0081-network-activity-reporting-is-the-separate-karst-sentry-project.md)): that project observes from the device regardless of Karst infrastructure and carries its own, separate threat model; this entry is control-plane-held data about traffic already inside infrastructure the administrator themselves runs. A compromised control plane can also ask for more: it writes the policy an Aven receives, so it can have any Aven whose operator configured `[traffic_audit]` record any subnet or exit traffic, but not an Aven without that setting. `karst status` and `karst aven exit list` show the networks, resolvers and exits the control plane admits to, which a compromised one need not |
| R13 | The read-only MCP connector ([ADR-0083](adr/0083-read-only-mcp-connector.md), Proposed) puts account data and attacker-influenced text (device names, policy comments, cloud error messages) in front of an AI assistant, which may be steered by that text, and holds callers' personal access tokens in memory while it relays them | Medium, only where an operator runs `karst-mcp` | **Implemented, off unless run.** It can only read: a closed GET-only endpoint list, checked again in the HTTP transport. It acts with each caller's own token on every call, with no account parameter and no authorization cache, so the control plane's scoping, roles and revocation apply unchanged; HTTP mode accepts only `nbp_` tokens, never an IdP JWT, and checks current-user authentication at control before every HTTP request can reach MCP; global request, concurrency and live-session caps bound admission. Failed tool calls omit supplied targets and successful audit targets are scrubbed. Responses are projected (no keys, instance IDs, ARNs or launch settings) and free text is scrubbed for secret-shaped values. The server tells the assistant that names are data, not instructions, but cannot stop an assistant from following them; the docs recommend an `auditor` or `noc` service user with a short-lived token, and no write-capable tools in the same assistant session. A compromised `karst-mcp` host yields the tokens of the users calling it while it runs, at those users' roles |

Device collection under ADR-0050 records enrollment generations and boundaries,
not online activity or per-device traffic. Membership and ledger writes share a
transaction; a metering write failure rolls that membership mutation back without
disconnecting existing traffic. Tests in `management/internals/karst/usage` and
`management/server/store/karst_usage_test.go` (paths relative to `server/`)
exercise rollback, account scoping, disabled coverage, reconciliation, and
concurrent activation on PostgreSQL. Reconciliation marks uncertain periods
incomplete; it cannot detect a change made and undone entirely by a writer that
bypasses the hooks. Internal collector methods are not authorization boundaries.

---

## 9. Validation commitments

These are **gates, not intentions**:

- **ProVerif model verifies** — secrecy, mutual authentication, no-downgrade,
  and the PSK-absent fallback — or the protocol does not ship (§2.5).
- **External cryptographic review** of PHREATIC and its implementation in
  Phase 8. All high and critical findings must be remediated and re-tested
  before GA. No external cryptographic review has happened yet.
- **External penetration test** of the control plane and console in Phase 8.
  No commissioned external penetration test has happened yet, but a
  self-service toolkit and runbook for one are available
  ([`deploy/compose/prod/pentest`](../deploy/compose/prod/pentest),
  [#126](https://github.com/karst-net/karst/issues/126)).
- Continuous fuzzing of every parser via OSS-Fuzz.
- Spoofed-source DoS suite and amplification assertions in CI.
- Netmap secret-leakage scan in CI on every commit.
- **No driver that can create or destroy a control replica ships** until R11
  has an accepted mitigation design, not just this documentation of the risk
  — this is a gate on *starting* that work, not an aspiration for finishing
  it.

---

## 10. Review

This document is reviewed and signed off as a **Phase 0 exit criterion**, and
re-reviewed at each phase boundary and on any change to the trust boundaries in
§4. The Phase 8 external cryptographic review will establish the reviewed
baseline. Until then, the published security whitepaper must identify itself
as derived from the internally reviewed threat model and must not imply
external review.


### Form-managed group and estavelle access (ADR-0058 / #439)

New grants use current account-scoped device-group membership, not display-name
matches or copied user lists. The compiler denies inactive owners and missing
memberships; membership source failure prevents compilation. Group mutations
refresh account filters when registry grants exist. Writes keep immutable policy
versions and resource revisions to reject concurrent overwrite.

Estavelle discovery filtering is supplemental: an identity-bound roster writer
filters actual admission. Applying restrictions requires its live capability
lease. Roster replacement rechecks active sessions; writer failure empties
admission via the existing 90-second estavelle lease plus polling. Capability
freshness proves a successful roster write, not runtime forwarding health.
Removal retains a denied backend-access record, preventing deletion from
reopening legacy account-wide access. Shared associations must be consolidated
before adopting managed restrictions. Unregistered tenants on a managed backend
are denied; explicitly registered legacy tenants retain existing behavior.

Resource association, backend permission, native exit offers and generated access
grant share a database transaction. Managed grants cannot be edited through the
generic policy API independently of their resource. The form review discloses
the Aven all-port ingress grant required by the current node-and-port filter
contract. This is broader than internet-only access; destination-scoped Aven
ingress remains a limitation. Existing SSH gates remain independent, and explicit
empty gates survive automatic serialization. Exit consent remains client-local.

Legacy broad rules remain additive until explicitly migrated or removed. Older
controllers reject the v3 publication marker during netmap projection. This does
not fence a pre-feature admission exporter: operators must keep identity-bound
writers upgraded and must not replace them with legacy unrestricted writers.
Provider workload provisioning and
authenticated remote roster delivery are not claimed by the registered-backend
configuration workflow.

### Local Estavelle installation handoff (ADR-0062)

The console-generated local Compose installer carries public settings only and
has no administrator API credential. The trusted host operator runs it with
Docker privileges, preserving the existing privilege boundary. Settings are
embedded as UTF-8 data rather than executable Python; subprocess arguments do
not use a shell. Management configuration and Docker diagnostics can contain
secrets and are captured rather than echoed. Existing trusted TLS/seed material
is reused. Installation files and public receipts use private local modes.

Before runtime changes the selected control image must report
`managed-roster-v1` without access to deployment state. The installer stops the
old writer before clearing admission. Its generated managed-only writer denies
unconfigured and legacy tenants, applies existing account/group/owner checks,
and preserves bounded roster refresh and expiry behavior. This closes the gap
between installation, registration and saving access; it does not authenticate
an arbitrary remote roster producer. Removing the overlay, downgrading control
or substituting a legacy writer remains an operator-controlled bypass risk.

Receipts are untrusted public registration metadata and never credentials or
proof of readiness. The console strips unknown fields, reuses an existing
registration only by matching its public key, and leaves account/identity
validation and write authorization to the API. Group grants still require the
reviewed transactional form. A failed installation records local retry state;
no automatic rollback broadens access. Remote authenticated delivery, durable
remote job auditing and applied-policy acknowledgment remain outstanding.
