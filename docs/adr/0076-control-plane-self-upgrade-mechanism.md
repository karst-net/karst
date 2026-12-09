<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0076: Control-plane self-upgrade mechanism (design-only, blocked on ADR-0054)

- **Status:** Proposed
- **Date:** 2026-12-09
- **Deciders:** TBD
- **Related:** [#562](https://github.com/karst-net/karst/issues/562), [#560](https://github.com/karst-net/karst/issues/560) (the zero-downtime estavelle replacement this mirrors), ADR-0054 (Proposed — the admission credential this is hard-blocked on), ADR-0045 §7b (control replicas explicitly out of scope for autoscaling), ADR-0066 (the rollout plan machinery this proposes reusing), ADR-0062 (no-automatic-rollback precedent), ADR-0067 §"Reconsider if" (names this exact seam for Gateway hosts), `docs/operations/ha.md` (today's fully manual procedure)

---

## Context

#562's first scope item is "Design (ADR) a control-plane upgrade/
replacement mechanism" — today, an operator provisions and replaces
control replicas entirely by hand:

- `docs/operations/ha.md` is a drill log, not a design doc: it documents
  `docker compose up -d --force-recreate control` run by hand on
  operator-controlled hosts (`shannon`/`turing`/`lovelace`), hand-run
  failover/promotion scripts (`pg-promote.sh`, `pg-backup.sh`,
  `pg-restore.sh`), and an HAProxy TCP proxy fronting replicas
  (`deploy/compose/ha/loadbalancer/`). No driver and no automated replica
  lifecycle exists anywhere in this path.
- ADR-0045 §7b explicitly carves "Regional coordination/control replicas"
  out of scope for that ADR's pool-autoscaling model: every replica
  "carr[ies] the signing keys and roster... out of scope until the threat
  model covers it," pointing at ADR-0054.
- ADR-0054 (`docs/adr/0054-control-replica-placement-authorization.md`,
  **Status: Proposed**, not implemented) designs the actual admission
  mechanism this would need: a Bedrock `replica-sign`/`replica-revoke` op
  pair at authority-quorum weight, gating a boot-time check before a
  replica is handed the shared `karst_server_keys` (the ML-KEM seed,
  ML-DSA identity seed, and PSK master every replica carries). ADR-0054 is
  explicit that it is **admission-mechanism-only**: "it does not design
  the autoscaling driver itself... that remains separate, larger work,
  gated by this ADR's mechanism existing first," and states a hard
  precondition: "no safe path without Bedrock enabled."
- ADR-0067's own "Reconsider if" section already names this exact pattern
  for a different component: once ADR-0065's gap (no safe,
  machine-mintable Gateway-enrollment credential) closes, "`infraprovision.Driver`
  is the natural seam to provision Gateway hosts through this same one
  workflow, rather than a fifth bespoke path." Control replicas are the
  same shape once ADR-0054's credential exists — this ADR's own job is to
  confirm that analogy explicitly, per #562's own text, rather than leave
  it assumed.
- `infraprovision.Driver` (ADR-0067) already exposes exactly the
  `Create`/`TLSServerName`/`Drain`/`Destroy` primitives a real driver would
  need, and `rollout.PlanComponent` (ADR-0066) already tracks a `control`
  component's target digest, operator attestation, and apply sequence —
  there is no need for a second plan type if a driver existed.

CONTRIBUTING.md requires an ADR for significant changes. This ADR is
written to satisfy #562's "design a mechanism" scope item honestly: it
proposes a shape, but does not implement it, because the one thing that
would make implementing it safe — ADR-0054's admission credential — does
not exist yet.

## Decision

Propose (not implement) a `control` replacement driver, shaped like
`infraprovision.Driver`, gated by ADR-0054's `replica-sign`/`replica-revoke`
credential once that ADR ships, sequenced through the `rollout` package's
existing `control` component (ADR-0066) rather than a second plan type:
an operator would set a target digest on the `control` `PlanComponent` as
today, but instead of running `docker compose up -d --force-recreate
control` by hand per `docs/operations/ha.md`, a driver would `Create` a
new replica at the target digest, wait for it to present a live
`replica-sign` admission entry and successfully sync from the existing
quorum, then `Drain`/`Destroy` an old replica — mirroring #560's own
create-new/wait-ready/drain-old/destroy-old shape for estavelle
replacement. No automatic rollback, matching ADR-0062's and ADR-0066's own
precedent for every other admin-triggered workflow in this codebase so
far.

**This ADR stays Proposed and is not implemented in this pass.** Per
ADR-0054's own text, there is "no safe path without Bedrock enabled," and
building a driver that creates/destroys hosts holding
`karst_server_keys` with no admission check in front of it would be a
strictly worse version of exactly the incident class ADR-0054 exists to
prevent. #562's "design a mechanism" scope item is satisfied by this
ADR's existence and its explicit, named blocking dependency — not by
shipping code this pass.

### Alternatives rejected

- **Build a driver now, without ADR-0054's credential.** Rejected: ADR-0054
  itself states this precondition as a hard blocker, not a preference —
  automating replica creation/destruction with no admission check widens
  the exact blast radius (unauthenticated access to shared signing keys)
  ADR-0054 was written to close.
- **Fold this into ADR-0075 as one combined ADR.** Rejected: the two
  halves of #562 have unrelated blocking dependencies and risk classes —
  ADR-0075's compatibility model is a schema-counting generalization,
  implementable immediately and blocked on nothing; this ADR is a
  key-custody question, blocked on a credential mechanism that does not
  exist. Writing one ADR covering both would force either overstating
  this half's readiness or understating ADR-0075's, which the ADR
  template's honesty requirement for `Status`/`Negative` does not allow.
- **Invent a second plan/workflow type specifically for control replicas,
  separate from `rollout.Plan`.** Rejected: `rollout.PlanComponent` already
  tracks a `control` component's target digest and sequencing; once a
  driver exists, the gap is purely the execution step behind
  `MarkComponentApplied`, not the tracking model itself.

---

## Consequences

### Positive

- #562's "design a mechanism" scope item is satisfied honestly: a shape
  is proposed and its real blocking dependency is named explicitly, rather
  than either skipping the item or building something unsafe to check a
  box.
- When ADR-0054 ships, this ADR gives whoever picks the work back up a
  concrete starting shape (reuse `infraprovision.Driver`'s primitives and
  `rollout`'s existing `control` component) instead of a blank page.

### Negative

- **This ADR gives operators zero relief from today's fully manual
  replica provisioning.** Nothing about control-plane upgrades gets
  easier, safer, or faster until ADR-0054 lands and a second
  implementation pass follows this one. Stating this plainly because it is
  the sentence a future reader most needs: approving this ADR is not a fix
  for the operational burden #562 named, only a design for one.
- This ADR's proposed shape is unverified against ADR-0054's final design
  — ADR-0054 is itself still Proposed, so some detail here (what exactly
  "a live, unrevoked `replica-sign` entry" requires a joining replica to
  present, how quorum sync is verified before `Drain`) may need to change
  once ADR-0054 is accepted.

### Reconsider if

ADR-0054 is implemented and a `replica-sign`/`replica-revoke` credential
exists — at that point this ADR should move from Proposed to a real
implementation pass, following the shape proposed here unless ADR-0054's
final form changes it.
