<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0075: Cross-component version compatibility model

- **Status:** Accepted
- **Date:** 2026-12-09
- **Deciders:** Project owner (issue #562)
- **Related:** [#562](https://github.com/karst-net/karst/issues/562), [#560](https://github.com/karst-net/karst/issues/560), [#561](https://github.com/karst-net/karst/issues/561), ADR-0066 (admin-tracked component rollout — the mechanism this generalizes), ADR-0063/ADR-0069 (estavelle allocation and its zero-downtime replacement this now also covers)

---

## Context

#562 names two gaps #560 (zero-downtime estavelle replacement) deliberately
deferred. This ADR covers the second: nothing validates that a *chosen*
component version — an estavelle's `desired_image` (#560), or a rollout's
`target_digest` (ADR-0066) — is actually compatible with the fleet it will
run against before acting on it, the same category of incident ADR-0066
was written in response to (the Shannon incident, where updating control
alone left the gateway daemon on an incompatible release).

ADR-0066 already built exactly this check, but scoped to rollout plans
only:

- `server/management/internals/karst/node/capabilities.go` has four
  `Set*Schema`/`CountXBelow` pairs, one per capability
  (`EstavelleLifecycleSchema`, `AvenIngressSchema`, `DnsZoneAffinitySchema`,
  `ExitAvailabilitySchema`), all delegating to one shared
  `countCapabilityBelow(ctx, account, column string, required uint32, tx)` —
  a parameterized `WHERE identity.<column> < ?` join against `peers`.
- `rollout.Preview` (`server/management/internals/karst/rollout/compatibility.go`)
  consumed only two of those four (`CountEstavelleLifecycleBelow`,
  `CountAvenIngressBelow`) through a package-private `fleetChecker`
  interface, computing a live, uncached "how many enrolled peers fall
  below this target's declared requirement" answer for a rollout
  component. `DnsZoneAffinitySchema`/`ExitAvailabilitySchema` were already
  persisted on `Identity` but never wired into this preview.
- `estavellealloc.Store.RequestReplace`
  (`server/management/internals/karst/estavellealloc/store.go`), #560's own
  entry point for choosing an estavelle's replacement version, does **no**
  compatibility checking at all today — it only validates that the
  allocation is ready, no replacement is already in flight, and the
  desired image differs from the running one.
- `control.NetmapHandler.Handle`
  (`server/management/internals/karst/control/netmap.go`) separately
  performs three *node-reports-to-control* checks, each comparing one
  reporting node's declared schema against a hardcoded constant control
  itself enforces, recording the result as a `node.ControlCheck` diagnostic.
  This is a different direction entirely (synchronous, per-request,
  evaluating one node's own reported value) from the fleet-wide "how many
  peers fall below a chosen target" question rollout and estavelle
  replacement both need to ask.
- #561 (an admin-approved image/version registry for estavelle images) is
  explicitly out of scope here and remains unimplemented: there is no
  release-to-schema manifest anywhere in the pipeline, so neither rollout
  nor estavelle replacement can look up a chosen version's required schema
  automatically. ADR-0066 already established the precedent for this: the
  operator enters a rollout component's required schema by hand
  (`karst-openapi.yml`'s own `requires_estavelle_lifecycle_schema`
  description: "entered by hand — no release-to-schema manifest exists").

CONTRIBUTING.md requires an ADR for significant changes.

## Decision

Extract the capability-counting mechanism into a new, dependency-free
package, `server/management/internals/karst/compat`, and make both
`rollout.Preview` and a new pre-flight check in
`estavellealloc.Store.RequestReplace` consume it:

- `compat.Requirement{Component, Capability, Required}` is one
  caller-declared "this chosen version needs fleet capability X at schema
  ≥ N" fact. `compat.FleetChecker` is `*node.Store`'s own four
  `CountXBelow` methods, accepted structurally so `compat` never imports
  `node`. `compat.Preview(ctx, account, []Requirement, FleetChecker)
  ([]Compatibility, error)` is `rollout.Preview`'s former loop body,
  generalized over all four capabilities instead of two, and
  `compat.AnyBlocking` turns a result into the single boolean a caller
  needs.
- `rollout.ComponentCompatibility`/`rollout.fleetChecker` become type
  aliases of `compat.Compatibility`/`compat.FleetChecker` — no wire-shape
  change, no change to any existing caller's type assertions. `PlanComponent`
  gains `RequiresDnsZoneAffinitySchema`/`RequiresExitAvailabilitySchema`,
  mirroring its existing two `Requires*Schema` fields exactly, so rollout's
  preview now covers all four capabilities, not two.
- `estavellealloc.Store.RequestReplace` gains an optional, variadic
  `requirements ...compat.Requirement` parameter — variadic so every
  existing call site keeps compiling unchanged. When any requirement is
  declared, `RequestReplace` calls `compat.Preview` against the account's
  enrolled fleet *inside* its existing transaction, before the row update
  that starts provisioning; a blocking result rejects the whole request
  with `ErrInvalid` (surfaced as HTTP 422, the same mapping every other
  `RequestReplace` validation failure already uses) and changes nothing —
  satisfying #562's acceptance criteria exactly: told the reason, before
  anything is provisioned. This is a **hard reject**, not rollout's
  soft-warn-with-override `Start` flow; an allocation replacement has no
  equivalent override step today, and nothing in #562 requires one.
- Following ADR-0066's own precedent, `RequestReplace`'s requirements are
  **entered by hand** by the operator at the console (the same four
  `requires_*` fields rollout's component request already exposes),
  because #561's registry does not exist to look them up automatically.
  `estavellealloc.NewStore` gains a `fleet compat.FleetChecker` parameter
  (bootstrap.go threads in the same `*node.Store` already passed to
  `NetmapHandler`), and the console's replace request is extended with the
  same four optional `requires_*_schema` fields as a rollout component's.
- `control.NetmapHandler.Handle`'s three existing node-reports-to-control
  checks are left functionally unchanged — only their repeated literal `1`
  is named (`node.RequiredEstavelleLifecycleSchema`/
  `RequiredAvenIngressSchema`/`RequiredDnsZoneAffinitySchema`), and their
  capability-name strings now reuse `compat.Capability*` so there is one
  spelling of each name in the codebase. They are not rewritten onto
  `compat.Preview`: that would require turning a live per-request decision
  about one node's own reported value into a fleet-count query, the wrong
  shape for what they are answering.

### Alternatives rejected

- **Infer `desiredImage`'s required schema from the image string/digest
  itself.** Rejected: there is no release-to-schema manifest, the same gap
  ADR-0066 already hit and deferred; `buildinfo.Info.Version` is a
  free-form build string with no defined mapping to any schema `uint32`,
  so comparing against it would be guesswork presented as validation, not
  an actual check.
- **Give `RequestReplace` a soft warn-with-override, mirroring
  `rollout.Start`'s `override_incompatibility`.** Rejected for this pass:
  not required by #562's acceptance criteria (which only requires being
  told, not necessarily being allowed to override), and an escape hatch
  can be added later without disturbing this ADR's hard-reject default.
- **Persist `RequestReplace`'s declared requirements for a second
  drift-window re-check at actual provisioning time
  (`replaceProvisionStep`).** Rejected for this pass: the acceptance
  criteria only requires the check "before anything is provisioned," which
  the single pre-flight check already satisfies; adding persistence and a
  second check point is deferred as a follow-up hardening, not a silent
  gap.
- **Unify `node.ControlCheck`, `countCapabilityBelow`, and this new
  `compat` model into one type.** Rejected: they answer different
  questions in different shapes — a per-node advisory diagnostic, a
  fleet-wide count, and a per-action declared requirement, respectively —
  and forcing one shared abstraction across all three is a larger, riskier
  refactor than #562 needs.
- **Import `node` directly from `compat` instead of a structural
  `FleetChecker` interface.** Rejected: it would give `compat` a
  dependency neither a rollout plan nor an estavelle replacement request
  has any other reason to carry, and breaks the no-cross-import
  convention `rollout.fleetChecker` already established before this
  package existed.

---

## Consequences

### Positive

- An estavelle replacement now gets the same "told before anything is
  provisioned" guarantee a rollout plan already had, closing #562's half
  of the gap #560 deferred, with no new query mechanism — `compat.Preview`
  is the existing counting-query shape, reused, not reinvented.
- Rollout's own compatibility preview gets strictly more coverage for
  free: all four persisted capabilities instead of two, with the two new
  `Requires*Schema` fields following the exact pattern of the existing
  two.
- `rollout.ComponentCompatibility`/`fleetChecker` staying type aliases of
  `compat`'s types means zero migration cost for any existing caller or
  test.

### Negative

- `RequestReplace`'s compatibility check is only as good as what the
  operator declares by hand — exactly as true of rollout's own
  `Requires*Schema` fields since ADR-0066, and unchanged by this ADR. A
  requirement nobody thought to declare is not caught.
- The hard-reject-only design gives an operator no escape hatch for a case
  where the declared incompatibility is a false positive (e.g. the
  reporting peers are actually retired, not actually incompatible) — they
  must remove or update the stale peers first, the same workaround
  rollout's own blocking message already recommends, rather than
  overriding in place.
- Fleet-compatibility scoping is still "every enrolled Karst peer in the
  account," the same coarse scope ADR-0066 already accepted — this ADR
  does not add a narrower role/group-scoped check.

### Reconsider if

#561's approved-image registry ships and can resolve a chosen image to a
required schema automatically, removing the need for an operator to
declare `requires_*` fields by hand on `RequestReplace`; an operator
override is requested for a confirmed false-positive block; or fleet
drift between `RequestReplace` and actual provisioning (`replaceProvisionStep`)
is observed in practice, justifying the deferred second check point.
