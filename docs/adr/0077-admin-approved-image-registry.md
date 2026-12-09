<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0077: Admin-approved image registry for estavelle replacement

- **Status:** Accepted
- **Date:** 2026-12-09
- **Deciders:** Project owner (issue #561)
- **Related:** [#561](https://github.com/karst-net/karst/issues/561), [#560](https://github.com/karst-net/karst/issues/560), ADR-0045 §6 (the launch-shape boundary this closes the last gap in), ADR-0067 (unified relay provisioning workflow), ADR-0072 (AWS connection placements — the sub-resource shape this mirrors), ADR-0075 (cross-component version compatibility model)

---

## Context

#560 shipped `estavellealloc.Allocation.DesiredImage`/`RunningImage`: an
admin types (now picks from a GitHub-releases dropdown,
`web/console/src/karst-releases.ts`) a free-form image string, passed
straight through to `infraprovision.CreateRequest.Image` with zero
validation. `estavellealloc.Store.Create` and `Store.RequestReplace` only
check it is non-empty and, for a replacement, different from what is
running (`server/management/internals/karst/estavellealloc/store.go`).

This is the one gap in an otherwise-closed security boundary. ADR-0045 §6's
2026-11-04 addendum — "the launch shape is never request-supplied" — and
ADR-0067 both establish that AMI/instance type/subnet/security groups come
only from an admin's own `infraconnections.Account`/`Placement` launch
defaults, set once in Settings, never from a request body, specifically
because the control plane holds live cloud credentials in-process: a
compromised control plane must not be able to invent a launch shape IAM
cannot otherwise constrain (`iam-policy.json`'s `RunInstances` statement
grants unconditional access on `subnet/*`, `security-group/*`, `image/*`,
since AWS allows no tag condition on those resource types).
`infraprovision.CreateRequest.Image`'s own doc comment names itself as the
one sanctioned exception to that rule — "the one dimension a replacement
needs to vary." #561 is exactly about bounding that exception the same way
everything else already is.

Two things this ADR settled that #561's own text assumed differently:

- **No provider here needs tag-to-artifact-ID resolution.**
  `cloudformationdriver` (AWS, via Fargate) has no AMI concept at all —
  Fargate sizes by CPU/memory, and `req.Image` is the *only* image source,
  required on every call. `nomaddriver` just forwards `req.Image` into a
  dispatch `Meta["image"]` key verbatim. So the registry's job is narrower
  than "resolve a tag to a provider ID": it is "curate which raw image
  strings a connection may launch," full stop.
- **This is genuinely per-connection**, unlike the closest existing
  precedent, `locationreg`/Authorized Locations, which is account-wide and
  only coordinate-matched. Different connections mean different
  clusters/job templates/registry access; an image approved for one
  connection says nothing about another.

CONTRIBUTING.md requires an ADR for significant changes.

## Decision

Add `ApprovedImage` as a new sub-resource of `infraconnections.Account`,
shaped like the existing `Placement` sub-resource (ADR-0072) — same
package, same per-connection scoping, same migration-on-`NewStore` style —
rather than a new top-level package or a cloud-side catalog:

- `infraconnections.ApprovedImage{ID, AccountID, ConnectionID, Image,
  Label, CreatedAt, RetiredAt *time.Time}`, table
  `karst_connection_approved_images`. `Store.ApproveImage`/
  `ListApprovedImages`/`RetireImage` give the admin workflow; approving is
  the whole workflow step — there is no separate draft/review state,
  matching every other admin-curated list in this codebase (`locationreg`,
  `regionallow`): an admin adding an entry is the admin approving it.
  Retiring is one-way — `RetiredAt` is set once and never cleared, the same
  "we don't remove them for tracking purposes" precedent setup keys use —
  so the record of what a still-running allocation was approved against is
  never lost, and re-approving the same string after a retirement is still
  allowed (a fresh row, not resurrecting the old one).
- `infraconnections.CheckApprovedImage(tx, connection, image) error`
  mirrors `CheckPlacement`'s exact shape: a tx-scoped helper called inside
  the allocation's own transaction, before anything is persisted. Empty
  image is always allowed — `CreateRequest.Image`'s own contract already
  treats `""` as "use the connection's launch defaults," which an admin
  already controls directly; this only bounds the one case where a request
  supplies an override.
- `estavellealloc.Store` calls `infraconnections.CheckApprovedImage`
  directly from both `Create` (alongside the existing `CheckPlacement`
  call) and `RequestReplace` (after the "already running" check, before
  ADR-0075's compatibility-requirements check) — no signature change to
  either method, since this is a pure internal gate, unlike ADR-0075's
  caller-visible `requirements ...compat.Requirement`. `estavellealloc`
  already imports `infraconnections` directly for `CheckPlacement`, so no
  interface or import-cycle concern applies.
- New admin HTTP routes, alongside the existing Placement ones:
  `GET/POST /infrastructure-connections/{connectionId}/approved-images`,
  `DELETE .../approved-images/{imageId}` (soft-retires despite the verb,
  the same "DELETE means deactivate" idiom this API already uses — the
  store never hard-deletes the row). Same admin-role gate as launch
  defaults/placements.
- Console: a new "Approved images" admin dialog per connection
  (`infrastructure-connections.tsx`, mirroring the existing Placements
  dialog), and both version pickers that used to call
  `recentKarstReleases()` directly — the allocation-creation form
  (`estavelle-allocation.tsx`) and the "Change version" dialog
  (`estavelle-services.tsx`) — now list that connection's approved images
  instead. `karst-releases.ts`'s GitHub-releases fetch is kept, but demoted
  to an opt-in prefill convenience inside the admin dialog only: the admin
  still reviews and can edit before approving, so the unauthenticated,
  unpinned live call to a third-party API never again flows directly into
  what a request is allowed to provision.

### Alternatives rejected

- **Cloud-side/provider-native image catalog** (e.g. an AMI registry, an
  ECR-backed catalog Karst reads from). Rejected: no provider this repo
  actuates against has an artifact-ID concept to anchor one to — Fargate
  has no AMI, and Nomad's driver takes a raw string — so a controller-local
  table is strictly simpler and loses nothing a cloud-side catalog would
  have provided.
- **Two-stage draft→approve review workflow.** Rejected: no precedent
  (`locationreg`, `regionallow`) or stated requirement for multi-party
  review anywhere in this codebase; approving *is* adding, the same as
  every other admin-curated allowlist here.
- **Hard delete instead of soft retire.** Rejected: it would erase the
  record of what a still-running allocation was approved against,
  contradicting the same "we don't remove them for tracking purposes"
  reasoning setup keys already use for `Revoked`.
- **Delete `karst-releases.ts` outright**, per #561's own "decide whether
  to keep it" scope item. Rejected: still useful as an admin-side prefill
  convenience once nothing provisions directly from it — the risk the
  issue actually raised (an unauthenticated live call flowing straight
  into provisioning) is closed either way.
- **Auto-deriving ADR-0075's `requires_*_schema` compatibility fields from
  a registry entry.** Deferred, not in #561's acceptance criteria; the
  operator still declares them by hand on a replacement request exactly as
  ADR-0075 left it. Noted below as a documented future extension.

---

## Consequences

### Positive

- Closes ADR-0045 §6's last open gap: every dimension of launch shape,
  including the one request-supplied override (`Image`), now has a
  code-level allowlist check independent of IAM.
- An admin has one place per connection to see and manage what can be
  launched there, and the console can no longer offer a string that was
  never going to be accepted server-side.
- `karst-releases.ts`'s unauthenticated third-party call becomes
  admin-side-only, lower-stakes by construction (reviewed and editable
  before anything is approved) rather than removed.

### Negative

- One more admin task — curate the connection's approved-image list —
  before #560's replacement flow is usable against a fresh connection;
  there is no cross-connection "global" approved list, so adding a new
  connection to an existing fleet means re-approving images already
  approved elsewhere. Acceptable: a different connection may need an
  entirely different registry/credentials anyway, so a shared list would
  often be wrong regardless.
- The registry only bounds the *string*, not whether that string is
  actually a pullable, compatible image — approving a typo'd-but-plausible
  reference is still possible; the account-wide compatibility check
  (ADR-0075) is the only other guard, and it is orthogonal (schema
  version, not image existence).

### Reconsider if

A registry entry is asked to carry more than a bare string + label (e.g.
automatically resolving ADR-0075's `requires_*_schema` fields, so an
operator no longer declares them by hand on a replacement request); a
provider is added whose driver *does* need artifact-ID resolution (unlike
Fargate/Nomad today), reopening the "cloud-side catalog" alternative above;
or operators ask for a shared/global registry across connections.
