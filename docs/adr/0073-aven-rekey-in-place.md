<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0073: Re-key a stranded aven in place

- **Status:** Accepted (implementation notes below)
- **Date:** 2026-12-06
- **Deciders:** Project owner (issue #606)
- **Related:** [#606](https://github.com/karst-net/karst/issues/606), ADR-0071, ADR-0072

---

## Context

An aven enrolls exactly once. Control mints a single-use aven-enroll key
that expires within 20 minutes (`server.MintAvenEnrollKey`, ADR-0071) and
hands it to the instance in a `karst-invite-v1` invitation. karstd redeems
the key on first start and writes its configuration and keys to its state
directory. The node's identity then lives only in that directory.

When the directory is lost, the aven cannot come back by itself:

- **ECS** keeps the state on a Docker volume scoped to one EC2 instance
  (`aven-instance.yaml`). A task rescheduled onto another instance, after
  instance retirement, scale-in or a crash loop, starts empty. It presents
  the spent invitation, and control refuses it with "setup key is invalid".
  The January dry run lost the us-east-1 aven this way, and part of the
  Denver one.
- **Kubernetes** and **Nomad** avens fail the same way when a pod or
  allocation moves without its volume.

#619 (part 1 of #606) makes this visible. A peer that is gone, or has been
disconnected for more than 5 minutes, moves the allocation from `ready` to
`degraded`. The operator still has to notice, deprovision the aven and
provision it again. That costs a new stack, a new peer and new route IDs,
so every client that chose the exit has to choose it again.

Constraints that rule options out before preference applies:

- **ADR-0071's key scope stays as it is.** Aven-enroll keys are single-use,
  short-lived, minted only inside control by the worker, and give membership
  only in the allocation's own group. Recovery must not need a reusable or
  long-lived credential.
- **karstd ignores a new invitation once it is enrolled.**
  `enroll_from` returns `AlreadyEnrolled` whenever the configuration file
  exists. A re-keyed task that restarts on the *same* instance, with the old
  volume, would therefore keep the old identity, even after control
  deleted that peer.
- **Local Zones have no EFS,** so durable shared storage is not an option
  for Denver and places like it.
- **Clients choose an exit by route ID** (`karst aven exit use <route-id>`).
  Recovery that keeps the routes keeps every client's choice.
- **Routes belong to the allocation's group, not to a peer** (ADR-0071).
  Any peer that joins the group serves them.

## Decision

Control re-keys a degraded aven: it replaces the aven's identity on its
existing instance with a freshly enrolled one, keeping the allocation, its
group and its routes.

### 1. When

The worker re-keys an allocation that has been `degraded` for at least
**10 minutes**. With part 1's 5-minute threshold, that is 15 minutes of
continuous absence. Shorter outages, and a control restart while peers
reconnect, never trigger a re-key. Two guards:

- **No re-key in the first 10 minutes after control starts.** Every peer
  looks disconnected until it reconnects to the new process.
- **At most 3 attempts, counted until the aven has been `ready` for an
  hour.** When they are used up, the allocation stays `degraded` with a
  reason saying so, and the operator takes over. An aven that keeps losing
  its identity has a problem re-keying won't fix.

A degraded allocation whose peer is merely disconnected, not gone, is
re-keyed too. After 15 minutes the instance is either gone or unable to
reach control, and deleting the old peer is what stops a partitioned
instance from returning alongside its replacement.

### 2. State machine

One state is added, `rekeying`:

```
degraded -> rekeying -> ready
rekeying -> degraded            (attempt timed out, or the driver refused)
rekeying -> revoking            (deprovision requested)
```

The allocation gains `rekey_attempts` and `rekeyed_at`. Each step is
idempotent across a crash, like the existing steps:

1. Delete the old peer. A deleted peer can't log in again, so the old
   instance can't come back as a second exit.
2. Delete the spent enroll key, then mint a fresh one through
   `MintAvenEnrollKey`, unchanged: single-use, 15-minute expiry, the
   allocation's group as its only auto-group. Record its ID.
3. Call the driver's `Rekey` (§3) with a new invitation around that key.
4. Wait, as `enrollStep` does, for exactly one peer in the group. Bind it
   as `peer_id` and return to `ready`. The routes are untouched, and they
   serve the new peer as soon as it joins the group.

If no peer joins within `enrollTimeout` (20 minutes), the attempt has
failed: back to `degraded`, with the reason. Deprovisioning works from
`rekeying` as from any live state. `revokeStep` already removes every
key-enrolled peer created after the allocation, so a peer that enrolled
mid-attempt is cleaned up too.

### 3. `Driver.Rekey`

`infraprovision.Driver` gains:

```go
// Rekey restarts the aven on instanceID with a new invitation. It returns
// the instance to track from now on, which is instanceID itself unless the
// driver had to replace it.
Rekey(ctx context.Context, instanceID string, invitation string) (Instance, error)
```

- **cloudformationdriver:** writes the invitation to the allocation's
  existing secret (`PutSecretValue`), then forces a new deployment of the
  stack's service (`UpdateService` with `ForceNewDeployment`). ECS reads
  secrets when a task starts, so the replacement task gets the new
  invitation. Both allocator policies already grant both calls, so no IAM
  change is needed:
  - `karst-allocator.yaml` grants them on resources tagged `karst:pool`;
  - the legacy per-stack user grants `UpdateService` on its own cluster.
- **kubernetesdriver:** the invitation is an environment variable in the
  pod spec. It deletes the pod and creates it again with the new value,
  under the same name.
- **nomaddriver:** dispatch metadata is fixed once dispatched. It dispatches
  a new instance with the new invitation, stops the old one, and returns the
  new ID.
- A driver that cannot re-key returns `ErrRekeyUnsupported`. The allocation
  stays `degraded` with that reason.

### 4. karstd: a new invitation replaces the old identity

karstd records the SHA-256 of the invitation it enrolled from, as
`invitation.sha256` in its state directory. On start with
`KARST_INVITATION` set:

- **No configuration:** enroll, as today.
- **Configuration, and the invitation's hash matches the record:** an
  ordinary restart, as today (`AlreadyEnrolled`).
- **Configuration, and the hash differs:** a re-key. karstd removes its
  configuration and keys, enrolls from the new invitation and records the
  new hash. It logs that it replaced its identity.
- **Configuration, but no record:** the node was enrolled by a karstd that
  predates this change. Treat it as an ordinary restart and record the
  current invitation's hash. Re-keying such an aven fails on the first
  attempt if the task returns to the same volume. After the timeout, the
  operator replaces the aven, as today.

Only a node started with `KARST_INVITATION` is affected. A desktop or
server install enrolled interactively never sets it. Anyone who can change a
task's environment can already replace its image, so this gives nobody a
new capability.

### Alternatives rejected

- **A reusable, allocation-bound key** that stays valid until deprovision,
  so a replacement task can enroll again by itself. Recovery would be
  faster, with no control step. But the key would sit in Secrets Manager,
  Kubernetes or Nomad for the aven's whole life as a standing credential
  that admits a node into an exit group. That reverses ADR-0071's central
  limit, which is what let unattended machinery mint this kind of
  credential at all.
- **Durable state off the instance.**
  - EFS isn't available in Local Zones.
  - Writing the enrolled identity back to Secrets Manager, to be injected
    on later starts, ties karstd to one cloud and stores the node's private
    keys in a second place.
  - Either way, it fixes only ECS.
- **Re-provisioning a new stack** with a fresh key. It reuses existing steps,
  but takes several minutes longer and produces a new instance. Unless the
  routes are carefully carried over, it also changes route IDs, so clients
  would have to choose the exit again.
- **A per-attempt volume name instead of the karstd change**, for example a
  generation parameter in `aven-instance.yaml` updated with `UpdateStack`.
  It needs `cloudformation:UpdateStack` and another `PassRole` path for the
  allocator, and every driver would need its own equivalent. The karstd
  rule is written once and covers all three.
- **Re-keying as soon as an aven degrades.** Control restarts and short
  network drops would cause needless identity churn, and every re-key
  briefly takes an exit down that might have recovered by itself.

---

## Consequences

### Positive

- A replaced task comes back within about 25 minutes (15 to decide, plus
  launch and enrollment), with no operator action. Exit and subnet routes,
  their IDs and every client's choice of exit survive.
- ADR-0071's key scope is unchanged. Every key is still single-use,
  short-lived and minted only by the worker.
- No IAM change for AWS connections.
- The same mechanism covers ECS, Kubernetes and Nomad.

### Negative

- karstd gains a rule that deletes its own identity. It is limited to
  containerized starts with `KARST_INVITATION`, but a bug there could
  re-enroll a healthy node. Tests must cover all four cases in §4.
- The aven's peer ID changes on every re-key. The audit trail records the
  old and new IDs in the allocation history, and anything keyed to the peer
  ID, such as per-peer telemetry, starts again.
- Avens enrolled by older karstd can be re-keyed only when the task lands
  on a fresh volume.
- A deleted peer can't be undone. If an aven was offline for 15 minutes but
  would have come back, it comes back under a new identity instead.

### Reconsider if

- Avens move to compute whose state survives rescheduling, such as EBS
  volumes that follow the task. Then re-keying is a rare fallback.
- A partitioned aven replaced by its re-keyed successor becomes a real
  problem: two instances alive, the old one rejected. Then the driver
  should stop the old instance before minting, not only after.
- Operators need recovery faster than 15 minutes. The thresholds are
  constants and can become per-allocation settings.

---

## Implementation notes

Implemented as decided, with these differences:

- **`Rekey` is an optional interface, and takes the whole request.**
  `infraprovision.Rekeyer` has `Rekey(ctx, instanceID, allocationID,
  req CreateRequest)`. It isn't a method on `Driver`, so estavelle-only
  drivers and test fakes need no stub; a driver that doesn't implement it
  is the "cannot re-key" case. It takes the allocation ID and an aven
  `CreateRequest` (image and invitation), not just the invitation. A
  Kubernetes aven pod that was evicted and removed can then be recreated,
  since nothing else would remember its image.
- **A driver that can't re-key** leaves the allocation `degraded`, and
  the reason is updated once to say so. No attempt is counted.
- **A failed attempt deletes its fresh key**, as `provisionStep` does
  when a launch fails, so a failure leaves no live credential.
- **Each attempt clears the whole group,** not just the bound peer. It
  deletes every key-enrolled peer created after the allocation, using
  `revokeStep`'s rule. So a peer left over from a crashed attempt can't
  make the next enrollment wait see two peers.
- **Timers.**
  - `updated_at` marks when the allocation entered its current state.
    That is the clock for both "degraded for 10 minutes" and "ready for an
    hour". Same-state updates leave it alone: re-key bookkeeping, a
    degraded reason changing, attempts being reset.
  - The enrollment wait runs from `rekey_launched_at` instead. That field
    is internal, and cleared whenever the allocation leaves `rekeying`.
- **API.** The API shows `rekey_attempts`, and `failure_reason` explains
  `rekeying` as well as `degraded`.
- **Liveness.** "Offline" means the node holds no Karst control-channel
  session (`node.DeviceSession`), timed from when its last session ended.
  The first version read the peer row's `Status`, which only NetBird's gRPC
  Sync updates and karstd never does. Found on rc.69: every healthy aven
  went `degraded` five minutes after enrolling and was re-keyed ten minutes
  later.
