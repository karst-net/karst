<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# The AWS scaler driver

Operations reference for `karst-scaler-aws` (ADR-0045 §5/§7 Phase 3) — the
second real `Driver` the scaler can actuate through, after
`karst-scaler-k8s`. This is the mechanism this PR adds; it is not a
complete relay-on-EC2 deployment guide. The AMI this driver launches is
expected to already have `karst-relay` installed and configured to run
`enroll` from its own boot path (e.g. a systemd unit ordered after
network-online.target, or the same step a cloud-init user-data script
would normally run) — provisioning that image is the same AMI-build
concern it already is for any EC2 workload, not something this driver
does for you.

## Why this driver's bundle has no `address`, and the Kubernetes one does

`karst-scaler-k8s` can write a pod's own address into its enrollment
bundle *before* the pod exists, because a `StatefulSet` ordinal's
hostname is fixed by Kubernetes's own naming convention. EC2 has no
equivalent: an instance's IP is assigned only once `RunInstances`
actually launches it, but the bundle has to be baked into `UserData` at
the moment of that same call. `create(n)` therefore writes a bundle with
no address at all; `karst-relay enroll` resolves its own, after boot, via
the AWS instance metadata service (IMDS) — extending the same probe
`bins/karst-relay/src/cloud_location.rs` already uses for ADR-0048's
self-reported location, not a new mechanism. `tls_server_name`, by
contrast, is derived from the enrollment token at `create(n)` time and
never needs to wait, since it is a stable label the mesh dials by, not a
DNS name (`bins/karst-relay/src/tls.rs`'s own crate doc: a relay's
certificate is never what authenticates it).

## Tag convention and IAM

Every instance this driver creates and manages carries two tags:
`karst:pool` = `pool_id` (ADR-0045 §1), which `list`/`destroy` both
filter by independently of whatever the planner believes exists (the
same defense-in-depth posture `karst_scaler::breaker::BoundedDriver`
already applies generically), and `karst:tls-server-name` = that
instance's own `tls_server_name` — issue #329, see the next section.
`deploy/aws/scaler/iam-policy.json` is the reference policy:
tag-conditioned `RunInstances`/`StopInstances`/`TerminateInstances`/
`CreateTags` on the instances themselves, plus the unconditional grants
`RunInstances` also needs against the subnet, security group(s), and AMI
it references (none of which this driver creates, so none of which are
tag-conditioned the same way). No IAM change was needed for the second
tag: the existing `aws:RequestTag/karst:pool` condition only requires
that tag's presence, not an exact tag set. Validate this policy against a
real account before relying on it — it has not been exercised against
one in this environment.

## `destroy` also removes the `relayreg.Store` row (issue #329)

Before this, `destroy` only called `TerminateInstances` — the identical
leak #319 found and fixed for the Kubernetes driver, except that fix
doesn't transfer here: it deletes a relay registry row by the instance's
own registered *address*, and this driver never learns that (resolved by
the relay itself via IMDS after boot — see "Why this driver's bundle has
no address" above). What this driver *does* know deterministically, at
the same `create(n)` time the Kubernetes driver knows its own address, is
`tls_server_name` — so the control server's `relayDeenroll` route now
accepts either key, and `destroy` uses this one.

The wrinkle `address` doesn't have: by the time `destroy(id)` runs, the
`token` that produced `tls_server_name` is long gone (ephemeral,
discarded after `create()` returns), and nothing in the driver process
remembers it either — a `karst-scaler drive` restart between `create()`
and `destroy()` would lose any such in-memory mapping. Rather than invent
a persisted map for this one value, `create()` tags the instance with its
own `tls_server_name` directly (`karst:tls-server-name`), so `destroy()`
can simply read it back from AWS itself — already the durable store for
every other fact this driver depends on. It does this *before* calling
`TerminateInstances`, not after: `describe_instances` is only guaranteed
to still answer for an instance that hasn't been terminated yet, not for
one that has (AWS's own retention window for terminated-instance data is
real but undocumented and not worth depending on).

An instance launched by a driver built before this fix has no such tag.
`destroy()` logs that case plainly (to stderr) and terminates the
instance anyway, without attempting a deenroll call it has no key for —
a known, visible gap this fix only closes going forward, not
retroactively for anything already running.

**Not independently verified against a real EC2 instance in this
environment** — same caveat `drain`/`destroy`'s own section above
already gives for the rest of this driver.

## What `create(n)` actually does

Not one batched call for all `n` — one `RunInstances` call *per*
instance, with `MinCount = 1, MaxCount = 1`:

1. Mints one relay-enroll token (ADR-0045 §7 Phase 2 PR 3,
   `POST /karst/v1/relays/enroll-tokens`).
2. Builds a bundle (`control_api_base`, `token`, `tls_server_name`, no
   `address`), base64-encodes it, and launches exactly one instance with
   it as `UserData`.
3. Tags the returned instance with `karst:pool`.

`RunInstances`'s own `UserData` field is one value per call — the reason
for the per-instance loop is that reason alone, not a design preference:
giving each new instance its own enrollment token requires it.

## `drain`/`destroy`

`drain(id)` calls `StopInstances`, then polls until the instance reaches
`stopped` (or `terminated`) or a bounded timeout elapses. `destroy(id)`
calls `TerminateInstances`. `StopInstances` sends a normal ACPI shutdown
signal to the guest, which a standard Linux init system delivers to
`karst-relay` as `SIGTERM` — the same `shutdown_signal` →
`announce_restart` path `bins/karst-relay/src/server.rs` already handles
for the Kubernetes driver's own pod deletion. **Not independently
verified against a real EC2 instance in this environment** — confirm
this before relying on it in production, the same caveat the Kubernetes
driver's own deployment doc gives for a real cluster.

That path tells clients the relay is **restarting**, which is wrong for an
instance being destroyed: they wait a grace window for it to come back. A
relay that is going away for good should send the retirement notice instead
(`ponor-v1.md` §7.6, ADR-0080), so clients move at once. Either send it
`SIGUSR2` before stopping the instance, or set
`KARST_ESTAVELLE_SHUTDOWN_NOTICE=retire` in its environment so that a plain
`SIGTERM` retires it.

An instance that pulls its roster from control needs neither. Once control
marks its Estavelle retiring, as a replacement does before stopping it
(#684), the roster pull's response says so in a `Karst-Estavelle-Retiring: 1`
header. From then on the relay treats a plain `SIGTERM` as a retirement, and
reports telemetry every 5 seconds instead of its configured interval, so
control sees its clients leave without waiting out a whole report. A failed
pull keeps the last answer, so deenrolling the instance just before stopping
it doesn't undo this.

A replacement instance is admitted only after control connects to it as a
client would (ADR-0080, #686): TLS 1.3 to its advertised address with the
certificate validated against the system roots, the signed Ponor handshake
checked against its registered identity key, and a ping. For that, control's
probe identity is added to the new instance's roster while its admission is
being checked, in an aquifer of its own that reaches no device, and removed
afterwards. If instances present a certificate from a private CA, give
control that CA as `KARST_RELAY_ALLOCATE_PROBE_CA_PEM` (PEM text), as clients
are given it through `estavelle_ca_file`; without it the probe fails, and so
would those clients.

Once the new instance is admitted, the old one's clients are moved before it
stops (ADR-0080, #684). Control marks the old Estavelle retiring and pushes
the change, so each node moves its home to the new instance. It then waits
until the old instance reports no clients and every online device in the
account has been sent the change, or until a deadline passes, 10 minutes
unless `KARST_RELAY_REPLACE_CONFIRM_DEADLINE` (a Go duration, such as `15m`)
says otherwise. The console shows the clients left and the devices reached
meanwhile. Only then is the old instance deenrolled, the allocation's grant
moved to the new one, and the old instance stopped and destroyed. Devices
still on it at the deadline, such as one that is asleep, are named in the
console and move when it stops, by the notice it sends or their own failure
handling.

## Configuring `karst-scaler drive` to use this driver

```toml
# advise-config.toml, alongside the existing [breaker] section (required
# regardless of which driver is selected — ADR-0045 §6 allows no
# "unlimited" default).
[driver]
kind = "aws"
region = "us-east-1"
ami_id = "ami-0123456789abcdef0"
instance_type = "t3.micro"
subnet_id = "subnet-0123456789abcdef0"
security_group_ids = ["sg-0123456789abcdef0"]
enroll_pat_file = "/etc/karst-scaler/enroll.pat"   # a UserRoleScaler-scoped PAT
```

Requires a `karst-scaler` binary built with `cargo build --features aws`
(see `bins/karst-scaler-aws`'s own crate doc for why this is opt-in) and
AWS credentials reachable through `aws-config`'s own ambient credential
chain — environment variables, a shared config/credentials file, or an
EC2 instance profile when `karst-scaler` itself runs on EC2 — the same
"this driver adds no connection configuration of its own" posture the
Kubernetes driver's kubeconfig discovery already has.

## Configuring ADR-0063's estavelle allocation (ADR-0045's 2026-11-04 addendum)

Estavelle allocation's own AWS actuation used to be `karst-scaler allocate`,
a second binary sharing this driver's `[driver]` TOML shape (`AllocateConfig`
reusing `DriverSection` directly). That external process is gone:
allocation is now actuated **in-process**, inside `server/management`
itself (package `internals/karst/estavellealloc`, files `store.go`/
`drive_loop.go`) — a Go port of this same tagging/bundle/lifecycle logic,
not a reuse of this crate (`bins/karst-scaler-aws` stays exactly as
documented above, still the actuator `drive`'s own continuous pool
autoscaling uses).

What used to be `ALLOCATE_CONFIG.toml`'s fields now live in two places:

- `control_api_base` and `poll_interval_secs` are now
  `KARST_ESTAVELLE_ALLOCATE_CONTROL_API_BASE` (an env var on the control
  server) and a fixed 15-second interval (no longer operator-configurable —
  see `relayAllocatePollInterval` in `internals/karst/bootstrap`, itself
  still a pre-rename name). An optional sibling,
  `KARST_ESTAVELLE_ALLOCATE_CONTROL_API_CA_PEM`, adds a trust anchor (PEM
  text) for every allocated instance's own enroll call to that base, for a
  deployment not already behind a publicly-issued certificate — not a
  secret, and empty (the default) is unchanged behavior.
- The `[driver]` table's `region`/`ami_id`/`instance_type`/`subnet_id`/
  `security_group_ids` are now **launch defaults** set once, in the
  console's Settings page, on the AWS infrastructure connection itself
  (`PUT /infrastructure-connections/{id}/launch-defaults`) — not a file on
  disk, and a different shape besides: ADR-0067's AWS mechanism actuates
  an estavelle as an ECS Fargate Spot service, not an EC2 instance, so
  launch defaults are `region`/`cluster_arn`/`execution_role_arn`/`cpu`/
  `memory`/`log_group`/`subnet_id`/`security_group_ids` -- there is no
  `ami_id`/`instance_type` at all; an allocation's own desired/running
  image is a real `ghcr.io/karst-net/karst-estavelle:<tag>` reference
  instead (every release already publishes one), not an AMI this driver's
  own concerns about operator-provisioned images would otherwise apply to.
  `enroll_pat_file` no longer exists: minting an enroll token is now
  a direct, in-process call (`DefaultAccountManager.MintEstavelleEnrollKey`),
  not an HTTP round trip through a `UserRoleScaler`-scoped PAT, and
  enrollment itself happens in-binary via three `KARST_*` container
  environment variables (`bins/karst-estavelle/src/main.rs`'s
  `command_run`), not a `UserData`/cloud-init boot script.

This driver's own IAM policy (`deploy/aws/scaler/iam-policy.json`,
`karst:pool`-conditioned) and its direct `ec2:RunInstances` actuation are
no longer what ADR-0063 allocation uses for AWS, though -- the `karst:pool`
tag convention above is this driver's and this loop's point of similarity,
not a shared credential or a shared call path. ADR-0067 moved AWS
actuation onto CloudFormation entirely (package
`internals/karst/infraprovision/cloudformationdriver`): the loop launches
`deploy/aws/scaler/estavelle-instance.yaml`, one stack per allocation,
instead of calling `RunInstances` itself. That stack's own prerequisites
(an ECS cluster, a task execution role, a log group, a security group,
and an IAM user/policy scoped to the subnet/security-group ARNs you
configure as launch defaults and to this template's own stack-naming
convention, never granted on `*`) come from
`deploy/aws/scaler/estavelle-launch-defaults.yaml` -- run once, before the
connection's first allocation; see that file's own header for the exact
command and `deploy/nomad/prod/README.md`'s "Estavelle allocation" section
for the operator-facing walkthrough and the two control-task env vars this
needs. The credential itself is still the
infrastructure connection's own stored, encrypted AWS access key rather
than a separate host's instance profile, same as before this move -- see
ADR-0045's 2026-11-04 addendum for that security-boundary reasoning and the
compensating controls (the launch shape is never request-supplied, a
code-level launch-defaults allowlist check, a mandatory per-account
concurrency ceiling), all unchanged by which AWS API actually provisions
the instance.
