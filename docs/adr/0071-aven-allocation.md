<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0071: Aven allocation — control mints a scoped enroll key and launches exit/subnet nodes

- **Status:** Accepted
- **Date:** 2026-12-04
- **Deciders:** Project owner (issue #592)
- **Supersedes:** [ADR-0065](0065-gateway-enrollment-stays-manual-for-relay-allocation.md)'s decision that machinery may not mint a node-agent credential
- **Related:** [#592](https://github.com/karst-net/karst/issues/592), [#591](https://github.com/karst-net/karst/issues/591), [#590](https://github.com/karst-net/karst/issues/590), ADR-0056, ADR-0063, ADR-0067, ADR-0069

---

## Context

The project owner's requirement for the January demo and beyond: **any
resource that runs in AWS, Azure, GCP or Nomad must be creatable and
destroyable through the admin UI.** Estavelles meet it (ADR-0063/0067). Avens
(exit and subnet nodes, ADR-0069) do not. The 2026-12-03 dry run stood up exit
nodes in Denver, Oregon and Virginia entirely by hand: a group, an invitation
assembled client-side (with `relay_ca` added by hand), a security group, an EC2
instance whose user data installed the `.deb` and ran `karst setup`, a route,
and a matching teardown in reverse.

ADR-0065 declined to automate exactly this, for three reasons:

1. A node-agent credential is the most privileged identity in ADR-0056's
   model — it terminates and forwards overlay traffic — and no
   machine-mintable, narrowly scoped primitive existed for it.
2. The only actor that could have minted one was the external
   `karst-scaler allocate` process, through a Scaler-role PAT. Handing that
   process a node-agent credential would have collapsed a trust boundary.
3. The 2026-09-06 enrollment review showed how subtle this credential's
   consumption path is; a new consumer deserved its own review.

Two of those premises have changed. The allocate worker now runs inside
control itself (ADR-0045's 2026-11-04 addendum): nothing outside the control
process drives an allocation, and no HTTP route or role needs to be able to
ask for a credential. And ADR-0065's own "reconsider if" names the condition
this ADR meets: a scoped primitive, designed and reviewed on its own terms.

## Decision

**An aven allocation is a sibling of an estavelle allocation.** The console's
Avens → Provisioned page creates one: name, infrastructure connection,
authorized location, what it offers (IPv4 exit, IPv6 exit, subnets), the
groups it is offered to, and the karstd release to run. Package `avenalloc`
stores it and drives it through:

```
requested → provisioning → routing → ready
ready / failed → revoking → deprovisioning → deprovisioned
(any in-flight step → failed)
```

| Step | What control does |
|---|---|
| requested | Creates the aven's own system-managed group (ID fixed at create time), mints the aven-enroll key, builds a `karst-invite-v1` invitation around it, and calls `Driver.Create` with `Workload: aven`. A launch failure deletes the just-minted key before failing. |
| provisioning | Waits for exactly one peer to appear in the group, then binds it by peer ID. Fails fast on a driver-reported launch failure, on more than one peer, on a non-Linux peer, and after 20 minutes. |
| routing | Creates one route per offered prefix: peer group = the aven's group, distribution and access-control groups = the chosen groups, masquerade on, metric 9999. Exits are `skip_auto_apply` (clients still opt in, #591); subnets apply when offered. Idempotent by peer group and prefix. |
| revoking | Deletes every route on the group, the enroll key, and every peer in the group. |
| deprovisioning | Drains and destroys the instance, then deletes the group. |

Every account-manager call is made as `activity.SystemInitiator`: the
administrator authorized the allocation when they created it (an
admin-only KarstControl route, audited), and each step touches only the
group, key, peer and routes that allocation owns.

### The credential: `MintAvenEnrollKey`

This is the primitive ADR-0065 asked for. Each property is part of the scope
this ADR accepts:

- **Single use, short-lived.** One-off, usage limit 1, 15-minute expiry
  requested, 20-minute hard cap.
- **One group, and it is the allocation's own.** The key's only auto-group is
  the allocation's system-managed group, which nothing references until
  control binds the peer and creates routes. The key cannot grant membership
  in a group an administrator chose for people.
- **No way to ask for one.** It is minted in-process by the allocate worker.
  There is no HTTP route, PAT or role that can request it — unlike the
  estavelle-enroll token's Scaler-role endpoint.
- **An ordinary setup key otherwise.** It is hashed and stored as one, shown
  in the console's key list, revocable there, and redeemed through the normal
  `AddPeer` path with every check the 2026-09-06 review hardened. Nothing
  about redemption is new.
- **Bound on redemption.** The allocation records the peer that appears in its
  group by ID. A peer an administrator later adds to the group by hand is
  never mistaken for the aven; two peers in the group fail the allocation.
- **Cleaned up on every path.** Teardown deletes the key whether or not it was
  spent; a failed launch deletes it immediately. `DeleteAvenEnrollKey`
  refuses any key it did not issue.

### Where the credential travels

The invitation reaches karstd as `KARST_INVITATION`. karstd's
`enroll_from_env` redeems it on first start (headless: KarstDNS off) and
ignores it once a configuration exists, so a restart never presents a spent
key again. In transit it sits in each platform's workload definition:

| Driver | Shape | Where the invitation is visible |
|---|---|---|
| AWS (CloudFormation) | An EC2 instance of its own in the placement's subnet, karstd under Docker with host networking, `NET_ADMIN`, `/dev/net/tun`, forwarding on, state on the root volume (`deploy/aws/scaler/aven-instance.yaml`; the 2026-12-19 addendum). Originally an ECS service on the connection's EC2 capacity. | A per-allocation Secrets Manager secret (`karst-aven-<id>-invitation`) the instance reads on every start; the stack holds only its ARN. Deleted with the stack (see the addenda below) |
| Nomad | A second operator-registered parameterized job (`launch_nomad_aven_job_id`) | Dispatch meta (`NOMAD_META_invitation`) |
| Kubernetes | One Pod: karstd with `NET_ADMIN` and the host's `/dev/net/tun`; a privileged init container sets forwarding in the pod's namespace; the main container is not privileged | The pod spec's environment |

Anyone who can read those definitions already controls the infrastructure
connection the aven runs on. The key is spent within minutes of launch and is
useless afterward; an unspent key expires in at most 20 minutes and admits
only into a group nothing routes through until control binds it. This is the
same exposure the estavelle-enroll token already accepts on the same
platforms (ADR-0045 §6).

### Relay trust

A node enrolled from the console could not reach a self-signed estavelle: the
console never put `relay_ca` in its invitations. Control now reads
`KARST_ENROLLMENT_RELAY_CA_FILE` (the deployments point it at the bootstrap's
`tls/estavelle.crt`) and returns it as `relay_ca` from
`/karst/v1/me/enrollment`, which the console's invitation builder already
spreads into its payload, and puts it in every aven invitation. The operator
sets it, not the netmap, so the control plane still cannot add TLS roots
through a channel nodes trust for other purposes; karstd trusts it for the
relay hop only, alongside the system roots.

### Deferred

- **Version replacement** (#560's zero-downtime pattern) for avens: bring up
  the new aven, move the routes, drain the old one.
- **Co-location** of an estavelle and an aven on one instance.
- **Azure and GCP** drivers (#527/#528); avens follow them. Both shipped
  with avens from the start.

## Alternatives rejected

- **Extend estavelle allocations with egress.** Their granting step is
  estavelleservice access with an aven handle that must already exist; an
  aven's is a peer identity plus routes. Folding both into one state machine
  would give every estavelle allocation states it never uses.
- **Plain EC2 instances with user data**, as the dry run did. It needs a
  separate AMI choice, its own security group per allocation, and a different
  teardown path, where ECS on the connection's EC2 capacity reuses the
  cluster, logs, pull credentials and stack lifecycle estavelles already use.
- **Bind by a new column on the peer** recording which setup key enrolled it.
  Stronger in principle, but it touches the peer schema every store layer
  reads; the dedicated group, single-use key and bind-by-ID give the same
  guarantee for this flow.
- **Have the console mint an ordinary invitation and pass it to the
  allocation.** That puts a node-agent credential in the browser and in the
  request body of an API call, for no gain: control can mint it where it is
  used.

## Consequences

### Positive

The issue's exit criteria are reachable from the UI: an admin creates an exit
aven in a chosen location; it enrolls and offers `0.0.0.0/0` to the chosen
groups; a client selects it with `karst aven exit use`; destroying it removes
the route, peer, key, instance and group. The same works on Nomad and
Kubernetes connections. The console's invitations now carry `relay_ca`.

### Negative

- AWS avens need the connection's launch-defaults stack deployed with
  `ComputeType=ec2` (an EC2 capacity provider), and a stack deployed before
  this change needs one redeploy for the `karst-aven-*` stack permission and
  the UDP 51820 ingress.
- An ECS task rescheduled onto a different instance loses its enrollment and
  stays down until the allocation is recreated; a Kubernetes pod likewise
  survives container restarts but not deletion.
- Exit traffic still needs the account policy to allow it (for example
  `0.0.0.0/0:*`); provisioning an exit does not change policy.
- Not yet verified against a live AWS account, Nomad cluster or Kubernetes
  cluster: unit-tested against fakes of each driver's API.

### Reconsider if

- Exposure of the invitation in workload definitions becomes unacceptable:
  move it to each platform's secret store (Nomad Variables, Kubernetes
  Secrets) and reference it instead, as AWS already does (addendum below).
- Peer binding needs to survive administrators editing the system group: add
  the enrollment-key column the alternatives section declined.

## Addendum (2026-12-05): AWS invitations move to Secrets Manager

The 2026-12-05 demo dry run found that no aven could launch on AWS: every
`CreateStack` was rejected with `Parameter 'Invitation' ... length is greater
than 4096`. An invitation carries the control server's full ML-KEM-1024 and
ML-DSA-87 public keys as its pins, roughly 11 KB once encoded, and
CloudFormation caps a parameter value at 4096 bytes. The unit tests used a
short placeholder invitation and never saw it.

`cloudformationdriver` now writes the invitation to a Secrets Manager secret
named `karst-aven-<allocation id>-invitation` before `CreateStack`, passes
only its ARN (`InvitationSecretArn`), and `aven-instance.yaml` injects it as
`KARST_INVITATION` through the container's `Secrets`. The secret is deleted
immediately (no recovery window) when `CreateStack` fails and when `Destroy`
removes the stack. `estavelle-launch-defaults.yaml` grants the allocator
`CreateSecret`/`PutSecretValue`/`DeleteSecret`/`TagResource`, and the task
execution role `GetSecretValue`, on `secret:karst-aven-*` only, so an existing
launch-defaults stack needs one `aws cloudformation deploy` before it can
launch avens. The single-use key now never sits in a stack parameter or a
task definition. Nomad and Kubernetes are unaffected: neither imposes a
comparable size limit.

## Addendum (2026-12-10): Kubernetes avens survive losing their pod

A Kubernetes aven was one bare Pod with its karstd state on an `emptyDir`.
Eviction, a node drain or a node upgrade deleted the pod for good: nothing
recreated it, and its single-use invitation couldn't enroll a replacement.
The aven stayed down until it was re-keyed (ADR-0073). For an aven that is
the secure way into a cluster, ordinary cluster maintenance shouldn't take
it offline.

`kubernetesdriver` now runs each aven as a one-replica StatefulSet,
`karst-aven-<id>`, with karstd's state on a 1Gi PersistentVolumeClaim from
a claim template. The controller recreates a lost pod and it mounts the same
volume, so karstd finds its configuration enrolled from the invitation in
its spec and starts without enrolling. The claim's StorageClass is an
optional launch default (`storage_class`); empty means the cluster's
default.

- **Re-key** writes the new invitation into the StatefulSet's pod template
  and deletes the pod still running the old one. A rolling update alone
  isn't enough, because the controller never replaces a pod that isn't
  ready, and a degraded aven's pod may not be. karstd sees state enrolled
  from a different invitation and re-enrolls from the new one, so the
  volume is kept.
- **Teardown** deletes the StatefulSet, its claim and its pod, and reports
  `ErrStillDeleting` until all three are gone. The StatefulSet's
  `persistentVolumeClaimRetentionPolicy` also deletes the claim if the set
  is deleted by hand.
- **Existing avens** are bare pods under the same name, which is still the
  instance ID. Create, teardown and re-key all recognise them, and a re-key
  replaces one with a StatefulSet.
- The connection's credential additionally needs `statefulsets` (`get`,
  `create`, `update`, `delete`) and `persistentvolumeclaims` (`get`,
  `delete`).
- Not solved: a node that fails without being drained keeps its pod until
  the node is deleted or tainted out of service, and a zonal volume pins
  the aven to one zone.

Estavelles on Kubernetes are unchanged: they remain bare pods, and running
them on Kubernetes stays an advanced option, since a relay needs inbound
TCP/UDP 443 and UDP 3478 on a stable public address.

## Addendum (2026-12-10): unprivileged Kubernetes avens

A Kubernetes aven ran a privileged init container, to set the forwarding
sysctls, and mounted the node's `/dev/net/tun` as a hostPath volume. A
privileged container is root on the node, and many clusters forbid both.

- **Forwarding.** karstd still writes `/proc/sys` first. When that fails
  because `/proc/sys` is read-only or not writable, it turns IPv4 forwarding
  on for every interface with `RTM_SETLINK` (`IFLA_AF_SPEC` → `AF_INET` →
  `IFLA_INET_CONF`), which needs only `CAP_NET_ADMIN`: IPv4 decides whether
  to forward by the ingress interface's own flag. It restores only the
  interfaces it changed. IPv6 has no equivalent, so when IPv6 forwarding
  can't be enabled karstd applies its grants anyway, reports the problem as a
  gateway warning, and the kernel doesn't forward IPv6, which fails closed.
  Before this, any forwarding failure stopped every grant.
- **TUN device.** karst-tun creates `/dev/net/tun` (`c 10:200`, mode 0666)
  with `mknod` when it is missing, then opens it. That needs `CAP_MKNOD` and
  a device cgroup that allows the device, which containerd's default does.
- **Pod.** The default aven pod has no init container and no hostPath volume,
  and adds `NET_ADMIN` and `MKNOD` to the runtime's capabilities. The
  launch default `privileged_aven` restores the earlier shape, for IPv6
  forwarding or a runtime that refuses the container's own TUN node.
- **Not reached:** the Pod Security `baseline` level, which forbids
  `NET_ADMIN`. An aven needs it for its TUN device, routes and nftables
  rules. Getting below it would take subnet forwarding in karstd's userspace
  network stack (ADR-0012), which today offers only SOCKS5 and per-port
  publishing.
- Not yet verified on a live cluster: the rtnetlink request and the device
  node are covered by unit tests of their encoding and of the fallback
  logic, not by a kernel.

## Addendum (2026-12-10): cluster ranges as an aven's default subnets

An aven on a Kubernetes connection is mostly a gateway into the cluster, so
its useful subnets are the cluster's pod and Service ranges. Kubernetes has
no single API for either. `GET /infrastructure-connections/{id}/kubernetes-networks`
reads them from the most authoritative source the credential can see:
ServiceCIDR objects, then kubeadm's ClusterConfiguration, for Services;
kubeadm's ClusterConfiguration, then kube-proxy's `clusterCIDR`, then the
nodes' `podCIDRs`, for pods. Node ranges are merged only where they are
exact siblings, never into a covering prefix, because every offered range
is reachable by the aven's permitted groups and a widened one could expose
networks that aren't the cluster's. Unreadable sources are reported as
notes, not errors.

The console fills these in as the aven's subnets and turns the exits off;
the administrator reviews them on the confirmation step as before. Nothing
is applied server-side: the allocation request still names its subnets.


## Addendum (2026-12-19): AWS avens run on EC2 instances of their own

The 2026-12-19 rehearsal of the January demo found that no AWS aven could
reach the internet (#763). Since #688 an aven had run as an ECS task in
`awsvpc` mode, with the allocation's Elastic IP associated with the task's
network interface. EC2 refuses that association with `AuthFailure`, even to
an administrator, because the interface is requester-managed by ECS. Bridge
or host mode would put the address on the host, shared with every other task
there. So each aven now runs on an EC2 instance of its own (#768, option A),
the shape the Azure and GCP drivers already use:

- **Template.** `aven-instance.yaml` launches one `AWS::EC2::Instance`:
  Amazon Linux 2023 from AWS's public SSM parameter, in the placement's
  subnet and behind its security group, source/destination check off, an
  auto-assigned public IP until the Elastic IP arrives, and a gp2 root
  volume, since not every Local Zone offers gp3. The driver picks the
  cheapest of `t3.micro`, `t3.small` and `t3.medium` the zone offers. User
  data installs Docker and a systemd unit that, on every boot, reads the
  invitation from Secrets Manager and runs karstd with host networking,
  `NET_ADMIN`, `/dev/net/tun` and its state in `/var/lib/karst-aven`. The
  unit also drops forwarded packets to the instance metadata service, which
  would otherwise answer an exit client as the instance.
- **Instance profile.** Each placement stack has a
  `karst-aven-instance-<stack>` role and profile, which the driver finds from
  the placement's `karst-estavelle-execution-<stack>` execution role, so a
  placement needs no new field. The profile reads the `karst-aven-*`
  invitation secrets and the pull credential, as the execution role already
  did. The allocator may pass that role, and only to EC2, and creates no
  IAM roles of its own.
- **Egress.** The ownership model of #688 is unchanged. The driver finds the
  interface from the stack's `InstanceId` output and allocates the address in
  the zone's network border group, which a Local Zone needs. A replacement
  egresses from its launch address until cutover, so it needs no interim
  Elastic IP.
- **Re-key** writes the new invitation and reboots the instance.
- **Fail fast.** An EC2 error that retrying can't cure is marked
  `infraprovision.ErrRefused`, and the allocation fails with it at once,
  not after the 20-minute enroll timeout. A failed stack reports its first
  failed resource and CloudFormation's reason.
- **Placements.** Any placement takes an aven, whatever its compute type.
  The server no longer refuses Fargate placements for avens, and the
  console no longer marks them.

Avens provisioned as ECS services keep running. They can't take an Elastic
IP, re-key with a forced deployment as before, and move to an instance on
their next version change.

Not yet verified against a live AWS account. Open: arm64 instances, and
whether `RunInstances` through CloudFormation always applies the
`karst:pool` tag at launch, which the allocator's tag-on-create condition
relies on.
