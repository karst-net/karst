<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Provisioned avens (exit and subnet nodes)

An aven allocation has control launch karstd on one of your infrastructure
connections, enroll it, and offer its routes. Deprovisioning withdraws its
routes and peer, then destroys the instance. Design and security scope:
[ADR-0071](../adr/0071-aven-allocation.md).

The console page is **Avens → Provisioned → Provision an aven**.

## What control needs

These are the settings estavelle allocations already use:

| Setting | Why |
|---|---|
| `KARST_ESTAVELLE_ALLOCATE_CONTROL_API_BASE` | The invitation's `server` is this URL's origin (the `/api` suffix is dropped). Unset, every aven fails closed at `requested`. |
| `KARST_ESTAVELLE_ALLOCATE_MAX_CONCURRENT` | The per-account ceiling, counted separately for estavelle and aven allocations. Unset, every request is refused. |
| `KARST_ENROLLMENT_RELAY_CA_FILE` | The estavelle's self-signed certificate. It goes into every aven invitation and console invitation as `relay_ca`. The compose and Nomad deployments set it to `/var/lib/karst/tls/estavelle.crt`. Leave it unset if the estavelle has a publicly trusted certificate. |

The connection must be read-write, and the location must be in **Authorized
locations**.

## Per connection type

### AWS

Each aven runs on an EC2 instance of its own, launched from
`deploy/aws/scaler/aven-instance.yaml` (#768). The instance goes in the
placement's subnet, behind its security group, which opens WireGuard's UDP
51820. It runs Amazon Linux 2023, resolved from AWS's public SSM parameter
at launch, so there's no AMI to maintain. User data installs Docker and runs
`karstd` with host networking, `NET_ADMIN` and `/dev/net/tun`, with its state
in `/var/lib/karst-aven` on the root volume.

Any placement can take an aven, whatever its `ComputeType`: the instance uses
neither the placement's ECS cluster nor its EC2 capacity. Control picks the
cheapest of `t3.micro`, `t3.small` and `t3.medium` that the subnet's zone
offers. A Local Zone usually offers nothing below `t3.medium`. Instances are
x86 only for now.

The instance runs with the placement stack's `karst-aven-instance-<stack>`
instance profile. Control finds it from the placement's execution role,
`karst-estavelle-execution-<stack>`, so no new setting is needed. The profile
may read the `karst-aven-*` invitation secrets and the placement's
pull-credentials secret, write `karstd`'s logs to the placement's log
group, in the stream `aven/<allocation id>`, and tag its own instance with
`karst:boot-error`.

**Image and secret failures fail fast (#777).** When the instance can't pull
its image (a tag that doesn't exist, a deleted image, a GHCR credential that
expired or can't read the package) or can't read a secret, it writes one
line saying why to the stream `aven/<allocation id>` and to its
`karst:boot-error` tag. Control reads the tag and fails the allocation within
a minute or two with that reason, such as `the instance could not start
karstd: could not pull ghcr.io/karst-net/karstd:v0.0.0-does-not-exist:
manifest unknown`, rather than after the 20-minute enroll timeout. A
replacement and a re-key do the same. A failure that may pass by itself, such
as GHCR throttling or a network timeout, keeps the instance retrying, and if
the window runs out, the timeout names what it last reported. Placement
stacks deployed before this change need one redeploy of
`estavelle-launch-defaults.yaml` for the tag; until then, the reason still
reaches the log stream, and control falls back to the timeout.

Exit traffic is masqueraded out of the instance's interface, so a client's
packet to the instance metadata service would reach it as the instance's
own request. The instance drops forwarded packets to `169.254.169.254` and
`fd00:ec2::254` before `karstd` starts.

**Upgrading from an earlier release.** Redeploy each placement stack from
`estavelle-launch-defaults.yaml`, which adds the aven instance profile, and the
allocator (`karst-allocator.yaml`, or the placement stack's own), which adds
the instance permissions. Until then, an aven allocation fails at once with
its stack's reason, such as an invalid instance profile or `AccessDenied`
on `RunInstances`.

**Egress address.** An aven egresses from an Elastic IP that belongs to the
allocation, not to the instance (#688). Control associates it with the
first instance's interface as soon as the instance runs, and moves it to
the new instance when the aven's version is changed. The exit's egress IP
stays the same across an upgrade, so anything allowlisting it keeps working.
It's released when the allocation is deprovisioned. In a Local Zone the
address comes from the zone's network border group (`us-west-2-den-1`), not
the region's. Until its Elastic IP arrives, an instance uses the public IP
it was launched with. A replacement keeps that one until cutover, so it
needs no second Elastic IP. Things to plan for:

- **Elastic IP quota.** Each aven holds one Elastic IP. The default quota is 5
  per region, and a Local Zone's border group has its own.
- **Refusals fail fast.** If EC2 refuses the association or the allocation
  itself (a missing permission, the quota), the allocation fails at once
  with EC2's reason, rather than after the 20-minute enroll timeout.
- **Avens provisioned before this change** run as ECS services. Their
  interfaces can't take an Elastic IP (#763), so control leaves them as they
  are. Changing an aven's version moves it to an instance of its own with an
  Elastic IP, which changes the exit's egress IP that one time. A re-key
  still restarts such an aven with a forced ECS deployment.

#### AWS GovCloud (US)

A GovCloud account works the same way. Set the connection's partition to "AWS
GovCloud (US)" when adding it, since GovCloud credentials only sign in against
GovCloud's own endpoints. Then deploy the same stacks in `us-gov-west-1` or
`us-gov-east-1`. The templates name every ARN by partition, so they deploy
unchanged. GovCloud has no Local Zones.

#### Placements: one connection, many locations

An AWS connection launches allocations in its *placements* (ADR-0072), one
per location. A placement is one launch-defaults stack. The server keys each
placement by where its subnet is: the region (`us-west-2`) for a regular
zone, or the zone group (`us-west-2-den-1`) for a Local Zone. It looks the
subnet up with the connection's credentials when you add the placement.

An aven or estavelle request for a location without a placement is refused.
The console offers only the locations that can take the request.

To run one connection in Oregon, the Denver Local Zone and Virginia:

1. Deploy the allocator once for the AWS account, and use its access key as
   the connection's secret:

   ```sh
   aws cloudformation deploy --stack-name karst-allocator \
     --template-file deploy/aws/scaler/karst-allocator.yaml \
     --capabilities CAPABILITY_NAMED_IAM
   ```

2. Deploy one launch-defaults stack per location with
   `AllocatorUserMode=none`, in that location's region. A Local Zone needs
   `ComputeType=ec2` for its estavelles, because Fargate doesn't run there.
   Avens run on any placement:

   ```sh
   aws cloudformation deploy --region us-west-2 \
     --stack-name karst-placement-den \
     --template-file deploy/aws/scaler/estavelle-launch-defaults.yaml \
     --capabilities CAPABILITY_NAMED_IAM \
     --parameter-overrides AvailabilityZone=us-west-2-den-1a ComputeType=ec2 AllocatorUserMode=none
   ```

3. In Settings, open the connection's **Placements** and add each stack's
   outputs. Adding a subnet in a location that already has a placement
   replaces that placement. A placement can't be removed while an
   allocation still runs in it.

Connections set up before placements keep working. Their launch defaults
became their first placement. If that placement's subnet couldn't be looked
up yet, it shows as unresolved and serves any location until it resolves.
The server retries the lookup at each restart. The old launch-defaults
endpoint still manages a connection's only placement, and refuses once there
are two.

#### Allocator permissions

The allocator user may create `karst-aven-*` and `karst-estavelle-*` stacks
and secrets only with the `karst:pool` tag. It may delete or overwrite only
stacks and secrets that carry that tag. The tag keeps it away from stacks an
operator gave a matching name, such as the launch-defaults stack above. To
apply the tag rule to a stack deployed before it existed, redeploy that
stack. Stacks and secrets the server already created carry the tag, so
existing allocations can still be deprovisioned.

The account-wide allocator in `karst-allocator.yaml` works in every region,
and its rules are tag-based in the same way. ECS services, too, may be
created only with the `karst:pool` tag, and changed or deleted only when
they carry it. It may tag ECS resources only while creating them, so it
can't tag a foreign service and then delete it. It may pass only the
placement stacks' execution roles (`karst-estavelle-execution-*`), and only
to ECS tasks.

Both allocators may allocate an Elastic IP only with the `karst:pool` tag,
and associate, move or release only one that carries it. The other side of
an association, the instance's network interface, is created untagged by
`RunInstances`, so that statement can't be scoped by tag.

For avens, both allocators may launch an EC2 instance only with the
`karst:pool` tag, which `RunInstances` applies itself, and terminate, reboot
or modify only an instance that carries it. They may pass only the
placement stacks' aven instance roles (`karst-aven-instance-*`), and only to
EC2. They may read why a stack failed (`DescribeStackEvents`) and resolve
AWS's public Amazon Linux parameter. These permissions are a second managed
policy, `AllocatorAvenInstancePolicy`.

### Nomad

Register a parameterized karstd job and set its ID as **Aven job ID** in the
connection's launch defaults. The estavelle **Job ID** is needed only if the
connection also runs estavelles. For example:

```hcl
job "karst-aven" {
  # Nomad accepts a parameterized job only as batch or sysbatch.
  # karstd runs until it exits, so batch is fine.
  type = "batch"
  parameterized {
    meta_required = ["allocation_id", "invitation"]
    meta_optional = ["image", "datacenter"]
  }
  group "aven" {
    network {
      port "wireguard" {
        static = 51820
        to     = 51820
      }
    }
    task "karstd" {
      driver = "docker"
      config {
        image   = "${NOMAD_META_image}"
        args    = ["--config", "/var/lib/karst/karstd.toml"]
        cap_add = ["NET_ADMIN"]
        devices = [{ host_path = "/dev/net/tun" }]
        sysctl  = { "net.ipv4.ip_forward" = "1", "net.ipv6.conf.all.forwarding" = "1" }
        ports   = ["wireguard"]
        # Keeps the node's state across re-keys: see below.
        volumes = ["/srv/karst-aven/${NOMAD_META_allocation_id}:/var/lib/karst"]
      }
      env {
        KARST_INVITATION = "${NOMAD_META_invitation}"
      }
    }
  }
}
```

- `NOMAD_META_image` is the full image reference: `ghcr.io/karst-net/karstd:<tag>`.
- **State.** A re-key (below) dispatches a new job rather than restarting
  the old one, so keep `/var/lib/karst` on the host, keyed by allocation ID
  as above, or in a host volume. The replacement then finds the enrolled
  state and re-enrolls in place, replacing its identity; on an invalid
  invitation it keeps the old one. Without persistent state, every
  replacement starts blank and enrolls from scratch, which also works. Pin the job to the
  hosts that hold the state (a `constraint`) if the cluster has more than
  one client.
- **Port.** If something on the host already uses UDP 51820 (another
  karstd, say), pick a different `static` port and keep `to = 51820`.

The Nomad client must allow the bind mount and `NET_ADMIN`. In the client's
agent configuration, keep Nomad's default capabilities and add `net_admin`,
then restart the agent (running tasks keep running):

```hcl
plugin "docker" {
  config {
    volumes {
      enabled = true
    }
    allow_caps = ["audit_write", "chown", "dac_override", "fowner", "fsetid",
                  "kill", "mknod", "net_bind_service", "setfcap", "setgid",
                  "setpcap", "setuid", "sys_chroot", "net_admin"]
  }
}
```

Without `net_admin` in `allow_caps`, the task fails with `driver does not
allow the following capabilities: net_admin`.

Control talks to the Nomad API at the connection's address, which must be
`https://host[:port]`, so the Nomad agent needs TLS turned on. If control runs
in a container on the same host, check that the host firewall lets it reach
the API port (4646 by default). Control only connects to public addresses
unless the operator lists the range in `KARST_EGRESS_ALLOW_PRIVATE` (see
[Getting started](../GETTING-STARTED.md)); a Nomad cluster on your LAN needs
its range there.

### Kubernetes

Set the connection's namespace in its launch defaults. The estavelle image
isn't needed: an aven's image comes from its allocation. Control creates one
StatefulSet per aven, named `karst-aven-<id>`, in the connection's namespace,
with one pod, `karst-aven-<id>-0`.

By default the pod has no privileged container and no hostPath volume. karstd
gets two capabilities beyond the runtime's defaults, `NET_ADMIN` and `MKNOD`:
it creates `/dev/net/tun` inside the container, and because `/proc/sys` is
read-only there, it turns IPv4 forwarding on for each interface through
rtnetlink. Kubernetes nodes usually have forwarding on already, and a pod
usually inherits it, in which case karstd changes nothing. `NET_ADMIN` is
still beyond the Pod Security `baseline` level, so the namespace needs the
`privileged` level or an exemption for these pods; policies that only forbid
privileged containers or hostPath volumes accept it.

An unprivileged aven can't forward IPv6: the kernel offers no way to enable
IPv6 forwarding without writing `/proc/sys`. karstd forwards IPv4 anyway and
`karst status` shows `gateway_error` saying IPv6 isn't forwarded.

Turn on **Privileged aven setup** in the connection's launch defaults
(`privileged_aven`) when you need IPv6 forwarding, or when karstd can't open
the TUN device it created. containerd allows that device by default; a
runtime whose device policy doesn't (some CRI-O configurations) does need
this setting. It adds a privileged init container that turns on IPv4 and IPv6
forwarding and mounts the node's `/dev/net/tun`; the karstd container itself
is never privileged. A change applies to avens launched or re-keyed after it.

karstd keeps its enrollment on a 1Gi PersistentVolumeClaim,
`state-karst-aven-<id>-0`. If the pod is evicted, or its node is drained or
upgraded, the StatefulSet starts a new pod with the same volume and the aven
comes back without being re-keyed. The claim uses the cluster's default
StorageClass unless the launch defaults name one. A cluster with no default
StorageClass needs one named there; otherwise the claim, and the aven, stay
`Pending`.

If a node fails outright rather than being drained, Kubernetes doesn't
replace a StatefulSet's pod until the node is deleted or tainted
`node.kubernetes.io/out-of-service`. The volume also has to be attachable
where the new pod is scheduled: most cloud disks are tied to one zone.

The kubeconfig's current context needs an `https` server and credentials
pasted into the kubeconfig itself: a token (a service account token works
for any cluster), a client certificate as `client-certificate-data`, or a
username and password. Control refuses exec plugins, such as the
`get-token` helpers in the kubeconfigs that EKS, GKE and AKS generate,
because they would run a command on the control server. It also refuses
`auth-provider`, `proxy-url` and fields that name a file. As with Nomad, a
cluster at a private address needs its range in `KARST_EGRESS_ALLOW_PRIVATE`.

The kubeconfig's user needs these permissions in the namespace:

| API group | Resource | Verbs |
|---|---|---|
| `""` (core) | `pods` | `get`, `create`, `delete` |
| `apps` | `statefulsets` | `get`, `create`, `update`, `delete` |
| `""` (core) | `persistentvolumeclaims` | `get`, `delete` |

When you pick a Kubernetes connection in **Provision an aven**, the console
reads the cluster's pod and Service address ranges and fills them in as the
aven's subnets, with the internet exits turned off: an aven in a cluster is
usually a way into it. Review them before you provision, since every range
listed is reachable by the groups you choose. Subnets you type yourself are
never replaced. The console tries these sources in order and says which one
each range came from:

| Ranges | Sources, in order |
|---|---|
| Service | ServiceCIDR objects (Kubernetes 1.33+); kubeadm's `kube-system/kubeadm-config` |
| Pod | `kube-system/kubeadm-config`; kube-proxy's `clusterCIDR` in `kube-system/kube-proxy`; the nodes' own pod ranges, merged without widening |

Reading them needs permissions beyond the namespace's, all optional: `list`
on `servicecidrs` (`networking.k8s.io`) and `nodes`, and `get` on
`configmaps` in `kube-system`. A source the credential can't read is
skipped, and the console says what it couldn't find. Managed clusters often
expose none of them, and a network plugin that gives pods addresses from the
node network (the AWS VPC CNI, for example) has no separate pod range: offer
that network instead. Traffic from clients reaches pods from the aven pod's
own address (routes are masqueraded), so no return route is needed.

Avens launched before the switch to StatefulSets are bare pods named
`karst-aven-<id>`. Control still tears them down, and re-keying one replaces
it with a StatefulSet.

### Azure

Set the connection's launch defaults: resource group, location, VM size and
subnet ([`deploy/azure`](../../deploy/azure/README.md) has a template that
creates the network and its security group). The server refuses an aven
request until all four are set, or for any location but the launch defaults'
own. Control creates one VM per aven, named `karst-aven-<id>`, with its own
static public IP and an interface that forwards traffic. Its cloud-init turns
on forwarding and runs karstd under Docker on the host network with
`NET_ADMIN` and `/dev/net/tun`, keeping its state in `/var/lib/karst-aven`.
The subnet's or interface's network security group must admit UDP 51820.

### GCP

Set the connection's launch defaults: zone and machine type, plus a network or
subnetwork if not the project's `default` network
([`deploy/gcp`](../../deploy/gcp/README.md) has the firewall rules and role).
The server refuses an aven request until both are set, or for any location but
the zone's region. Control creates one instance per aven, named
`karst-aven-<id>`, tagged `karst-aven`, with an ephemeral external IP and IP
forwarding. Its cloud-init turns on forwarding and runs karstd under Docker on
the host network with `NET_ADMIN` and `/dev/net/tun`, keeping its state in
`/var/lib/karst-aven`. The launch script reads the invitation and image from
the instance's `karst-invitation` and `karst-image` metadata on every start. A
firewall rule must admit UDP 51820 to instances tagged `karst-aven`.

## After it is ready

- **Exits are offered, not applied.** Each client opts in with
  `karst aven exit use <route-id>`. The route ID is shown as
  `aven-<name>` in `karst aven exit list`.
- **The account policy must allow the traffic.** For an exit, that means
  `0.0.0.0/0:*` or narrower destinations. Provisioning does not change policy.
- **Avens use IPv4 and IPv6.** An aven listens on `[::]:51820`, which
  carries both families, so it can reach IPv6 peers directly. On a host
  with no IPv6 at all it falls back to IPv4 and logs that it did. Avens
  enrolled before this change listen on IPv4 only until they are
  provisioned again (#624).
- **The aven's group is managed by control.** It is named
  `aven: <name> (<id>)`. Don't add peers to it by hand: two peers in the group
  fail the allocation.
- **When it goes offline**, the allocation shows `degraded` with the reason.
  That happens once the node has had no control-channel session for more
  than 5 minutes, or its peer has been deleted. Its routes stay in place,
  and it returns to `ready` as soon as the node reconnects. The peer's own
  "connected" and "last seen" fields don't count: karstd doesn't update
  them.
- **A degraded aven is re-keyed** after 10 more minutes (ADR-0073). Control
  deletes its old peer, mints a fresh single-use key, and restarts the
  instance with it: on AWS by updating the invitation secret and rebooting
  the instance, which reads the secret on every start, on Kubernetes by updating the StatefulSet and replacing
  its pod, on Nomad by
  dispatching a replacement job, on Azure by using Run Command to install
  the new invitation and restart the container, on GCP by writing the new
  invitation to the instance's metadata and resetting it. The allocation shows `rekeying`, then
  `ready` once the node enrolls again, usually about 25 minutes after it
  went offline. Its routes and route IDs don't change, so clients keep
  their exit. Its peer ID does change.
  - This recovers an aven whose task was replaced and lost its enrolled
    state (issue #606).
  - No aven is re-keyed in the first 10 minutes after control starts,
    while peers reconnect.
  - Control gives up after 3 attempts, counted until the aven has been
    ready for an hour. The allocation then stays `degraded` with a reason
    saying so: deprovision it and provision it again.
  - Avens launched with a karstd older than this release recover only if
    the restarted task lands on a fresh volume, because their state has
    no record of the invitation it came from.
- **Changing its version** replaces the aven make-before-break (ADR-0080):
  a new instance joins the same routes, and clients move to it before the
  old one is removed. Where the driver can move the egress address (AWS,
  above), the exit keeps its egress IP. Elsewhere the new instance has its
  own, so the exit's egress IP changes, and the console says so before you
  confirm. That matters for any `pinned_egress_ip` or remote allowlist.
- **When it fails**, the allocation shows the step and the reason. Deprovision
  it to clean up whatever was created, then provision again. To check the
  node itself, read the instance's logs on the connection (CloudWatch stream
  prefix `aven`, the Nomad allocation's logs, or `kubectl logs`).
