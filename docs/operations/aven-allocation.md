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

An aven needs `NET_ADMIN`, `/dev/net/tun` and IP forwarding, and Fargate grants
none of them. So the connection's launch-defaults stack must be deployed with
`ComputeType=ec2`, and its launch defaults must set `compute_type=ec2` and
`ec2_capacity_provider`:

```sh
aws cloudformation deploy \
  --stack-name karst-estavelle-launch-defaults \
  --template-file deploy/aws/scaler/estavelle-launch-defaults.yaml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides AvailabilityZone=us-west-2a ComputeType=ec2
```

Redeploy a stack that predates avens, even one already set to `ec2`. The
redeploy adds the `karst-aven-*` stack permission to the allocator policy and
opens UDP 51820 in the security group. Each aven runs as one ECS service from
`deploy/aws/scaler/aven-instance.yaml`, on the cluster's EC2 capacity.

The server refuses an aven request against an AWS connection whose launch
defaults use Fargate, and the console marks such connections "Fargate: no
avens".

#### One connection, one location

A connection launches everything in its one launch subnet. The server looks
up that subnet's availability zone when launch defaults are saved, and at
startup for connections saved before it did. It records the result as the
connection's `launch_location`: the region (`us-west-2`) for a regular zone,
or the zone group (`us-west-2-den-1`) for a Local Zone. An aven or estavelle
request for any other location is refused, and the console offers only that
location. To place allocations in two locations, even two in one region
such as Oregon and the Denver Local Zone, deploy a launch-defaults stack
and a connection for each. While a subnet can't be looked up, for example
because AWS rejects the allocator's credentials, `launch_location` stays
empty and requests aren't checked against it. The server logs a warning
and retries at the next restart or the next save of the launch defaults.

#### Allocator permissions

The allocator user may create `karst-aven-*` and `karst-estavelle-*` stacks
and secrets only with the `karst:pool` tag. It may delete or overwrite only
stacks and secrets that carry that tag. The tag keeps it away from stacks an
operator gave a matching name, such as the launch-defaults stack above. To
apply the tag rule to a stack deployed before it existed, redeploy that
stack. Stacks and secrets the server already created carry the tag, so
existing allocations can still be deprovisioned.

### Nomad

Register a second parameterized job and set its ID as **Aven job ID** in the
connection's launch defaults. For example:

```hcl
job "karst-aven" {
  type = "service"
  parameterized {
    meta_required = ["allocation_id", "invitation"]
    meta_optional = ["image", "datacenter"]
  }
  group "aven" {
    network {
      port "wireguard" { static = 51820 }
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
      }
      env {
        KARST_INVITATION = "${NOMAD_META_invitation}"
      }
    }
  }
}
```

`NOMAD_META_image` is the full image reference: `ghcr.io/karst-net/karstd:<tag>`.

### Kubernetes

No extra configuration is needed. Control creates one pod per aven, named
`karst-aven-<id>`, in the connection's namespace. The pod gets `NET_ADMIN`,
the host's `/dev/net/tun`, and a privileged init container that turns on
forwarding inside the pod. The namespace's admission policy must allow both.

## After it is ready

- **Exits are offered, not applied.** Each client opts in with
  `karst aven exit use <route-id>`. The route ID is shown as
  `aven-<name>` in `karst aven exit list`.
- **The account policy must allow the traffic.** For an exit, that means
  `0.0.0.0/0:*` or narrower destinations. Provisioning does not change policy.
- **The aven's group is managed by control.** It is named
  `aven: <name> (<id>)`. Don't add peers to it by hand: two peers in the group
  fail the allocation.
- **When it fails**, the allocation shows the step and the reason. Deprovision
  it to clean up whatever was created, then provision again. To check the
  node itself, read the instance's logs on the connection (CloudWatch stream
  prefix `aven`, the Nomad allocation's logs, or `kubectl logs`).
