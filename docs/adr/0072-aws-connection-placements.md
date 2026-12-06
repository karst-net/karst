<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0072: AWS connection placements — one connection, many locations

- **Status:** Accepted (implementation notes below)
- **Date:** 2026-12-06
- **Deciders:** Project owner (issue #607)
- **Related:** [#607](https://github.com/karst-net/karst/issues/607), [#606](https://github.com/karst-net/karst/issues/606), ADR-0045, ADR-0063, ADR-0067, ADR-0071

---

## Context

An AWS infrastructure connection carries one set of launch defaults: one
region, one ECS cluster, one subnet, one compute type. Everything allocated
against it lands in that one subnet. Until #607's first change, the
allocation's `location` was not checked at all. That change refuses a
request for any location other than the launch subnet's own, records that
location as `launch_location`, and refuses avens on Fargate. It makes the
one-location limit visible, but the limit itself remains.

The January demo dry run showed what the limit costs. Exits in Oregon
(us-west-2a), Denver (the us-west-2-den-1 Local Zone) and Virginia
(us-east-1) needed:

- **three connections**, Oregon and Denver among them, though both are
  us-west-2 in the same AWS account;
- **three launch-defaults stacks**, each with its own VPC, ECS cluster,
  execution role and log group, which is reasonable per location;
- **three allocator IAM users, each with a long-lived access key**, one per
  stack, because `estavelle-launch-defaults.yaml` creates its own user. That
  part is not reasonable: three credentials to rotate and store for one AWS
  account, each authorised for the same actions.

Constraints that rule options out before preference applies:

- **Fargate does not run avens anywhere, and does not run in Local Zones at
  all.** Avens need `/dev/net/tun`, `NET_ADMIN`, forwarding sysctls and host
  UDP 51820 (`aven-instance.yaml`, bridge mode on EC2). Any placement that
  takes avens is EC2.
- **An ECS cluster, a subnet and an Auto Scaling Group belong to one region,**
  and a subnet to one availability zone. A Local Zone is its own zone, with
  its own subnet, thinner capacity and a restricted set of instance types:
  Denver has no gp3 and nothing smaller than t3.medium.
- **IAM is global, everything else is regional.** One allocator user can
  hold permissions in every region, as long as its policy is not scoped by
  region or by a single cluster ARN.
- **The allocator's permissions must stay bounded to what Karst created.**
  #607's first change already requires the `karst:pool` tag for stack and
  secret writes. Wider region scope must not undo that.

## Decision

### 1. Placements are data on the connection

A new table, `karst_connection_placements`, has one row per (connection,
location):

| Column | Meaning |
|---|---|
| `connection_id`, `account_id` | Owning connection; unique together with `location` |
| `location` | Region (`us-west-2`) or Local Zone group (`us-west-2-den-1`). Derived from the subnet, exactly as `launch_location` is today, and never typed in by hand |
| `region` | The API endpoint region. For a Local Zone this is the parent region |
| `cluster_arn`, `execution_role_arn`, `log_group`, `cpu`, `memory` | As in today's launch defaults |
| `subnet_id`, `security_group_ids`, `pull_credentials_secret_arn` | As today |
| `compute_type`, `ec2_capacity_provider` | `ec2` or `fargate`. A Local Zone subnet forces `ec2` |
| `aven_capable` | Derived: `compute_type = ec2` with a capacity provider |

The connection keeps only what is account-wide: the credentials and label.

### 2. The driver honours `location`

- `ActuationDriver(ctx, connectionID, location)` picks the placement whose
  `location` matches, and builds its AWS clients in that placement's
  `region`.
- Create-time validation replaces `CheckPlacement`:
  - no placement for the requested location is a 422 naming the locations
    the connection does have;
  - an aven aimed at a placement that is not aven-capable is a 422 too.
- Destroy looks the placement up again by (connection, location). Deleting a
  placement that still has non-terminal allocations is refused, the same
  rule connections already follow (`AllocationReferenceChecker`).

### 3. Two templates: one allocator per account, one stack per placement

`estavelle-launch-defaults.yaml` splits into:

- **`karst-allocator.yaml`**, deployed once per AWS account in any region. It
  creates the allocator user and policy. Its access key is the connection's
  secret.
  - The policy's ARNs use `*` for the region.
  - Stack and secret writes keep the `karst:pool` tag conditions from #607.
  - ECS service actions are limited to clusters tagged `karst:placement`
    (`aws:ResourceTag`), not to one cluster ARN.
  - `iam:PassRole` is limited to roles under the `/karst/` path.
- **`karst-placement.yaml`**, deployed once per location. It creates the VPC,
  subnet, cluster (tagged `karst:placement`), optional ASG and capacity
  provider, execution role (path `/karst/`), log group and security group.
  - It creates no IAM user.
  - Its outputs are exactly one placement's fields. The console's
    "Add placement" form takes them, or takes the stack name and reads the
    outputs with `cloudformation:DescribeStacks`, which the allocator already
    has.

### 4. Compute: EC2 for avens; Fargate stays, labelled, for estavelle-only placements

A placement in a regular zone may stay on Fargate. It then shows as
"estavelles only" in the API (`aven_capable: false`) and the console, and an
aven request against it is refused at request time. We do not move every
placement to EC2.

### 5. Migration

- The existing `launch_*` columns become one placement row per AWS
  connection, keyed by `launch_location`.
- A connection whose location is still unresolved migrates as a legacy
  placement with an empty location. It matches any request, which is today's
  behaviour. It keys itself at the first successful subnet lookup.
- `PUT …/launch-defaults` keeps working for one release as "create or
  replace the connection's only placement". With more than one placement it
  answers 409. It is then removed.
- Existing launch-defaults stacks keep working: each is a placement whose
  allocator user happens to live inside it. An operator moves to the split
  templates at their own pace by deploying `karst-allocator.yaml` once,
  swapping the connection's secret, and deleting the old per-stack users.

### Alternatives rejected

- **One connection per location (status quo plus #607's first change).**
  It works, and the first change makes it safe, but it multiplies long-lived
  IAM credentials by the number of locations. The demo already needs three;
  a real fleet needs dozens.
- **Infer placements by discovering subnets tagged in the account.** This
  saves the "Add placement" step but makes the fleet's shape depend on tags
  anyone with EC2 access can set. Placements decide where billable
  instances run, so they stay an explicit admin action.
- **EC2 everywhere, dropping Fargate.** This gives one tested path and one
  template variant. But it costs instance patching and capacity management
  even for estavelle-only locations. With the ASG scaled to zero, the first
  allocation waits for an instance to boot (minutes). It also makes #606
  (aven state lost when ECS replaces its task) more pressing, because
  instance churn strands avens. Revisit once #606 is fixed.
- **Separate Fargate and EC2 connections per location.** This doubles the
  connections for nothing: compute type belongs to the placement.
- **Put the region in the connection and allow many subnets within it.**
  This covers Oregon plus Denver, but not Virginia, and Virginia was in the
  first demo.

---

## Consequences

### Positive

- One AWS account means one connection and one allocator credential, with
  as many locations as there are placement stacks.
- `location` is authoritative end to end. A request is placed where it asks,
  or refused at request time with the locations on offer.
- Local Zones are not a special case: they are a placement whose subnet
  forces `ec2`.
- Aven capability is visible per placement before anyone asks for an aven.

### Negative

- **A wider allocator policy.** One credential now reaches every region in
  the account. It is bounded by tags and an IAM path instead of by region
  and cluster ARN. Leaking it exposes more than leaking one of today's
  per-stack keys would. Tag-based conditions are only as strong as
  `ecs:TagResource`, which the allocator holds for services it creates. The
  policy must deny `ecs:TagResource` on clusters, so the allocator cannot tag
  a foreign cluster as `karst:placement`.
- **A schema migration and an API transition** across the server, OpenAPI
  spec, generated clients and console. `PUT …/launch-defaults` lives on
  for a release with deliberately narrowed semantics.
- **Two templates to document and keep compatible** instead of one.

### Reconsider if

- #606 is fixed and EC2 instance churn no longer strands avens. EC2
  everywhere then loses its main drawback.
- AWS adds Fargate support for privileged networking or for Local Zones.
- We support AWS Organizations, and allocation should cross accounts with
  an assumed role instead of a user's access key. Placements would then
  carry a role ARN.

---

## Implementation notes

The implementation differs from the proposal in four places, each to keep
something that already works.

- **No separate `karst-placement.yaml`.** The placement stack is
  `estavelle-launch-defaults.yaml` with the new `AllocatorUserMode=none`.
  Existing stacks, whose default is `create`, keep their own allocator user
  unchanged. A second copy of a 550-line template would only drift.
- **ECS services are scoped by `karst:pool`, not by a `karst:placement`
  cluster tag.** `ecs:CreateService` accepts no condition on the cluster's
  tags. Every service the server creates already carries `karst:pool`
  (since `9296d23c`), so the stack and secret rule applies to services too:
  create only with the tag, update or delete only when it is present.
  `ecs:TagResource` is allowed only with `ecs:CreateAction` set to
  `CreateService` or `RegisterTaskDefinition`, which closes the "tag a
  foreign service, then delete it" path the Negative section names. The IAM
  policy simulator confirms each of these rules.
- **`iam:PassRole` is scoped by role name, not path.** Placement stacks name
  their execution role `karst-estavelle-execution-<stack>`. Moving existing
  roles under `/karst/` would replace them under running services.
- **No "add from stack name" in the console yet.** Placements are added by
  pasting the stack's outputs, as launch defaults were. The template now
  also outputs `Region` and `ComputeType`.

