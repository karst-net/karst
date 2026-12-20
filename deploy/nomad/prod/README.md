<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Console image rollout

The console is built from `web/` and served by nginx; Caddy owns runtime
`/config.json`, authentication, API/gRPC, portal, and release routes. Building
an image never embeds the deployment's runtime configuration or credentials.

## Build and release

For a local build and SPA check:

```sh
docker build -f deploy/images/karst-console.Dockerfile \
  -t local/karst-console:dev web
docker run --rm -p 127.0.0.1:8088:80 local/karst-console:dev
# In another terminal: both responses must contain the same index.html.
curl -fsS http://127.0.0.1:8088/
curl -fsS http://127.0.0.1:8088/settings/devices
```

`deliverables.yml` builds both architectures on normal runs. Release tags
publish `ghcr.io/karst-net/karst-console:<version>` and `:sha-<commit>` as a
multi-platform index, sign its digest using GitHub OIDC, and verify it. Use
the normal repository release process; a local image is not a release.

Resolve the release tag once and verify the resulting immutable reference:

```sh
release=vX.Y.Z
image=ghcr.io/karst-net/karst-console
digest=$(docker buildx imagetools inspect "$image:$release" --format '{{.Manifest.Digest}}')
test -n "$digest"
cosign verify \
  --certificate-identity "https://github.com/karst-net/karst/.github/workflows/deliverables.yml@refs/tags/$release" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$image@$digest"
```

Record the release, digest, and verification result with the deployment.
Never substitute a local tag for `console_image_digest`.

## Rollout and rollback

Keep a private `deployment.vars.hcl` outside version control containing the
existing deployment variables (host, paths, passwords and control/estavelle
pins), plus `console_image_digest = "sha256:..."`. Save the previous verified
console digest and vars before changing it. The console, control and
Keycloak use the pre-created Docker network; all groups are pinned to
`node_name` because this deployment's persistent files live on that node.

The `ghcr.io/karst-net/*` images are private, so the node's Nomad docker
driver must be able to authenticate to GHCR itself. Images already in the
local Docker cache hide a missing login until the first digest that has to
be pulled. The agent runs as root, so point the plugin at root's docker
login (a token with `read:packages`) in the agent config:

```hcl
plugin "docker" {
  config {
    auth {
      config = "/root/.docker/config.json"
    }
  }
}
```

The job's `update` block sets `auto_revert = true`: if the new allocations
never become healthy within `progress_deadline` (for example, an image that
cannot be pulled), Nomad redeploys the last stable job version rather than
leaving the replaced services stopped.

A revert is easy to miss: `nomad job run` returns, the deployment ends, and
the services come back up, on the *previous* release. A slow image pull
alone can cause one. `healthy_deadline` counts from placement, so it
includes the pull, and pulling the control image from GHCR has taken almost
four minutes. Because there are no canaries, the old allocation is already
stopped while the new image downloads, so a slow pull is also downtime.
Pull the release's images on the client before running the job:

```sh
docker pull "ghcr.io/karst-net/karst-control@$CONTROL_IMAGE_DIGEST"
docker pull "ghcr.io/karst-net/karst-estavelle@$ESTAVELLE_IMAGE_DIGEST"
docker pull "ghcr.io/karst-net/karst-console@$CONSOLE_IMAGE_DIGEST"
```

Afterwards, confirm the containers run the digests you deployed, not just
that they are running: `nomad job history karst` shows a revert as a new,
higher version, and `docker ps --no-trunc --format '{{.Names}} {{.Image}}'`
shows the image each one actually runs.

```sh
nomad job validate -var-file=deployment.vars.hcl deploy/nomad/prod/karst.nomad.hcl
docker run --rm -e KARST_CONSOLE_HOST="$KARST_CONSOLE_HOST" \
  -v "$PWD/deploy/nomad/prod/Caddyfile:/etc/caddy/Caddyfile:ro" \
  caddy:2.10 caddy validate --config /etc/caddy/Caddyfile
nomad job plan -var-file=deployment.vars.hcl deploy/nomad/prod/karst.nomad.hcl
nomad job run -var-file=deployment.vars.hcl deploy/nomad/prod/karst.nomad.hcl
nomad job status karst
```

Inspect the plan: unrelated service images, state mounts and settings should
remain unchanged. Caddy's file must be installed at `jobspec_dir`; reload
Caddy after modifying an existing bind-mounted file, since Nomad does not
track its contents. Confirm all allocations are healthy and the console's
running image is the verified digest.

At the public HTTPS origin, using the deployment CA, check:

- `/` and a console deep link load the application and its JS/CSS assets.
- `/config.json` returns deployment JSON with `Cache-Control: no-cache`.
- `/auth/realms/karst/.well-known/openid-configuration` returns the public issuer.
- An unauthenticated `/api/users` request reaches the API and requires login.
- `/portal/` loads the portal and its assets; `/releases/manifest.json` returns
  the existing download manifest.
- In a browser, sign in, navigate to devices, refresh a deep link, and sign out.

Rollback by restoring the previous verified `console_image_digest` in the
vars file, then repeating plan, run, and smoke checks. This replaces only
the console image and does not change persistent state. Before the first
signed console release exists, leave the existing deployment running;
local build validation alone does not complete a production rollout.

Control and estavelle follow this exact same procedure -- verify their digest
the same way, set `control_image_digest`/`estavelle_image_digest` in the vars
file, and run the same `plan`/`run`/`status`/smoke-check sequence -- there
is nothing console-specific about it. **Settings → Component rollout
plans** in the console (ADR-0066, #484) tracks this for any of the three:
it records the target digest, your verification reference, and a live
fleet-compatibility preview before you start, and lets you mark each
component applied, in sequence, once you have actually run the steps
above by hand for it. Control never calls `cosign`, a registry, or `nomad`
itself; the plan is a tracked, auditable record of the same manual
procedure, not a replacement for it.

## Observed system versions

The control task already mounts `prod_dir/versions` read-only and reads
`components.json` for **Settings → Software versions**. Populate that snapshot
on the Docker host after a rollout or rollback:

```sh
python3 scripts/compose-versions.py --nomad-job karst --nomad-namespace default \
  --output /path/to/prod_dir/versions/components.json
```

Use the exact job ID, namespace, and the `prod_dir` from your deployment vars.
The collector uses `nomad job allocs -all -json` with read access to that job,
then selects local Docker containers using Nomad's mandatory allocation-ID
label. Optional job-name/namespace Docker labels are not required. Allocation
scope comes from Nomad; releases, source revisions, image IDs, and process
states come from the actual containers/images, not the jobspec's desired image.
See the [Nomad job allocation command](https://developer.hashicorp.com/nomad/commands/job/allocs)
and [Docker driver's allocation label](https://github.com/hashicorp/nomad/blob/main/drivers/docker/driver.go).

This production job pins all groups to one host, so run the collector there.
It does not inspect containers on other Nomad nodes. If the exact job/namespace
has no matching local containers, or a query fails, the previous snapshot is
preserved with its original timestamp. The UI marks old snapshots stale; it
does not contact Nomad or Docker when refreshed. Re-run collection after
service changes, or schedule it on that host if ongoing observations are
needed. Neither the Docker socket nor Nomad credentials are mounted into
control. The snapshot contains no container environment or task configuration.

## Estavelle allocation (ADR-0063; ADR-0045's 2026-11-04 addendum)

An admin-triggered estavelle allocation (ADR-0063) — `requested` → provisioned →
granted, later → revoked → `deprovisioned` — is now driven **in-process**,
inside the `control` task above, not by a separate `karst-scaler allocate`
process. There used to be an opt-in `scaler-allocate` `raw_exec` group here
(ADR-0063/#525) that ran an external binary; that binary, its Nomad task,
its opt-in flag, and its hand-written `ALLOCATE_CONFIG.toml` are gone. The
in-process allocate worker always runs, the same always-on posture
control/estavelle/console already have — nothing to deploy or opt into.

Two things still need operator configuration before a real allocation
reaches `ready`, neither of them a separate process or host:

1. Set `estavelle_allocate_control_api_base` (this deployment's own
   externally-reachable control API base — e.g.
   `https://control.example.test/api`) and `estavelle_allocate_max_concurrent`
   (a positive per-account ceiling on non-terminal allocations — ADR-0045
   §6 bullet 4 allows no "unlimited" value) in `deployment.vars.hcl`:

   ```hcl
   estavelle_allocate_control_api_base = "https://control.example.test/api"
   estavelle_allocate_max_concurrent   = 10
   ```

   Until both are set, every estavelle allocation request fails closed with a
   clear reason instead of silently doing nothing.

   If `estavelle_allocate_control_api_base` is not already behind a
   publicly-issued certificate (e.g. a demo deployment behind a self-signed
   or internal-CA cert), also set `estavelle_allocate_control_api_ca_pem` to
   that CA's own PEM text -- every allocated instance's enroll call
   otherwise fails TLS validation, since its own OS trust store has no
   reason to know about a private CA:

   ```hcl
   estavelle_allocate_control_api_ca_pem = <<-EOT
     -----BEGIN CERTIFICATE-----
     ...
     -----END CERTIFICATE-----
   EOT
   ```

   Not a secret (a CA certificate, unlike an enroll token, is public by
   design) -- empty (the default) is unchanged behavior.

2. Run the one-time AWS prerequisites stack,
   [deploy/aws/scaler/estavelle-launch-defaults.yaml](../../aws/scaler/estavelle-launch-defaults.yaml)
   (see that file's own header for the exact `aws cloudformation deploy`
   command and how to mint an access key for it afterward without ever
   putting the secret in CloudFormation's own state). It creates an ECS
   cluster, a task execution role, a CloudWatch Logs group, a security
   group for the estavelle's transport, and an IAM user/policy scoped to
   the subnet/security-group you pass it — grant the connection's own
   access key to that same IAM user. Then, in the console's Settings page,
   on the AWS infrastructure connection to allocate against, set its
   **launch defaults** (cluster ARN, execution role ARN, CPU, memory, log
   group, subnet, security group id) from that stack's own Outputs.

   If `ghcr.io/karst-net/karst-estavelle` is a private package rather than
   public, also pass a `PullCredentialsSecretArn` to the launch-defaults
   stack (see that file's own header for the exact `aws secretsmanager
   create-secret` command) and paste the same ARN into the connection's
   launch defaults' **pull credentials secret ARN** field — otherwise
   every allocated Fargate task fails to pull with a 401 Unauthorized
   that has nothing to do with networking or launch defaults being
   correctly configured. Leave both empty if the package is public.

   AWS actuation has exactly one mechanism (ADR-0067's CloudFormation
   path, `server/management/internals/karst/infraprovision/
   cloudformationdriver`) — there is no per-connection choice to make and
   no separate IAM policy to apply by hand. It actuates an estavelle as an
   ECS Fargate Spot service, not an EC2 instance: every release already
   publishes a real, signed `ghcr.io/karst-net/karst-estavelle:<tag>`
   container image (`.github/workflows/deliverables.yml`), so there is no
   AMI to bake first the way a direct EC2 approach would need. For every
   real allocation, the in-process allocate worker launches
   [deploy/aws/scaler/estavelle-instance.yaml](../../aws/scaler/estavelle-instance.yaml)
   as its own one-service-per-allocation stack, using the same connection
   credential; `estavelle-launch-defaults.yaml`'s own IAM policy already
   grants that credential the `cloudformation:CreateStack`/`DescribeStacks`/
   `DeleteStack` and `ecs:*`/`iam:PassRole` permissions it needs, scoped to
   that template's own stack-naming convention
   (`karst-estavelle-<allocation id>`). This has no relationship to
   `deploy/aws/scaler/iam-policy.json` or direct `ec2:RunInstances` (still
   current for the unrelated, separate `karst-scaler-aws` continuous pool
   autoscaler,
   [docs/operations/scaler-aws-driver.md](../../../docs/operations/scaler-aws-driver.md)).

`nomad job plan` / `nomad job run` as usual (see "Rollout and rollback"
above) to pick up the two new control task env vars. Confirm a real
allocation reaches `ready` and later `deprovisioned` with no manual step
beyond the console form and the one-time Settings configuration above.

## Identity provider connectors with Keycloak

The console supports adding, editing and removing OIDC login brokers when the
coordination server uses Keycloak as its identity manager. Keep the existing
external authentication configuration; embedded Dex does not need enabling.
Grant the identity manager's service account the `realm-management` client role
`manage-identity-providers` in its configured Keycloak realm. This allows broker
administration throughout that realm, so use a dedicated realm for the deployment.
The console API still requires the account's Identity Providers permissions.

Karst creates aliases prefixed with `karst-<account-id>-` and only lists or changes
providers with that account's prefix. Existing providers created in Keycloak's
admin console remain managed there. Generic OIDC and the listed vendor presets
use the issuer's discovery endpoints; Google and Microsoft have built-in issuers.
Register the Keycloak broker callback URL with the upstream provider:
`<public-keycloak-base>/realms/<realm>/broker/<provider-id>/endpoint`.
Provider IDs appear in the API response after creation. Client secrets are never
returned by the console API and must be re-entered when editing a connector.

## Self-enrolling estavelle (ADR-0078)

By default the estavelle shares `shared_state_dir` and its operator-written
`estavelle.toml`, which carries no `[telemetry]`, so it reports nothing. To
let it enroll itself, so its `[telemetry]` (control URL and both pins) is
configured automatically, set these in the vars file:

- `estavelle_state_dir` -- a dedicated directory. Pre-place `tls.crt` and
  `tls.key` there to keep a certificate clients already trust; otherwise a new
  self-signed one is generated.
- `estavelle_enroll_token` -- a single-use enroll token (console, or minted
  with the Scaler role).
- `estavelle_tls_server_name`, `estavelle_address` (public `host:port`), and
  `estavelle_allocate_control_api_base` (+ `_ca_pem` if self-signed).

On first boot the estavelle enrolls, learns the control server's pins from the
response, and writes `[telemetry]` into its config plus an `enrolled` marker.
Later boots skip enrollment, so the token can be cleared afterwards. The
enrolled estavelle has a new identity: remove the old registry entry in the
console.
