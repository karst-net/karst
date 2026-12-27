<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Karst operations manual

This manual begins after a first node connects. For installation and initial
enrollment, use [Getting started](GETTING-STARTED.md). For the security model
behind an operational choice, use the [security whitepaper](SECURITY-WHITEPAPER.md).

[Component architecture](COMPONENT-ARCHITECTURE.md) groups operations into
node agent, transport infrastructure, control services and trust tooling.
Aven is the node's subnet/exit forwarding capability. Estavelle is Ponor only
— standalone TURN support was dropped (ADR-0056's addendum); unified
configuration/lifecycle is pending #404. The commands below remain current.

## 1. Deployment topologies

### Container deployment

Use [`deploy/compose/README.md`](../deploy/compose/README.md) as the canonical
procedure for co-located control services and the Estavelle's Ponor process. Keep
`state/` private and backed up off-host; it contains the server keys pinned by
every node. Verify release images with `cosign`, record their immutable
digests, and deploy those digests rather than mutable tags. Re-running
`bootstrap.sh` completes missing state without rotating existing identities.

For two failure domains and PostgreSQL replication, apply
[`deploy/compose/ha/`](../deploy/compose/ha/README.md) on both hosts. Give each
control process a distinct `KARST_REPLICA_ID`, point both DSNs at the current
primary, and provide a shared load-balanced entry point. Karst does not ship
that front end and a node configured with one replica address cannot
automatically choose the other.

### Bare metal and systemd

Follow [Getting started §6](GETTING-STARTED.md#6-path-c-bare-metal-and-systemd).
The installed `ExecStopPost=karst dns revert` is part of safe operation: keep
it when customizing the unit. Back up `/etc/karst`, `/etc/netbird`, and server
state with permissions and ownership intact.

### Optional: internal short-link redirect service

`karst-shortlink` (`server/cmd/karst-shortlink`, [ADR-0042](adr/0042-internal-shortlink-redirect-service.md))
is a small, separate binary that serves "go/foo"-style keyword redirects
(the wiki, the dashboard, the on-call doc) to devices on one account's mesh,
and nowhere else. It is not part of `karst-control` and nothing above needs
to change to deploy it.

1. Enroll (or rename) one kernel-TUN mesh device as `go` — any short label
   works; the redirect surface resolves at `<that label>.<zone>` via
   KarstDNS's existing peer-hostname resolution, with no server-side
   configuration. Userspace-mode nodes cannot host it, because userspace
   mode opens no host socket at all.
2. On that device, run the binary with:
   - `KARST_SHORTLINK_DB` — path to its SQLite file (durable storage; back
     it up the same as any other server state).
   - `KARST_SHORTLINK_LISTEN` — bind address, e.g. `:80`, or the device's
     own mesh address specifically if the host also runs something else
     you do not want reachable the same way.
   - `KARST_SHORTLINK_ADMIN_TOKEN` — bearer token for the CRUD API. Unset
     disables `/api/links` entirely; existing links still redirect.
3. Manage links with the CRUD API, e.g.
   `curl -H "Authorization: Bearer $TOKEN" -d '{"keyword":"wiki","target_url":"https://wiki.internal"}' http://go.<zone>/api/links`.
   There is no admin-console UI for this yet — see the ADR's "Reconsider
   if" section.

### Optional: read-only MCP connector for AI assistants

`karst-mcp` (`server/cmd/karst-mcp`, [ADR-0083](adr/0083-read-only-mcp-connector.md))
lets an assistant that speaks the Model Context Protocol read one account's
devices, groups, policy, routes, Avens, relays, DNS, alerts and audit log,
and change nothing. It is a separate process that calls the management API
with each caller's own personal access token; nothing runs unless you start
it. It ships in the `karst-control` package and as
`ghcr.io/karst-net/karst-mcp`. Setup, configuration and audit are in
[the MCP connector guide](operations/mcp-connector.md).

### Scaler (ADR-0045, ADR-0063)

`karst-scaler drive` reconciles pool capacity against a cost model, as a
separate process/trust domain from the control server (ADR-0045 §6) — see
[the Kubernetes scaler driver](operations/scaler-k8s-driver.md) and
[the AWS scaler driver](operations/scaler-aws-driver.md) for `drive`'s
`[driver]` config and each `Driver` implementation's own operational
caveats (verified/not-verified against a real cluster or EC2 account).

ADR-0063's admin-triggered, one-off named estavelle allocation used to have its
own sibling loop, `karst-scaler allocate`, polling the control server as a
separate process. ADR-0045's 2026-11-04 addendum moved that reconciliation
**in-process**, into the control server itself, because the external
process required manual, per-deployment setup (a locally built binary, a
hand-written TOML config, an opt-in Nomad task) that nothing in the console
flow ever told an administrator to do — an allocation requested against a
real AWS infrastructure connection simply sat at `requested` forever with no
signal why (the exact gap #525 tried, and failed, to close by adding that
opt-in task). See that addendum and
[ADR-0063's own addendum](adr/0063-admin-triggered-relay-allocation.md) for
the security-boundary reasoning, and
[`deploy/nomad/prod/README.md`](../deploy/nomad/prod/README.md)'s "Estavelle
allocation" section for the two operator-configured values
(`KARST_ESTAVELLE_ALLOCATE_CONTROL_API_BASE`, `KARST_ESTAVELLE_ALLOCATE_MAX_CONCURRENT`) and the
AWS launch defaults now set once in the console's Settings page instead of
a separate config file. `drive`'s own continuous pool autoscaling is
unaffected by this change and keeps the separate-process boundary above.

### Gateway and Relay operational ownership

Use [Gateway operations](subnet-routers-and-exit-nodes.md) for route readiness,
forwarding/NAT, return routing, explicit default-route consent, DNS review,
and recovery. Track subnet and exit routes under one Gateway node while
retaining per-route kind and counters. Only supported forwarding hosts may
serve this capability; endpoint support alone is insufficient.

For Relay, inspect Ponor roster freshness/admission, reflector reachability,
port and bandwidth capacity. Configure quotas/rate limits at the backend;
never expose a shared secret in status output. #404 will unify the service
view.

Back up control state, node consent and identity state, and Bedrock signing
material under their separate custody rules. A healthy Relay neither proves
Gateway forwarding readiness nor grants access to Bedrock signing keys.

## 2. Day-to-day operations

### Enroll and revoke nodes and users

Issue a one-off, short-lived setup key in Console → Auth keys, place it in the
new node's `[control] setup_key`, start `karstd`, and confirm addresses plus
`policy.enforcing = true` with `sudo karst status`. Remove the setup key from
the node configuration after registration. Revoke a device from Machines and
deprovision a user through the configured IdP/SCIM path; both invalidate the
affected live sessions. The CI gate measures deprovisioning at 2.0 seconds
against a 30-second bound (`plans/phase-6/00-overview.md` §0.1).

Keep the bootstrap setup key only until OIDC administration works, then revoke
it. It is reusable and non-expiring by design.

### Rotate the relay roster

The coordination server is the single writer for a co-located relay roster.
Edit the relay registry through the admin API/console, wait for
`KARST_RELAY_ROSTER_FILE` to refresh, then run `karst-relay check` against the
result before retiring an old relay. Admission leases expire after 90 seconds;
the default writer refreshes every 25 seconds. During HA failover, explicitly
move the one-writer duty—never run competing roster writers.

### Read node status

Run `sudo karst status`. Empty `addresses` means no netmap arrived;
`policy.enforcing = false` means traffic is not filtered; `connecting` with
`transport = relay` is normal during path discovery, while persistent relay
use deserves NAT inspection. Check netmap age and control-session health
before changing firewall rules.

## 3. Observability and diagnostics

Scrape `karst-control` at `127.0.0.1:9090/metrics` and each opted-in node at
its loopback-only metrics listener. Control's listener is loopback by default;
a scraper on another host or container needs `--metrics-address` set to an
address it can reach, behind a firewall or authenticating proxy. The canonical metric names, labels, queries,
OTel spans, and alert meanings are in [Observability](observability.md). Set
`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` on control replicas to export traces.

Print a sanitized support bundle with:

```sh
sudo karst bugreport
```

Review the output before sharing it. It intentionally omits netmap PSKs and
keys, while reporting control-session health, Bedrock chain state, relay
reachability, configuration with secrets redacted, and recent logs.
Correlate a stale netmap with
`management_karst_netmap_push_duration_ms_milliseconds`; check
`management_karst_bedrock_anchor_age_seconds` and
`management_karst_psk_epoch_age_seconds` before blaming the datapath.

## 4. Backup and restore

This procedure is the operator form of the exercised
[HA record](operations/ha.md), not an independently invented runbook.

0. Nothing creates the replication role for you. Once, on the primary:

   ```sql
   CREATE ROLE replication WITH REPLICATION LOGIN PASSWORD '...';
   ```

   The name matters: `deploy/compose/ha/postgres/pg_hba.conf`'s checked-in
   rules grant the `replication` pseudo-database only to a role literally
   named `replication`. `PGUSER` must match that role, not an arbitrary
   name — `pg_basebackup` fails pg_hba matching with `no pg_hba.conf entry
   for replication connection` otherwise. `pg-backup.sh`/`pg-restore.sh` also
   need `pg_basebackup`/`pg_ctl` on `PATH` at the same major version as the
   server; a host that only has `karstd`/`karst` installed does not have
   these — run them inside a matching `postgres:17` container instead
   (`docker run --rm --network host -v $PWD/scripts:/scripts:ro
   -v OFF_HOST_DIR:OFF_HOST_DIR -e PGHOST=... postgres:17 bash
   /scripts/pg-backup.sh --destination OFF_HOST_DIR`) if it doesn't.

1. Keep base backups and the continuous WAL archive on a different failure
   domain from the primary. Set `PGHOST` and the replication-role `PGUSER`,
   then run:

   ```sh
   PGHOST=primary.example PGUSER=replication \
     scripts/pg-backup.sh --destination /mnt/off-host/karst
   ```

2. Choose a recovery time before the unwanted change. Fence and stop the
   database at the restore target. Set `PGDATA` and
   `KARST_WAL_ARCHIVE_DIR`, then prepare point-in-time recovery:

   ```sh
   PGDATA=/var/lib/postgresql/data \
   KARST_WAL_ARCHIVE_DIR=/mnt/off-host/karst-wal \
     scripts/pg-restore.sh --backup /mnt/off-host/karst/20260904T150000Z \
       --target-time 2026-09-04T15:18:00.211Z --yes
   ```

   Both paths above are bare-metal examples (Getting started §6). Under the
   containerized `deploy/compose/ha/` overlay, `PGDATA` is the *host* path
   backing the `postgres` service's data volume — find it with `docker
   volume inspect karst-ha_postgres-data --format '{{.Mountpoint}}'`, not
   the container-internal `/var/lib/postgresql/data` — but
   `KARST_WAL_ARCHIVE_DIR` must be the *container-internal* mount
   (`/var/lib/postgresql/wal-archive` in the checked-in compose file), since
   that value is written verbatim into `postgresql.auto.conf`'s
   `restore_command`, which the `postgres` process inside the container
   evaluates. Passing the host path there produces `cp: cannot stat
   .../wal-archive/%f: No such file or directory` for every segment and
   silently caps recovery at whatever the base backup's own `pg_wal`
   already had, short of the requested target.

3. Start PostgreSQL, wait for recovery to promote, and verify known
   pre-target rows exist and post-target marker rows do not. Repoint both
   control replicas, recreate them, enroll or reconnect a node, and verify
   reads and writes. Preserve the script-created `.pre-restore.*` directory
   until verification is complete.

4. Before taking another base backup from this server — most immediately,
   to rebuild a replica per §5 below — clear the recovery settings
   `pg-restore.sh` wrote:

   ```sql
   ALTER SYSTEM RESET recovery_target_time;
   ALTER SYSTEM RESET recovery_target_action;
   SELECT pg_reload_conf();
   ```

   `postgresql.auto.conf` keeps `recovery_target_time`/
   `recovery_target_action` indefinitely; promotion does not clear them.
   `pg_basebackup -R` against this primary without this step carries the
   stale target into the new standby's config alongside `-R`'s own
   `standby.signal`, and the standby promotes itself the moment it replays
   past that (already-elapsed) timestamp instead of staying a replica —
   confirmed live: a from-scratch replica rebuilt this way promoted to a
   new timeline within seconds of starting, with no operator action.

   This step is easy to skip under incident pressure, and skipping it gives
   no error until a *later*, unrelated clone attempt fails confusingly —
   run `PGDATA=... scripts/pg-preflight-clone-source.sh` against this
   primary before any `pg_basebackup -R` against it (here or in §5) to
   catch a missed reset before it produces a split-brain replica instead
   of after.

The drill on 2026-09-04 used these commands after deliberately dropping
`control_sessions` and measured **RPO ≈38.5 seconds**: corruption at
`15:18:38.749Z`, recoverable state at `15:18:00.211Z`. This is a measurement,
not a guarantee. Without `archive_timeout`, low write volume can leave an
older incomplete 16 MiB WAL segment unarchived. Set an appropriate
`archive_timeout` (for example `60s`) and test it if a bounded RPO is required.

## 5. Failover

The tested manual failover sequence is:

1. Fence the old primary so it cannot return and create split brain.
2. Update both control replicas' `NB_STORE_ENGINE_POSTGRES_DSN` to the
   standby that will become primary.
3. On the standby host run
   `scripts/pg-promote.sh --compose-dir deploy/compose/ha`.
4. Recreate the control services on both hosts and confirm reads and writes.
5. Move the relay-roster writer explicitly. Run
   `scripts/pg-preflight-clone-source.sh` against the new primary first
   (§4 step 4 explains why), then rebuild the old primary with a fresh
   `pg_basebackup -R`; never restart its old data directory. Verify
   `pg_stat_replication` reports `state=streaming`.

On 2026-09-04 this command sequence measured **control read/write RTO ≈45
seconds**, from `docker kill` of the old primary until both control replicas
served against the promoted primary. The node dataplane stayed up. Automatic
control-process failover through a shared entry point was not conclusively
demonstrated; validate your production load balancer with a fresh node before
depending on it. Full evidence and limitations are in
[the HA operations record](operations/ha.md).

## 6. Operator `justfile` index

These source-checkout targets operate or validate deployable artifacts. All
other public targets (`check`, formatting, lint, unit/integration tests,
generators, mocks, web development, fuzzing, and walkthroughs) are developer
or CI tasks, not deployment operations.

| Target | Operator use |
|---|---|
| `just packages VERSION` | Build `.deb`/`.rpm` artifacts and their upgrade fixture after release binaries exist. |
| `just packages-verify` | Install, upgrade, and uninstall those packages on every documented Linux distribution. |
| `just packages-verify-systemd` | Verify packaged systemd startup and DNS recovery after `SIGKILL`. |
| `just macos-package [arch]` | Build the arm64 and x86_64 `.pkg`s (or just one, given `arm64`/`x86_64`); signs/notarizes only when credentials are supplied. |
| `just licenses` | Refresh third-party license material for a release. |
| `just licenses-check` | Verify SPDX coverage before publishing. |
| `just secrets-scan` | Scan the release checkout for leaked credentials. |
| `just deny` | Check dependency advisories and the license allowlist. |
| `just verify` | Run the bounded formal-verification release gate. |
| `just verify-slow` | Run expensive broken-primitive models before a consequential release. |

`just` is not installed on production hosts merely to run Karst. Commands in
the backup/failover sections invoke shipped scripts directly.

## 7. Upgrading a deployment

1. Read the release notes and verify every downloaded package or image.
   For containers, follow the `cosign verify` procedure in
   `deploy/compose/README.md` and record image digests. For client artifacts,
   compare SHA-256 with the generated release manifest.
2. Take and verify an off-host database backup. Back up `state/`,
   `/etc/karst`, and `/etc/netbird`; do not regenerate pinned identities.
3. In HA, stop all control replicas for schema migrations unless the release
   explicitly documents compatibility. Upgrade one failure domain at a time,
   then restore replication before continuing. Do not mix incompatible wire
   or database versions: pre-alpha wire formats have no compatibility promise.
4. Upgrade nodes with the native package manager. The packages preserve
   configuration and restart `karstd`; confirm `karst status`, policy
   enforcement, DNS, and peer traffic after each cohort.
5. Upgrade relays and control images by verified digest, run component
   `check` commands, then verify metrics, enrollment, netmap push, direct and
   relayed traffic. Keep the prior verified artifacts and backup until the
   observation window passes.

Release automation discovers real artifacts with
`scripts/release-manifest.sh RELEASE_DIR OUTPUT_JSON`; it does not invent
platforms that were not built. Validate Linux packaging with
`just packages-verify` and the service/DNS lifecycle with
`just packages-verify-systemd` before publishing.

### Local DNS coexistence and upgrade checks

New configurations use `127.0.0.153:53` on Linux, with systemd-resolved routing
only the mesh suffix to Karst. The address is loopback-local and is not added to
the tunnel, so interface-scanning servers such as BIND cannot discover a newly
created tunnel DNS address and claim it first. Platforms requiring a virtual
tunnel endpoint use `100.100.100.153:53`. Neither default claims Tailscale's
`100.100.100.100` (Quad100) endpoint.

Omitting `[dns].stub_address` selects the platform default after an upgrade.
Explicit settings remain explicit, including the legacy Quad100 address; remove
that setting to migrate to the new default. A legacy endpoint generates a warning.
Karst does not rewrite BIND, Tailscale, or other DNS services' configuration.

Both UDP and TCP must bind before host DNS is changed. A wildcard DNS listener
can still occupy the new endpoint; `karst dns status` reports an unavailable
listener and daemon logs identify the endpoint and transport. Configure a free
`dns.stub_address` or explicitly exclude that address in the competing server.
Linux systemd-resolved integration currently requires port 53. Automatic fallback
to arbitrary ports or silently taking another DNS server's socket is not used.

After installation or an endpoint change, check `sudo karst dns status`: with
MagicDNS enabled, expect `listener = true` and `host_state = "configured"` when
host integration is enabled. Desktop setup checks these states before reporting
connected success. Then query a known peer's full mesh name using the normal OS
resolver (`resolvectl query <peer>.<suffix>` on Linux), check a Tailscale name if
installed, and repeat after restarting the agent. Resolver status checks establish
readiness; an actual lookup confirms the host resolver path. Disabled MagicDNS
and deliberately disabled host integration remain supported.
