<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Observability

Operations reference for the feature `plans/phase-6/08-observability.md`
implements: Karst-object-aware Prometheus metrics and OTel traces on
`karst-control`, a metrics surface and an extended `bugreport` on `karstd`.
For how it fits together end to end and why each piece is shaped the way it
is, see that plan; this document is what an operator needs once it is
running — what to scrape, what to query, and what each new section of
`karst bugreport` means.

## 1. `karst-control`'s Prometheus metrics

`karst-control` exposes Prometheus text on `127.0.0.1:9090/metrics` by default
(`--metrics-address` and `--metrics-port`, `management/cmd/root.go`),
alongside every metric inherited from the fork.

The endpoint is plain, unauthenticated HTTP, so it listens on loopback unless
told otherwise (#660). A scraper on the same host needs nothing; one on
another host, or in another container on a bridge network, needs
`--metrics-address` set to an address it can reach, such as `0.0.0.0` or a
management interface. That is an explicit choice to expose it: put a firewall
or an authenticating proxy in front. Control does not offer TLS on this
listener; the supported answer for remote scraping is loopback plus a local
agent or proxy, the same as for `karstd`, `karst-scaler` and the estavelle.
`::1` works too: the listener binds `tcp`, not `tcp4`.

**Upgrading:** before #660 the listener bound every IPv4 interface. A
deployment whose scraper reaches control over the network must now pass
`--metrics-address`, or the scrape fails.

Four of the metrics are Karst's own:

| Metric | Kind | Labels | Meaning |
|---|---|---|---|
| `management_karst_bedrock_chain_depth` | gauge | `account_id` | The head sequence number of an account's verified Bedrock audit chain — how many entries have been committed. Updated on every `bedrock.Log.Import` (an anchor, a `node-sign`/`node-revoke`, an authority-list change). |
| `management_karst_bedrock_anchor_age_seconds` | gauge | `account_id` | Seconds since an account's Bedrock chain was last anchored to the audit log (ADR-0016). Absent — not zero — until the first anchor exists, so a fresh deployment does not read as "just anchored." |
| `management_karst_psk_epoch_age_seconds` | gauge | *(none)* | Seconds since the PSK rotation epoch (spec/phreatic-v1.md §7.3) last advanced. One value for the whole process, not per account — `control.NetmapHandler.Epoch` is process-global. Rotates every 86400s in the steady state; a value climbing well past that means the rotation scheduler has stopped advancing it. |
| `management_karst_relay_registry_size` | gauge | `account_id` | Number of relays currently registered to an account. Moves by exactly one on `relayreg.Store.Create`/`Delete`, never on an unrelated peer connect or disconnect. |
| `management_karst_netmap_push_duration_ms_milliseconds` | histogram (`_bucket`/`_sum`/`_count`) | `trigger` | How long one server-initiated netmap push (GitHub issues #72/#73 — the deprovisioning-latency mechanism) took to seal and send to a connected node. `trigger` is currently always `"unknown"`: the update-manager channel a push arrives on carries no reason, only a wake-up signal, so there is no taxonomy to label it with yet. This is the durable, continuously-exported number behind the one-off 2.0s measurement `00-overview.md` §0.1 recorded by hand. |

The metric name's `_ms_milliseconds` double suffix (rather than a clean
`_ms`) comes from how `go.opentelemetry.io/otel/exporters/prometheus`
translates a name already ending in a unit abbreviation plus a spelled-out
`WithUnit(...)` — the same pattern every other duration histogram in
`management/server/telemetry/` already has (e.g.
`management_grpc_sync_request_duration_ms_milliseconds`). Verified against a
real scrape, not assumed; if you see a different suffix, trust the scrape
over this document.

### 1.1 Starter PromQL

```promql
# Bedrock chain depth per account, current value.
management_karst_bedrock_chain_depth

# Accounts whose Bedrock chain hasn't anchored in over a day — ADR-0016's
# automatic anchoring policy should keep this near zero once a key is
# enrolled in the anchor tier.
management_karst_bedrock_anchor_age_seconds > 86400

# PSK epoch age: alert if this exceeds ~2x the 86400s rotation period,
# which means the rotation scheduler (control/epoch.go) has stopped.
management_karst_psk_epoch_age_seconds > 172800

# Relay registry size, current value per account.
management_karst_relay_registry_size

# Netmap-push latency, p95 over 5 minutes — the repeatable equivalent of
# the ad hoc measurement 00-overview.md §0.1 recorded once by hand.
histogram_quantile(0.95,
  sum(rate(management_karst_netmap_push_duration_ms_milliseconds_bucket[5m])) by (le)
)

# Push volume by outcome, to see whether pushes are happening at all on a
# quiet deployment.
sum(rate(management_karst_netmap_push_duration_ms_milliseconds_count[5m]))
```

## 2. `karst-control`'s trace spans

Off by default. `karst-control` builds a real OTLP-over-gRPC exporter only
when an operator sets one of the OTel SDK's own standard endpoint
environment variables (`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` or
`OTEL_EXPORTER_OTLP_ENDPOINT`) on the process; unset, every span created is
a genuine no-op, not a span retried forever against a collector that isn't
there. `deploy/compose/` does not run a collector today — pointing this at
one (Jaeger, Tempo, an OTel Collector, anything that accepts OTLP/gRPC) is
the operator's own infrastructure choice, made by setting the env var, not
a config file option.

Three spans, each covering exactly the request path named, not a blanket
instrumentation pass:

- **`karst.control.session_handshake`** — from a node's `Session` stream
  opening through the point its subscription to server-initiated pushes is
  registered. Ends there deliberately, not at stream close: the span
  covers the handshake, not the life of the connection. Fires on both an
  ordinary connection and the duplicate-identity eviction path (GitHub
  issue #87).
- **`karst.netmap.push`** — one server-initiated push, from the moment the
  session's goroutine wakes on the notification channel through the sealed
  envelope being sent. Shares its start time with the
  `netmap.push.duration.ms` histogram sample recorded from the same event,
  so the two can never disagree about what "the push" means.
- **`karst.bedrock.anchor_cycle`** — one `bedrock.Scheduler.Tick` call,
  with four child spans (`.anchor_due`, `.prepare_anchor`, `.sign`,
  `.import`) so a slow anchor cycle is diagnosable from the trace alone,
  without reading the scheduler's source to guess which step is slow.

## 3. `karstd`'s trace spans — GitHub issue #170

Off by default, and off a different way than `karst-control`'s exporter
above: there is no environment-variable trigger. `karstd` originates a
trace-export connection only when `karstd.toml` names a collector
explicitly:

```toml
[tracing]
collector = "10.0.0.5:4318"
collector_server_name = "otel.internal.example"
# Optional. A 64-hex-character SHA-256 SPKI pin, for a self-hosted collector
# with no public CA certificate — the same option `[[dns.dot_upstream]]`
# has for the identical reason. Omitted validates against the system trust
# store instead.
collector_pin_hex = "…"
```

TLS is always on for this connection — there is no plaintext option.
Unlike the control channel's pinned, post-quantum-hybrid handshake, this uses
WebPKI validation (or a bare SPKI pin, if configured): the
certificate is the trust boundary here, because this is telemetry to an
operator-chosen collector, not a channel PHREATIC itself depends on.
The rustls provider offers and prefers the hybrid X25519MLKEM768 key
exchange but permits a classical fallback, so whether a given session is
post-quantum depends on the collector. WebPKI authentication is a separate
property from the key exchange. See §8 for every telemetry surface.

Exports over OTLP/HTTP (protobuf) using a hand-rolled HTTP client on the
same blocking rustls stack `relay_tls.rs`/`dot.rs` already use, not a
bundled `reqwest`/`hyper` stack — one dependency addition, not two. Built on
`opentelemetry_sdk`'s batch span processor: spans queue in a bounded
channel, and a full queue (or an unreachable collector) drops the newest
span rather than blocking anything — never the datapath, never the
control-refresh thread that calls `sync()` below.

Three spans, the client-side counterparts of §2's server-side three:

- **`karst.control.session_handshake`** — this node's own control-channel
  (re)connect. Fires fast and does no I/O on the common case where a
  connection is already held open; real duration only shows up on an
  actual reconnect.
- **`karst.control.netmap_apply`** — one netmap round trip and this node's
  local `Netmap::apply`, in one span, the direct counterpart of
  `karst.netmap.push` above.
- **`karst.route.reconcile`** — the local reconciliation a changed netmap
  triggers: exit-route selection, gateway grants, and endpoint/path
  discovery. This one has no server-side counterpart — none of it happens
  on `karst-control`.

Note the very first `session_handshake`/`netmap_apply` pair at daemon
startup is never exported: trace export cannot start until `karstd.toml`
has been read, and that same read is what names the collector. Every sync
after the first (every `REFRESH` tick, ordinarily every 60s) is covered.

## 4. `karstd`'s metrics surface

Two ways to reach the same numbers — deliberately: a new network-facing
listener is an opt-in capability, not a default, matching the same posture
`06-subnet-routers-and-exit-nodes.md` §3.2 requires for default routes.

### 4.1 `karst metrics` (always available)

```
$ karst metrics
```

Renders `Engine::Stats` and route/gateway state as Prometheus text over the
same local, root-owned control socket `karst status`/`karst bugreport`
already use — no new access boundary. Field names are `karst bugreport`'s
own `[stats]` section translated to `karst_<field>`, so a support engineer
reading both recognizes the same numbers:

| Metric | Kind | Meaning |
|---|---|---|
| `karst_tx_packets` | counter | Packets encrypted and sent |
| `karst_rx_packets` | counter | Packets decrypted and delivered to the host |
| `karst_unroutable` | counter | Packets from the host with no peer owning the destination |
| `karst_source_violations` | counter | Packets from a peer claiming a source address it does not own |
| `karst_mac_failures` | counter | Datagrams discarded by the fragment MAC before any state was touched |
| `karst_cookie_replies_issued` | counter | `CookieReply` datagrams sent under load (§9.1) |
| `karst_tx_dropped_no_session` | counter | Packets dropped because no session was established yet |
| `karst_rx_dropped_unknown_source` | counter | Inbound messages dropped because neither their source address nor their `receiver_index` identified a peer (#667) |
| `karst_decrypt_failures` | counter | Authenticated-decryption failures on inbound transport data |
| `karst_malformed` | counter | Inbound datagrams that could not even be parsed as a fragment |
| `karst_bedrock_head_agreed` | counter | Peer head claims that agreed with this node's verified Bedrock chain |
| `karst_bedrock_equivocation` | counter | Peer head claims that diverged from this node's chain — **any value above zero is an incident** |
| `karst_acl_denied_in` | counter | Authenticated packets from a peer the ACL refused |
| `karst_acl_denied_out` | counter | Packets from the host the ACL refused to send |
| `karst_acl_unclassifiable` | counter | Packets denied because their ports could not be established at all |
| `karst_relay_dropped` | counter | Packets dropped by the bounded queue to the relay worker |
| `karst_route_offers` | gauge | Route offers this node's netmap currently carries |
| `karst_gateway_active` | gauge | Whether this node is currently forwarding as a subnet/exit gateway |
| `karst_exit_route_active` | gauge | Whether an exit-route offer is currently selected, installed, and backed by an exit peer with an established session (so traffic can actually leave through it) |

A node-exporter `textfile` collector or a cron job wrapping `karst metrics`
is enough for most deployments — see `06-subnet-routers-and-exit-nodes.md`'s
own `[routing]` block for the sibling pattern this follows.

### 4.2 The opt-in loopback HTTP listener

For an operator who wants a normal Prometheus scrape target instead of a
textfile collector:

```toml
[metrics]
listen = "127.0.0.1:9091"
```

Starts an HTTP server answering `GET /metrics` with exactly the same text
`karst metrics` returns — it dials the same control socket internally
rather than computing the numbers a second time, so the two can never
drift apart. **Loopback only, enforced at config load, not just
documented**: `karstd` refuses to start with a non-loopback `listen`
address rather than silently binding one. Front it with your own reverse
proxy or scrape it directly from `127.0.0.1` — it never listens on a
network-facing interface on its own.

## 5. `karst bugreport`'s new sections

Three sections added to the existing report, all under the same
redaction discipline the header comment has always promised — no PSKs, no
private keys, no setup key, checked by an automated denylist test against
every field name, old sections and new alike.

- **`[control]`** — control-session health: `transport` (always
  `"plaintext (h2c)"` today — `04-pentest.md` §8 found the control-channel
  client has no TLS support at all, stated here rather than left to be
  discovered) and `since_last_push_seconds` (time since this node last
  received an unprompted server push; `"never"` rather than a fabricated
  number if none has arrived yet).
- **`[bedrock]`** gains `chain_depth` and `anchor_age_seconds`, mirroring
  `management_karst_bedrock_chain_depth`/`.anchor_age_seconds` above so a
  node-side report and a server-side scrape describe the same chain from
  two vantage points.
- **`[[relay]]`/`[[turn]]`** — per-relay and per-TURN-server reachability
  beyond the aggregate `relay_dropped` counter: `address`/`uri`,
  `reachable`, and `since_seconds` (how long the connection has held its
  current state). Only relays and TURN servers this node has actually
  attempted to reach appear; one that was never dialed has no entry.

## 6. Redaction

Every field above is checked by `tests/leakscan.rs`'s
`no_bugreport_field_name_suggests_key_material` test, which scans every
`field = value` line's *name* against a `psk`/`key`/`secret`/`token`
denylist, and by the existing byte-content scan
(`no_psk_bytes_reach_any_diagnostic`), which drives a real netmap carrying
real PSKs through a datapath and confirms none of them appear in any
rendered diagnostic, `bugreport` included. Both run in CI on every change to
this surface.

## 7. `karst-scaler`'s metrics surface — ADR-0045 §7 Phase 1

Off by default, same posture as §4.2's `[metrics] listen`:

```toml
# karst-scaler advise's own config file
cost_model_path = "cost-model.toml"
control_api_base = "https://control.example.test/api"
pat_file = "advisor.pat"
poll_interval_secs = 60

[metrics]
listen = "127.0.0.1:9100"
```

Starts a loopback-only HTTP listener (refused at config-load time if
configured non-loopback, not just documented — same enforcement §4.2
describes for `karstd`) answering two routes, both rendering the latest
completed tick's `Recommendation` — `503 Service Unavailable` before the
first tick completes, never a fabricated empty body:

- **`GET /metrics`** — Prometheus text.
- **`GET /recommendations`** — the same data as JSON; this is what
  `karst-control`'s `GET /karst/v1/scaler/recommendations` proxy (console
  page, Phase 1 PR 5) dials server-to-server — the browser never reaches
  this listener directly.

| Metric | Kind | Labels | Meaning |
|---|---|---|---|
| `karst_scaler_recommended_nodes` | gauge | `pool` | The Advisor's desired node count for this pool this tick. |
| `karst_scaler_configured_nodes` | gauge | `pool` | The pool's own configured floor (`pool.min_nodes`) — the ADR's "configured baseline," not an introspected live running count (no driver exists to ask a provider directly until Phase 2). A fleet that has drifted from this TOML is a known, documented gap, not an implied guarantee. |
| `karst_scaler_cost_delta_usd` | gauge | `pool` | `recommended_nodes`'s cost for the rest of the billing period minus `configured_nodes`'s — the ADR's own worked example ("aws-use1 configured for 2, Advisor recommends 5, bound by Headroom, +$340/mo") is this value. Positive means the Advisor recommends spending more. |
| `karst_scaler_binding_constraint` | gauge | `pool`, `constraint` | `1` for whichever hard constraint explains `recommended_nodes` (`headroom`, `capacity`, or `none` — see `advise.rs`'s own module doc for which of §3's six named constraints this phase can actually produce and why). |
| `karst_scaler_baseline_cost_usd` | gauge | *(none)* | Sum of every pool's naive-greedy-baseline cost this tick — the solver's own never-worse-than invariant, not "the bill." |
| `karst_scaler_unplaceable_demand_nodes` | gauge | `region`, `account` | ADR-0045 §3's Residency constraint: this account's demand in this region matched zero pools whose `residency_tags` satisfy its requirement, this tick. Never folded into another pool's count — see `advise_loop.rs`'s `attribute_demand`. Any non-zero value here means real demand this deployment cannot currently serve within its own compliance declarations; investigate rather than ignore. |
| `karst_scaler_region_p95_rtt_ms` | gauge | `region` | ADR-0045 §3's Latency constraint: this tick's estimated p95 RTT for clients in this region, from the bucketed RTT histogram (§4a) — a crude, bucket-boundary estimate, not a true percentile. Present for every region with at least one session this tick, whether or not a threshold is configured for it. |
| `karst_scaler_region_latency_threshold_ms` | gauge | `region` | The configured `latency_thresholds` entry for this region, if any — static config, duplicated here the same reason `karst_scaler_configured_nodes` duplicates `pool.min_nodes`. Compare against `karst_scaler_region_p95_rtt_ms` to detect a breach; this module never computes the comparison itself (see `advise.rs`'s own module doc for why `Constraint::Latency` is never produced). |
| `karst_scaler_last_tick_timestamp_seconds` | gauge | *(none)* | Unix time of the last tick that completed successfully. Stale relative to now by more than a few poll intervals means the loop is failing every tick (check the process's own stderr) or has stopped. |

```promql
# Pools where the Advisor disagrees with the operator's configured floor.
karst_scaler_recommended_nodes != on(pool) karst_scaler_configured_nodes

# Total recommended monthly delta across every pool.
sum(karst_scaler_cost_delta_usd)

# The loop has gone quiet.
time() - karst_scaler_last_tick_timestamp_seconds > 300

# Any account/region whose demand this deployment cannot currently
# place anywhere, given its own residency declarations.
karst_scaler_unplaceable_demand_nodes > 0

# Any region whose estimated p95 RTT exceeds its own configured
# latency_thresholds entry.
karst_scaler_region_p95_rtt_ms > on(region) karst_scaler_region_latency_threshold_ms
```

## 8. Telemetry transport inventory (#558)

Source audit at `ef0b53d7`. These are guarantees the code makes, not
observations of a particular deployment's collector, proxy, firewall or
negotiated TLS session.

**No telemetry surface rides PHREATIC.** The control channel and datapath
do; everything below is a separate transport. Each surface gets one of three
labels:

- **PQ required**: a non-post-quantum session is refused. *Estavelle
  telemetry over the control channel (ADR-0078) is the first telemetry
  surface with this: KARST-CONTROL-v1's session keys come from an
  ML-KEM-768 encapsulation with no classical component to fall back to —
  see the row below.*
- **TLS, PQ offered**: TLS whose client offers and prefers the hybrid
  X25519MLKEM768 key exchange but accepts a classical fallback, so the
  session is post-quantum only if the other end supports it. This covers
  the Rust surfaces (rustls with `aws-lc-rs` and `prefer-post-quantum`) and
  the Go ones: `server/go.mod` declares Go 1.27 and nothing sets
  `GODEBUG=tlsmlkem=0`, so `crypto/tls` offers X25519MLKEM768 by default
  (it has since Go 1.24).
- **Unencrypted**: plain HTTP, or local IPC.

Certificate authentication (WebPKI or an SPKI pin) is a separate property
from the key exchange, and is noted where it matters.

| Surface | Posture | Evidence and decision status |
|---|---|---|
| `karst-control` OTel traces | **TLS, PQ offered** for an `https://` endpoint; **unencrypted** for `http://` or `unix://`, or when `INSECURE` is set; off without an endpoint | [`tracing.go`](../server/management/server/telemetry/tracing.go#L32) passes no exporter options; [`go.mod`](../server/go.mod#L70) pins `otlptracegrpc` v1.47.0, whose defaults are below. Opt-in export is deliberate. Until this audit, its transport defaults were undocumented. |
| `karstd` OTel traces | **TLS, PQ offered**; WebPKI or SPKI pin | [`trace_export.rs`](../bins/karstd/src/trace_export.rs#L150): TLS 1.3, `aws-lc-rs` provider; [`Cargo.toml`](../bins/karstd/Cargo.toml#L70) enables `prefer-post-quantum`. No check rejects a classical group. The accepted tradeoff in §3. |
| `karst-control` Prometheus `:9090/metrics` | **Unencrypted**, loopback by default | [`app_metrics.go`](../server/management/server/telemetry/app_metrics.go) binds the address it is given with `net.Listen("tcp", …)` and serves plain HTTP. [`root.go`](../server/management/cmd/root.go) adds `--metrics-address`, default `127.0.0.1`; any other address is the operator's explicit choice. No TLS: remote scraping goes through a local agent or proxy (§1). Decided in **#660**. |
| `karstd` metrics | **Unencrypted**, opt-in, loopback enforced | [`config.rs`](../bins/karstd/src/config.rs#L702) refuses non-loopback addresses, both for a local config (line 1156) and for one assembled from the netmap (line 1251). [`metrics_http.rs`](../bins/karstd/src/metrics_http.rs#L47) serves plain TCP. Deliberate (§4.2). |
| Estavelle telemetry over KARST-CONTROL-v1 (ADR-0078) | **PQ required** | [`channel_report.rs`](../bins/karst-estavelle/src/channel_report.rs) opens a `karst-control-client::transport::Connection`: every session key comes from an ML-KEM-768 encapsulation, with no classical Diffie-Hellman component at all, authenticated by the relay's own ML-DSA-87 identity under a dedicated `karst-control-v1` context. The outer gRPC transport's own TLS hop is deliberately unauthenticated (`AcceptAny`) because this inner layer is the real guarantee — see `crates/karst-control-client/src/tls.rs`. Used once a relay's `[telemetry]` config carries `control_kem_pin`/`control_verify_pin`; resolves **#662** for this surface. |
| Estavelle signed telemetry reports (legacy, ADR-0021) | **TLS, PQ required** (#662); WebPKI; ML-DSA-87 signature gives post-quantum authenticity separately | [`telemetry.rs`](../bins/karst-estavelle/src/telemetry.rs#L165) POSTs to `/api/karst/v1/estavelles/{id}/telemetry`; `parse_authority` refuses non-`https://` URLs. [`tls.rs`](../bins/karst-estavelle/src/tls.rs) now builds this client's provider (`hybrid_required_provider`) with every classical key-exchange group removed, so a server offering only one is refused at the handshake, not merely preferred against. **Deprecated by ADR-0078** regardless — kept only for a relay with no control-channel pins configured (an upgrade compatibility path, not a recommended configuration) — see the row above for the channel path itself. |
| Estavelle Prometheus | **Unencrypted**, opt-in, loopback enforced | [`server.rs`](../bins/karst-estavelle/src/server.rs) binds `metrics.listen`, and `metrics_loop` serves raw HTTP. [`config.rs`](../bins/karst-estavelle/src/config.rs) `Config::validate` refuses any address outside `127.0.0.0/8` and `::1`, the same rule as `karstd` and the scaler. Decided in **#661**, recorded in ADR-0021. |
| Scaler Prometheus and JSON `/recommendations`, `/suggestions` | **Unencrypted**, opt-in, loopback enforced | [`advise_config.rs`](../bins/karst-scaler/src/advise_config.rs#L169) refuses non-loopback addresses; [`metrics_http.rs`](../bins/karst-scaler/src/metrics_http.rs#L134) serves plain TCP. Deliberate (§7). Control's proxy for these ([`nodes.go`](../server/management/internals/karst/api/nodes.go#L2661)) uses whatever `KARST_SCALER_ADVISOR_URL` says: an `http://` URL is unencrypted, and an `https://` URL is TLS, PQ offered. |
| `karst metrics`, `karst bugreport` | **Unencrypted local IPC**; nothing uploaded | [`ipc.rs`](../bins/karstd/src/ipc.rs) carries both over the local control socket; [`run.rs`](../bins/karstd/src/run.rs#L4849) builds the report from daemon state, with no remote call. Deliberate local access boundary (§4.1, §5). |
| Inherited anonymous usage reporting | **Removed** | Was: a worker in `server/management/server/metrics/selfhosted.go` sent usage data to `https://metrics.netbird.io` (`/GetToken`, `/capture/`) every 12 h, started by [`server.go`](../server/management/internals/server/server.go#L171) unless `--disable-anonymous-metrics` was set. **#658** deletes the worker, its startup wiring, token retrieval, payload generation, and the `NETBIRD_METRICS_INTERVAL_IN_SECONDS` env override. `--disable-anonymous-metrics` stays registered on `mgmt` as a deprecated no-op ([`root.go`](../server/management/cmd/root.go#L68)) so existing deployment commands that pass it keep parsing; it no longer gates anything. Installation-ID persistence (`Store.GetInstallationID`/`SaveInstallationID`) is kept, since store-migration code still carries it forward independent of this reporting path. |
| Console NOC and health requests | Same as the console's hosting: **TLS** under HTTPS, **unencrypted** under HTTP | [`api.ts`](../web/console/src/api.ts#L9) uses same-origin `/api/karst/v1` URLs, and the browser and deployment supply the transport. The console has no third-party telemetry exporter. [`karst-releases.ts`](../web/console/src/karst-releases.ts#L21) fetches the release list from GitHub over HTTPS, which is release discovery, not telemetry. Post-quantum negotiation is up to the browser. |
| Estavelle location discovery | **Unencrypted** link-local metadata HTTP; reads only, uploads nothing | [`cloud_location::detect`](../bins/karst-estavelle/src/cloud_location.rs#L34) runs only with `detect_location`, and queries AWS IMDS at `169.254.169.254` (an IMDSv2 token, then metadata) over plain HTTP, as IMDS requires. The result goes into ADR-0048's signed report, delivered over whichever of the two rows above this relay is configured to use. The same file's `self_address()` also reads ECS task metadata, to find the relay's own address at startup; that is not telemetry. |

### The pinned Go exporter's defaults

For `otlptracegrpc` v1.47.0,
[`NewGRPCConfig`](https://github.com/open-telemetry/opentelemetry-go/blob/v1.47.0/exporters/otlp/otlptrace/otlptracegrpc/internal/otlpconfig/options.go#L110)
starts with `Insecure=false` and builds TLS credentials from the host's
root certificates, unless insecure transport or explicit credentials are
configured.
[`getOptionsFromEnv` and `withEndpointScheme`](https://github.com/open-telemetry/opentelemetry-go/blob/v1.47.0/exporters/otlp/otlptrace/otlptracegrpc/internal/otlpconfig/envconfig.go#L43)
apply the environment in this order:
1. the general endpoint settings, then the trace-specific ones;
2. the TLS certificate options;
3. the general and trace-specific `INSECURE` booleans.

Within each family, trace-specific values win. So:
- `https://collector:4317` uses TLS by default;
- `http://collector:4317` uses plaintext by default;
- an explicit `INSECURE` setting overrides either.

Custom CA or client-certificate settings install credentials that take
precedence over `Insecure`, so the URL scheme alone is not the final word.
With no endpoint variable set, Karst's own guard in `tracing.go` disables
export entirely, whatever the other OTel settings say.

### Follow-ups

- **#658:** remove the inherited anonymous usage reporting.
- **#660:** done. `karst-control`'s metrics take `--metrics-address`,
  defaulting to loopback, with no TLS (§1).
- **#661:** done. The estavelle's metrics listener is loopback only.
- **#662:** done. Estavelle telemetry (ADR-0078) moved onto
  KARST-CONTROL-v1, which has no classical key exchange to require hybrid
  *against*. For what still cannot ride that channel — estavelle
  enroll/bootstrap and `roster_pull`, before or alongside any registered
  identity — `tls::webpki_client_config` now builds its provider with
  every key-exchange group removed except `X25519MLKEM768`
  (`hybrid_required_provider`), so a server offering only a classical
  group is refused at the handshake rather than silently accepted; proven
  end to end by `tls::tests::a_classical_only_server_is_refused`.

This audit changes no transport or firewall behavior. It also doesn't assume
that a surface with no recorded decision was an accident; it says only that
no decision was found.
