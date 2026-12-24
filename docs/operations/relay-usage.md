<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Managed estavelle usage implementation status

This page is about billing data. For which nodes used an Estavelle and how much,
see [traffic audit](traffic-audit.md).

ADR-0050 defines the intended meter: opaque `RecvPacket` payload bytes accepted
by the destination client's transport, after the entire encoded frame writes
successfully. This measures transport acceptance, not proven endpoint receipt.
Framing and transport overhead, control frames, failed/partial writes, queue
drops, and internal mesh hops do not contribute. A newly submitted duplicate
payload is a separate forwarding operation.

## Attribution and write boundary

The control-plane usage ledger stores immutable deployment/account/aquifer
mapping records. A domain-separated SHA-256 digest of length-prefixed fields
identifies each mapping. Repeated publication reuses the same record; account
reassignment produces another reference and preserves historical lookup.
Neither the aquifer prefix nor an estavelle-supplied account ID determines billing
ownership. A mapping reference is evidence, not producer authorization.

The optional Go roster integration persists mappings before advertising
`usage_deployment` and `usage_mapping` on client rows. It rejects transaction
handles that could publish before commit. On ledger failure it renews the
admission roster without attribution fields, removing old references. Network
admission must remain independent of billing availability.

The Rust estavelle parses these optional fields without making admission depend on
valid billing metadata. Destination queue entries capture a mapping reference
and opaque payload length from the same roster snapshot used for admission.
The reference is retained through queueing and is not looked up again at write
completion. A missing mapping remains unresolved; it must never become a zero
usage claim. Only destination deliveries carry usage metadata. The common
TCP/QUIC writer returns this metadata after a successful complete-frame write.

## Collection and local durability

Collection is explicitly enabled in the estavelle TOML with a `usage.spool_dir`
path. To also enable control-plane delivery, set `usage.upload_url` to the
HTTPS origin (scheme and authority only). Omitting `upload_url` retains batches
locally and makes no upload connection. Successful complete writes enter a bounded nonblocking queue and feed the
minute aggregator. Queue loss, unresolved mapping, overflow, clock changes,
unclean restart, or spool failure marks coverage incomplete. The consumer seals
empty windows as heartbeats. Each KRUM payload is wrapped as a KRUS v1 envelope:
its epoch, sequence, payload length, SHA-256 digest, and payload are signed with
the estavelle identity under a context reserved for usage accounting. The immutable
signed bytes are written once and replayed unchanged after restart. The Go
relayusage parser verifies envelope bounds and digest, and both implementations
check the shared signing-input vector. The Unix spool is bounded to
256 MiB and 1,024 batches; full storage rejects new windows and marks a gap.
No traffic is blocked when collection falls behind.

## Control-plane upload and authorization

The management API accepts signed batches at
`POST /api/karst/v1/usage/estavelle-batches` with
`Content-Type: application/octet-stream`. The `Authorization` header has the
canonical form `KarstUsage <estavelle-id>.<timestamp-micros>.<nonce-hex>.<signature-base64>`.
Each HTTP request has a fresh request signature and nonce, valid within five
minutes of management-server time; a retry reuses the immutable batch bytes
but signs a new request. The handler bounds the body before parsing. It returns
204 only after durable ingestion, including an identical batch retry, and
rejects replayed request nonces and conflicting batch identities.

The estavelle retries retained batches in order every five seconds. It treats only
HTTP 204 as acknowledgment; the spool removes a batch only after that response
and a local digest check. Every retry keeps the stored batch bytes but generates
a fresh request timestamp, nonce, and signature. An upload request has a
10-second timeout and never runs in a forwarding task.

Signature verification identifies an estavelle key but does not grant billing
authority. An operator must explicitly authorize its identity for one managed
deployment and allow each exact mapping version before a batch can be ingested.
The mapping version resolves to an account through the immutable control-plane
ledger; estavelle-supplied account identifiers are never trusted. The management
operator commands are `management admin usage estavelles authorize`, `allow-mapping`,
`revoke-mapping`, and `revoke`. Each mutation and its audit entry commit in one
database transaction. The `--actor` value is an audit label, not authentication;
access to the administrative command itself must remain restricted.

The control plane persists batch identities, per-account totals, and coverage
rows transactionally. Account owners/admins can read an estavelle usage report and
an in-app billing alert feed. They can also configure an optional monthly
managed-estavelle spending cap through `PUT /karst/v1/billing/estavelle-cap`; the
operation requires acknowledgment that managed-estavelle forwarding can pause at
the limit. Credit reservations are shared across estavelles for the account and
period, and the local gate reserves bytes before it queues a destination
write. If an estavelle runs out of valid credits or cannot refresh them, that
managed mapping fails closed while other traffic continues. An unset cap
retains uncapped forwarding under short leases. Cap grant balances are held in
memory. During clean shutdown, the estavelle detaches the forwarding gate and
surrenders unused credits with a signed, idempotent final count; payloads
reserved before queueing remain consumed even when delivery is ambiguous. After
an unclean restart, failed surrender, or loss of reachability, old issued bytes
stay reserved through period end and a fresh generation obtains new credits.
The total remains bounded by the cap, though unused reserved bytes may reduce
availability.
Usage metering and estavelle caps do not themselves collect payment. Unconfigured
deployments create no estavelle spool and retain existing forwarding behavior. The
mapping ledger table is additive, and no mappings are written unless the
optional roster integration is explicitly supplied. On non-Unix platforms,
enabling the spool currently fails at startup.

## Remaining pilot work

The current billing decisions, Paddle integration, audited payment notices,
retention policy, customer usage reporting, and migration guidance are recorded
in the [managed billing pilot readiness guide](managed-billing-pilot.md). The
remaining work tracked by [#275](https://github.com/karst-net/karst/issues/275)
is to select the payment-retry execution model and self-hosted support terms,
tune estavelle grant size and expiry from 30–90 days of shadow measurements, validate
cap recovery, and complete an upgrade/backup-restore/rollback rehearsal on a
separate unconfigured deployment. Live collection remains gated on Paddle
onboarding, supported-market selection, and SaaS tax-category approval.
Incomplete or late usage must remain visible as unknown coverage and must not be
estimated or manually changed into billable bytes.

There is no atomic network-write/disk-write transaction. A crash between them
can lose observations. This must remain visible uncertainty, rather than an
estimated charge or a claim of exactly-once measurement.

## Verification

`cargo test -p karst-estavelle` covers estavelle behavior and the write boundary. The
write tests inject failures and zero writes at every partial-frame position.
Queue tests exclude mesh/control frames and preserve payload-only metadata.
Go race tests in `server/management/internals/karst/relayusage` cover bounded upload
parsing, fresh request authentication, operator producer/mapping authorization,
nonce replay rejection, exact batch deduplication, conflicting content, and
durable account totals/coverage. Tests in `server/management/internals/karst/usage`
and `server/management/internals/karst/roster` cover historical mappings, retries,
deployment isolation, rollback, and admission continuity on ledger failure.
The shared `spec/vectors/estavelle-usage-roster-v1.toml` fixture checks that Rust
reads references emitted by Go's durable publication path. These checks do
not establish complete end-to-end managed usage accounting.
