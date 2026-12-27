<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0083: Optional MCP management connector

- **Status:** Proposed (first local read-only slice)
- **Date:** 2026-12-27
- **Deciders:** Project owner
- **Related:** [#851](https://github.com/karst-net/karst/issues/851),
  ADR-0035 (account-scoped audit), ADR-0056 (component families)

## Context

Operators using MCP-compatible assistants need network inventory and
troubleshooting without an AI dependency in the packet path. Control already
defines the authenticated management contract. Giving an assistant arbitrary
HTTP or shell access would expose capabilities far beyond that intent.

## Decision

Implement `karst-mcp` as an independently deployable Go adapter in `mcp/`,
using the official modelcontextprotocol Go SDK to negotiate protocol and
provide typed discovery and calls. It belongs to the control-services family
as an optional integration, not a fifth networking component. It makes only
deliberate GET calls against the existing OpenAPI management contract.

The first slice is local stdio, with one process per configured identity,
HTTPS upstream (normal TLS trust), a caller-specific PAT or access token read
from a protected file, and no inbound listener. It is disabled until a user
explicitly configures and launches it; no existing Karst installation changes.
Scope is nodes, peers, historical node paths and visible mesh DNS domains.
The control plane decides account, role, permissions and revocation on every
request; no client-supplied account ID or shared service credential. The adapter
does not treat successful control access as proof of access to a private host.
No shell, general URL proxy, arbitrary tool generation or write operations.

Remote Streamable HTTP is a separate implementation milestone: require HTTPS,
per-client MCP-compatible OAuth authorization, audience and issuer validation,
identity-to-control credential binding (no upstream token passthrough without
an explicit valid audience), origin validation, revocation and account-scoped
audit before advertising remote access. Do not expose the stdio process and its
single credential through a public gateway.

### Threat model and controls

- Malicious model/tool inputs: registered fixed methods and paths, validated
  canonical handles, bounded cursors/filters, URL escaping, no user-supplied
  origin, account selector, method, headers or credentials.
- Credential theft/confused deputy: operator-provided HTTPS origin, verified TLS,
  no redirects or ambient proxy, credential file outside the model, no shared
  privileged credential. Control remains responsible for permission enforcement;
  local connector tests check forwarding and never claim to prove server isolation.
- Data leakage/prompt injection: typed response field allowlists (no raw
  upstream body or error even if the server adds fields); names and text are
  untrusted data. Observation timestamps and retrieval timestamps are distinct.
- Denial of service: bounded response size, local rate limit, connection limits
  and request timeout. Errors identify denial/revocation/unavailability without
  copying sensitive upstream payloads.
- Audit: local structured operation, outcome, correlation ID and duration, without
  credential or payload logging. Production remote support must bind actor,
  account, client and target to authoritative control audit events.
- Mutations: none. Later write tools require distinct opt-in, existing
  authorization, concrete confirmation, preview and idempotency where supported.

### Alternatives rejected

- In-process LLM or MCP handling in the data plane: violates isolation and
  availability requirements.
- Expose the entire OpenAPI contract as arbitrary tools: expands privilege,
  increases accidental mutation risk and makes response redaction unverifiable.
- Hand-roll JSON-RPC: avoid maintaining protocol negotiation and schema discovery
  independently of the maintained SDK.

## Consequences

The optional executable can evolve without changing the overlay. Local operation
inherits the configured identity's control permissions and requires a compatible
client and private connectivity to control; hosted assistants cannot use it
directly yet. The first slice must not be advertised as a complete remote
connector. See [local setup](../../mcp/README.md) for the delivered tools,
limitations and rollback.
