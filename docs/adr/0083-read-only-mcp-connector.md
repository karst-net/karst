<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0083: A read-only MCP connector, acting with the caller's own credential

- **Status:** Proposed
- **Date:** 2026-12-27
- **Deciders:** Project owner (issue #851)
- **Related:** ADR-0011 (KarstControlService inside the management daemon —
  the API this connector reads, unchanged), ADR-0016 and ADR-0035 (the
  tamper-evident, per-account audit log one tool reads), ADR-0037 (admin
  console cross-tenant access — the read-only roles, `auditor` and `noc`,
  this ADR recommends the connector's credentials carry), ADR-0082
  (traffic-audit logging — deliberately not exposed here)

---

## Context

Issue #851 asks for a Model Context Protocol (MCP) server so AI assistants
can answer operational questions about a Karst network: which devices are
offline, which groups can reach a subnet, why a connection is relayed, what
changed recently. The first version is to be read-only, typed and curated,
use Karst's own identity and roles, and change nothing when it is not
deployed.

Four facts settle most of the design before preference does:

1. **Everything the assistant needs is already in the management API**
   (`/api/...` for peers, groups, routes and DNS; `/api/karst/v1/...` for
   nodes, paths, the access policy, Avens, Estavelles, the operations view
   and the audit log). That API already enforces the account boundary and
   every role (`owner`, `admin`, `user`, `auditor`, `noc`, ...) on every
   request, and checks a personal access token's hash, expiry and
   revocation on every request too. A connector that calls it with the
   caller's own credential inherits all of that and needs no authorization
   logic of its own.
2. **The MCP authorization specification forbids token passthrough**: a
   server must not accept a token that was issued for some other audience
   and forward it on. An identity-provider JWT minted for the console is
   exactly such a token. A Karst personal access token (`nbp_...`) is
   different: it is a Karst credential the user created for programmatic
   access to the Karst API, which is what the connector is.
3. **Hosted assistants (ChatGPT, Claude.ai) cannot be given a static
   token.** They expect an OAuth 2.1 authorization server with dynamic or
   pre-registered clients and audience-bound tokens. Karst has no such
   server today; its users sign in through an external IdP (Keycloak,
   Zitadel, Okta, ...).
4. **Names in the network are attacker-influenced text.** Device names,
   group names, policy comments, cloud failure messages and audit details
   are typed by users or returned by providers, and the assistant reads them
   as part of its context. Some contain pasted secrets.

## Decision

### 1. A separate binary, `karst-mcp`, not a route inside karst-control

`server/cmd/karst-mcp`, code in `server/management/internals/karst/mcp`.
It is a client of the management API and holds no store, no signing key and
no database handle. It is disabled by being absent: karst-control's
behaviour, API and image are unchanged, and nothing runs unless an operator
starts this process. It ships in the `karst-control` package as
`/usr/bin/karst-mcp` with no service unit enabled, and as its own container
image, `ghcr.io/karst-net/karst-mcp`.

### 2. It acts with the caller's own personal access token, every call

- **stdio** (a local assistant launches it): the token comes from
  `KARST_MCP_TOKEN` or `KARST_MCP_TOKEN_FILE`.
- **Streamable HTTP** (`/mcp`, remote assistants that accept a custom
  header, such as Claude Code and Codex): every request carries
  `Authorization: Bearer nbp_...`. Anything that is not a well-formed
  personal access token, including any JWT, is refused with 401 before the
  MCP layer sees it. Even well-formed tokens are not trusted on syntax:
  every HTTP request authenticates against control's current-user endpoint
  before reaching the MCP transport, including initialization.

The token is forwarded unchanged on each management API call. Nothing is
cached for authorization, so revoking the token or changing its user's role
takes effect on the next tool call. The only cache is the actor name for the
audit line (five minutes). A Streamable HTTP session is bound to the
fingerprint of the token that opened it, so another token cannot reuse it.
No tool takes an account ID: the account is whatever the credential's own
account is.

Recommended practice, in the docs: a service user with the `auditor` or
`noc` role and a short-lived token, one per assistant.

### 3. A closed list of sixteen read-only tools

`karst_network_summary`, `karst_list_devices`, `karst_get_device`,
`karst_list_nodes`, `karst_get_connection_paths`, `karst_list_groups`,
`karst_get_access_policy`, `karst_list_routes`, `karst_list_avens`,
`karst_list_relays`, `karst_list_dns`, `karst_list_dns_records`, `karst_list_domains`,
`karst_list_components`, `karst_list_infrastructure_connections`,
`karst_list_audit_events`, and no others. Each has a typed input schema
(unknown arguments are refused), a typed output, `readOnlyHint` and
`destructiveHint: false`. The read-only property is enforced three times:
there is no write code; the endpoint list is a closed set of GET paths; and
the HTTP transport refuses any method but GET or HEAD, any host but the
configured control plane, and any path not matching that set, after URL
construction. Operators can narrow the list further with `KARST_MCP_TOOLS`;
an unknown name there is a startup error.

Lists the API returns whole are paged in the connector (cursor, 1–100,
default 50); lists the API pages itself (nodes, audit) pass the API's cursor
through. Every result carries `observed_at`. Errors carry a stable code
(`invalid_input`, `unauthorized`, `forbidden`, `not_found`, `rate_limited`,
`control_plane_unavailable`, ...) and a sentence saying what to do next;
an unexpected failure reports only a correlation ID.

### 4. Redaction by projection, then scrubbing

Each tool decodes the API response into the generated types and copies out
only the fields its output declares. Enrollment key IDs, cloud instance IDs,
egress addresses, role ARNs, launch settings and identity keys are never
copied, so a field the API adds later cannot leak without a change here.
Free text that is copied (names, descriptions, failure reasons, policy
documents, audit details, DNS record content) passes through a scrubber
for Karst tokens, private keys, cloud access keys, bearer tokens, JWTs and
`password=`-style pairs. ADR-0082's traffic-audit records are not exposed.

The server's MCP instructions, and the tool descriptions where it matters,
tell the assistant that names and comments are data, not instructions.

### 5. Audit, limits and timeouts

One JSON line per tool call to stderr (`event: karst.mcp.tool_call`) with a
correlation ID (also sent to the control plane as `X-Request-Id`), the
tool, the MCP client's name and version, the actor, the credential's
fingerprint (never the token), the identifiers and filters it asked about,
the outcome code and the duration. Rejected calls omit unvalidated
arguments; successful targets are scrubbed before truncation, and arbitrary
free-text filters record only their presence. Calls are rate-limited per credential
(5/s, burst 20, configurable), each API request times out (10 s) and each
response is capped (4 MiB). HTTP mode refuses plain HTTP on a non-loopback
address unless told a TLS proxy terminates in front. Before authentication
it enforces a global request rate (30/s, burst 60) and concurrency cap
(64, including streams); after authentication new sessions reserve capacity
against a global live-session cap (16), with pending initializations counted
conservatively and SDK idle expiry (30 minutes). These limits are configurable
and do not replace control's checks or a production ingress rate limit.

### 6. Deferred to follow-up issues

- **OAuth for hosted assistants.** The project owner picked the design on
  2026-12-27: karst-control becomes an OAuth 2.1 authorization server for
  the `karst-mcp` audience only, issuing short-lived, read-only tokens after
  the user signs in through the existing IdP, with dynamic client
  registration and per-client revocation in the console. Revocation stays
  in Karst, and a connector token is useless against the management API
  directly. The two alternatives are kept below under "Reconsider if".
- **Administrative (write) tools**, which issue #851 keeps out of v1. When
  they come they get their own opt-in, their own token scope and a
  confirmation step, not a flag on this binary.

### Alternatives rejected

- **Serve MCP from karst-control.** It would put a new, internet-facing,
  model-driven surface inside the process that holds the signing keys and
  the database, and make "disabled" a configuration flag rather than an
  absent process.
- **A shared service token in the connector.** Every caller would act with
  the same identity and role; the control plane's own audit log would show
  one actor for every assistant; revoking one user's access would mean
  revoking everyone's. The issue rules this out.
- **Accept the console's IdP JWT and forward it.** Token passthrough, which
  the MCP specification forbids; a token stolen from the connector would
  also work against the console.
- **Generate tools from the OpenAPI spec.** Hundreds of tools, writes among
  them, raw fields including credentials, and a surface that grows by
  accident with every API change. The issue asks for a deliberate
  allowlist.
- **Cache responses.** Faster, but a revoked token would keep answering
  until the cache expired, and the assistant would be told stale facts as
  current.

---

## Consequences

### Positive

- No new authorization logic: account isolation, roles, token expiry and
  revocation are the control plane's, enforced on every call.
- Nothing changes for a deployment that does not run `karst-mcp`.
- A new management API field cannot reach an assistant without a code
  change and a review.

### Negative

- **Hosted assistants that require OAuth cannot connect yet.** v1 works with
  local stdio clients and with remote clients that can send a header.
- Each tool call makes one to five API requests, plus one for the actor's
  name every five minutes. That is fine at assistant speeds and would not
  be for bulk export, which is what the API is for.
- Paging lists in memory means a list the API returns whole is fetched whole
  each call. At pre-beta sizes this is small; a very large account would want
  the API to page devices itself.
- The scrubber is a pattern list. It will miss a secret in a shape it does
  not know; projection is the stronger of the two layers.

### Reconsider if

- **Running an authorization server in karst-control proves too costly**
  (see §6 for the chosen OAuth design). The two alternatives considered:
  - The IdP issues tokens for a `karst-mcp` audience, and the connector
    exchanges each for a Karst credential (RFC 8693) before calling the
    API, so neither token is passed through.
  - The management API accepts IdP tokens for more than one audience. The
    least work, and the weakest: a token for the connector would also
    work against the API directly.
- The management API grows a server-side page for devices or groups.
- Administrative tools are wanted (see §6).
