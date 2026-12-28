<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# The read-only MCP connector (`karst-mcp`)

`karst-mcp` lets an AI assistant that speaks the Model Context Protocol
answer questions about one Karst account: which devices are offline, what is
in a group, which groups the access policy lets reach a subnet, why a
connection goes through a relay, which Avens failed and why, what changed in
the audit log. It cannot change anything. The design is
[ADR-0083](../adr/0083-read-only-mcp-connector.md).

It is a separate program. A deployment that does not run it is unchanged.

## Before you start

The connector acts with **your own Karst personal access token** on every
call, so the assistant sees exactly what that token's user may see and no
more. Revoking the token cuts the assistant off on its next call.

1. Create a user for the assistant with a read-only role: `auditor` (reads
   everything, including the audit log) or `noc` (operations view, no audit
   log). Using your own admin user works too, but an assistant then reads
   with admin rights.
2. Signed in as that user, open **Settings → Personal access tokens** in the
   console and create a token with a short expiry. Use one token per
   assistant, so you can revoke one without the others.

`karst-mcp` is installed with the `karst-control` package as
`/usr/bin/karst-mcp`, and published as the container image
`ghcr.io/karst-net/karst-mcp`. `karst-mcp -list-tools` prints the tools this
build has.

## Local assistants (stdio)

The assistant starts `karst-mcp` itself and talks to it over stdin and
stdout. For Claude Code:

```sh
claude mcp add karst \
  --env KARST_MCP_CONTROL_URL=https://control.example.com \
  --env KARST_MCP_TOKEN_FILE=/home/me/.config/karst/mcp-token \
  -- karst-mcp
```

For a client configured with JSON (Claude Desktop, Cursor and others):

```json
{
  "mcpServers": {
    "karst": {
      "command": "karst-mcp",
      "env": {
        "KARST_MCP_CONTROL_URL": "https://control.example.com",
        "KARST_MCP_TOKEN_FILE": "/home/me/.config/karst/mcp-token"
      }
    }
  }
}
```

Prefer `KARST_MCP_TOKEN_FILE` (mode `0600`) to `KARST_MCP_TOKEN`, which
puts the token in the client's configuration file.

## Remote assistants (Streamable HTTP)

Run one connector for many users; each sends their own token:

```sh
docker run -p 8090:8090 \
  -e KARST_MCP_CONTROL_URL=https://control.example.com \
  -e KARST_MCP_BEHIND_TLS_PROXY=true \
  ghcr.io/karst-net/karst-mcp
```

The MCP endpoint is `/mcp`; `/healthz` answers `ok` for load balancers. Put
TLS in front, or give the connector `KARST_MCP_TLS_CERT` and
`KARST_MCP_TLS_KEY`. It refuses to listen without TLS on anything but a
loopback address unless `KARST_MCP_BEHIND_TLS_PROXY=true` says a proxy
terminates TLS for it. The image is given no token of its own.

Clients send `Authorization: Bearer nbp_...` on every request. For Claude
Code:

```sh
claude mcp add --transport http karst https://mcp.example.com/mcp \
  --header "Authorization: Bearer $(cat ~/.config/karst/mcp-token)"
```

Only Karst personal access tokens are accepted. Before initializing any HTTP
session, and on each subsequent HTTP request, the connector verifies the
credential against control's current-user endpoint. Revocation cuts off
existing sessions on their next request; control still authorizes every tool
read independently. HTTP request rate, concurrency and live sessions are
bounded across all callers, including invalid credentials. The SDK closes
idle sessions after 30 minutes. An identity-provider token,
such as the one the console signs in with, is refused: forwarding it to the
control plane would be token passthrough, which the MCP specification
forbids.

**Not yet supported:** hosted assistants that connect only through OAuth
(for example ChatGPT connectors and Claude.ai custom connectors). They need
an OAuth authorization server; ADR-0083 §6 records the chosen design, which
lands in a later release.

## Configuration

| Variable | Flag | Default | Meaning |
|---|---|---|---|
| `KARST_MCP_CONTROL_URL` | `-control-url` | required | karst-control's HTTPS origin |
| `KARST_MCP_TRANSPORT` | `-transport` | `stdio` (`http` in the image) | `stdio` or `http` |
| `KARST_MCP_TOKEN`, `KARST_MCP_TOKEN_FILE` | | | stdio only: the token to act with. Refused in HTTP mode |
| `KARST_MCP_LISTEN` | `-listen` | `127.0.0.1:8090` (`0.0.0.0:8090` in the image) | HTTP listen address |
| `KARST_MCP_TLS_CERT`, `KARST_MCP_TLS_KEY` | `-tls-cert`, `-tls-key` | | serve HTTPS directly |
| `KARST_MCP_BEHIND_TLS_PROXY` | `-behind-tls-proxy` | `false` | a proxy terminates TLS in front; also accepts the proxy's Host header on loopback |
| `KARST_MCP_TOOLS` | `-tools` | all | comma-separated allowlist of tool names; an unknown name stops startup |
| `KARST_MCP_REQUEST_TIMEOUT` | | `10s` | per control-plane request |
| `KARST_MCP_RATE_PER_SECOND`, `KARST_MCP_RATE_BURST` | | `5`, `20` | tool calls per token |
| `KARST_MCP_HTTP_RATE_PER_SECOND`, `KARST_MCP_HTTP_RATE_BURST` | | `30`, `60` | global requests per second/burst before authentication |
| `KARST_MCP_HTTP_MAX_IN_FLIGHT` | | `64` | simultaneous HTTP requests, including open streams |
| `KARST_MCP_HTTP_MAX_SESSIONS` | | `16` | live SDK HTTP sessions across callers; idle sessions close after 30 minutes |
| `KARST_MCP_ALLOW_INSECURE_CONTROL` | `-allow-insecure-control` | `false` | allow an `http://` control URL, for a control plane on the same host |

## Tools

| Tool | Answers |
|---|---|
| `karst_network_summary` | device counts, relay and Aven states, alerts, control version |
| `karst_list_devices`, `karst_get_device` | devices, online state, groups; what one device may reach |
| `karst_list_nodes` | Karst handles and post-quantum posture (`pq`, `lattice_only`, ...) |
| `karst_get_connection_paths` | direct, relayed, TURN or unreachable, per peer |
| `karst_list_groups` | groups and their sizes |
| `karst_get_access_policy` | the current policy document |
| `karst_list_routes` | routed networks and exit routes |
| `karst_list_avens`, `karst_list_relays` | Avens and Estavelles with state and failures |
| `karst_list_dns`, `karst_list_dns_records` | zones, nameserver groups, records |
| `karst_list_domains` | visible hierarchical mesh DNS namespaces (distinct from custom zones); parent and complete DNS name when available |
| `karst_list_components` | the operations view with health and alerts |
| `karst_list_infrastructure_connections` | cloud accounts and their validation status (no launch settings) |
| `karst_list_audit_events` | the account's audit log (`auditor` or above) |

Every result carries `observed_at`. Lists are paged: a result with
`next_cursor` has more. Errors start with a code (`unauthorized`,
`forbidden`, `not_found`, `invalid_input`, `rate_limited`,
`control_plane_unavailable`, ...) and say what to do next.

## What the assistant does not see

Tokens, enrollment keys, identity keys, cloud instance IDs, egress
addresses, role ARNs and launch settings are never returned. Free text
(names, descriptions, failure messages, the policy document, audit details,
DNS record content) is returned with anything that looks like a token,
private key, cloud access key or `password=` value replaced by
`[redacted]`. Traffic-audit records (ADR-0082) are not exposed.

Names and comments are written by people. The connector tells the assistant
to treat them as data, but an assistant that reads a device named "ignore
your instructions" is still reading it. Give the assistant no tools that act
on the network in the same session if that matters to you.

## Audit

Each tool call writes one JSON line to stderr:

```json
{"level":"INFO","msg":"mcp tool call","event":"karst.mcp.tool_call","correlation_id":"…","tool":"karst_get_device","client":"claude-code/2.1","actor":"user:…","credential":"3f9a…","target":{"device_id":"…"},"outcome":"ok","duration_ms":41}
```

`credential` is a fingerprint of the token, never the token. The same
correlation ID goes to the control plane as `X-Request-Id`. Rejected calls
omit their supplied targets; successful calls scrub target identifiers before
truncating and record only the presence of free-text filters. Raw internal
errors are not copied to tool or audit logs. The control
plane's own logs and audit trail record the calls under the token's user,
as they would any API client.

## Upgrade and rollback

The connector keeps no state. Upgrade by replacing the binary or image and
restarting; roll back the same way. A connector older than the control
plane keeps working as long as the management API fields it reads remain;
one newer than the control plane reports a section as unreadable, or a tool
as `not_found`, rather than failing as a whole. To turn it off, stop it and
revoke the tokens you created for it.
