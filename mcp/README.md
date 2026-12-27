<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# karst-mcp (first read-only slice)

Optional management connector for issue [#851](https://github.com/karst-net/karst/issues/851).
It is a separate executable (not part of the data path) and is not started by any
existing installation. The first implementation supports local MCP stdio only,
using the official Go MCP SDK v1.9.1 (negotiates MCP versions 2026-07-28,
2025-11-25, 2025-06-18, 2025-03-26 and 2024-11-05). Remote Streamable HTTP with per-client OAuth
authorization is a follow-up, not a supported deployment yet.

## Build and setup

From the repository root, using the Go toolchain in `mcp/go.mod`:

```sh
cd mcp
go build -o karst-mcp .
go test ./...
```

Create a revocable personal access token for a dedicated, least-privilege Karst
identity. Put it in a file readable only by the account running the local MCP
client (e.g. mode 0600). Use the control server origin, not an API path.
Standard system TLS trust is required; install the issuing CA for a private
deployment. The connector does not disable certificate verification or follow
redirects.

Configure a local MCP client with a stdio command, for example in Codex's
`config.toml`:

```toml
[mcp_servers.karst]
command = "/absolute/path/to/karst-mcp"

[mcp_servers.karst.env]
KARST_MCP_CONTROL_URL = "https://control.example"
KARST_MCP_TOKEN_FILE = "/absolute/path/to/karst-token"
```

For clients using a JSON MCP server configuration, use the same command and
environment variables:

```json
{
  "mcpServers": {
    "karst": {
      "command": "/absolute/path/to/karst-mcp",
      "env": {
        "KARST_MCP_CONTROL_URL": "https://control.example",
        "KARST_MCP_TOKEN_FILE": "/absolute/path/to/karst-token"
      }
    }
  }
}
```

`KARST_MCP_AUTH_SCHEME` defaults to `Token` (PAT); set it to `Bearer` for a valid
Karst access token. The credential is read at process startup; rotate the file
and restart the client, or revoke the credential in control to deny the next
request. Use a distinct process and credential per identity. There is no network
listener or shared multi-user mode. Credentials are never tool input or output.

The initial tools are:

| Tool | Backing GET | Notes |
|---|---|---|
| `karst_list_nodes` | `/api/karst/v1/nodes` | Cursor pagination, limit, posture filter |
| `karst_get_node` | `/api/karst/v1/nodes/{handle}` | Stable base64 handle |
| `karst_get_node_paths` | `/api/karst/v1/nodes/{handle}/paths` | Historical path observations, not an active probe |
| `karst_list_domains` | `/api/karst/v1/domains` | Visible DNS namespaces |
| `karst_list_peers` | `/api/peers` | Name filter, overlay addresses, connection status |

Responses contain selected typed fields and the connector retrieval timestamp.
An observed path may be stale; a connected peer is not proof that traffic can
reach it. No SSH, network requests to peers, raw endpoint/credential fields, or
mutations are exposed. JSON audit summaries go to stderr; stdout is reserved for
the MCP protocol. The control API remains the authority for access and
revocation. Read tools are limited to five requests/second (burst five),
15 seconds per HTTP request, and 4 MiB per response.

To disable or roll back, remove the MCP client configuration, stop the process,
and revoke the dedicated credential. No Karst server configuration changes or
data-plane changes are required.

## Remaining issue #851 scope

Groups/policy, Aven/Estavelle, DNS records, audit and health views; Streamable
HTTP/OAuth and remote client setup (including hosted ChatGPT); authoritative
account/actor audit correlation and per-tool controls; real control-server
integration and two-client verification; release packaging. Scope any write
capability separately; it must never be enabled as part of this read-only slice.
