<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Reaching a home Karst host from Claude

Two independent pieces for a self-hosted machine (written for shannon, which
runs Karst control and the console) that you want to reach from Claude while
you're away with only a phone:

1. **A supervised Remote Control server** (`systemd/claude-rc@.service`,
   `bin/`, the watchdog timer). It keeps `claude remote-control` running and
   restarts it when it drops, so the sessions on this machine stay reachable
   from the Claude app.
2. **A small MCP server** (`mcp/`, `karst-mcp`). A Claude custom connector
   that can check the host, Tailscale and Karst, and run a few fixed restarts,
   for when the Remote Control session itself is what's broken.

Neither needs the other. Install the first alone if that's all you want.

Nothing here is installed by CI or by any other deploy in this tree.

## 1. Keep Remote Control up

In server mode, `claude remote-control` exits after about ten minutes without
network, and nothing restarts it. The machine stays up and answers on other
ports, but every session it served shows as offline. The unit restarts it 30
seconds later. A plain `claude remote-control` started in the same folder
brings back the previous server's sessions for about four hours.

Some failures leave the process running but disconnected (repeated HTTP 403s,
a heartbeat that gave up). Every five minutes the watchdog reads the unit's
journal since its last start. If it finds one of the documented failure
messages and api.anthropic.com is reachable, it restarts the unit. It restarts
at most `WATCHDOG_MAX_PER_HOUR` times an hour (default 4). Past that, it logs
an error and does nothing, so a broken login can't turn into a restart loop.

```sh
sudo install -d /usr/local/libexec/claude-rc /etc/claude-rc
sudo install -m 0755 bin/claude-rc-run bin/claude-rc-watchdog /usr/local/libexec/claude-rc/
sudo install -m 0644 systemd/claude-rc@.service systemd/claude-rc-watchdog@.service \
    systemd/claude-rc-watchdog@.timer /etc/systemd/system/
sudo install -m 0644 systemd/claude-rc.env.example /etc/claude-rc/adrian.env
sudoedit /etc/claude-rc/adrian.env        # CLAUDE_BIN, RC_DIR, RC_NAME

# One time, as yourself, in RC_DIR: answer the workspace-trust and
# "Enable Remote Control?" prompts. A service has no terminal to ask on.
cd ~/src && claude remote-control         # Ctrl-C once it says it's ready

# Stop any copy you started by hand, then:
sudo systemctl daemon-reload
sudo systemctl enable --now claude-rc@adrian.service claude-rc-watchdog@adrian.timer
journalctl -fu claude-rc@adrian           # and check the app shows the machine
```

If the journal says the command needs a terminal, set `RC_PTY=1` in the env
file. It then runs under `script`. If it says you're signed out, run `claude`
interactively once to sign in. A restart can't fix that, and the watchdog's
budget stops it from trying forever.

## 2. The MCP server

`karst-mcp` speaks MCP's streamable HTTP transport, stateless: one JSON-RPC
message per POST to `/mcp`. It needs a bearer token, listens on loopback, and
offers these tools:

| Tool | Does | Kind |
|---|---|---|
| `host_status` | uptime, load, memory, disk; state and restart count of Remote Control, karstd, tailscaled | read |
| `rc_log` | last 1–200 lines of the Remote Control journal, URLs and tokens redacted | read |
| `net_check` | DNS and HTTPS to api.anthropic.com, default routes, who wrote resolv.conf | read |
| `tailscale_status` | this node's Tailscale status and Funnel config | read |
| `karst_status` | `karst status`, `karst dns status`, `karst aven status` | read |
| `restart_remote_control` | restart `claude-rc@adrian.service` | write |
| `restart_karstd` | restart `karstd.service` | write |
| `karst_dns_revert` | `karst dns revert`, only while karstd is stopped | write |

That's the whole surface. There's no shell, no file access, and no tool
whose arguments reach a command line. Write tools share a budget of 3 calls
per rolling hour (`-writes-per-hour`). Every call is logged to the journal
with its arguments and client address (the output itself isn't logged).

**Privileges.** The server runs as the system user `karst-mcp` with
`NoNewPrivileges`, so it can't use sudo. Its only privileged actions go
through systemd. `polkit/50-karst-mcp.rules` lets that user restart those two
units and start the two root oneshots, and nothing else. The oneshots run the
`karst` commands as root because karstd's control socket is root-only. The
server reads each run's output by its invocation id.

### Install

```sh
cd mcp && go test ./... && CGO_ENABLED=0 go build -trimpath -o karst-mcp . && cd ..
sudo install -m 0755 mcp/karst-mcp /usr/local/bin/
sudo useradd --system --no-create-home --shell /usr/sbin/nologin karst-mcp

sudo install -d -m 0700 /etc/karst-mcp
openssl rand -base64 33 | tr -d '\n' | sudo tee /etc/karst-mcp/token >/dev/null
sudo chmod 0600 /etc/karst-mcp/token

sudo install -m 0644 systemd/karst-mcp.service systemd/karst-mcp-karst-status.service \
    systemd/karst-mcp-dns-revert.service /etc/systemd/system/
sudo install -m 0644 polkit/50-karst-mcp.rules /etc/polkit-1/rules.d/
sudo systemctl daemon-reload
sudo systemctl enable --now karst-mcp.service
```

Edit `-rc-unit` in `karst-mcp.service`, and the unit name in the polkit rule,
if your Remote Control instance isn't `claude-rc@adrian.service`. The units
assume `karst` is in `/usr/local/bin`, as `deploy/systemd/karstd.service`
installs it.

Check it on the host before you expose it:

```sh
T=$(sudo cat /etc/karst-mcp/token)
curl -s -H "Authorization: Bearer $T" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"host_status","arguments":{}}}' \
  http://127.0.0.1:8765/mcp
```

### Publish it with Tailscale Funnel

A Claude custom connector is called from Anthropic's servers, not from your
phone. So it has to be reachable from the public internet on port 443 with a
publicly trusted certificate. Funnel provides both on the node's
`*.ts.net` name, and TLS ends on shannon.

1. Allow Funnel for the node in the tailnet policy file:

   ```json
   "nodeAttrs": [
     { "target": ["tag:shannon"], "attr": ["funnel"] }
   ]
   ```

   Use whatever target names shannon (a tag, or your user). HTTPS
   certificates must be on for the tailnet.

2. On shannon:

   ```sh
   sudo tailscale funnel --bg http://127.0.0.1:8765
   tailscale funnel status
   ```

3. In Claude, add a custom connector with the URL
   `https://shannon.<your-tailnet>.ts.net/mcp`. Use the token as an API key
   sent as `Authorization: Bearer <token>`.

Funnel adds no authentication of its own, so the token is the only lock.
Keep it out of chats and repositories, and rotate it if it might have leaked
(write a new one to `/etc/karst-mcp/token`, then
`systemctl restart karst-mcp`).

**Kill switch.** Run `sudo tailscale funnel reset` to take the name off the
internet, or `sudo systemctl stop karst-mcp`. Either one works from a
Remote Control session or over SSH on the tailnet.

### Optional: admit only Anthropic's addresses

Connector traffic comes from Anthropic's published ranges, `160.79.104.0/21`
and `153.61.208.0/20`. Every Claude customer shares them, so an allowlist only
cuts down background noise. It doesn't replace the token.

Behind any proxy the TCP peer is loopback, so the allowlist has to read
`X-Forwarded-For`. That's safe only if the proxy appends the real client as
the last entry. Tailscale doesn't document whether Funnel does. Check before
you rely on it:

1. Add `-trust-forwarded-for` to `ExecStart` (no `-allow-cidr` yet) and
   restart.
2. From outside the tailnet (phone on cellular, Wi-Fi off), send a request
   with a fake header:
   `curl -H 'X-Forwarded-For: 192.0.2.1' https://shannon.<tailnet>.ts.net/mcp`
3. Look at `journalctl -u karst-mcp`. If `client` shows your phone's public
   address, Funnel appends and you can add
   `-allow-cidr 160.79.104.0/21,153.61.208.0/20`. If it shows `192.0.2.1` or
   is empty, Funnel doesn't append. Remove `-trust-forwarded-for` and don't
   use the allowlist.

The Caddy route below always appends, so the allowlist works there.

## Over Karst

Karst can't publish this today, and it isn't a configuration change:

- **Karst only carries traffic between enrolled peers.** Aven grants and the
  ADR-0064 policy scope who may reach whom inside the mesh. Anthropic's
  connector servers aren't peers and can't become peers: `karst-embed` makes
  a process a peer, but enrolling needs an invitation, which is a bearer
  credential you'd be handing to a shared, multi-tenant client.
- **shannon's public 443 is the Estavelle.** The router forwards only 443
  and 33073. The compose deployment maps the Estavelle to 443 and the Caddy
  edge to 33073 with `tls internal`. A connector can't use 33073 (only 443
  is accepted) or a private CA.

What it would take, cheapest first:

1. **A second public address or a different host** whose 443 is free: run
   `caddy/karst-mcp.caddy` there with a DNS name and an ACME certificate, and
   reach shannon's loopback over the mesh. Works today, but it's more
   infrastructure.
2. **SNI routing on 443:** something on 443 that sends the MCP name to Caddy
   and everything else to the Estavelle (Caddy's layer-4 module or HAProxy
   in TCP mode, with the Estavelle moved to an internal port). This changes
   the path every Karst client uses to reach shannon, so test it in the lab
   compose first.
3. **Public ingress as a Karst feature:** the Estavelle (or a new
   component) terminates public TLS for a configured name and forwards to a
   peer's service, with its own access policy. That's a design question for
   an ADR, not a deployment step.

There's another reason not to rely on a Karst-only path: this server
exists to help when Karst is broken. Funnel keeps working while karstd is
down, and `restart_karstd` and `karst_dns_revert` are meant for exactly
that. Funnel is the recommended path; the Karst routes above are for later.

## Tests

```sh
cd mcp && go vet ./... && go test -race ./...
bash -n bin/claude-rc-run bin/claude-rc-watchdog
```

The Go tests cover token checks, the Origin and client-address checks,
protocol errors, tool argument validation, the write budget, the DNS revert
guard, and output redaction. They use a fake command runner, so they never
touch systemd.
