<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Aven operations: subnet access and exit egress

<a id="subnet-routers-and-exit-nodes"></a>

Aven is one optional node-agent capability, with specific-prefix (subnet)
and default-route (exit) behaviors. A node can provide both. See
[ADR-0056](adr/0056-four-component-families.md) and
[component architecture](COMPONENT-ARCHITECTURE.md) for the four-family model.
The legacy document path, route kinds, status fields and `karst exit-node`
commands remain valid. Unified configuration/API/UI work is pending #404;
this reference describes the current implementation.

Operations reference for the feature `plans/phase-6/06-subnet-routers-and-exit-nodes.md`
implements: advertising an IPv4 or IPv6 subnet through one or more aven
nodes, and offering `0.0.0.0/0`/`::/0` as a client-consented default route.
For how it fits together end to end, see that plan; this document is what an
operator needs once it is running — what an aven host needs, what actually
crosses the wire, how to recover it, and how to see its effective state.

## Route ownership, DNS and platform scope

Control approves/distributes route offers to authorized recipients; local
agents enforce policy and select the effective Aven. Default-route offers
need durable local consent. An Aven must not install its own advertised
prefix back through its tunnel; recipients must preserve more-specific routes
and control/peer/Estavelle escape paths. Do not reuse a consented route ID for a
different destination or trust context during migration.

Choosing an exit route alone does not select a private DNS resolver or promise
that DNS takes the exit. Review KarstDNS mesh/split/global upstream settings,
the upstream's reachability, and both address families. Mesh queries must retain
their local handling; failed split DNS must not leak to a global resolver.

The forwarding prerequisites below are for Linux. macOS recipient consent is
described in §3. Supported client platforms and userspace networking do not
imply support for hosting a forwarding Aven; #404 must validate and publish
the hosting/recipient platform matrix. Existing recovery timing is in §4.

## 1. Aven host prerequisites

A node advertised as a route's aven needs, on Linux:

- **`CAP_NET_ADMIN`** — the same capability `karstd` already needs to manage
  its own TUN device and cryptokey routes. Nothing additional to grant if the
  node is already running as a subnet recipient or an ordinary peer.
- **`nft` on `PATH`** — `karstd` shells out to it (`aven.rs`), atomically,
  once per reconciliation (`nft -f -`, one transaction: a flushed table plus
  every current grant), never once per packet. It probes `nft --version`
  before touching anything else, so a missing binary is reported as a
  readiness error rather than a partial, silently-broken forwarding state.
- **IPv4 and/or IPv6 forwarding** — `karstd` enables
  `/proc/sys/net/ipv{4,6}/.../forwarding` itself if a route needs the family
  and the host has not already turned it on. It only flips what it needs: an
  IPv4-only route never touches the IPv6 sysctl.
- **An allow rule in any other forward chain with `policy drop`** — Docker's
  `ip filter FORWARD`, ufw's (which shares that chain on a Docker host), or
  firewalld's. Such a chain is a *separate* table from `karst_routes` (§2),
  evaluated *after* it at the same `forward` hook, since `karst_routes`'s own
  chain registers at `priority filter - 10`. An `accept` verdict in
  `karst_routes` does not stop that table from independently evaluating and,
  with nothing there allowing the Karst interface, dropping the same packet.
  Both legs need allowing: outbound (`iifname "karst0"`) and return
  (`oifname "karst0"`, usually covered by the chain's own
  `ct state established,related accept`). Allowing only the outbound leg is
  the trap #345 fell into: outbound visibly works while replies vanish.
  `karstd` never edits an operator's tables; it detects the drop and reports
  it instead (§5, issue #761).

  **Make the rule persistent.** A rule added live with `nft add rule` is lost
  on reboot, and one added to `DOCKER-USER` is also lost whenever Docker
  restarts and rebuilds its table. That is how the #345 fix on the demo aven
  silently undid itself (#761). Use the host firewall's own persistent
  configuration:

  - **ufw** (with or without Docker):
    `ufw route allow in on karst0 out on <wan-interface> from <overlay-range>`,
    once per egress interface. ufw's `before.rules` already accepts the
    established return leg.
  - **firewalld**: add `karst0` to a zone and add a policy that allows
    forwarding from it to the egress zone, with `--permanent`.
  - **Docker without ufw/firewalld**: add
    `iifname "karst0" accept` and `oifname "karst0" accept` to `DOCKER-USER`
    from something that runs after every Docker start, for example a
    oneshot systemd unit with `After=docker.service` and
    `PartOf=docker.service`.

None of this is preflighted against a route that never arrives — readiness is
reported per reconciliation, in `karst status`'s `[routing]` block
(§5 below), not as a one-time startup check.

## 2. Forwarding and NAT behavior

A aven's forwarding grant lives in its own nftables table (`karst_routes`,
family `inet`), never touching an operator's own tables or rules. For each
route the node is the aven for, it installs:

- a `forward` hook rule accepting traffic whose **inbound interface is the
  Karst tunnel**, sourced from the tunnel's own overlay range, destined for
  the advertised prefix;
- a matching return-path accept for established/related connections leaving
  the tunnel;
- a final `drop` for anything else arriving on the tunnel interface that
  reached the chain — an aven forwards authenticated overlay traffic to the
  one prefix it was authorized for, and nothing else. Enabling kernel
  forwarding does not turn the host into a general router.
- a counter-only copy of both rules in a `delivered` chain on the same hook
  at `priority 200`, after any ordinary operator chain (issue #761). It never
  changes a verdict. A packet the `forward` chain accepted that never reaches
  `delivered` was dropped by another table in between, which is how `karstd`
  detects §1's missing allow rule (see §5).

**With `masquerade = true`** (the common case), a `postrouting` NAT rule
rewrites the source address of forwarded packets to the aven's own address
on the destination network. The destination host sees ordinary traffic from
an on-link neighbor and needs nothing beyond its own default route to answer
it — this is what every namespace integration row in `bins/karstd/tests/
aquifer.rs` exercises, and it is the right default for a client reaching a
subnet it does not otherwise know how to route back to.

**With `masquerade = false`**, no NAT rule is installed. Forwarded packets
keep the client's real overlay source address (`100.64.0.0/10` or the
account's IPv6 ULA range). The destination network must have an explicit
route back to that range through the aven, or replies never arrive —
requests would appear to succeed at the aven and simply vanish. This is
the *return-route mode* the plan's own console work warns about: turning off
masquerade is a statement that the destination network's own routing already
accounts for the overlay, not merely "send packets as themselves." Confirm
the return route exists before disabling masquerade on anything that matters.

## 3. Exit-node privacy

Consenting to a `0.0.0.0/0` or `::/0` offer routes this device's general
Internet traffic through the selected aven. The aven is a full traffic
intermediary for that traffic in exactly the sense any VPN exit node is: it
sees cleartext destinations and, for unencrypted protocols, cleartext
payloads. It does **not** see this device's Karst control-plane traffic, its
connections to other overlay peers, or its estavelle/TURN traffic — those are
carved out from the default route before it is ever installed
(`exit_policy.rs`'s escape rules, computed from the current control server,
estavelle, TURN, and peer underlay endpoints, and recomputed whenever those
endpoints change), specifically so consenting to an exit route cannot
recursively capture the tunnel's own transport.

Consent is local and durable (§3.2 of the plan): the control server can
*offer* `0.0.0.0/0`/`::/0`, never activate it. A route ID accepted with
`karst aven exit use <route-id>` survives config reload, daemon restart, and
a missed netmap push; the console can report an offered or active exit route
but cannot manufacture consent on a client's behalf. Nothing this section
describes bypasses that gate — routing and privacy exposure begin only after
the local operator has explicitly opted in.

**An aven's operator can have it report how much each node uses it.** The
control plane then stores, for a bounded period, how many bytes each node sent
and received through the aven and when, readable by the account's owners and
administrators. It is off by default and names no destinations. See
[traffic audit](operations/traffic-audit.md).

**The destinations you reach can be recorded too, in a subnet and on the
Internet.** This takes both an aven whose operator has it report, and an
administrator who asks for it on the policy grant for that subnet or for
Internet access. The control plane then stores each address, port and protocol a
device reached there, with byte counts and times. Through an exit it also stores
the host names in the device's TLS connections (SNI), which show many of the
sites and services it used. It keeps them for 90 days unless the operator chose another period up to 365. The account's owners
and administrators can read them, and each read is itself logged. That is a
different privacy posture from an intermediary seeing traffic as it passes,
even though the aven already sees the same data. No content, page addresses or
DNS queries are stored, and a device that does not route through such an aven produces no
record.

**Check before you consent to an exit.** `karst aven exit list` shows
`destinations_may_be_recorded = true` for each exit where this may apply to the
device, and `karst status` lists the networks as
`destinations_may_be_recorded_in`. An administrator can also ask for it after
you consented, so look again from time to time. The Karst apps for macOS show
it too: on each exit in the Exit node menu, in the question before you consent,
and in the menu itself, listing the networks, for as long as it applies. An exit that does not say so can still be observed by whoever operates the
aven, with other tools. See
[ADR-0082](adr/0082-aven-estavelle-traffic-and-usage-audit-logging.md).

On macOS (ADR-0036, revised 2026-11-02), a self-service install has two
front doors that no longer require the same credential: `sudo karst aven
exit use <route-id>` / `disable` still needs an administrator (the CLI
talks to the Network Extension's root-only socket, as on Linux/Windows),
but Karst.app's **Exit node** menu — which still shows this section's
disclosure before acting — needs no password or Touch ID prompt any more.
Whoever is logged in locally, administrator or not, can change the exit
node from the menu. On a **managed** install, the device's `providerConfiguration`
decides the exit via `ExitNodeAutoConsent` and the menu shows it as
"Managed by your organization," offering no local change at all —
managed mode is unaffected by the revision above.

The Mac App Store build (`KarstAppStore`, ADR-0036's Addendum) has the same
**Exit node** menu and the same disclosure, but no `sudo karst` CLI front
door at all — the sandboxed extension has no root-owned socket for it to
reach — and no managed mode (ADR-0040 item 4): the menu is this build's only
way to consent, always unmanaged.

## 4. Recovery

| Situation | What restores it |
|---|---|
| A client no longer wants its exit route active | `karst aven exit disable` — withdraws the kernel default route immediately and clears the durable consent record. Re-selecting the same or a different route needs `exit-node use` again. |
| An operator disables or deletes a route in the console | The next pushed netmap withdraws the kernel route on every affected recipient and the forwarding grant on the aven — no restart needed on either side. Both leave dormant consent in place for that route ID: the wire carries no distinction between "temporarily disabled" and "gone for good" (a disabled route is simply absent from the offer list, the same as a deleted one), and a recipient cannot safely treat "the server stopped mentioning this ID" as authorization to discard its own durable consent record — §3.2's client-owned-consent boundary cuts both ways. Re-enabling a disabled route never needs re-consent, by construction. Clearing consent for an ID that is gone for good is always available locally: `karst aven exit disable`. |
| The aven's `karstd` crashes or is restarted | Reconciliation is idempotent at every layer that installs anything, tolerating exactly what a crashed prior instance would have left behind (`Drop` does not run under `SIGKILL`): `nft add table` tolerates the table already existing, a recipient's kernel route is installed with replace semantics, and the exit-policy `ip route`/`ip rule` installs each delete the same spec first. The fresh process rebuilds everything from the current netmap on its own, with no operator action — but see the row below for how long a *recipient already connected to that aven* takes to notice. |
| A recipient's `karstd` crashes or is restarted | Exit-route consent is read back from the configured Aven consent file at startup and re-applied without re-running `exit-node use`; subnet routes reappear from the next netmap fetch, the same as any other cryptokey route. |
| A aven crashes and restarts while a recipient's own session stays up | Slower than every other row in this table, and not a routing-layer property: the recipient's session with the aven looks established right up until the crash, and PHREATIC's own rule that only the initiator rekeys (`spec/phreatic-v1.md` §7) means the surviving recipient has no reason to dial a fresh handshake until its session reaches `REKEY_AFTER_TIME` (120s). Measured in practice at a little over two minutes end to end. A route or policy change on an already-live session reaches it in seconds (the row above); a peer's own process dying is a session-liveness question, not a route-push one. |
| `karstd` is uninstalled or stopped for good | Only state Karst itself changed is undone: the `karst_routes` nftables table is removed, and a forwarding sysctl Karst flipped from `0` is restored to `0` — one it found already enabled is left alone. Any operator firewall rules and any forwarding sysctl already on before Karst ran are untouched. |
| A route's aven *group* has more than one member and the currently-effective one goes offline | The server excludes an offline aven from the route's candidate set entirely once its control-channel session ends (not the row above's `REKEY_AFTER_TIME`, which is a *recipient's own* data-plane session-liveness question, not this one) — the next netmap push carries only the remaining, connected candidate(s), and every recipient's local HA selection (lowest metric, tied by aven ID) converges on the same one deterministically. How soon the session ends depends on how the aven goes. One that is stopped closes it itself, and recipients move within about 20 seconds. One that loses power or its network says nothing: the server closes a connection that has been silent for 40 seconds and then leaves a ping unanswered for 10, so recipients move after a little over a minute. A reverse proxy in front of the server can answer that ping itself; the server then closes the session once the aven has made no request for 3 minutes. If every member of the group is offline, the route is withdrawn entirely rather than offered pointing at nothing reachable. This governs which aven a route is offered through; it is not liveness-aware selection *within* an already-accepted netmap — a recipient does not re-run selection on its own between pushes. |
| A freshly-selected exit route's aven peer has no established session yet (consent recorded, but the handshake has not completed — a roaming peer, an estavelle that is temporarily unreachable) | The selected exit fails closed on every platform: its default route goes into the tunnel as soon as the exit is selected, and traffic is dropped until the peer's session is up, rather than leaving through the host's own uplink while the user believes it leaves through the exit. `karst aven exit disable` restores direct access. **Linux** (GitHub issue #626): `karstd` activates the exit policy at selection; Karst's own control, relay and known peer-endpoint traffic keeps its escape rules and LAN routes stay in the main table, so the session can still come up, over a relay if nothing else. **macOS (Network Extension)** (GitHub issue #609): `PacketTunnelProvider.swift` puts the default route into the tunnel at selection. On every platform `exit_route_active` (and `karst_exit_route_active`) stays `false` until the exit's peer is established, so status never reports an exit that cannot yet carry traffic. All of this holds while the exit is still offered: an aven that drops off control entirely is withdrawn from the offer (see the HA row above), its selection goes dormant, and traffic leaves directly on every platform until the offer returns. This governs a *fresh* activation's precondition, not an already-active route's aven losing its own upstream after the fact, which is not continuously re-checked and still needs `karst aven exit disable` by hand. |

### Aven consent configuration migration

The canonical local capability surface is `[aven]`: `forwarding` controls
specific-prefix and default-route forwarding together, and `exit_state_file`
chooses durable client consent storage. The historical
`node.gateway_exit_state_file` and `node.exit_node_state_file` keys remain
supported for compatibility. Paths resolve against the configuration directory;
omitting the path retains the existing platform default. Storage configuration
never grants exit consent. See the [migration audit](aven-migration-verification.md)
for diagnostics, rollback constraints and verification results.

Before changing a deployed configuration:

1. Back up the configuration and existing consent file with their owner-only
   permissions intact. Record the resolved path; do not change it.
2. Move the existing node exit-state setting to `[aven].exit_state_file`,
   keeping its value. Remove the old key; setting both is an error even if equal.
   Omit `forwarding` to retain existing behavior, or set it to `false` to refuse
   both forwarding behaviors locally without withdrawing client consent.
3. Upgrade the daemon before using `[aven]`. Older daemons reject unknown
   tables; the legacy node key works on both versions.
4. After restarting, inspect `karst aven exit list` and
   `karst aven status`. Existing selection is retained; actual exit use
   still requires an eligible authenticated offer and the usual policy checks.

For rollback, remove `[aven]`, restore the legacy node key and keep the **current** consent
file at the same path. Do not restore an old consent backup over a later
`aven exit disable`, which would resurrect withdrawn consent. No file move,
route-ID conversion, permission change, or default-path change is required.
Legacy settings remain supported; no removal version has been scheduled.
This additive migration covers local consent storage naming only; unified
control configuration, route persistence, APIs/UI and Estavelle migration remain
tracked in #404.

## 5. Inspecting effective state

The Aven command group combines inspection of subnet and exit routing with
explicit exit-consent actions:

| Command | Behavior |
|---|---|
| `karst aven status` | Reports the current authenticated subnet/exit offers, local exit selection, forwarding readiness and errors; changes no routing or consent |
| `karst aven exit list` | Lists eligible exit offers and the current local selection |
| `karst aven exit use <route-id>` | Gives durable local consent to an eligible default-route offer. Exits non-zero if the route is unknown or ineligible. With several exit routes offered, any of them can be chosen; switching is local and needs no control-plane change ([#591](https://github.com/karst-net/karst/issues/591)) |
| `karst aven exit disable` | Withdraws and forgets local exit consent; does not disable Aven forwarding or subnet routing |

These commands use the protected administrative socket; use `sudo` where the
installed service requires it, and `--socket PATH` for a custom installation.
`aven exit` actions retain the existing `exit-node` IPC requests, so older
daemons support them. `aven status` requires an updated daemon; an older
daemon rejects it explicitly and the CLI exits unsuccessfully. Use the existing
`karst status` routing section until the daemon is upgraded. Existing
`karst exit-node list|use|disable` commands remain supported aliases.

`aven status` uses the same routing report as `karst status`; it lists both
recipient and forwarding roles, not just exit offers. Its `active` field retains
current status semantics: forwarding readiness for Aven rows, installed,
consented exit use for recipient exit rows, and — since #521 — whether the
recipient's own kernel route for the offer's prefix is actually installed for
subnet recipient rows (there is no consent step for these, so "installed" is
the whole signal). `ip route` remains the independent cross-check as below.
Unified configuration, APIs/UI and Estavelle lifecycle remain pending in #404.

- **`karst status`** — the `[routing]` block reports `gateway_active`,
  `exit_route_active`, `selected_exit`, and the last aven readiness error,
  if any, in `gateway_error`. That includes, refreshed on every control sync
  (about once a minute), `another forward chain drops traffic karst_routes
  accepted: route <id> outbound|return (N accepted, 0 delivered)`, naming the
  host's drop-policy forward chains: at least 8 packets on that leg were
  accepted and none reached the `delivered` witness (§2). It clears once a
  packet on that leg is delivered or the route is withdrawn. It is kept
  across the table reinstalls that reset the counters, so a quiet period
  after a netmap change does not hide it. Partial delivery is not reported,
  since an operator may deliberately filter some destinations. A drop in a
  chain registered after `priority 200` is not seen; each `[[route]]` entry shows the route's role for this node
  (`aven` or `recipient`), its kind (`subnet` or `exit`), and whether it
  is currently active.
- **`karst aven exit list`** — every currently offered exit route, with
  its `name` (for example `aven-demo-exit-or`, when control sends one), and
  whether it is the one this device has consented to. `selected_offered`
  reports whether the selected route ID is still among them — `false` is
  the operator-visible sign of the dormant, dangling consent described in
  the Recovery table above (§4), clearable with `karst aven exit disable`.
- **`nft list table inet karst_routes`** (root) — the aven's own live
  forwarding and NAT rules, including per-rule packet/byte counters. A table
  that is empty or missing on a node whose own `karst status` reports it as
  an active aven is the signature of the routing bug this feature's own
  W7 integration work found and fixed: `Routes::wanted` installing a tunnel
  route over a prefix the node's own aven forwarding already depended on
  reaching by a real interface, silently destroying that interface's kernel
  route. Worth checking first if forwarding is reported ready but traffic is
  not actually moving. The same per-route egress and ingress counters are
  also available without root or host access, via the console's NOC view or
  `GET /noc/components` (issues #281, #371, #372, "Per-route throughput" in
  `admin-console.md`) — this manual path stays useful mainly for an
  operator without console access.
- **`ip route show`** on a recipient — a subnet route appears as a normal
  route over the tunnel interface; a consented default route appears in a
  dedicated policy-routing table rather than the main table (`ip rule show`
  lists the priority it is installed at), which is what keeps it from
  shadowing the host's own default route for control, estavelle, and TURN
  traffic.
- **`gateway_error` reports `another forward chain drops traffic
  karst_routes accepted`, or traffic simply vanishes at the aven** (the
  outbound leg's or the return leg's `karst_routes` counters climb while
  `ip -s link show karst0`'s `TX` counter or the masquerade rule's counter
  stays put). This is §1's missing allow rule (issues #345, #761), not a
  `karstd` bug: the chains the message names (or `nft list ruleset`'s
  `FORWARD` chains with `policy drop`) need an allow rule for the Karst
  interface, made persistent as §1 describes. If it worked before a reboot
  or Docker restart, a live-added rule was lost.
