<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# ADR-0070: Overlay IPv4 pool — CGNAT by default, operator-configurable

- **Status:** Accepted (amended by the #586 addendum below)
- **Date:** 2026-12-02
- **Deciders:** Project owner
- **Related:** [#585](https://github.com/karst-net/karst/issues/585), [#509](https://github.com/karst-net/karst/issues/509), [#586](https://github.com/karst-net/karst/issues/586)

---

## Context

Every account gets one IPv4 /16 for its overlay, drawn at random when the
account is created. Until now that /16 always came from RFC 6598's
`100.64.0.0/10`, a choice inherited from NetBird.

That range is crowded. Tailscale, Headscale, NetBird and NordVPN Meshnet
address nodes from it. Cloudflare WARP and Twingate use `100.96.0.0/12`, and
Zscaler ZPA's synthetic IPs default to `100.64.0.0/16`. Tailscale's default
netfilter mode also installs

```
ip saddr 100.64.0.0/10 iifname != "tailscale0" counter drop
```

so on a Linux host running Tailscale, every Karst packet from a CGNAT-range
account is dropped before it reaches the host. Karst's counters show nothing
wrong (#509, #585).

No range is free of conflicts:

| Candidate | Collides with |
|---|---|
| `100.64.0.0/10` | Tailscale/Headscale/NetBird/Meshnet; WARP and Twingate in `100.96.0.0/12` |
| `10.0.0.0/16`–`10.10.0.0/16` | home routers, OpenVPN's `10.8.0.0/24`, ProtonVPN `10.2.0.0/16`, NordLynx `10.5.0.2` |
| `10.64.0.0/10` | Mullvad |
| `10.42.0.0/15`, `10.96.0.0/12`, `10.244.0.0/16` | k3s, Kubernetes service and pod defaults |
| `10.128.0.0/9` | GCP auto-mode VPCs |
| `172.16.0.0/12` | Docker networks, WARP's `172.16.0.2`, OpenVPN Access Server's `172.27.224.0/20` |
| `198.18.0.0/15` | Clash/Surge fake-IP mode; only two /16s |
| Public space (e.g. `100.0.0.0/10`) | real internet hosts, which the overlay would shadow |

A conflict is hard to undo for the account involved. `Network.Net` is
persisted and baked into ACLs, DNS and routes, so moving an account means
re-addressing every peer. The inherited NetBird account settings API
(`PUT /api/accounts/{id}`, `settings.network_range`) can already do that
server-side, but `karstd` sets its interface address only when it starts. A
node re-addressed by the server keeps sending from its old address, and
breaks until `karstd` restarts. That makes the API unsafe on a live account
today; #586 tracks fixing it.

## Decision

1. **The default pool stays `100.64.0.0/10`.** The usual host runs one
   overlay, and CGNAT space can't collide with a LAN or cloud VPC, which is
   the more common conflict. The /16 holding the DNS stub (`100.100.100.100`)
   is still never allocated.
2. **Operators can replace the pool server-wide** with
   `KARST_OVERLAY_IPV4_POOL`: comma-separated IPv4 CIDRs, each /16 or wider.
   A new account gets a random /16 from it. A malformed value stops
   `karst-control` from starting, because falling back to the default would
   put the first account exactly where the operator asked it not to go, and
   it would stay there. A pool that overlaps `100.64.0.0/10` logs a warning.
3. **It's meant to be set at first configuration.** The bootstrap account is
   created on first start, so the variable must be set before then. Deployment
   templates (compose, Nomad, the systemd `control.env`) carry it, empty by
   default. For a Tailscale-coexisting deployment, the docs suggest
   `10.16.0.0/12`, which none of the products above use by default.
4. **Existing accounts never move.** Changing the variable affects only
   accounts created afterwards.

Choosing a CIDR per account or per domain (in the API and the console's
first-run view, within operator-set limits) is #586.

### Alternatives rejected

- **A new non-CGNAT default (a curated 10.x pool).** It fixes Tailscale but
  swaps a rare VPN conflict for a more common LAN/VPC one. Every 10.x
  neighbourhood is claimed by someone (see the table), so no default helps
  everyone. Operators who know their layout should choose.
- **A pool inside `100.64.0.0/10` that avoids Tailscale's usual addresses.**
  Tailscale drops the whole /10, not just the addresses it assigns.
- **Public 100.x space outside the /10.** It shadows real hosts for every
  peer.
- **Installing a firewall accept rule from `karstd`.** It's still worth doing
  for existing accounts, but it means writing into another product's firewall
  layout, and it can't work where Karst doesn't own the host firewall (ufw,
  firewalld, managed hosts). It doesn't replace a non-colliding range.

---

## Consequences

### Positive

- Tailscale coexistence takes one variable at deploy time instead of a
  hand-maintained, reboot-fragile firewall rule on every host.
- Nothing changes for deployments that don't set the variable, or for
  existing accounts.

### Negative

- With the default, coexistence with Tailscale still fails out of the box. The
  troubleshooting table (GETTING-STARTED §12) and the deployment templates
  point at the variable.
- **Hard to undo per account:** an account created under the wrong pool can
  only move through the inherited settings API, which leaves every enrolled
  node broken until `karstd` restarts. Making that move safe is #586.
  *(Resolved by the addendum below.)*
- Pool entries narrower than /16 are rejected; per-account size stays /16.

### Reconsider if

- Most deployments end up setting the variable, which would justify a
  different default.
- Re-addressing a live account becomes safe (#586). Then the default matters
  less, because a wrong pick can be fixed.

---

## Addendum (2026-12-02, #586): admins choose the range; nodes follow live

The decision above stands: the default pool is still `100.64.0.0/10`, and
`KARST_OVERLAY_IPV4_POOL` still sets where new accounts start. Three things
change.

1. **An account admin can choose the account's range.** The console's
   first-run wizard has an "Overlay address range" step, and Settings has the
   same control. Both use `GET`/`PUT /api/karst/v1/overlay-network`, which
   merges the change into the account's settings server-side and calls the
   inherited `UpdateAccountSettings`. Its permission check, peer
   re-addressing and netmap push are unchanged. Owner or admin only.
2. **The operator bounds the choice.** `KARST_OVERLAY_IPV4_ALLOWED`
   (comma-separated IPv4 CIDRs, defaulting to the pool as written) lists the
   ranges an account may move into. A chosen range must lie entirely inside
   one of them. The check lives in `UpdateAccountSettings` itself, so it binds
   the inherited `PUT /api/accounts/{id}` as well; before this, that API
   accepted public address space. Ranges are /28 or wider and must have room
   for every enrolled device.
3. **`karstd` follows a re-address without a restart.** On a netmap whose
   addresses differ from the running ones, it adds the new address (with its
   on-link route) before removing the old, on Linux (netlink
   `RTM_NEWADDR`/`RTM_DELADDR`), macOS `utun` (`ifconfig … alias`/`-alias`),
   Windows (`Create`/`DeleteUnicastIpAddressEntry`) and the userspace stack.
   Its status output and discovery now report the live addresses, which is
   also what the macOS Network Extension re-derives its tunnel settings from.
   Packet filtering, gateway rules and routes already rebuilt from each new
   netmap. A re-address still drops open connections between devices; they
   reconnect on their new addresses.

Two accounts may still share a /16. Accounts are isolated from each other, so
an overlap is harmless today. It would matter only if cross-account routing
ever exists, and that would need its own decision.

### Consequences of the addendum

- A wrong pick is now recoverable for any account, so the default matters
  less. That weakens the case for changing it (see "Reconsider if").
- The userspace stack now holds up to four addresses (smoltcp
  `iface-max-addr-count-4`) so a node can hold both while it moves. A full
  address list is now an error instead of silently dropping the address.
