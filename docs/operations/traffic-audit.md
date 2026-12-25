<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Traffic audit: who used your Estavelles and Avens

An account's owners and administrators can see which nodes used an Estavelle or
an Aven, how many bytes each one sent and received, and when. Where they ask for
it, they can also see which destinations each node reached. It is off until
the operator of that Estavelle or Aven turns it on. The design is
[ADR-0082](../adr/0082-aven-estavelle-traffic-and-usage-audit-logging.md); this
page covers the part of it that exists.

| ADR-0082 record | Available |
| --- | --- |
| Per-node Estavelle usage | Yes |
| Per-node Aven usage | Yes |
| Destinations through a subnet-router Aven | Yes, where a grant asks for it |
| Destinations through an exit Aven, with TLS host names | Yes, where a grant asks for it |
| DNS query names | Yes, for resolvers you mark as your own, through a subnet-router Aven |

**Usage records name no destinations, and nothing records content.** An Estavelle sees which node each packet is for, but never reports it.
An Aven sees every destination, but reports only those a policy grant
[asks for](#record-destinations).

This is not billing data. It is separate from
[managed usage](relay-usage.md), can be used without it, and never affects what
is forwarded.

## Turn it on

Upgrade the control server first, then change the configuration of each
Estavelle or Aven that should report. Both take the same two settings:

- `spool_dir` holds reports until the control server has stored them. It is
  created if needed, readable only by the user the program runs as. Do not
  share it with anything else, such as an Estavelle's `usage.spool_dir`. Keep
  it on storage that survives a restart.
- `window_secs` is how much time one report covers: 10 to 3600, 300 by default.
  A shorter window is more precise and stores proportionally more rows.

If the directory cannot be opened, the program does not start. Both need a Unix
host.

### On an Estavelle

Until the control server publishes account references in the roster, reports
carry none and no account can read them. Add this and restart the Estavelle:

```toml
[traffic_audit]
spool_dir = "/var/lib/karst-estavelle/traffic-audit"
window_secs = 300
```

Every node connected during a window adds one row, so 1,000 nodes add about
288,000 rows a day at the default window and five times that at 60.

Reports use the control channel, so `[telemetry]` must be configured with
`control_kem_pin` and `control_verify_pin`; an Estavelle that enrolled itself
already has both. Without them the Estavelle does not start.

### On an Aven

Add this to `karstd.toml` on the Aven and restart `karstd`:

```toml
[traffic_audit]
spool_dir = "/var/lib/karst/traffic-audit"
window_secs = 300
```

It needs a `[control]` section. All of the Aven's subnet and exit routes are
counted together. Every node that sent or received something through the Aven
during a window adds one row; idle nodes add none.

The setting has an effect only while the control server offers the node at least
one route to serve, so it can be put in place before the first route is. When
the last route is removed, the Aven reports what it had counted and stops. The
log says `reporting per-node usage` and `no longer an aven` at those points.

## Record destinations

Two people have to agree: the Aven's operator, by configuring
`[traffic_audit]` as above, and an administrator, by setting `audit` on a grant
in the account's policy:

```json
{
  "grants": [
    {
      "id": "payroll",
      "name": "Payroll servers",
      "source_groups": ["<group ID>"],
      "networks": ["10.20.0.0/24"],
      "ports": "443",
      "audit": true
    }
  ]
}
```

Every Aven that reports then records the addresses and ports the group's nodes
reach in `10.20.0.0/24` on port 443. Add `aven` to limit the grant, and so the
recording, to one Aven.

In the console, the same setting is **Record which destinations these groups
reach**, on a grant to Aven networks under **Groups & access**. A grant's `aven`
can be set only through the API.

- `audit` needs `networks`.
- It selects traffic and permits nothing by itself, but the grant it is on
  does. Traffic that matches the group, network and port is recorded even if
  another rule permitted it.
- Upgrade the control server before setting it: an older one refuses a policy
  with `audit`. An older Aven or device ignores it. The Aven then records no
  destinations, and the device shows its user nothing.
- **Tell your users.** `karst status` on each affected device lists the networks
  as `destinations_may_be_recorded_in`, whether or not an Aven there is
  configured to report. `karst aven exit list` and `karst aven exit use` say
  `destinations_may_be_recorded` of an exit. The Karst apps for macOS show both in
  their menu, and before asking for consent to an exit. A device does not
  know it again after a restart until it has reached the control server.

### Through an exit

Set `audit` on the grant that gives a group Internet access, the one whose
`networks` are `0.0.0.0/0` and `::/0`. The Aven then also records the host name
each TLS connection asks for. Recording web browsing is far more intrusive than
recording access to a subnet, so choose the groups with care, and check what the
law where your users are requires.

- Such a grant covers every address, so it also records the group's destinations
  in subnets. Name an `aven` that serves only the exit to avoid that.
- The grant of a managed exit service, `estavelle-exit-<service>`, can only be
  changed through its service, except for `audit`: use **Change recording** on
  that grant in the console, or set it in the policy. It is kept when the
  service changes, and off again if you remove the exit from the service.
- An older Aven, or an older control server, records nothing for an exit.

### Names looked up at your own resolvers

A subnet record of DNS traffic says only that a node asked a resolver
something. If you run that resolver, you can also record the names asked
for. Set `record_query_names` on its nameserver group, through
`/api/dns/nameservers`, or tick **We run these resolvers: record the names
looked up** on the group under **DNS** in the console. Only set it on
resolvers your organization operates, never on a public one.

A name is recorded only when all of these hold:

- The group's nameservers are plain DNS. A group with DNS-over-TLS nameservers
  cannot have the setting, because the Aven cannot read those queries.
- A grant with `audit` covers the resolver's address and port, and its network
  is not a default route. A resolver reached through an exit is never named.
- The node is in one of the group's distribution groups and in that grant.
- The Aven that carries the query reports destinations.

The name is the one in the query's question, over UDP only: queries over TCP
are recorded without a name. Each name a node asks one resolver in a window
is its own `aven_subnet_flow` record, with the name in `dns_name`. It is what
the node asked, not what the resolver answered, and nothing checks it.

`karst status` on each affected device lists those resolvers as
`dns_query_names_may_be_recorded_at`, and the Aven logs them when they change.
The Karst apps for macOS do not show them yet.

### How much is stored

Each address, port and protocol a node uses during a window adds one row, and
through an exit each host name does, as does each name looked up at a resolver
whose names are recorded. 100
nodes that each use 20 destinations in every window add 576,000 rows a day at
the default window. A longer `window_secs` stores fewer rows if nodes keep
using the same destinations.

## Retention

The control server deletes records 90 days after receiving them. Set
`KARST_TRAFFIC_AUDIT_RETENTION_DAYS` to a whole number from 1 to 365 to change
that. A value outside that range stops the server from starting. Shortening the
period deletes older records within an hour.

## Read it

Only owners and administrators can. Auditors, NOC users and advisors cannot,
although they can read the audit log.

In the console, open **Observe**, then **Traffic audit**, choose a period and
filters, and select **Search**. Nothing is read before that. Results begin with
what is missing from the period, and **Export JSON** or **Export CSV** saves
every matching record, not only those on screen.

The same from the API:

```sh
curl -H "Authorization: Token $TOKEN" \
  "https://control.example.com/api/karst/v1/traffic-audit?start=2026-12-01T00:00:00Z&end=2026-12-02T00:00:00Z"
```

- `start` and `end` select by when the **server received** a record and may be
  up to 31 days apart. After an outage, records arrive later than the traffic
  they describe: compare `window_start` and `window_end`, which are by the
  reporter's clock.
- `node_id` and `reporter_id` narrow the result. Percent-encode both: an Aven's
  `reporter_id` is its node ID, which can contain `+` and `/`.
- `kind` selects `estavelle_usage`, `aven_usage`, `aven_subnet_flow` or
  `aven_exit_flow`. The last two have a destination: `destination_ip` (one
  address) and `destination_port` narrow them, and `sni_host` (one exact host
  name) narrows `aven_exit_flow`. `dns_name` (one exact name) narrows
  `aven_subnet_flow` to the queries for it.
- `reporter_type` in each record is `estavelle` or `aven`.
- `limit` and `cursor` page through it.
- `/traffic-audit/export` takes `format=json` or `format=csv` and returns the
  whole period.

Every read adds a `traffic_audit.query` or `traffic_audit.export` entry to the
audit log, naming the user, the period and the filters. If that entry cannot be
written, the read is refused.

## Read it correctly

**Check `reporters` before concluding that a node was idle.** It lists the first
and last report of each Estavelle and Aven in the period, and every gap between
them. The console shows this under **Completeness**, where it also counts the
time before the first report and after the last as missing.

| Reason | Meaning |
| --- | --- |
| `not_received` | No report covers this time. The reporter was stopped, was an Aven without routes, or its reports have not arrived yet. |
| `unclean_restart` | It stopped without saving its last counts, so up to one window of usage before this is lost. |
| `clock` | Its clock was changed, so times are approximate. |
| `rejected_batch` | The server refused an earlier report, so its records are missing. The server log says why. |
| `destinations_omitted` | There were more destinations than the Aven keeps, so some are missing. Its usage records are complete. |

A reporter whose `last_window_end` is well before `end` has stopped reporting.
The CSV export has records only, so use JSON when completeness matters.

**Do not add an Estavelle's numbers to an Aven's.** Traffic to an Aven that
travels through an Estavelle is counted by both.

**Do not add `aven_subnet_flow` or `aven_exit_flow` to `aven_usage`.** The same
bytes are in both. Subtracting does not give the remaining traffic either: `aven_usage`
also counts packets without a destination record, such as those described
below.

**From an Estavelle, the numbers are its view of a node.** `bytes_in` is what it
received from the node and `bytes_out` is what it queued for it. Both include
frame headers and keepalives, so a connected but idle node shows a little
traffic. A packet between two nodes is counted for both: added up, node totals
are not the amount of user data carried. Packets dropped from a full queue are
still in `bytes_out`. Links between Estavelles are left out.

A node that connects directly to its peers does not appear, because only relayed
traffic passes through an Estavelle.

**From an Aven, the numbers are IP packets to and from its routes.** `bytes_in`
is what the node sent into a route the Aven serves, and `bytes_out` is what came
back. Tunnel overhead is left out, and so is traffic with the Aven itself. The
Aven counts a node's packets once Karst's own policy has allowed them, so
`bytes_in` includes packets that the host's firewall or routing then dropped.

**A destination record says that a node sent packets there, not that anything
answered.** `bytes_out` of zero usually means that nothing did. Connections to
the same address, port and protocol in one window are one record, from
`first_seen` to `last_seen`; through an exit, one for each host name. The
address is the one the node used. A subnet record has no host name, apart
from the [names looked up](#names-looked-up-at-your-own-resolvers) at your own
resolvers, so look names up yourself, and remember that they change.

**`sni_host` is not a list of the sites someone visited.**

- It is missing for HTTP/3, which browsers often use, for everything else that
  is not TLS over TCP, and for a connection that was open before recording
  began.
- With Encrypted Client Hello it is the name of the provider in front of the
  site, not the site.
- The client chooses it and the Aven does not check it, so a program can send a
  false one.
- One page loads from many hosts that its reader never chose.
- If a connection is still in its handshake when a window ends, those first
  bytes are in a record without a name. The same happens above 4,096 connections
  for one node, or 65,536 for the Aven.

DNS queries appear as traffic to the resolver, without the names asked for,
unless the resolver is [one of yours](#names-looked-up-at-your-own-resolvers).

These have no destination record:

- Connections opened from the far side towards a node. If one was already open
  when recording began, or had been silent for over two minutes, what the node
  sends is recorded as if it had contacted the other end.
- Data the far side sends on a connection that was silent for over two minutes,
  until the node sends something.
- Destinations beyond 4,096 for one node, or 65,536 for the Aven, in a window.
  A port scan can reach that; the window then has a `destinations_omitted` gap.

## When the control server is unreachable

Forwarding continues, and reports stay on disk until the server is back. The
directory holds up to 1,024 reports, or about three and a half days at the
default window. Beyond that nothing is lost, but the counts are merged into one
long window that is written once there is room.

A stopping Estavelle or Aven saves its last report and spends a few seconds
delivering it. With temporary storage, such as a container without a volume,
whatever it could not deliver by then is lost.

An Aven that is waiting for a very slow control server when it is stopped may
exit after five seconds without saving its last window. That shows as an
`unclean_restart` gap once it runs again.

An Aven that starts while the server is unreachable forwards on its cached
netmap, but does not know yet which account to report for. It keeps the counts
in memory until the server answers, and loses them if it stops first.

## Records without an account

Neither an Estavelle nor an Aven learns which account a node belongs to. The
server gives an Estavelle an opaque reference for each node in the roster, and
an Aven one for its own account; both return it with the usage. The server sets
a record aside, visible to no account, when that reference is missing or
unknown, when the reporter does not carry that account's traffic, or when the
node belongs to a different account.

These are kept for the same period in `karst_traffic_audit_samples`, with an
empty `account_id` and the reason in `quarantine`. A few appear when auditing is
turned on before the roster carries references. A steady stream of
`account_not_served` or `account_conflict` deserves a look: it means an
Estavelle or Aven is reporting usage it should not have.
