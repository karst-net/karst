<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Traffic audit: who used your Estavelles and Avens

An account's owners and administrators can see which nodes used an Estavelle or
an Aven, how many bytes each one sent and received, and when. It is off until
the operator of that Estavelle or Aven turns it on. The design is
[ADR-0082](../adr/0082-aven-estavelle-traffic-and-usage-audit-logging.md); this
page covers the part of it that exists.

| ADR-0082 record | Available |
| --- | --- |
| Per-node Estavelle usage | Yes |
| Per-node Aven usage | Yes |
| Destinations through a subnet-router or exit Aven | No |

**No destinations, names or content are recorded.** An Estavelle does see which
node each packet is for, and an Aven sees every destination, but neither is
reported.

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

## Retention

The control server deletes records 90 days after receiving them. Set
`KARST_TRAFFIC_AUDIT_RETENTION_DAYS` to a whole number from 1 to 365 to change
that. A value outside that range stops the server from starting. Shortening the
period deletes older records within an hour.

## Read it

Only owners and administrators can. Auditors, NOC users and advisors cannot,
although they can read the audit log.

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
- `reporter_type` in each record is `estavelle` or `aven`.
- `limit` and `cursor` page through it.
- `/traffic-audit/export` takes `format=json` or `format=csv` and returns the
  whole period.

Every read adds a `traffic_audit.query` or `traffic_audit.export` entry to the
audit log, naming the user, the period and the filters. If that entry cannot be
written, the read is refused.

## Read it correctly

**Check `reporters` before concluding that a node was idle.** It lists the first
and last report of each Estavelle and Aven in the period, and every gap:

| Reason | Meaning |
| --- | --- |
| `not_received` | No report covers this time. The reporter was stopped, was an Aven without routes, or its reports have not arrived yet. |
| `unclean_restart` | It stopped without saving its last counts, so up to one window of usage before this is lost. |
| `clock` | Its clock was changed, so times are approximate. |
| `rejected_batch` | The server refused an earlier report, so its records are missing. The server log says why. |

A reporter whose `last_window_end` is well before `end` has stopped reporting.
The CSV export has records only, so use JSON when completeness matters.

**Do not add an Estavelle's numbers to an Aven's.** Traffic to an Aven that
travels through an Estavelle is counted by both.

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

## When the control server is unreachable

Forwarding continues, and reports stay on disk until the server is back. The
directory holds up to 1,024 reports, or about three and a half days at the
default window. Beyond that nothing is lost, but the counts are merged into one
long window that is written once there is room.

A stopping Estavelle or Aven saves its last report and spends a few seconds
delivering it. With temporary storage, such as a container without a volume,
whatever it could not deliver by then is lost.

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
