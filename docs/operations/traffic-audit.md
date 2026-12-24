<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Traffic audit: who used your Estavelles

An account's owners and administrators can see which nodes used an Estavelle,
how many bytes each one sent and received, and when. It is off until the
operator of the Estavelle turns it on. The design is
[ADR-0082](../adr/0082-aven-estavelle-traffic-and-usage-audit-logging.md); this
page covers the part of it that exists.

| ADR-0082 record | Available |
| --- | --- |
| Per-node Estavelle usage | Yes |
| Per-node Aven usage | No |
| Destinations through a subnet-router or exit Aven | No |

**No destinations, names or content are recorded.** An Estavelle does see which
node each packet is for, but that is not reported.

This is not billing data. It is separate from
[managed usage](relay-usage.md), can be used without it, and never affects what
an Estavelle forwards.

## Turn it on

Upgrade the control server first. It must publish account references in the
Estavelle's roster; until it does, reports carry none and no account can read
them.

Then add this to the Estavelle's configuration and restart it:

```toml
[traffic_audit]
spool_dir = "/var/lib/karst-estavelle/traffic-audit"
window_secs = 300
```

- `spool_dir` holds reports until the control server has stored them. The
  Estavelle creates it, readable only by its own user. Do not point it at
  `usage.spool_dir`. Keep it on storage that survives a restart.
- `window_secs` is how much time one report covers: 10 to 3600, 300 by default.
  Every node connected during a window adds one row, so 1,000 nodes add about
  288,000 rows a day at the default and five times that at 60.

Reports use the control channel, so `[telemetry]` must be configured with
`control_kem_pin` and `control_verify_pin`; an Estavelle that enrolled itself
already has both. Without them, or if the directory cannot be opened, the
Estavelle does not start. It needs a Unix host.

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
  Estavelle's clock.
- `node_id` and `estavelle_id` narrow the result. Percent-encode `node_id`,
  which can contain `+` and `/`.
- `limit` and `cursor` page through it.
- `/traffic-audit/export` takes `format=json` or `format=csv` and returns the
  whole period.

Every read adds a `traffic_audit.query` or `traffic_audit.export` entry to the
audit log, naming the user, the period and the filters. If that entry cannot be
written, the read is refused.

## Read it correctly

**Check `reporters` before concluding that a node was idle.** It lists each
Estavelle's first and last report in the period, and every gap:

| Reason | Meaning |
| --- | --- |
| `not_received` | No report covers this time. The Estavelle was stopped, or its reports have not arrived yet. |
| `unclean_restart` | It stopped without saving its last counts, so up to one window of usage before this is lost. |
| `clock` | Its clock was changed, so times are approximate. |
| `rejected_batch` | The server refused an earlier report, so its records are missing. The server log says why. |

An Estavelle whose `last_window_end` is well before `end` has stopped reporting.
The CSV export has records only, so use JSON when completeness matters.

**The numbers are an Estavelle's view of a node.** `bytes_in` is what it
received from the node and `bytes_out` is what it queued for it. Both include
frame headers and keepalives, so a connected but idle node shows a little
traffic. A packet between two nodes is counted for both: added up, node totals
are not the amount of user data carried. Packets dropped from a full queue are
still in `bytes_out`. Links between Estavelles are left out.

**A node that connects directly to its peers does not appear.** Only relayed
traffic passes through an Estavelle.

## When the control server is unreachable

The Estavelle keeps forwarding and keeps its reports on disk, then delivers
them when the server is back. The directory holds up to 1,024 reports, or about
three and a half days at the default window. Beyond that nothing is lost, but
the counts are merged into one long window that is written once there is room.

A stopping Estavelle spends up to five seconds delivering its last report. An
Estavelle with temporary storage, such as a container without a volume, loses
whatever it could not deliver by then.

## Records without an account

The Estavelle never learns which account a node belongs to. The server attaches
an opaque reference to each node in the roster, and the Estavelle returns it
with the node's usage. The server sets a record aside, visible to no account,
when that reference is missing or unknown, when the Estavelle does not carry
that account's traffic, or when the node belongs to a different account.

These are kept for the same period in `karst_traffic_audit_samples`, with an
empty `account_id` and the reason in `quarantine`. A few appear when auditing is
turned on before the roster carries references. A steady stream of
`account_not_served` or `account_conflict` deserves a look: it means an
Estavelle is reporting usage it should not have.
