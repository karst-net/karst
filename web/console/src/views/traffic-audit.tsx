// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { useState, type FormEvent } from "react";
import type { TrafficAuditPage } from "@karst-net/api-client";
import { EmptyState, Status } from "@karst-net/ui";
import { api, ApiError } from "../api";
import { formatBytes, Notice, Rows, useResource } from "../common";
import { describeDestination, exportName, formatSpan, hasDestination, hasHostName, hasQueryName, kindLabels, missingFrom, noFilters, periodFor, presets, queryFor, windowLength, type TrafficAuditKind, type TrafficAuditQuery } from "../traffic-audit";

type Result = { query: TrafficAuditQuery; page: TrafficAuditPage };

const failure = (error: unknown) => error instanceof ApiError && error.status === 403
  ? "Only this account's owners and administrators can read traffic audit records."
  : (error as Error).message;

const plural = (count: number, noun: string) => `${count} ${noun}${count === 1 ? "" : "s"}`;

/** ADR-0082. Nothing is loaded until it is asked for: each read is itself
 *  recorded in the audit log, so opening the page must not count as one. */
export function TrafficAudit() {
  const [filters, setFilters] = useState(noFilters);
  const [period, setPeriod] = useState({ choice: "day", from: "", to: "" });
  const [result, setResult] = useState<Result>();
  const [message, setMessage] = useState<string>();
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  // Avens that have reported, for the filter. Estavelles come from the registry.
  const [avens, setAvens] = useState<string[]>([]);
  // Names only. Without them the page still works, with IDs.
  const nodes = useResource(async () => {
    const found = await api.nodes();
    while (found.next_cursor) {
      const next = await api.nodes(found.next_cursor);
      found.items.push(...next.items);
      found.next_cursor = next.next_cursor;
    }
    return found.items;
  });
  const estavelles = useResource(api.estavelles);

  const nodeName = (id: string) => nodes.value?.find((node) => node.handle === id)?.name;
  const estavelleName = (id: string) => { const found = estavelles.value?.find((item) => item.id === id); return found && (found.tls_server_name || found.address); };
  const reporterName = (type: string, id: string) => (type === "aven" ? nodeName(id) : estavelleName(id)) ?? id;

  const run = async (action: () => Promise<string>) => {
    setBusy(true); setError(undefined); setMessage(undefined);
    try { setMessage(await action()); } catch (caught) { setError(failure(caught)); } finally { setBusy(false); }
  };
  const search = (event: FormEvent) => {
    event.preventDefault();
    void run(async () => {
      const query = queryFor(periodFor(period.choice, period.from, period.to), filters);
      // A failed search must not leave the previous one's records on screen.
      setResult(undefined);
      const page = await api.trafficAudit(query);
      setResult({ query, page });
      const reported = page.reporters.filter((reporter) => reporter.reporter_type === "aven").map((reporter) => reporter.reporter_id);
      setAvens((known) => [...new Set([...known, ...reported])]);
      return page.next_cursor ? `Showing the latest ${page.records.length} records.` : `Found ${plural(page.records.length, "record")}.`;
    });
  };
  const more = ({ query, page }: Result) => run(async () => {
    const next = await api.trafficAudit(query, page.next_cursor);
    const records = [...page.records, ...next.records];
    setResult({ query, page: { ...next, records } });
    return next.next_cursor ? `Showing the latest ${records.length} records.` : `Showing all ${records.length} records.`;
  });
  const save = (query: TrafficAuditQuery, format: "json" | "csv") => run(async () => {
    const url = URL.createObjectURL(await api.trafficAuditExport(query, format));
    Object.assign(document.createElement("a"), { href: url, download: exportName(query, format) }).click();
    URL.revokeObjectURL(url);
    return `Exported every matching record as ${format.toUpperCase()}.`;
  });

  const setKind = (kind: string) => setFilters({
    ...filters, kind,
    ...(hasDestination(kind) ? {} : { destination_ip: "", destination_port: "" }),
    ...(hasHostName(kind) ? {} : { sni_host: "" }),
    ...(hasQueryName(kind) ? {} : { dns_name: "" }),
  });
  const text = (key: "destination_ip" | "destination_port" | "sni_host" | "dns_name") => ({ value: filters[key], onChange: (event: { target: { value: string } }) => setFilters({ ...filters, [key]: event.target.value }) });

  return <section>
    <h2>Traffic audit</h2>
    <p className="lede">Which devices used your Estavelles and Avens, how much and when, and the destinations they reached where an access grant asks for that. Only owners and administrators can read this. Every search and export is recorded in the audit log.</p>
    <form className="traffic-filters" onSubmit={search}>
      <label>Period<select value={period.choice} onChange={(event) => setPeriod({ ...period, choice: event.target.value })}>
        {presets.map((preset) => <option key={preset.id} value={preset.id}>{preset.label}</option>)}
        <option value="custom">Custom</option>
      </select></label>
      {period.choice === "custom" && <>
        <label>From<input type="datetime-local" required value={period.from} onChange={(event) => setPeriod({ ...period, from: event.target.value })} /></label>
        <label>To<input type="datetime-local" required value={period.to} onChange={(event) => setPeriod({ ...period, to: event.target.value })} /></label>
      </>}
      <label>Device<select value={filters.node_id} onChange={(event) => setFilters({ ...filters, node_id: event.target.value })}>
        <option value="">All devices</option>
        {nodes.value?.map((node) => <option key={node.handle} value={node.handle}>{node.name}</option>)}
      </select></label>
      <label>Reported by<select value={filters.reporter_id} onChange={(event) => setFilters({ ...filters, reporter_id: event.target.value })}>
        <option value="">All Estavelles and Avens</option>
        {estavelles.value?.map((item) => <option key={item.id} value={item.id}>{estavelleName(item.id)} (Estavelle)</option>)}
        {avens.map((id) => <option key={id} value={id}>{nodeName(id) ?? id} (Aven)</option>)}
      </select></label>
      <label>Record type<select value={filters.kind} onChange={(event) => setKind(event.target.value)}>
        <option value="">All types</option>
        {(Object.keys(kindLabels) as TrafficAuditKind[]).map((kind) => <option key={kind} value={kind}>{kindLabels[kind]}</option>)}
      </select></label>
      <label>Destination address<input placeholder="10.20.0.5" disabled={!hasDestination(filters.kind)} {...text("destination_ip")} /></label>
      <label>Destination port<input type="number" min={1} max={65535} placeholder="443" disabled={!hasDestination(filters.kind)} {...text("destination_port")} /></label>
      <label>Host name<input placeholder="www.example.com" disabled={!hasHostName(filters.kind)} {...text("sni_host")} /></label>
      <label>DNS query name<input placeholder="payroll.internal" disabled={!hasQueryName(filters.kind)} {...text("dns_name")} /></label>
      <button type="submit" className="primary" disabled={busy}>Search</button>
    </form>
    {error && <p role="alert">{error}</p>}
    <Notice message={busy ? "Loading traffic audit records…" : message} />
    {result && <Results result={result} busy={busy} reporterName={reporterName} nodeName={nodeName} onMore={() => void more(result)} onExport={(format) => void save(result.query, format)} />}
  </section>;
}

function Results({ result: { query, page }, busy, reporterName, nodeName, onMore, onExport }: { result: Result; busy: boolean; reporterName: (type: string, id: string) => string; nodeName: (id: string) => string | undefined; onMore: () => void; onExport: (format: "json" | "csv") => void }) {
  const showsHosts = query.kind === "aven_exit_flow" || query.sni_host !== undefined || page.records.some((record) => record.kind === "aven_exit_flow");
  const showsNames = query.dns_name !== undefined || page.records.some((record) => record.dns_name);
  const expired = Date.parse(page.start) > Date.parse(query.start);
  return <>
    <h3>Completeness</h3>
    {expired && <p>Records from before {new Date(page.start).toLocaleString()} have been deleted, because the server keeps them for a limited time.</p>}
    <Coverage page={page} reporterName={reporterName} />

    <h3>Records</h3>
    {showsNames && <p>A DNS query name is what a device asked one of your own resolvers for, not what the resolver answered, and only plain DNS over UDP through an Aven's subnet route has one. A device that uses another resolver, or encrypted DNS, does not appear here.</p>}
    {showsHosts && <p>This is not a complete list of the sites someone visited. HTTP/3 and other traffic that is not TLS over TCP has no host name, and with Encrypted Client Hello the name can be the provider's. The device's software supplies the name and can send a false one. One web page can contact many hosts.</p>}
    {page.records.length === 0
      ? <EmptyState title="No matching records">Check completeness above before reading this as no traffic. Usage is recorded only where an Estavelle or Aven has reporting turned on, and destinations only where an access grant also asks for them.</EmptyState>
      : <>
        <div className="actions">
          <button disabled={busy} onClick={() => onExport("json")}>Export JSON</button>
          <button disabled={busy} onClick={() => onExport("csv")}>Export CSV</button>
        </div>
        <p>An export has every matching record, not only those shown. Only JSON includes the missing periods.</p>
        <Rows head={<><th>When</th><th>Device</th><th>Type</th><th>Destination</th><th>From device</th><th>To device</th><th>Reported by</th></>}>
          {page.records.map((record, index) => <tr key={index}>
            <td>{formatSpan(record.first_seen ?? record.window_start, record.last_seen ?? record.window_end)}</td>
            <td>{nodeName(record.node_id) ?? <code>{record.node_id}</code>}</td>
            <td>{kindLabels[record.kind]}</td>
            <td>{record.sni_host && <>{record.sni_host}<br /></>}{record.dns_name && <>Looked up {record.dns_name}<br /></>}{describeDestination(record) ? <code>{describeDestination(record)}</code> : "Not recorded"}</td>
            <td title={`${record.bytes_in} bytes`}>{formatBytes(Number(record.bytes_in))}</td>
            <td title={`${record.bytes_out} bytes`}>{formatBytes(Number(record.bytes_out))}</td>
            <td>{reporterName(record.reporter_type, record.reporter_id)}</td>
          </tr>)}
        </Rows>
        {page.next_cursor && <button disabled={busy} onClick={onMore}>Load more</button>}
        <details><summary>How to read these records</summary><ul>
          <li>Do not add different types together. The bytes of a destination are also in the same device's Aven usage, and traffic to an Aven can also pass through an Estavelle.</li>
          <li>A destination record says that the device sent packets there, not that anything answered.</li>
          <li>Estavelle usage includes keepalives, so an idle device shows a little traffic. Devices that connect directly to each other do not appear there.</li>
          <li>The period selects by when the server received a report. After an outage, that can be much later than the traffic. Times are in your time zone.</li>
        </ul></details>
      </>}
  </>;
}

function Coverage({ page, reporterName }: { page: TrafficAuditPage; reporterName: (type: string, id: string) => string }) {
  const { reporters } = page;
  if (reporters.length === 0) return <p><Status state="warning" label="Nothing was reporting" /> No Estavelle or Aven reported in this period, so any traffic in it was not recorded.</p>;
  const rows = reporters.map((reporter) => ({ reporter, missing: missingFrom(reporter, page, windowLength(reporter.reporter_id, page.records)) }));
  const incomplete = rows.filter((row) => row.missing.length > 0).length;
  return <>
    <p>{incomplete === 0
      ? <><Status state="healthy" label="No missing reports" /> Traffic from the last few minutes can still be on its way: a report is sent when the time it covers ends.</>
      : <><Status state="warning" label="Some records are missing" /> {incomplete} of {plural(reporters.length, "reporter")} did not cover the whole period. Missing records do not mean there was no traffic.</>}</p>
    <Rows head={<><th>Reported by</th><th>Type</th><th>Reports cover</th><th>Missing</th></>}>
      {rows.map(({ reporter, missing }) => <tr key={reporter.reporter_id}>
        <td>{reporterName(reporter.reporter_type, reporter.reporter_id)}</td>
        <td>{reporter.reporter_type === "aven" ? "Aven" : "Estavelle"}</td>
        <td>{reporter.first_window_start && reporter.last_window_end ? formatSpan(reporter.first_window_start, reporter.last_window_end) : "Nothing received"}</td>
        <td>{missing.length === 0 ? "None" : <details open={missing.length <= 3}><summary>{plural(missing.length, "period")}{reporter.gaps_truncated && " or more"}</summary><ul>
          {missing.map((gap, index) => <li key={index}>{formatSpan(gap.start, gap.end)}: {gap.reason}</li>)}
        </ul></details>}</td>
      </tr>)}
    </Rows>
  </>;
}
