// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import type { TrafficAuditGap, TrafficAuditRecord, TrafficAuditReporter } from "@karst-net/api-client";

export type TrafficAuditKind = TrafficAuditRecord["kind"];

export const kindLabels: Record<TrafficAuditKind, string> = {
  estavelle_usage: "Estavelle usage",
  aven_usage: "Aven usage",
  aven_subnet_flow: "Subnet destination",
  aven_exit_flow: "Internet destination",
};

/** Kinds of record that a filter can match. An empty kind means all of them. */
export const hasDestination = (kind: string) => kind === "" || kind === "aven_subnet_flow" || kind === "aven_exit_flow";
export const hasHostName = (kind: string) => kind === "" || kind === "aven_exit_flow";
export const hasQueryName = (kind: string) => kind === "" || kind === "aven_subnet_flow";

export type TrafficAuditFilters = { node_id: string; reporter_id: string; kind: string; destination_ip: string; destination_port: string; sni_host: string; dns_name: string };
export type Period = { start: string; end: string };
/** What was searched for. The period is fixed, so that later pages and an
 *  export cover the same records as the first page. */
export type TrafficAuditQuery = Period & Partial<TrafficAuditFilters>;

export const noFilters: TrafficAuditFilters = { node_id: "", reporter_id: "", kind: "", destination_ip: "", destination_port: "", sni_host: "", dns_name: "" };

const minute = 60_000;
const hour = 60 * minute;
const day = 24 * hour;
/** The server's limit. */
export const maxPeriodDays = 31;

export const presets = [
  { id: "hour", label: "Last hour", ms: hour },
  { id: "day", label: "Last 24 hours", ms: day },
  { id: "week", label: "Last 7 days", ms: 7 * day },
  { id: "month", label: `Last ${maxPeriodDays} days`, ms: maxPeriodDays * day },
] as const;

/** `from` and `to` are the values of datetime-local inputs, in local time. */
export function periodFor(choice: string, from: string, to: string, now = Date.now()): Period {
  const preset = presets.find((item) => item.id === choice);
  if (preset) return { start: new Date(now - preset.ms).toISOString(), end: new Date(now).toISOString() };
  const start = new Date(from).getTime();
  const end = new Date(to).getTime();
  if (Number.isNaN(start) || Number.isNaN(end)) throw new Error("Enter both a start and an end time.");
  if (end <= start) throw new Error("The end must be after the start.");
  if (end - start > maxPeriodDays * day) throw new Error(`Choose a period of at most ${maxPeriodDays} days.`);
  return { start: new Date(start).toISOString(), end: new Date(end).toISOString() };
}

/** Leaves out empty filters and those the chosen kind of record cannot match. */
export function queryFor(period: Period, filters: TrafficAuditFilters): TrafficAuditQuery {
  const query: TrafficAuditQuery = { ...period };
  for (const [key, raw] of Object.entries(filters) as Array<[keyof TrafficAuditFilters, string]>) {
    const value = raw.trim();
    if (!value) continue;
    if (key.startsWith("destination_") && !hasDestination(filters.kind)) continue;
    if (key === "sni_host" && !hasHostName(filters.kind)) continue;
    if (key === "dns_name" && !hasQueryName(filters.kind)) continue;
    query[key] = value;
  }
  return query;
}

const gapReasons: Record<TrafficAuditGap["reasons"][number], string> = {
  not_received: "no report received",
  unclean_restart: "stopped without saving its last counts",
  clock: "its clock changed, so times are approximate",
  rejected_batch: "an earlier report was refused, so its records are missing",
  destinations_omitted: "too many destinations to keep, so some are missing",
  unknown: "unknown reason",
};

export const describeGap = (gap: TrafficAuditGap) => gap.reasons.map((reason) => gapReasons[reason] ?? gapReasons.unknown).join("; ");

export type Missing = { start: string; end: string; reason: string };

/** How much time one report of a reporter covers, as far as its records show.
 *  An operator can set up to an hour, which is assumed when there are none. */
export function windowLength(reporterID: string, records: TrafficAuditRecord[]): number {
  const lengths = records.filter((record) => record.reporter_id === reporterID).map((record) => Date.parse(record.window_end) - Date.parse(record.window_start));
  return lengths.length === 0 ? hour : Math.min(hour, lengths.reduce((a, b) => Math.max(a, b)));
}

/** Where a reporter's records are incomplete within the period. The server
 *  lists the gaps between reports; one that began late or fell silent shows
 *  only in the times of its first and last report. */
export function missingFrom(reporter: TrafficAuditReporter, period: Period, window = hour): Missing[] {
  // A report arrives just after the time it covers, so one that is running is
  // never further behind than this.
  const longestSilence = window + 5 * minute;
  if (!reporter.first_window_start || !reporter.last_window_end) return [{ ...period, reason: "no report received; reporting may not be turned on" }];
  const missing = reporter.gaps.map((gap): Missing => ({ start: gap.start, end: gap.end, reason: describeGap(gap) }));
  if (Date.parse(reporter.first_window_start) - Date.parse(period.start) > longestSilence) {
    missing.unshift({ start: period.start, end: reporter.first_window_start, reason: "nothing received from before its first report" });
  }
  if (Date.parse(period.end) - Date.parse(reporter.last_window_end) > longestSilence) {
    missing.push({ start: reporter.last_window_end, end: period.end, reason: "nothing received since its last report" });
  }
  return missing;
}

const protocols: Record<number, string> = { 1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6" };

/** `10.0.0.5:443 TCP`. Port 0 stands for a protocol without ports. */
export function describeDestination(record: TrafficAuditRecord): string {
  if (record.destination_ip === undefined || record.protocol === undefined) return "";
  const protocol = protocols[record.protocol] ?? `IP protocol ${record.protocol}`;
  if (!record.destination_port) return `${record.destination_ip} ${protocol}`;
  const address = record.destination_ip.includes(":") ? `[${record.destination_ip}]` : record.destination_ip;
  return `${address}:${record.destination_port} ${protocol}`;
}

/** The end's date is left out when it is the start's. */
export function formatSpan(start: string, end: string): string {
  const from = new Date(start);
  const to = new Date(end);
  const until = from.toDateString() === to.toDateString() ? to.toLocaleTimeString() : to.toLocaleString();
  return from.getTime() === to.getTime() ? from.toLocaleString() : `${from.toLocaleString()} – ${until}`;
}

export const exportName = (query: Period, format: string) => `karst-traffic-audit-${query.start.slice(0, 10)}-to-${query.end.slice(0, 10)}.${format}`;
