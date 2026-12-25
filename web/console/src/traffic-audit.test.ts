// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { describe, expect, it } from "vitest";
import type { TrafficAuditRecord, TrafficAuditReporter } from "@karst-net/api-client";
import { describeDestination, exportName, missingFrom, noFilters, periodFor, queryFor, windowLength } from "./traffic-audit";

const period = { start: "2026-12-01T00:00:00Z", end: "2026-12-02T00:00:00Z" };

describe("periodFor", () => {
  it("ends a preset now", () => {
    expect(periodFor("day", "", "", Date.parse(period.end))).toEqual({ start: "2026-12-01T00:00:00.000Z", end: "2026-12-02T00:00:00.000Z" });
  });
  it("reads custom times as local time", () => {
    expect(periodFor("custom", "2026-12-01T10:00", "2026-12-01T11:30")).toEqual({ start: new Date(2026, 11, 1, 10).toISOString(), end: new Date(2026, 11, 1, 11, 30).toISOString() });
  });
  it("refuses what the server would", () => {
    expect(() => periodFor("custom", "", "2026-12-01T10:00")).toThrow("both");
    expect(() => periodFor("custom", "2026-12-01T10:00", "2026-12-01T10:00")).toThrow("after");
    expect(() => periodFor("custom", "2026-10-01T10:00", "2026-12-01T10:00")).toThrow("31 days");
  });
});

describe("queryFor", () => {
  const filled = { ...noFilters, node_id: " n1 ", destination_ip: "10.0.0.5", destination_port: "443", sni_host: "a.example" };
  it("sends only filters that are set", () => {
    expect(queryFor(period, noFilters)).toEqual(period);
    expect(queryFor(period, filled)).toEqual({ ...period, node_id: "n1", destination_ip: "10.0.0.5", destination_port: "443", sni_host: "a.example" });
  });
  it("drops filters that the kind of record cannot match", () => {
    expect(queryFor(period, { ...filled, kind: "aven_usage" })).toEqual({ ...period, node_id: "n1", kind: "aven_usage" });
    expect(queryFor(period, { ...filled, kind: "aven_subnet_flow" })).not.toHaveProperty("sni_host");
    const named = { ...noFilters, dns_name: "payroll.internal" };
    expect(queryFor(period, { ...named, kind: "aven_subnet_flow" })).toEqual({ ...period, kind: "aven_subnet_flow", dns_name: "payroll.internal" });
    expect(queryFor(period, { ...named, kind: "aven_exit_flow" })).not.toHaveProperty("dns_name");
  });
});

describe("missingFrom", () => {
  const reporter = (changes: Partial<TrafficAuditReporter>): TrafficAuditReporter => ({ reporter_type: "aven", reporter_id: "a", first_window_start: "2026-11-30T23:56:00Z", last_window_end: "2026-12-01T23:58:00Z", gaps: [], gaps_truncated: false, ...changes });
  it("is empty for a reporter that covered the period", () => {
    expect(missingFrom(reporter({}), period)).toEqual([]);
    // Hourly reports: the last one can be nearly an hour old.
    expect(missingFrom(reporter({ first_window_start: "2026-12-01T00:30:00Z", last_window_end: "2026-12-01T23:02:00Z" }), period)).toEqual([]);
  });
  it("covers the whole period when nothing was received", () => {
    expect(missingFrom(reporter({ first_window_start: null, last_window_end: null }), period)).toEqual([{ ...period, reason: "no report received; reporting may not be turned on" }]);
  });
  it("adds a late start and a silent end, which the server does not list as gaps", () => {
    const gap = { start: "2026-12-01T10:00:00Z", end: "2026-12-01T10:05:00Z", reasons: ["not_received" as const, "clock" as const] };
    const missing = missingFrom(reporter({ first_window_start: "2026-12-01T09:00:00Z", last_window_end: "2026-12-01T12:00:00Z", gaps: [gap] }), period);
    expect(missing.map(({ start, end }) => [start, end])).toEqual([[period.start, "2026-12-01T09:00:00Z"], [gap.start, gap.end], ["2026-12-01T12:00:00Z", period.end]]);
    expect(missing[1].reason).toBe("no report received; its clock changed, so times are approximate");
  });
});

it("notices a silent reporter sooner when its reports are short", () => {
  const record = (reporter_id: string, minutes: number) => ({ reporter_id, window_start: "2026-12-01T00:00:00Z", window_end: new Date(Date.parse("2026-12-01T00:00:00Z") + minutes * 60_000).toISOString() }) as TrafficAuditRecord;
  const records = [record("a", 5), record("a", 2), record("b", 600)];
  expect(windowLength("a", records)).toBe(5 * 60_000);
  expect(windowLength("b", records)).toBe(60 * 60_000);
  expect(windowLength("c", records)).toBe(60 * 60_000);
  const reporter: TrafficAuditReporter = { reporter_type: "aven", reporter_id: "a", first_window_start: period.start, last_window_end: "2026-12-01T23:20:00Z", gaps: [], gaps_truncated: false };
  expect(missingFrom(reporter, period)).toEqual([]);
  expect(missingFrom(reporter, period, windowLength("a", records))).toHaveLength(1);
});

it("describes destinations", () => {
  const to = (destination_ip: string, destination_port: number, protocol: number) => describeDestination({ destination_ip, destination_port, protocol } as TrafficAuditRecord);
  expect(to("10.0.0.5", 443, 6)).toBe("10.0.0.5:443 TCP");
  expect(to("2001:db8::1", 443, 17)).toBe("[2001:db8::1]:443 UDP");
  expect(to("10.0.0.5", 0, 1)).toBe("10.0.0.5 ICMP");
  expect(to("10.0.0.5", 0, 47)).toBe("10.0.0.5 IP protocol 47");
  expect(describeDestination({} as TrafficAuditRecord)).toBe("");
});

it("names an export after its period", () => {
  expect(exportName(period, "csv")).toBe("karst-traffic-audit-2026-12-01-to-2026-12-02.csv");
});
