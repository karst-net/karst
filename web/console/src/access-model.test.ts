// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { describeFlow, isManagedExit, managedExitPrefix, recordingChanges, withGrant, withoutGrant, type AccessDocument, type AccessGrant } from "./access-model";
const grant: AccessGrant = { id: "one", name: "Engineering web", source_groups: ["stable-id"], target_groups: ["servers"], ports: "443" };

test("grant edits preserve legacy rules, memberships, bindings and empty SSH gate", () => {
  const legacy: AccessDocument = { groups: {"group:old": ["legacy-user"]}, groupBindings: {"group:old": "stable-id"}, acls: [{action:"accept",src:["*"],dst:["server:80"]}], ssh: [], tagOwners: {"tag:prod":["owner"]} };
  const added = withGrant(legacy,grant);
  expect(added).toEqual({...legacy,grants:[grant]});
  expect(withGrant(added,{...grant,name:"Renamed"}).grants).toHaveLength(1);
  expect(withoutGrant(added,"one")).toEqual({...legacy,grants:[]});
  expect(legacy.grants).toBeUndefined();
  expect(JSON.parse(JSON.stringify(added)).ssh).toEqual([]);
});

test("removing the last SSH grant preserves the additional deny-by-default gate", () => {
  const doc = withGrant({}, { ...grant, ports: "22", ssh: true });
  expect(doc.ssh).toEqual([]);
  expect(withoutGrant(doc,grant.id).ssh).toEqual([]);
  expect(withGrant(doc,{...grant,ssh:false}).ssh).toEqual([]);
});

test("recording changes name what starts, changes and stops being recorded", () => {
  const subnet: AccessGrant = { id: "subnet", name: "Payroll", source_groups: ["g"], networks: ["10.0.0.0/24"], ports: "443" };
  const audited = { ...subnet, audit: true };
  const ids = (before: AccessDocument, after: AccessDocument) => { const { recorded, stopped } = recordingChanges(before, after); return [recorded.map(g => g.id), stopped.map(g => g.id)]; };
  expect(ids({ grants: [subnet] }, { grants: [audited] })).toEqual([["subnet"], []]);
  expect(ids({}, { grants: [audited, grant] })).toEqual([["subnet"], []]);
  expect(ids({ grants: [audited] }, { grants: [{ ...audited, networks: ["10.0.0.0/8"] }] })).toEqual([["subnet"], []]);
  expect(ids({ grants: [audited] }, { grants: [{ ...audited, name: "Renamed" }] })).toEqual([[], []]);
  expect(ids({ grants: [audited] }, { grants: [subnet] })).toEqual([[], ["subnet"]]);
  expect(ids({ grants: [audited] }, {})).toEqual([[], ["subnet"]]);
});

// The console once kept names that the server had changed, and its mock API hid
// that. These read the server's own source.
const server = (path: string) => readFileSync(new URL(`../../../server/management/internals/karst/${path}`, import.meta.url), "utf8");

test("grants have the fields that the server's policy schema has", () => {
  const every: Required<AccessGrant> = { ...grant, target_nodes: [], aven: "", networks: [], ssh: false, audit: false, target_groups: [] };
  const line = server("policy/schema.go").split("\n").find(text => text.trim().startsWith('"grants":'));
  const schema = JSON.parse(`{${line!.trim().replace(/,$/, "")}}`) as { grants: { items: { properties: Record<string, unknown> } } };
  expect(Object.keys(every).sort()).toEqual(Object.keys(schema.grants.items.properties).sort());
});

test("managed exits are recognized by the server's prefix", () => {
  const source = server("estavelleservice/access.go");
  expect(source).toContain(`policy.Grant{ID: "${managedExitPrefix}" + service.ID`);
  expect(source).toContain(`fmt.Sprintf("${managedExitPrefix}%s-%d", service.ID, i)`);
  expect(isManagedExit(`${managedExitPrefix}eu`)).toBe(true);
  expect(isManagedExit("eu")).toBe(false);
});

test("a previewed connection reads as names, networks and ports", () => {
  const slashed = "jiz39/brF0v9wwPnznpb0z56t387p0Jg6F+nvVuEyDM=";
  const name = (handle: string) => ({ laptop: "Ana's laptop", [slashed]: "build server", exit: "Denver Aven" })[handle] ?? handle;
  const flow = { source: "laptop", destination: "10.77.5.0/24", protocol: "tcp", ports: "443" };
  expect(describeFlow(flow, name)).toBe("Ana's laptop to 10.77.5.0/24, port 443");
  expect(describeFlow({ ...flow, destination: "0.0.0.0/0", ports: "0-65535", aven: "exit" }, name)).toBe("Ana's laptop to Internet (IPv4), all ports, only through Denver Aven");
  expect(describeFlow({ ...flow, destination: "::/0", ports: "80-90" }, name)).toBe("Ana's laptop to Internet (IPv6), ports 80-90");
  expect(describeFlow({ ...flow, destination: slashed }, name)).toBe("Ana's laptop to build server, port 443");
  expect(describeFlow({ ...flow, destination: "*" }, name)).toBe("Ana's laptop to every device, port 443");
  expect(describeFlow({ ...flow, source: "gone" }, name)).toContain("gone to");
});
