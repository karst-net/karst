// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import type { Flow } from "@karst-net/api-client";

export type AccessGrant = {
  id: string; name: string; source_groups: string[]; target_groups?: string[];
  target_nodes?: string[]; aven?: string; networks?: string[]; ports: string; ssh?: boolean; audit?: boolean;
};
export type AccessDocument = {
  groups?: Record<string, string[]>; groupBindings?: Record<string, string>;
  grants?: AccessGrant[]; acls?: Array<{ action: string; src: string[]; dst: string[] }>;
  ssh?: Array<{ action: string; src: string[]; dst: string[] }>;
  tagOwners?: Record<string, string[]>;
};

/** The grants and routes that the server keeps for an Estavelle's internet
 *  egress. It refuses changes to them, except to a grant's `audit`. */
export const managedExitPrefix = "estavelle-exit-";
export const isManagedExit = (id: string) => id.startsWith(managedExitPrefix);

export const networkName = (network: string) => network === "0.0.0.0/0" ? "Internet (IPv4)" : network === "::/0" ? "Internet (IPv6)" : network;

/** One line of the server's preview of a policy change. */
export function describeFlow(flow: Flow, deviceName: (handle: string) => string) {
  // A handle is base64, so it can contain a slash but cannot end in "/24".
  const isNetwork = /^[0-9a-f.:]+\/\d{1,3}$/i.test(flow.destination);
  const destination = isNetwork ? networkName(flow.destination) : flow.destination === "*" ? "every device" : deviceName(flow.destination);
  const ports = flow.ports === "0-65535" ? "all ports" : `${/^\d+$/.test(flow.ports) ? "port" : "ports"} ${flow.ports}`;
  return `${deviceName(flow.source)} to ${destination}, ${ports}${flow.aven ? `, only through ${deviceName(flow.aven)}` : ""}`;
}

const recordingScope = (grant?: AccessGrant) => grant?.audit ? JSON.stringify([grant.source_groups, grant.networks, grant.ports, grant.aven]) : undefined;

/** Grants whose destinations a change starts, alters or stops recording. The
 *  server's preview lists connections only, and recording changes none. */
export function recordingChanges(before: AccessDocument, after: AccessDocument) {
  const old = new Map((before.grants ?? []).map(grant => [grant.id, grant]));
  const current = new Map((after.grants ?? []).map(grant => [grant.id, grant]));
  return {
    recorded: [...current.values()].filter(grant => grant.audit && recordingScope(grant) !== recordingScope(old.get(grant.id))),
    stopped: [...old.values()].filter(grant => grant.audit && !current.get(grant.id)?.audit),
  };
}

// Preserve every legacy field. Editing one grant must never discard rules,
// tag ownership, or the absent-vs-empty SSH distinction.
export function withGrant(document: AccessDocument, grant: AccessGrant): AccessDocument {
  const grants = document.grants ?? [];
  return { ...document, ...((grant.ssh || grants.some(g => g.ssh)) && document.ssh === undefined ? { ssh: [] } : {}), grants: grants.some(g => g.id === grant.id) ? grants.map(g => g.id === grant.id ? grant : g) : [...grants, grant] };
}
export function withoutGrant(document: AccessDocument, id: string): AccessDocument {
  return { ...document, ...((document.grants ?? []).some(g => g.ssh) && document.ssh === undefined ? { ssh: [] } : {}), grants: (document.grants ?? []).filter(g => g.id !== id) };
}
