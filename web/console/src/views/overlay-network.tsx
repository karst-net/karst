// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { useState } from "react";
import { api } from "../api";
import { Failure, Notice, useResource } from "../common";

const cgnat = { base: ipv4ToNumber("100.64.0.0"), bits: 10 };

function ipv4ToNumber(address: string): number {
  return address.split(".").reduce((n, octet) => n * 256 + Number(octet), 0);
}

function numberToIPv4(n: number): string {
  return [24, 16, 8, 0].map((shift) => Math.floor(n / 2 ** shift) % 256).join(".");
}

function parseCIDR(cidr: string): { base: number; bits: number } | undefined {
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/.exec(cidr.trim());
  if (!match) return undefined;
  return { base: ipv4ToNumber(match[1]), bits: Number(match[2]) };
}

function overlapsCGNAT(cidr: string): boolean {
  const range = parseCIDR(cidr);
  if (!range) return false;
  const bits = Math.min(range.bits, cgnat.bits);
  const size = 2 ** (32 - bits);
  return Math.floor(range.base / size) === Math.floor(cgnat.base / size);
}

/** The first /16 of each allowed range that lies outside 100.64.0.0/10 —
 *  one click for the common "this account's devices also run Tailscale"
 *  case. Exported for tests. */
export function suggestionsOutsideCGNAT(allowed: string[]): string[] {
  const out: string[] = [];
  for (const cidr of allowed) {
    const range = parseCIDR(cidr);
    if (!range || range.bits > 16 || overlapsCGNAT(cidr)) continue;
    out.push(`${numberToIPv4(range.base)}/16`);
  }
  return out;
}

/** Shows the account's IPv4 overlay network and lets an owner or admin move
 *  it within the ranges the server operator allows. Used by the first-run
 *  wizard (where no device is enrolled yet, so nothing is re-addressed) and
 *  by Settings. */
export function OverlayNetworkForm({ canEdit, onSaved }: { canEdit: boolean; onSaved?: () => void }) {
  const network = useResource(api.overlayNetwork);
  const [draft, setDraft] = useState<string>();
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<string>();

  if (network.loading && !network.value) return <p>Loading overlay network…</p>;
  if (network.error) return <Failure message={network.error} retry={network.reload} />;
  const current = network.value;
  if (!current) return null;

  const value = draft ?? current.ipv4_network;
  const suggestions = suggestionsOutsideCGNAT(current.allowed_ranges).filter((s) => s !== current.ipv4_network);
  const save = async () => {
    const wanted = value.trim();
    if (wanted === current.ipv4_network) { setMessage("That is already this account's overlay network."); return; }
    if (current.peer_count > 0 && !confirm(`Move ${current.peer_count} enrolled device(s) to ${wanted}? Each gets a new address on its next netmap; open connections between devices will drop and reconnect.`)) return;
    setSaving(true); setMessage(undefined);
    try {
      const updated = await api.setOverlayNetwork(wanted);
      setDraft(undefined);
      setMessage(`Overlay network is now ${updated.ipv4_network}.`);
      network.reload();
      onSaved?.();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not change the overlay network.");
    } finally { setSaving(false); }
  };

  return <div>
    <p>Devices in this account are addressed from <code>{current.ipv4_network || "—"}</code>{current.peer_count > 0 ? ` (${current.peer_count} enrolled)` : ""}.</p>
    {overlapsCGNAT(current.ipv4_network) && <p className="lede">This is inside <code>100.64.0.0/10</code>, the range Tailscale, Headscale and NetBird also use. If devices in this account run one of them too, Tailscale's firewall will drop Karst traffic — choose a range outside it.</p>}
    {canEdit ? <>
      <form className="actions" onSubmit={(event) => { event.preventDefault(); void save(); }}>
        <input aria-label="Overlay network (CIDR)" value={value} disabled={saving} onChange={(event) => setDraft(event.target.value)} placeholder="10.16.0.0/16" />
        <button className="primary" type="submit" disabled={saving || value.trim() === current.ipv4_network}>{saving ? "Saving…" : "Use this range"}</button>
      </form>
      {suggestions.length > 0 && <div className="actions">
        <span className="lede">Outside Tailscale's range:</span>
        {suggestions.map((s) => <button type="button" key={s} disabled={saving} onClick={() => setDraft(s)}>{s}</button>)}
      </div>}
      <p className="lede">Allowed by this server: {current.allowed_ranges.map((r, i) => <span key={r}>{i > 0 && ", "}<code>{r}</code></span>)}. The range can be /{current.widest_prefix_length} to /{current.narrowest_prefix_length}.</p>
    </> : <p className="lede">Only an owner or administrator can change it.</p>}
    <Notice message={message} />
  </div>;
}
