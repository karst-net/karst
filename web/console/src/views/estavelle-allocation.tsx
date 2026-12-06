// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { useEffect, useState } from "react";
import { Dialog } from "@karst-net/ui";
import type { DiscoveredResource } from "@karst-net/api-client";
import { api } from "../api";
import { Failure, useResource } from "../common";
import { GroupPicker } from "./access";
import { recentKarstReleases } from "../karst-releases";

/** Allocate an estavelle: name a host, pick its infrastructure connection and
 * location, and choose the groups permitted to use it once ready — issue
 * #439's own example, scoped to ADR-0063's v1 (estavelle transport only;
 * internet egress is not yet supported by this workflow, see
 * estavellealloc.Store's own validation). Reuses locations.tsx's own
 * connection/discovery picker shape (not infrastructure-connections.tsx,
 * which is credential CRUD only) and access.tsx's GroupPicker, and follows
 * estavelle-access.tsx's review/apply dialog shape rather than building a new
 * one.
 *
 * Unlike locations.tsx's own picker, this one offers only resources already
 * in the Authorized Locations registry: an allocation provisions a real
 * host, so (per the operator's own request alongside ADR-0063) it is
 * deliberately coupled to that registry rather than following locationreg's
 * usual "not a foreign key" default. The server enforces this independently
 * (estavellealloc.requireAuthorizedLocation) -- this filtering is for a sane
 * picker, not the actual guarantee.
 */
export function AllocateEstavelle({ onClose, onAllocated }: { onClose: () => void; onAllocated: () => void }) {
  const infraConnectionsResource = useResource(api.infrastructureConnections);
  // Only offer a connection whose type has a registered allocation driver
  // (ADR-0067) -- every other connection stays visible for registration/
  // discovery on the Infrastructure connections page, but picking it here
  // would only fail, generically, the first time the worker ticks; the
  // server enforces this independently (estavellealloc.Store.Create), this is
  // for a sane picker, not the actual guarantee.
  const infraConnections = { ...infraConnectionsResource, value: infraConnectionsResource.value?.filter(c => c.supports_allocation) };
  const groups = useResource(api.groups);
  const authorizedLocations = useResource(api.locations);
  // Issue #560's "Change version" stop-gap, reused here for the version
  // this allocation's own first instance launches with -- see
  // karst-releases.ts's own doc comment, and issue #561 for the real
  // admin-approved, per-connection registry this is meant to be replaced
  // by.
  const releases = useResource(recentKarstReleases);
  const [image, setImage] = useState("");
  // Defaults to the most recent release tag once it loads, but only once:
  // an admin who deliberately picks "Connection default" afterward must
  // not have it silently overwritten back.
  useEffect(() => { if (!image && releases.value?.length) setImage(releases.value[0]); }, [releases.value]);
  const [connectionId, setConnectionId] = useState("");
  const resources = useResource(() => connectionId ? api.infrastructureConnectionResources(connectionId) : Promise.resolve([] as DiscoveredResource[]), [connectionId]);
  const [resourceCode, setResourceCode] = useState("");
  const [name, setName] = useState("");
  const [permittedGroups, setPermittedGroups] = useState<string[]>([]);
  const [review, setReview] = useState(false);
  const [acknowledged, setAcknowledged] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string>();

  const selectedConnection = (infraConnections.value ?? []).find(c => c.id === connectionId);
  // A resource's own coordinates, falling back to its connection's declared
  // ones -- Kubernetes/Nomad/LXD resources never carry their own (see
  // DiscoveredResource's own doc), matching locations.tsx's identical
  // fallback for the same reason.
  const authorizedKeys = new Set((authorizedLocations.value ?? []).map(l => `${l.lat},${l.lon}`));
  const isAuthorized = (r: DiscoveredResource) => {
    // A connection launches only where its launch subnet is (issue #607).
    if (selectedConnection?.launch_location && r.code !== selectedConnection.launch_location) return false;
    const lat = r.lat ?? selectedConnection?.lat;
    const lon = r.lon ?? selectedConnection?.lon;
    return lat !== undefined && lon !== undefined && authorizedKeys.has(`${lat},${lon}`);
  };
  const authorizedResources = (resources.value ?? []).filter(isAuthorized);
  const selectedResource = authorizedResources.find(r => r.code === resourceCode);
  const notEnabled = Boolean(selectedResource && selectedResource.kind === "local_zone" && !selectedResource.enabled);
  const ready = Boolean(name.trim()) && Boolean(selectedConnection) && Boolean(selectedResource) && !notEnabled && permittedGroups.length > 0;

  const apply = async () => {
    setBusy(true); setMessage(undefined);
    try {
      await api.allocateEstavelle({ name: name.trim(), infra_connection_id: connectionId, location: resourceCode, estavelle_transport: true, permitted_groups: permittedGroups, ...(image ? { image } : {}) });
      onAllocated();
    } catch (error) { setMessage((error as Error).message); setReview(false); }
    finally { setBusy(false); }
  };

  return <Dialog open title="Allocate an estavelle" onClose={() => { if (!busy) onClose(); }}>
    {message && <p role="alert">{message}</p>}
    {infraConnections.error && <Failure message={infraConnections.error} retry={infraConnections.reload} />}
    {groups.error && <Failure message={groups.error} retry={groups.reload} />}
    <p>Provisions a new host through a real infrastructure connection and grants the selected groups access once it registers and is ready. Allocating, provisioning and granting access all happen in the background — this dialog does not wait for them.</p>
    {!review ? <form onSubmit={event => { event.preventDefault(); setReview(true); setAcknowledged(false); }}>
      <label>Name<input required maxLength={63} value={name} onChange={event => setName(event.target.value)} /></label>
      <label>Infrastructure connection<select aria-label="Infrastructure connection" required value={connectionId} onChange={event => { setConnectionId(event.target.value); setResourceCode(""); }}>
        <option value="">Choose one…</option>
        {(infraConnections.value ?? []).map(c => <option key={c.id} value={c.id}>{c.label || c.type} ({c.type.toUpperCase()}{c.launch_location ? `, ${c.launch_location}` : ""})</option>)}
      </select></label>
      {!infraConnections.loading && (infraConnections.value ?? []).length === 0 && <p className="lede">{(infraConnectionsResource.value ?? []).length === 0 ? "Add an infrastructure connection in Settings first." : "None of your infrastructure connections can provision an estavelle yet — only AWS and Nomad connections can. Add one in Settings, or install/register an estavelle instead."}</p>}
      {connectionId && (resources.loading || authorizedLocations.loading
        ? <p>Loading regions/zones/namespaces…</p>
        : resources.error
          ? <Failure message={resources.error} retry={resources.reload} />
          : authorizedLocations.error
            ? <Failure message={authorizedLocations.error} retry={authorizedLocations.reload} />
            : <><label>Location<select aria-label="Location" required value={resourceCode} onChange={event => setResourceCode(event.target.value)}>
              <option value="">Choose one…</option>
              {authorizedResources.map(r => <option key={r.code} value={r.code}>{r.name ? `${r.name} (${r.code})` : r.code}{r.kind === "local_zone" && !r.enabled ? " — not enabled yet" : ""}</option>)}
            </select></label>
            <p className="lede">Only locations already in Authorized Locations are offered. {authorizedResources.length === 0 ? "None of this connection's discovered regions/zones/namespaces are authorized yet — " : "Missing one? "}add it on the Authorized locations page first.</p></>)}
      {notEnabled && selectedResource && <p className="lede">{selectedResource.name || selectedResource.code} is not opted into use yet — enable it on the Authorized locations page first.</p>}
      {releases.error
        ? <><p role="alert">Could not load recent Karst releases: {releases.error}. Enter a version manually, or leave it blank for the connection default.</p>
          <label>Version<input value={image} onChange={event => setImage(event.target.value)} /></label></>
        : <label>Version<select aria-label="Version" disabled={releases.loading} value={image} onChange={event => setImage(event.target.value)}>
          <option value="">Connection default</option>
          {(releases.value ?? []).map(tag => <option key={tag} value={tag}>{tag}</option>)}
        </select></label>}
      <p className="lede">Defaults to the most recent Karst release tag. This list is recent karst-net/karst release tags, not a verified-for-your-connection catalog — picking one does not yet guarantee it resolves to a real image for this connection (issue #561).</p>
      <fieldset><legend>Capabilities</legend>
        <label><input type="checkbox" checked readOnly disabled />Estavelle transport</label>
        <p className="lede">For internet egress, provision an aven instead (Avens → Provisioned): an exit node Karst launches and enrolls for you.</p>
      </fieldset>
      <GroupPicker label="Permitted groups" groups={groups.value ?? []} value={permittedGroups} onChange={setPermittedGroups} />
      <div className="actions"><button type="button" disabled={busy} onClick={onClose}>Cancel</button><button className="primary" type="submit" disabled={!ready || busy || groups.loading}>Review allocation</button></div>
    </form> : <>
      <p>Name: <strong>{name}</strong></p>
      <p>Infrastructure connection: <strong>{selectedConnection?.label || selectedConnection?.type}</strong>. Location: <strong>{selectedResource?.name || resourceCode}</strong>.</p>
      <p>Version: <strong>{image || "Connection default"}</strong>.</p>
      <p>Permitted groups: {permittedGroups.map(id => groups.value?.find(g => g.id === id)?.name ?? "Unavailable group").join(", ")}.</p>
      <p>Provisioning a real host takes time; the new allocation shows as pending until it registers and access is granted. Deprovisioning later withdraws access before the host is destroyed.</p>
      <label><input type="checkbox" checked={acknowledged} onChange={event => setAcknowledged(event.target.checked)} />I reviewed this allocation.</label>
      <div className="actions"><button disabled={busy} onClick={() => setReview(false)}>Back</button><button className="primary" disabled={busy || !acknowledged} onClick={() => void apply()}>Apply allocation</button></div>
    </>}
  </Dialog>;
}
