// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { useEffect, useState } from "react";
import { Dialog, EmptyState, Status } from "@karst-net/ui";
import type { AvenAllocation, DiscoveredResource, KubernetesClusterNetworks } from "@karst-net/api-client";
import { api } from "../api";
import { Failure, Notice, Rows, useMutation, usePolledResource, useResource } from "../common";
import { avenAllocationStatus, avenCapabilities, avenEgressChange, avenReplacementStatus, parseSubnets } from "../aven-allocation-status";
import { placementAllows, placementSummary } from "../placements";
import { recentKarstReleases } from "../karst-releases";
import { GroupPicker } from "./access";

/** Provisioned avens (ADR-0071, issue #592): exit and subnet nodes control
 * launches on an infrastructure connection, enrolls, and offers routes for —
 * and tears all of it down again — with no host to set up by hand. */
export function AvenAllocations() {
  const allocations = usePolledResource(api.avenAllocations, 15_000);
  const groups = usePolledResource(api.groups, 60_000);
  const connections = useResource(api.infrastructureConnections);
  const { message, setMessage, run } = useMutation(() => allocations.reload());
  const [provisioning, setProvisioning] = useState(false);
  const [changingVersion, setChangingVersion] = useState<AvenAllocation>();

  const groupName = (id: string) => groups.value?.find(group => group.id === id)?.name ?? "Unavailable group";
  const connectionName = (id?: string) => { const c = connections.value?.find(connection => connection.id === id); return c ? (c.label || c.type) : id; };
  const deprovision = (allocation: AvenAllocation) => {
    if (!confirm(`Deprovision ${allocation.name}? Its routes are withdrawn and its peer removed first, then the instance is destroyed. Clients using it as their exit lose internet access through it immediately.`)) return;
    void run(() => api.deprovisionAvenAllocation(allocation.id!, allocation.revision!), `${allocation.name} deprovisioning requested.`);
  };
  // #771: when the connection's cloud can no longer be reached, every
  // deprovision fails at the driver; forgetting skips the cloud half.
  const forget = (allocation: AvenAllocation) => {
    if (!confirm(`Forget ${allocation.name}? Use this only when its cloud can no longer be reached, so deprovisioning keeps failing. Karst withdraws its routes and removes its key, peer and group, but does not destroy its instance or release its egress address: anything still running in the cloud is no longer tracked by Karst, and must be removed there by hand.`)) return;
    void run(() => api.forgetAvenAllocation(allocation.id!, allocation.revision!), `${allocation.name} is being forgotten. Remove anything still running in the cloud by hand.`);
  };
  const retryReplacement = (allocation: AvenAllocation) => {
    void run(() => api.retryAvenAllocationReplacement(allocation.id!, allocation.revision!), `${allocation.name} version change resumed from ${allocation.replacement_failed_step ?? "where it stopped"}.`);
  };
  const remove = (allocation: AvenAllocation) => {
    if (!confirm(allocation.cloud_teardown_skipped
      ? `Remove the ${allocation.name} record? It was forgotten, so anything it left in the cloud is untracked.`
      : `Remove the ${allocation.name} record? Nothing it created remains.`)) return;
    void run(() => api.deleteAvenAllocation(allocation.id!, allocation.revision!), `${allocation.name} record was removed.`);
  };

  return <section aria-label="Provisioned avens">
    <h3>Provisioned avens</h3>
    <p className="lede">Exit and subnet nodes Karst runs for you on an infrastructure connection. Control launches the node, enrolls it with a single-use key, and offers its routes to the groups you choose; deprovisioning withdraws the routes before the instance is destroyed.</p>
    <div className="actions"><button className="primary" onClick={() => { setMessage(undefined); setProvisioning(true); }}>Provision an aven</button></div>
    <Notice message={message} />
    {allocations.error && <Failure message={allocations.error} retry={allocations.reload} />}
    {!allocations.error && (allocations.value ?? []).length === 0
      ? <EmptyState title="No provisioned avens">Provision one to offer an internet exit or a subnet from a location on one of your infrastructure connections.</EmptyState>
      : <Rows head={<><th>Name</th><th>Where</th><th>Offers</th><th>Offered to</th><th>Status</th><th>Actions</th></>}>
        {(allocations.value ?? []).map(allocation => {
          const status = avenAllocationStatus(allocation);
          const canDeprovision = allocation.state === "ready" || allocation.state === "degraded" || allocation.state === "rekeying" || allocation.state === "failed";
          const canRemove = allocation.state === "requested" || allocation.state === "deprovisioned";
          const canForget = allocation.state === "failed";
          const replacement = avenReplacementStatus(allocation);
          // #687: only a ready aven with no replacement in existence; a
          // failed one is resumed, never restarted.
          const canChangeVersion = allocation.state === "ready" && !allocation.replacement_state;
          const canRetryReplacement = allocation.state === "ready" && allocation.replacement_state === "failed";
          return <tr key={allocation.id}>
            <td><strong>{allocation.name}</strong>{allocation.image && <><br /><code>{allocation.image.split(":").pop()}</code></>}</td>
            <td>{connectionName(allocation.infra_connection_id)}: <code>{allocation.location}</code>{allocation.egress_address && <><br />Egress <code>{allocation.egress_address}</code></>}</td>
            <td>{avenCapabilities(allocation)}</td>
            <td>{groups.error ? "Group names unavailable" : (allocation.permitted_groups ?? []).map(groupName).join(", ")}</td>
            <td><Status state={status.state} label={status.label} />{replacement && <><br /><Status state={replacement.state} label={replacement.label} /></>}</td>
            <td><div className="actions">
              {canChangeVersion && <button onClick={() => { setMessage(undefined); setChangingVersion(allocation); }}>Change version</button>}
              {canRetryReplacement && <button onClick={() => retryReplacement(allocation)}>Retry replacement</button>}
              {canDeprovision && <button onClick={() => deprovision(allocation)}>Deprovision</button>}
              {canForget && <button className="danger" onClick={() => forget(allocation)}>Forget</button>}
              {canRemove && <button className="danger" onClick={() => remove(allocation)}>Remove</button>}
            </div></td>
          </tr>;
        })}
      </Rows>}
    {changingVersion && <ChangeAvenVersion allocation={changingVersion} onClose={() => setChangingVersion(undefined)} onStarted={() => { const name = changingVersion.name; setChangingVersion(undefined); allocations.reload(); setMessage(`${name} version change started. Clients keep using the current node until the new one is forwarding.`); }} />}
    {provisioning && <ProvisionAven onClose={() => setProvisioning(false)} onProvisioned={() => { setProvisioning(false); allocations.reload(); setMessage("Aven requested. It shows as launching until the node enrolls, then offers its routes."); }} />}
  </section>;
}

/** #687's "Change version": pick a release, review what happens, start.
 * The server refuses the version already running, an aven that is not
 * ready, and a second change while one exists. */
function ChangeAvenVersion({ allocation, onClose, onStarted }: { allocation: AvenAllocation; onClose: () => void; onStarted: () => void }) {
  const releases = useResource(recentKarstReleases);
  const running = allocation.image?.split(":").pop() ?? "";
  const [version, setVersion] = useState("");
  useEffect(() => {
    if (version || !releases.value?.length) return;
    setVersion(releases.value.find(tag => tag !== running) ?? "");
  }, [releases.value]);
  const [acknowledged, setAcknowledged] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string>();
  const ready = Boolean(version.trim()) && version.trim() !== running;
  const egress = avenEgressChange(allocation);

  const start = async () => {
    setBusy(true); setMessage(undefined);
    try {
      await api.replaceAvenAllocation(allocation.id!, allocation.revision!, version.trim());
      onStarted();
    } catch (error) { setMessage((error as Error).message); }
    finally { setBusy(false); }
  };

  return <Dialog open title={`Change ${allocation.name}'s version`} onClose={() => { if (!busy) onClose(); }}>
    {message && <p role="alert">{message}</p>}
    <p>Running: <code>{running || "unknown"}</code></p>
    {releases.error
      ? <label>New version<input required value={version} placeholder="v0.1.0" onChange={event => setVersion(event.target.value)} /></label>
      : <label>New version<select aria-label="New version" required disabled={releases.loading} value={version} onChange={event => setVersion(event.target.value)}>
        {(releases.value ?? []).map(tag => <option key={tag} value={tag} disabled={tag === running}>{tag}{tag === running ? " (running)" : ""}</option>)}
      </select></label>}
    <p className="lede">Control launches a second node at this version next to the current one. No client is offered it until it reports itself forwarding on every route; then clients are moved to it, and the current node is removed only once its traffic has stopped and every online device has been told — or after 10 minutes. The route clients chose stays the same throughout.</p>
    <Status state={egress.keeps ? "healthy" : "warning"} label={egress.text} />
    <p className="lede">Both instances run, and are billed, while the change is in progress. If a step fails, the current node keeps serving and you can retry from that step.</p>
    <label><input type="checkbox" checked={acknowledged} onChange={event => setAcknowledged(event.target.checked)} />I reviewed this change.</label>
    <div className="actions"><button disabled={busy} onClick={onClose}>Cancel</button><button className="primary" disabled={!ready || !acknowledged || busy} onClick={() => void start()}>Start version change</button></div>
  </Dialog>;
}

/** The create form: connection and authorized location as the estavelle
 * allocation dialog picks them, plus what the aven offers and to whom. */
function ProvisionAven({ onClose, onProvisioned }: { onClose: () => void; onProvisioned: () => void }) {
  const connectionsResource = useResource(api.infrastructureConnections);
  const connections = (connectionsResource.value ?? []).filter(c => c.supports_allocation);
  const groups = useResource(api.groups);
  const authorizedLocations = useResource(api.locations);
  const releases = useResource(recentKarstReleases);
  const [connectionId, setConnectionId] = useState("");
  const resources = useResource(() => connectionId ? api.infrastructureConnectionResources(connectionId) : Promise.resolve([] as DiscoveredResource[]), [connectionId]);
  const [location, setLocation] = useState("");
  const [name, setName] = useState("");
  const [exitV4, setExitV4] = useState(true);
  const [exitV6, setExitV6] = useState(false);
  const [subnetText, setSubnetText] = useState("");
  // Typed subnets are never replaced by detected ones.
  const [subnetsEdited, setSubnetsEdited] = useState(false);
  const isKubernetes = connections.find(c => c.id === connectionId)?.type === "kubernetes";
  const clusterNetworks = useResource(() => isKubernetes ? api.infrastructureConnectionKubernetesNetworks(connectionId) : Promise.resolve(undefined as KubernetesClusterNetworks | undefined), [connectionId, isKubernetes]);
  const [permittedGroups, setPermittedGroups] = useState<string[]>([]);
  const [version, setVersion] = useState("");
  useEffect(() => { if (!version && releases.value?.length) setVersion(releases.value[0]); }, [releases.value]);
  // An aven in a cluster is a way in, not an internet exit: fill in the
  // cluster's ranges and default the exits off, for the admin to review.
  useEffect(() => {
    if (!isKubernetes || subnetsEdited || !clusterNetworks.value) return;
    setSubnetText(clusterNetworks.value.networks.map(n => n.cidr).join("\n"));
    if (clusterNetworks.value.networks.length > 0) { setExitV4(false); setExitV6(false); }
  }, [clusterNetworks.value, isKubernetes]);
  const [review, setReview] = useState(false);
  const [acknowledged, setAcknowledged] = useState(false);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string>();

  const connection = connections.find(c => c.id === connectionId);
  const authorized = new Set((authorizedLocations.value ?? []).map(l => `${l.lat},${l.lon}`));
  const locations = (resources.value ?? []).filter(r => {
    // Only where the connection has a placement (ADR-0072).
    if (!placementAllows(connection, r.code, true)) return false;
    const lat = r.lat ?? connection?.lat; const lon = r.lon ?? connection?.lon;
    return lat !== undefined && lon !== undefined && authorized.has(`${lat},${lon}`);
  });
  const resource = locations.find(r => r.code === location);
  const subnets = parseSubnets(subnetText);
  const offersSomething = exitV4 || exitV6 || subnets.length > 0;
  const ready = Boolean(name.trim() && connection && resource && version.trim() && permittedGroups.length > 0 && offersSomething);

  const apply = async () => {
    setBusy(true); setMessage(undefined);
    try {
      await api.allocateAven({ name: name.trim(), infra_connection_id: connectionId, location, exit_v4: exitV4, exit_v6: exitV6, subnets, permitted_groups: permittedGroups, image: version.trim() });
      onProvisioned();
    } catch (error) { setMessage((error as Error).message); setReview(false); }
    finally { setBusy(false); }
  };

  return <Dialog open title="Provision an aven" onClose={() => { if (!busy) onClose(); }}>
    {message && <p role="alert">{message}</p>}
    {connectionsResource.error && <Failure message={connectionsResource.error} retry={connectionsResource.reload} />}
    {groups.error && <Failure message={groups.error} retry={groups.reload} />}
    {!review ? <form onSubmit={event => { event.preventDefault(); setReview(true); setAcknowledged(false); }}>
      <label>Name<input required maxLength={64} placeholder="denver" value={name} onChange={event => setName(event.target.value)} /></label>
      <p className="lede">Clients see it as the route <code>aven-{(name.trim() || "name").toLowerCase().replaceAll(" ", "-")}</code> when choosing an exit.</p>
      <label>Infrastructure connection<select aria-label="Infrastructure connection" required value={connectionId} onChange={event => { setConnectionId(event.target.value); setLocation(""); if (!subnetsEdited) setSubnetText(""); }}>
        <option value="">Choose one…</option>
        {connections.map(c => <option key={c.id} value={c.id}>{c.label || c.type} ({c.type.toUpperCase()}{placementSummary(c, true)})</option>)}
      </select></label>
      {connection?.type === "aws" && connection.aven_capable === false && <p role="status">This AWS connection has no placement yet. Deploy a launch-defaults stack and add it under Placements in Settings first.</p>}
      {connection?.type === "nomad" && !connection.launch_nomad_aven_job_id && <p role="status">This Nomad connection has no aven job. Register a parameterized karstd job and set it as the aven job ID in Settings first.</p>}
      {connection?.type === "kubernetes" && !connection.launch_kubernetes_namespace && <p role="status">This Kubernetes connection has no namespace. Set one in its launch defaults in Settings first.</p>}
      {connection?.type === "azure" && connection.aven_capable === false && <p role="status">This Azure connection's launch defaults are incomplete. Set its resource group, location, VM size and subnet in Settings first.</p>}
      {connection?.type === "gcp" && connection.aven_capable === false && <p role="status">This GCP connection's launch defaults are incomplete. Set its zone and machine type in Settings first.</p>}
      {connectionId && (resources.loading || authorizedLocations.loading
        ? <p>Loading locations…</p>
        : resources.error ? <Failure message={resources.error} retry={resources.reload} />
          : <><label>Location<select aria-label="Location" required value={location} onChange={event => setLocation(event.target.value)}>
            <option value="">Choose one…</option>
            {locations.map(r => <option key={r.code} value={r.code}>{r.name ? `${r.name} (${r.code})` : r.code}</option>)}
          </select></label>
          {locations.length === 0 && <p className="lede">None of this connection's placement locations are authorized yet — add one on the Authorized locations page, or add a placement under Settings.</p>}</>)}
      <fieldset><legend>Offers</legend>
        <label><input type="checkbox" checked={exitV4} onChange={event => setExitV4(event.target.checked)} />IPv4 internet exit (0.0.0.0/0)</label>
        <label><input type="checkbox" checked={exitV6} onChange={event => setExitV6(event.target.checked)} />IPv6 internet exit (::/0)</label>
        <label>Subnets (optional)<textarea aria-label="Subnets" rows={2} placeholder="10.20.0.0/16" value={subnetText} onChange={event => { setSubnetText(event.target.value); setSubnetsEdited(true); }} /></label>
        {isKubernetes && (clusterNetworks.loading
          ? <p className="lede">Reading the cluster's pod and Service ranges…</p>
          : clusterNetworks.error
            ? <p role="status">Couldn't read the cluster's pod and Service ranges ({clusterNetworks.error}). Enter them by hand.</p>
            : clusterNetworks.value && <>
              {clusterNetworks.value.networks.length > 0 && <p className="lede">Detected in the cluster{subnetsEdited ? "" : ", and filled in above"}: {clusterNetworks.value.networks.map(n => `${n.kind} ${n.cidr} (${n.source})`).join("; ")}. Everything listed is reachable by the groups you choose below.</p>}
              {clusterNetworks.value.notes?.map(note => <p key={note} role="status">{note}</p>)}
            </>)}
        <p className="lede">An exit is only offered: each client opts in with <code>karst aven exit use</code>, and the account policy must allow the destinations (for an exit, <code>0.0.0.0/0</code>). Subnet routes apply as soon as they are offered.</p>
      </fieldset>
      {releases.error
        ? <label>Version<input required value={version} placeholder="v0.1.0" onChange={event => setVersion(event.target.value)} /></label>
        : <label>Version<select aria-label="Version" required disabled={releases.loading} value={version} onChange={event => setVersion(event.target.value)}>
          {(releases.value ?? []).map(tag => <option key={tag} value={tag}>{tag}</option>)}
        </select></label>}
      <p className="lede">Launches <code>ghcr.io/karst-net/karstd</code> at this release.</p>
      <GroupPicker label="Offered to" groups={groups.value ?? []} value={permittedGroups} onChange={setPermittedGroups} />
      <div className="actions"><button type="button" disabled={busy} onClick={onClose}>Cancel</button><button className="primary" type="submit" disabled={!ready || busy}>Review</button></div>
    </form> : <>
      <p>Name: <strong>{name}</strong>. Where: <strong>{connection?.label || connection?.type}</strong>, <strong>{resource?.name || location}</strong>. Version: <strong>{version}</strong>.</p>
      <p>Offers: <strong>{avenCapabilities({ exit_v4: exitV4, exit_v6: exitV6, subnets })}</strong>, to {permittedGroups.map(id => groups.value?.find(g => g.id === id)?.name ?? "Unavailable group").join(", ")}.</p>
      <p>This launches a real, billable instance. Control mints a single-use enroll key for it, binds the node that enrolls, and offers the routes; that takes a few minutes. Deprovisioning later removes the routes, the key and the peer before destroying the instance.</p>
      <label><input type="checkbox" checked={acknowledged} onChange={event => setAcknowledged(event.target.checked)} />I reviewed this aven.</label>
      <div className="actions"><button disabled={busy} onClick={() => setReview(false)}>Back</button><button className="primary" disabled={busy || !acknowledged} onClick={() => void apply()}>Provision</button></div>
    </>}
  </Dialog>;
}
