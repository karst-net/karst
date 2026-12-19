// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { useEffect, useMemo, useRef, useState } from "react";
import type { Node, NodeCompliance } from "@karst-net/api-client";
import { Dialog, EmptyState, Observed, Status, type StatusState } from "@karst-net/ui";
import { api, type MeshDomain } from "../api";
import { domainDNSName, peerDNSName } from "../domains";
import { Failure, formatBytes, Notice, Rows, statusFor, useMutation, useResource } from "../common";

import { Setup } from "./setup";
import { ClientVersion } from "./client-version";
import { KARST_RELEASES_URL, karstDownloadUrl, recentKarstReleases } from "../karst-releases";

type Paths = Awaited<ReturnType<typeof api.nodePaths>>;

// Exhaustive — a new path kind must be given a tier here rather than fall
// through as a warning by accident.
const PATH_STATUS: Record<Paths["paths"][number]["kind"], StatusState> = {
  direct: "healthy",
  relay: "warning",
  turn: "warning",
  unreachable: "warning",
};

export function Machines({ defaultTab = "manage" }: { defaultTab?: "manage" | "status" | "add" }) {
  const tab = defaultTab;
  const resource = useResource(api.nodes);
  const { message, setMessage, run } = useMutation(resource.reload);
  const [filter, setFilter] = useState("");
  const [renaming, setRenaming] = useState<{ node: Node; name: string }>();
  const [moving, setMoving] = useState<{ node: Node; domainId: string }>();
  const [paths, setPaths] = useState<{ node: Node; value?: Paths; error?: string }>();
  const versionRequest = useRef(0);
  const [version, setVersion] = useState<{ node: Node; error?: string; loading?: boolean }>();
  const [compliance, setCompliance] = useState<{ node: Node; value?: NodeCompliance; error?: string }>();
  const [domains, setDomains] = useState<MeshDomain[]>([]);
  // Every release until the newest is known, and if GitHub can't be reached.
  const [downloadUrl, setDownloadUrl] = useState(KARST_RELEASES_URL);
  useEffect(() => {
    let live = true;
    recentKarstReleases().then((tags) => { if (live) setDownloadUrl(karstDownloadUrl(tags)); }, () => undefined);
    return () => { live = false; };
  }, []);
  useEffect(() => {
    let active = true;
    // Best-effort, same posture as setup.tsx's picker: an account-wide
    // Domains grant isn't required to use this page at all, so a refusal
    // here just means the "Domain" column reads "Account root" for
    // everything and the move dialog offers no domain to move into.
    api.domains().then((list) => { if (active) setDomains(list); }).catch(() => { /* column stays root-only */ });
    return () => { active = false; };
  }, []);
  const domainPath = (domainId?: string) => { const domain = domains.find((d) => d.id === domainId); return domain?.dns_suffix || domain?.path; };

  const nodes = resource.value?.items ?? [];
  const shown = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    if (!needle) return nodes;
    return nodes.filter((node) => [node.name, node.handle, node.user_id, ...node.tags].some((field) => field?.toLowerCase().includes(needle)));
  }, [nodes, filter]);

  if (tab !== "add" && resource.loading) return <p>Loading devices…</p>;
  if (tab !== "add" && resource.error) return <Failure message={resource.error} retry={resource.reload} />;

  const deprovision = (node: Node) => {
    if (!confirm(`Deprovision ${node.name}? Its node keys will expire and sessions will be dropped.`)) return;
    void run(() => api.deprovision(node.handle), `${node.name} was deprovisioned.`);
  };
  const rename = async () => {
    if (!renaming) return;
    const name = renaming.name.trim();
    if (!name) { setMessage("A device needs a name."); return; }
    if (await run(() => api.renameNode(renaming.node.handle, name), `${renaming.node.name} is now named ${name}.`)) setRenaming(undefined);
  };
  const move = async () => {
    if (!moving) return;
    const label = domainPath(moving.domainId) ?? "the account root";
    if (await run(() => api.setNodeDomain(moving.node.handle, moving.domainId), `${moving.node.name} is now in ${label}.`)) setMoving(undefined);
  };
  const showPaths = async (node: Node) => {
    setPaths({ node });
    try { setPaths({ node, value: await api.nodePaths(node.handle) }); }
    catch (error) { setPaths({ node, error: (error as Error).message }); }
  };
  const showVersion = async (node: Node) => {
    const request = ++versionRequest.current;
    setVersion({ node, loading: true });
    try {
      const refreshed = await api.node(node.handle);
      if (request === versionRequest.current) setVersion({ node: refreshed });
    } catch (error) {
      if (request === versionRequest.current) setVersion({ node, error: (error as Error).message });
    }
  };
  const showCompliance = async (node: Node) => {
    setCompliance({ node });
    try { setCompliance({ node, value: await api.nodeCompliance(node.handle) }); }
    catch (error) { setCompliance({ node, error: (error as Error).message }); }
  };
  return <section>
    <h2>Devices</h2>
    <div className="actions">
      <nav aria-label="Devices view" className="actions">
        <button aria-pressed={tab === "manage"} onClick={() => { location.hash = "/machines"; }}>Manage</button>
        <button aria-pressed={tab === "status"} onClick={() => { location.hash = "/machines/status"; }}>Status</button>
      </nav>
      <button className="primary" onClick={() => { location.hash = "/machines/add"; }}>Add Device</button>
      <a className="link" href={downloadUrl} target="_blank" rel="noopener noreferrer">Download Karst</a>
    </div>
    {tab === "add" ? <Setup go={(route) => { location.hash = `/${route}`; }} /> : tab === "manage" ? <>
      <p className="lede">Add a device by creating an enrollment invitation.</p>
      <div className="actions">
        <label>Filter<input aria-label="Filter devices" placeholder="name, handle, owner or tag" value={filter} onChange={(event) => setFilter(event.target.value)} /></label>
      </div>
      <Notice message={message} />
      {nodes.length === 0
        ? <EmptyState title="No devices yet">Create an invitation, then install Karst and paste it into setup on the device.</EmptyState>
        : shown.length === 0
          ? <EmptyState title="No devices match that filter">Clear the filter to see all {nodes.length} devices.</EmptyState>
          : <Rows head={<><th>Name</th><th>Domain</th><th>Owner</th><th>Tags</th><th>Actions</th></>}>
            {shown.map((node) => <tr key={node.handle}>
              <td><strong>{node.name}</strong><br /><code>{peerDNSName(node.dns_label, domains.find((domain) => domain.id === node.domain_id))}</code></td>
              <td>{domainPath(node.domain_id) ?? (node.domain_id ? <span className="lede">Unknown domain</span> : <span className="lede">Account root</span>)}</td>
              <td>{node.user_id}</td>
              <td>{node.tags.join(", ") || "—"}</td>
              <td><div className="actions">
                <button onClick={() => setRenaming({ node, name: node.name })}>Rename</button>
                <button onClick={() => setMoving({ node, domainId: node.domain_id ?? "" })}>Move</button>
                <button className="danger" onClick={() => deprovision(node)}>Deprovision</button>
              </div></td>
            </tr>)}
          </Rows>}
      <p className="lede">Tags, expiry and the enabled flag are set by the coordination server and are not editable here — the contract accepts a name and a domain and nothing else on a node, so a form offering the rest would fail on save.</p>
    </> : <>
      <p className="lede">Connection state always includes its last observation time.</p>
      <div className="actions">
        <label>Filter<input aria-label="Filter devices" placeholder="name, handle, owner or tag" value={filter} onChange={(event) => setFilter(event.target.value)} /></label>
      </div>
      {nodes.length === 0
        ? <EmptyState title="No devices yet">Create an invitation, then install Karst and paste it into setup on the device.</EmptyState>
        : shown.length === 0
          ? <EmptyState title="No devices match that filter">Clear the filter to see all {nodes.length} devices.</EmptyState>
          : <Rows head={<><th>Name</th><th>Crypto posture</th><th>Control compatibility</th><th>Observed</th><th>Actions</th></>}>
            {shown.map((node) => <tr key={node.handle}>
              <td><strong>{node.name}</strong><br /><code>{peerDNSName(node.dns_label, domains.find((domain) => domain.id === node.domain_id))}</code></td>
              <td><Status state={statusFor(node.posture.status)} label={node.posture.status.replaceAll("_", " ")} /></td>
              <td>{node.control_check?.status === "incompatible" ? "Incompatible — view software details" : node.control_check ? "Last check accepted" : "Unknown"}</td>
              <td><Observed at={node.last_seen_at} /></td>
              <td><div className="actions">
                <button onClick={() => void showPaths(node)}>Paths</button>
                <button onClick={() => void showVersion(node)}>Software version</button>
                <button onClick={() => void showCompliance(node)}>Compliance</button>
              </div></td>
            </tr>)}
          </Rows>}
    </>}

    {renaming && <Dialog open title="Rename device" onClose={() => setRenaming(undefined)}>
      <form onSubmit={(event) => { event.preventDefault(); void rename(); }}>
        <label>Device name<input aria-label="Device name" value={renaming?.name ?? ""} onChange={(event) => setRenaming((current) => current && { ...current, name: event.target.value })} /></label>
        <p className="lede">The handle <code>{renaming?.node.handle}</code> is derived from the node’s identity key and never changes.</p>
        <div className="actions"><button type="button" onClick={() => setRenaming(undefined)}>Cancel</button><button className="primary" type="submit">Save name</button></div>
      </form>
    </Dialog>}

    {moving && <Dialog open title="Move device" onClose={() => setMoving(undefined)}>
      <form onSubmit={(event) => { event.preventDefault(); void move(); }}>
        <label>Domain<select aria-label="Domain" value={moving?.domainId ?? ""} onChange={(event) => setMoving((current) => current && { ...current, domainId: event.target.value })}>
          <option value="" disabled>Choose a domain</option>
          {domains.map((domain) => <option key={domain.id} value={domain.id}>{domainDNSName(domain) || domain.path}</option>)}
        </select></label>
        <p className="lede">{moving && (() => {
          const target = domainDNSName(domains.find((domain) => domain.id === moving.domainId));
          const qualified = target ? `${moving.node.name}.${target}` : moving.node.name;
          return <>Moving changes how this device resolves on the mesh: it will become reachable as <code>{qualified}</code>. This is not a network change on the device itself, only where it is named.</>;
        })()}</p>
        <div className="actions"><button type="button" onClick={() => setMoving(undefined)}>Cancel</button><button className="primary" type="submit">Move</button></div>
      </form>
    </Dialog>}

    {paths && <Dialog open title={`Paths — ${paths?.node.name ?? ""}`} onClose={() => setPaths(undefined)}>
      {paths?.error ? <p role="alert">{paths.error}</p> : !paths?.value ? <p>Loading paths…</p> : paths.value.paths.length === 0
        ? <p>No paths observed. The device has not reached another peer in this window.</p>
        : <Rows head={<><th>Peer</th><th>Kind</th><th>Endpoint</th><th>Sent</th><th>Received</th><th>Observed</th></>}>
          {paths.value.paths.map((path, index) => <tr key={index}>
            <td><code>{path.peer_handle}</code></td>
            <td><Status state={PATH_STATUS[path.kind]} label={path.kind} /></td>
            <td>{path.endpoint ? <code>{path.endpoint}</code> : path.estavelle_id ? <>via relay <code>{path.estavelle_id}</code></> : "—"}</td>
            <td>{formatBytes(path.tx_bytes)}</td>
            <td>{formatBytes(path.rx_bytes)}</td>
            <td><Observed at={path.observed_at} /></td>
          </tr>)}
        </Rows>}
      <p className="lede">Sent/received are running totals for this session, as this device last reported them — not a live rate.</p>
      <div className="actions"><button onClick={() => setPaths(undefined)}>Close</button></div>
    </Dialog>}

    {version && <Dialog open title={`Software version — ${version.node.name}`} onClose={() => { versionRequest.current++; setVersion(undefined); }}>
      <ClientVersion software={version.node.software} controlCheck={version.node.control_check} />
      {version.loading && <p>Refreshing software observation…</p>}
      {version.error && <p role="alert">Could not refresh software observation: {version.error}. The displayed observation may be out of date.</p>}
      <div className="actions"><button disabled={version.loading} onClick={() => void showVersion(version.node)}>Refresh observation</button><button onClick={() => { versionRequest.current++; setVersion(undefined); }}>Close</button></div>
    </Dialog>}

    {compliance && <Dialog open title={`Compliance — ${compliance?.node.name ?? ""}`} onClose={() => setCompliance(undefined)}>
      {compliance?.error ? <p role="alert">{compliance.error}</p> : !compliance?.value ? <p>Loading compliance evidence…</p> : (() => {
        const value = compliance.value;
        if (value.status === "unconfigured") return <p>Device compliance is not configured for this account.</p>;
        if (value.status === "unreported") return <p>No compliance evidence has been reported by this device yet.</p>;
        return <>
          <Rows head={<><th>Field</th><th>Value</th></>}>
            <tr><td>Platform</td><td>{value.platform ?? "—"}{value.distribution ? ` (${value.distribution})` : ""}</td></tr>
            <tr><td>Client version evidence</td><td>{value.client_version ?? "Unknown"}{value.client_version_status && value.client_version_status !== "collected" ? ` — ${value.client_version_status.replaceAll("-", " ")}` : ""}</td></tr>
            <tr><td>OS version</td><td>{value.os_version ?? "—"}{value.os_version_status && value.os_version_status !== "collected" ? ` — ${value.os_version_status.replaceAll("-", " ")}` : ""}</td></tr>
            <tr><td>Collector version</td><td>{value.collector_version ?? "—"}</td></tr>
            <tr><td>Report generation</td><td>{value.generation ?? "—"}</td></tr>
            <tr><td>Received</td><td><Observed at={value.received_at} /></td></tr>
          </Rows>
          <p className="lede">Self-reported evidence only, not a pass/fail verdict: this account has no compliance requirements configured yet.</p>
        </>;
      })()}
      <div className="actions"><button onClick={() => void showCompliance(compliance.node)}>Refresh observations</button><button onClick={() => setCompliance(undefined)}>Close</button></div>
    </Dialog>}

  </section>;
}
