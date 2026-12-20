// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { useEffect, useState } from "react";
import { Dialog, EmptyState, Observed, Status } from "@karst-net/ui";
import type { ApprovedImage, Estavelle, EstavelleAllocation, EstavelleService } from "@karst-net/api-client";
import { api, type EstavelleReplacementRequirements, type ManagedEstavelleService } from "../api";
import { EstavelleReadiness } from "./estavelle-readiness";
import { EstavelleAccess } from "./estavelle-access";
import { AllocateEstavelle } from "./estavelle-allocation";
import { Failure, Notice, Rows, useMutation, usePolledResource, useResource } from "../common";
import { allocationStatus } from "../estavelle-allocation-status";
import { replacementStatus } from "../estavelle-replacement-status";
import { imageVersionTag, updateAvailable } from "../estavelle-version";
import { EstavelleInstallation } from "./estavelle-installation";
import { EstavelleRegistration } from "./estavelle-registration";

export function EstavelleServices() {
  const resource = usePolledResource(async () => { const [services, publication] = await Promise.all([api.estavelleServices(), api.estavellePublication()]); return { services, publication }; }, 60_000);
  const endpoints = usePolledResource(api.estavelles, 60_000);
  const groups = usePolledResource(api.groups, 60_000);
  const gateways = usePolledResource(api.avens, 15_000);
  const admission = usePolledResource(api.estavelleAdmissionTargets, 15_000);
  const allocations = usePolledResource(api.estavelleAllocations, 15_000);
  // Issue #561/ADR-0077: each allocation's own connection has its own
  // approved-image registry -- fetched lazily, one connection at a time,
  // and cached here rather than via a hook per table row (hooks can't be
  // called a variable number of times). Not re-fetched once a connection
  // id is seen; the "Change version" dialog below loads its own fresh
  // copy for whichever allocation is open, so staleness here is limited
  // to the row-level "update available" hint.
  const [approvedImagesByConnection, setApprovedImagesByConnection] = useState<Record<string, ApprovedImage[]>>({});
  useEffect(() => {
    const unseen = Array.from(new Set((allocations.value ?? []).map(a => a.infra_connection_id))).filter(id => !(id in approvedImagesByConnection));
    if (unseen.length === 0) return;
    void Promise.all(unseen.map(id => api.approvedImages(id).then(images => [id, images] as const, () => [id, []] as const)))
      .then(pairs => setApprovedImagesByConnection(prev => ({ ...prev, ...Object.fromEntries(pairs) })));
  }, [allocations.value]);
  const [now, setNow] = useState(Date.now());
  useEffect(() => { const timer = setInterval(() => setNow(Date.now()), 5_000); return () => clearInterval(timer); }, []);
  const reload = () => { resource.reload(); endpoints.reload(); groups.reload(); gateways.reload(); admission.reload(); allocations.reload(); setNow(Date.now()); };
  const { message, setMessage, run } = useMutation(reload);
  // One "Add estavelle" entry point (ADR-0067), not three differently shaped
  // pages: "choice" is the branching question, the other three steps are
  // today's unchanged dialogs, just reached from here instead of their
  // own buttons. "install" can hand off directly into "register" once its
  // own handoff is downloaded (EstavelleInstallation's onContinue).
  const [addRelayStep, setAddRelayStep] = useState<"choice" | "register" | "install" | "allocate">();
  const [relayId, setRelayId] = useState<string>();
  const [details, setDetails] = useState<Estavelle>();
  const [saving, setSaving] = useState(false);
  const [configuring, setConfiguring] = useState<ManagedEstavelleService | "new">();
  const [preview, setPreview] = useState<EstavelleService[]>();
  const [acknowledged, setAcknowledged] = useState(false);
  const [modeDraft, setModeDraft] = useState<{ service: EstavelleService; ponor: boolean }>();
  const [modeAcknowledged, setModeAcknowledged] = useState(false);
  // Issue #560: zero-downtime version replacement -- replaceDraft holds the
  // allocation being replaced and the desired-image text field, mirroring
  // modeDraft's own inline-dialog shape rather than a separate component.
  const [replaceDraft, setReplaceDraft] = useState<EstavelleAllocation>();
  const [desiredImage, setDesiredImage] = useState("");
  // Issue #561/ADR-0077: the connection's own approved-image registry,
  // fetched fresh whenever this dialog opens on a given allocation --
  // what the server actually validates `desired_image` against.
  const replaceDraftImages = useResource(() => replaceDraft ? api.approvedImages(replaceDraft.infra_connection_id) : Promise.resolve([] as ApprovedImage[]), [replaceDraft?.infra_connection_id]);
  const activeReplaceDraftImages = (replaceDraftImages.value ?? []).filter(i => !i.retired_at);
  // Issue #562/ADR-0075: the same four optional compatibility-requirement
  // fields a rollout component carries (rollouts.tsx), entered by hand
  // here too -- #561's registry does not derive these automatically (see
  // ADR-0077's "reconsider if"). Declaring any of these has the server
  // reject the whole replacement, before anything is provisioned, if the
  // account's enrolled fleet does not already satisfy it.
  const emptyReplaceRequirements = { requires_estavelle_lifecycle_schema: "", requires_aven_ingress_schema: "", requires_dns_zone_affinity_schema: "", requires_exit_availability_schema: "" };
  const [replaceRequirements, setReplaceRequirements] = useState(emptyReplaceRequirements);
  if (resource.loading || endpoints.loading) return <p>Loading estavelles…</p>;
  const { services, publication } = resource.value ?? { services: [], publication: { mode: "legacy" } };
  const ponor = endpoints.value ?? [];
  const unconfigured = ponor.filter(endpoint => !services.some(service => service.ponor_id === endpoint.id));

  const remove = (service: EstavelleService) => {
    if (!confirm(`Remove the ${service.id} service association? ${publication.mode === "services" ? "Endpoints used only by this service will be withdrawn from clients. " : ""}Backend processes and registry records remain intact.`)) return;
    void run(() => api.removeEstavelleService(service.id), `Estavelle service ${service.id} association was removed.`);
  };
  const deprovisionAllocation = (allocation: EstavelleAllocation) => {
    if (!allocation.id || allocation.revision === undefined) return;
    if (!confirm(`Deprovision the ${allocation.name} allocation? This withdraws its access grant before the host is destroyed.`)) return;
    void run(() => api.deprovisionEstavelleAllocation(allocation.id!, allocation.revision!), `${allocation.name} deprovisioning requested.`);
  };
  // #771: when the connection's cloud can no longer be reached, every
  // deprovision fails at the driver; forgetting skips the cloud half.
  const forgetAllocation = (allocation: EstavelleAllocation) => {
    if (!allocation.id || allocation.revision === undefined) return;
    if (!confirm(`Forget the ${allocation.name} allocation? Use this only when its cloud can no longer be reached, so deprovisioning keeps failing. Karst withdraws its access grant and deenrolls the estavelle, but does not destroy its host: anything still running in the cloud is no longer tracked by Karst, and must be removed there by hand.`)) return;
    void run(() => api.forgetEstavelleAllocation(allocation.id!, allocation.revision!), `${allocation.name} is being forgotten. Remove anything still running in the cloud by hand.`);
  };
  const removeAllocation = (allocation: EstavelleAllocation) => {
    if (!allocation.id || allocation.revision === undefined) return;
    if (!confirm(`Remove the ${allocation.name} allocation record?`)) return;
    void run(() => api.deleteEstavelleAllocation(allocation.id!, allocation.revision!), `${allocation.name} allocation record was removed.`);
  };
  const retryReplacement = (allocation: EstavelleAllocation) => {
    if (!allocation.id || allocation.revision === undefined) return;
    void run(() => api.retryEstavelleAllocationReplacement(allocation.id!, allocation.revision!), `${allocation.name} replacement retried.`);
  };

  return <section>
    <h2>Estavelles</h2>
    <p>Manage estavelle endpoints, group access, internet egress and health in one place. Ponor is the estavelle transport; a service stores the endpoint's access and publication settings.</p>
    <div className="actions"><button className="primary" onClick={() => setAddRelayStep("choice")}>Add estavelle</button><button onClick={reload}>Refresh estavelles</button></div>
    <p className="lede">One workflow covers all three situations: an estavelle already running somewhere, a host with nothing on it yet, or no host at all. <strong>Add estavelle</strong> asks which applies, then takes you through the right steps — only the last one, provisioning a new host, actually creates anything.</p>
    {resource.error && <Failure message={resource.error} retry={resource.reload} />}
    {endpoints.error && <Failure message={endpoints.error} retry={endpoints.reload} />}
    {admission.error && services.some(service => service.access_managed) && <p role="alert">Admission writer observations unavailable: {admission.error}</p>}
    {gateways.error && services.some(service => service.exit_ipv4 || service.exit_ipv6) && <p role="alert">Aven observations unavailable: {gateways.error}</p>}
    <p className="lede">Operational status shows the last reported observations, separate from saved configuration. Writer refresh does not prove a particular policy revision has reached the estavelle. Aven readiness is self-reported, and clients still choose whether to use internet egress.</p>
    <details><summary>Advanced publication and legacy settings</summary>
    <p>Endpoint publication: <strong>{resource.error ? "Unknown" : publication.mode === "services" ? "Configured estavelles" : "Legacy registries"}</strong>.</p>
    <p className="lede">{resource.error ? "Publication status could not be loaded." : publication.mode === "services" ? "Only enabled, associated endpoints are sent to clients." : "Legacy registry endpoints are published account-wide. Preview the configured estavelles before switching publication."}</p>
    <div className="actions">
      <button disabled={saving || Boolean(resource.error)} onClick={async () => { setMessage(undefined); setSaving(true); try { setPreview(await api.previewEstavellePublication()); setAcknowledged(false); } catch (error) { setMessage((error as Error).message); } finally { setSaving(false); } }}>Preview service publication</button>
      {publication.mode === "services" && <button disabled={saving || Boolean(resource.error)} onClick={async () => { if (!confirm("Return to legacy registry publication? Previously unassociated legacy endpoints may become available to clients again.")) return; setSaving(true); await run(() => api.setEstavellePublication("legacy"), "Legacy registry publication restored."); setSaving(false); }}>Restore legacy publication</button>}
    </div>
    </details>
    {!modeDraft && !details && !addRelayStep && !replaceDraft && preview === undefined && <Notice message={message} />}
    {!resource.error && !endpoints.error && services.length === 0 && ponor.length === 0 ? <EmptyState title="No estavelles configured">Add a running estavelle, then choose its allowed groups and optional internet egress.</EmptyState> :
      <Rows head={<><th>Estavelle</th><th>Endpoint and health</th><th>Access</th><th>Operational status</th><th>Actions</th></>}>
        {services.map((service) => {
          const p = ponor.find((entry) => entry.id === service.ponor_id);
          return <tr key={`service-${service.id}`}>
            <td>{service.id}</td>
            <td><code>{p?.address ?? service.ponor_id}</code><br />
              {service.ponor_disabled ? <Status state="unknown" label="Estavelle disabled" /> : endpoints.error ? <Status state="unknown" label="Endpoint health unavailable" /> : !service.ponor_present || !p ? <Status state="warning" label="Endpoint registration missing" /> :
                <><span>Registered</span><br /><Status state={p.health.admission_state === "confirmed" ? "healthy" : p.health.admission_state === "stale" ? "warning" : "unknown"} label={`Admission: ${p.health.admission_state}`} /></>}
            </td>
            <td>{resource.error ? "Unknown" : service.access_managed ? <>Allowed groups: {service.allowed_groups?.length ?? 0}<br />{groups.error ? "Group names unavailable" : service.allowed_groups?.map(id => groups.value?.find(group => group.id === id)?.name ?? "Unavailable group").join(", ")}<br />Internet egress: {service.exit_ipv4 || service.exit_ipv6 ? [service.exit_ipv4 && "IPv4", service.exit_ipv6 && "IPv6"].filter(Boolean).join(", ") : "Disabled"}</> : "Legacy account-wide access"}</td>
            <td>{resource.error ? "Configuration unavailable" : <EstavelleReadiness service={service} targets={admission.value} inventory={gateways.value} targetError={admission.error} gatewayError={gateways.error} now={now} />}</td>
            <td>{p && <button onClick={() => { setMessage(undefined); setDetails(p); }}>Endpoint details</button>}<button disabled={Boolean(resource.error || endpoints.error)} onClick={() => setConfiguring(service)}>Configure access to {service.id}</button><button disabled={saving || Boolean(resource.error)} onClick={() => { setMessage(undefined); setModeAcknowledged(false); setModeDraft({ service, ponor: !service.ponor_disabled }); }}>Change availability</button><button disabled={Boolean(resource.error)} onClick={() => remove(service)}>Remove configuration</button></td>
          </tr>;
        })}
        {!endpoints.error && unconfigured.map(endpoint => <tr key={`endpoint-${endpoint.id}`}>
          <td>{endpoint.region || "Unnamed estavelle"}<br /><span className="lede">{resource.error ? "Configuration unavailable" : "Not configured"}</span></td>
          <td><code>{endpoint.address}</code><br /><Status state={endpoint.health.admission_state === "confirmed" ? "healthy" : endpoint.health.admission_state === "stale" ? "warning" : "unknown"} label={`Admission: ${endpoint.health.admission_state}`} /></td>
          <td>{resource.error ? "Unknown" : publication.mode === "legacy" ? "Legacy account-wide access" : "Not published"}</td>
          <td>Configure group access to track managed admission and egress.</td>
          <td><button onClick={() => { setMessage(undefined); setDetails(endpoint); }}>Endpoint details</button><button disabled={Boolean(resource.error)} onClick={() => { setRelayId(endpoint.id); setConfiguring("new"); }}>Configure estavelle</button></td>
        </tr>)}
      </Rows>}

    <h3>Estavelle allocations</h3>
    <p className="lede">ADR-0063: name a host, pick its infrastructure connection and location, and choose the permitted groups — provisioning and granting access happen in the background. For internet egress, provision an aven (Avens → Provisioned).</p>
    {allocations.error && <Failure message={allocations.error} retry={allocations.reload} />}
    {!allocations.error && (allocations.value ?? []).length === 0
      ? <EmptyState title="No estavelle allocations">Use Add estavelle — "No, provision one for me" — to provision a new host through a real infrastructure connection.</EmptyState>
      : <Rows head={<><th>Name</th><th>Location</th><th>Version</th><th>Permitted groups</th><th>Status</th><th>Actions</th></>}>
        {(allocations.value ?? []).map(allocation => {
          const status = allocationStatus(allocation);
          const replacement = replacementStatus(allocation);
          const canDeprovision = allocation.state === "ready" || allocation.state === "failed";
          const canRemove = allocation.state === "requested" || allocation.state === "deprovisioned";
          const canForget = allocation.state === "failed";
          // Issue #560: only offer a fresh replacement from a ready
          // allocation with nothing already in flight; a failed one must
          // be retried or left alone, never started over.
          const canChangeVersion = allocation.state === "ready" && !allocation.replacement_state;
          const canRetryReplacement = allocation.replacement_state === "failed";
          // Latest is this allocation's own connection's most recently
          // approved active image (issue #561/ADR-0077); runningTag is
          // undefined for a blank "connection default" image or one
          // pinned by digest -- see estavelle-version.ts's own doc
          // comment for why that is never treated as a false "update
          // available".
          const latestRelease = imageVersionTag((approvedImagesByConnection[allocation.infra_connection_id] ?? []).find(i => !i.retired_at)?.image);
          const runningTag = imageVersionTag(allocation.running_image);
          const outdated = updateAvailable(runningTag, latestRelease);
          return <tr key={`allocation-${allocation.id}`}>
            <td>{allocation.name}</td>
            <td>{allocation.infra_connection_id}: <code>{allocation.location}</code></td>
            <td>{runningTag ?? (allocation.running_image ? "Digest-pinned (version unknown)" : "Connection default")}
              {outdated && <><br /><Status state="warning" label={`Update available: ${latestRelease}`} /></>}</td>
            <td>{groups.error ? "Group names unavailable" : allocation.permitted_groups.map(id => groups.value?.find(group => group.id === id)?.name ?? "Unavailable group").join(", ")}</td>
            <td><Status state={status.state} label={status.label} />{replacement && <><br /><Status state={replacement.state} label={replacement.label} /></>}</td>
            <td>{canDeprovision && <button onClick={() => deprovisionAllocation(allocation)}>Deprovision</button>}{canForget && <button className="danger" onClick={() => forgetAllocation(allocation)}>Forget</button>}{canChangeVersion && <button className={outdated ? "primary" : undefined} onClick={() => { setMessage(undefined); setDesiredImage(""); setReplaceRequirements(emptyReplaceRequirements); setReplaceDraft(allocation); }}>Change version{outdated ? " (update available)" : ""}</button>}{canRetryReplacement && <button onClick={() => retryReplacement(allocation)}>Retry replacement</button>}{canRemove && <button className="danger" onClick={() => removeAllocation(allocation)}>Remove</button>}</td>
          </tr>;
        })}
      </Rows>}

    {addRelayStep === "choice" && <Dialog open title="Add estavelle" onClose={() => setAddRelayStep(undefined)}>
      <p>Is this estavelle already running somewhere?</p>
      <div className="actions">
        <button className="primary" onClick={() => setAddRelayStep("register")}>Yes — register it</button>
        <button onClick={() => setAddRelayStep("install")}>I have a host, but nothing is running on it yet</button>
        <button onClick={() => setAddRelayStep("allocate")}>No, provision one for me</button>
      </div>
      <p className="lede">Installing generates a script for an existing control host, then still finishes by registering the result. Provisioning is the only one of the three that creates anything, through an already-configured infrastructure connection.</p>
      <div className="actions"><button onClick={() => setAddRelayStep(undefined)}>Cancel</button></div>
    </Dialog>}
    {addRelayStep === "install" && <EstavelleInstallation onClose={() => setAddRelayStep(undefined)} onContinue={() => setAddRelayStep("register")} />}
    {addRelayStep === "register" && <EstavelleRegistration onClose={() => setAddRelayStep(undefined)} onAdded={endpoint => { setAddRelayStep(undefined); reload(); setRelayId(endpoint.id); setConfiguring(services.find(service => service.ponor_id === endpoint.id) ?? "new"); setMessage("Endpoint registered. Configure group access to complete setup."); }} />}
    {addRelayStep === "allocate" && <AllocateEstavelle onClose={() => setAddRelayStep(undefined)} onAllocated={() => { setAddRelayStep(undefined); reload(); setMessage("Estavelle allocation requested. It will show as pending until it registers and access is granted."); }} />}
    <Dialog open={Boolean(details)} title="Estavelle endpoint details" onClose={() => setDetails(undefined)}>
      {details && <><Notice message={message} /><dl><dt>Address</dt><dd>{details.address}</dd><dt>TLS server name</dt><dd>{details.tls_server_name}</dd><dt>Region</dt><dd>{details.region}</dd><dt>Location</dt><dd>{details.location?.label || (details.location ? `${details.location.lat}, ${details.location.lon}` : "No location")}</dd><dt>Last confirmed</dt><dd><Observed at={details.health.last_confirmed_at} /></dd></dl>
      <p>Health is the estavelle's signed report. A stale report does not prove the process stopped forwarding traffic.</p>
      {services.some(service => service.ponor_id === details.id) ? <p>Remove all estavelle configurations using this endpoint before deleting its registration.</p> : <button className="danger" disabled={Boolean(resource.error)} onClick={async () => { if (!confirm(`Remove the endpoint at ${details.address}? Clients relying on it may lose connectivity. The running process will remain intact.`)) return; if (await run(() => api.removeEstavelle(details.id), "Estavelle endpoint removed.")) setDetails(undefined); }}>Remove endpoint</button>}
      <button onClick={() => setDetails(undefined)}>Close</button></>}
    </Dialog>
    {configuring && <EstavelleAccess relayId={relayId} service={configuring === "new" ? undefined : configuring} onClose={() => { setConfiguring(undefined); setRelayId(undefined); }} onSaved={() => { setConfiguring(undefined); setRelayId(undefined); reload(); setMessage("Estavelle configuration saved. Operational observations below show reported admission and forwarding status."); }} />}
    <Dialog open={Boolean(modeDraft)} title="Change estavelle availability" onClose={() => { if (!saving) setModeDraft(undefined); }}>
      {modeDraft && <><Notice message={message} />
        <p>Estavelle: <strong>{modeDraft.service.id}</strong></p>
        <p>{publication.mode === "services" ? "Mode changes update endpoints sent to clients. Shared endpoints remain available while another service enables them." : "This mode is staged while legacy registries still publish endpoints. Switch to service publication to apply it to clients."}</p>
        <label><input type="checkbox" checked={modeDraft.ponor} onChange={(event) => setModeDraft({ ...modeDraft, ponor: event.target.checked })} />Enable estavelle</label>
        <label><input type="checkbox" checked={modeAcknowledged} onChange={(event) => setModeAcknowledged(event.target.checked)} />I understand mode changes may interrupt client connectivity.</label>
        <div className="actions"><button disabled={saving} onClick={() => setModeDraft(undefined)}>Cancel</button><button disabled={!modeAcknowledged || saving} onClick={async () => { setSaving(true); if (await run(() => api.setEstavelleServiceModes(modeDraft.service.id, modeDraft.ponor), `Estavelle modes for ${modeDraft.service.id} were updated.`)) setModeDraft(undefined); setSaving(false); }}>Apply availability</button></div>
      </>}
    </Dialog>
    <Dialog open={Boolean(replaceDraft)} title="Change estavelle version" onClose={() => { if (!saving) setReplaceDraft(undefined); }}>
      {replaceDraft && <><Notice message={message} />
        {(() => {
          const latestReplaceDraftTag = imageVersionTag(activeReplaceDraftImages[0]?.image);
          return <p>Allocation: <strong>{replaceDraft.name}</strong>. Running version: <strong>{imageVersionTag(replaceDraft.running_image) ?? (replaceDraft.running_image ? "Digest-pinned (version unknown)" : "Connection default")}</strong>{updateAvailable(imageVersionTag(replaceDraft.running_image), latestReplaceDraftTag) && <> — <Status state="warning" label={`Update available: ${latestReplaceDraftTag}`} /></>}.</p>;
        })()}
        <p className="lede">Provisions a new instance at the desired version, waits for it to admit before draining and removing the current one, then shows the whole replacement's progress here — no estavelle-admission gap.</p>
        {replaceDraftImages.error && <Failure message={replaceDraftImages.error} retry={replaceDraftImages.reload} />}
        <label>Desired image/version<select required disabled={replaceDraftImages.loading} value={desiredImage} onChange={event => setDesiredImage(event.target.value)}>
          <option value="">{replaceDraftImages.loading ? "Loading approved images…" : "Choose one…"}</option>
          {activeReplaceDraftImages.map(i => <option key={i.id} value={i.image}>{i.label || i.image}</option>)}
        </select></label>
        {!replaceDraftImages.loading && activeReplaceDraftImages.length === 0 && <p className="lede">This connection has no approved images yet — add one in Settings first (issue #561).</p>}
        <details><summary>Compatibility requirements (optional)</summary>
          <p className="lede">Set only if the desired version raises the account-wide requirement for a capability — entered by hand, since no release-to-schema manifest exists (issue #561). The replacement is refused outright, before anything is provisioned, if any enrolled agent has not yet reported it (issue #562).</p>
          <label>Requires Estavelle lifecycle schema<input type="number" min={0} value={replaceRequirements.requires_estavelle_lifecycle_schema} onChange={event => setReplaceRequirements({ ...replaceRequirements, requires_estavelle_lifecycle_schema: event.target.value })} /></label>
          <label>Requires Aven ingress schema<input type="number" min={0} value={replaceRequirements.requires_aven_ingress_schema} onChange={event => setReplaceRequirements({ ...replaceRequirements, requires_aven_ingress_schema: event.target.value })} /></label>
          <label>Requires DNS-zone affinity schema<input type="number" min={0} value={replaceRequirements.requires_dns_zone_affinity_schema} onChange={event => setReplaceRequirements({ ...replaceRequirements, requires_dns_zone_affinity_schema: event.target.value })} /></label>
          <label>Requires exit availability schema<input type="number" min={0} value={replaceRequirements.requires_exit_availability_schema} onChange={event => setReplaceRequirements({ ...replaceRequirements, requires_exit_availability_schema: event.target.value })} /></label>
        </details>
        <div className="actions"><button disabled={saving} onClick={() => setReplaceDraft(undefined)}>Cancel</button><button className="primary" disabled={saving || !desiredImage.trim()} onClick={async () => {
          setSaving(true);
          const requirements: EstavelleReplacementRequirements = {
            requires_estavelle_lifecycle_schema: replaceRequirements.requires_estavelle_lifecycle_schema.trim() ? Number(replaceRequirements.requires_estavelle_lifecycle_schema) : undefined,
            requires_aven_ingress_schema: replaceRequirements.requires_aven_ingress_schema.trim() ? Number(replaceRequirements.requires_aven_ingress_schema) : undefined,
            requires_dns_zone_affinity_schema: replaceRequirements.requires_dns_zone_affinity_schema.trim() ? Number(replaceRequirements.requires_dns_zone_affinity_schema) : undefined,
            requires_exit_availability_schema: replaceRequirements.requires_exit_availability_schema.trim() ? Number(replaceRequirements.requires_exit_availability_schema) : undefined,
          };
          if (await run(() => api.replaceEstavelleAllocation(replaceDraft.id!, replaceDraft.revision!, desiredImage.trim(), requirements), `${replaceDraft.name} version replacement started.`)) setReplaceDraft(undefined);
          setSaving(false);
        }}>Start replacement</button></div>
      </>}
    </Dialog>
    <Dialog open={preview !== undefined} title="Preview service publication" onClose={() => { if (!saving) setPreview(undefined); }}>
      {preview !== undefined && <Notice message={message} />}
      <p>These service associations will replace the legacy endpoint selection. Configuration is validated again when applied. This can interrupt connectivity for clients that need an omitted backend.</p>
      {preview?.length ? <ul>{preview.map((service) => <li key={`service-${service.id}`}><strong>{service.id}</strong>: Ponor <code>{ponor.find((entry) => entry.id === service.ponor_id)?.address ?? service.ponor_id}</code>{service.ponor_disabled ? " (disabled)" : ""}</li>)}</ul> : <p>No services: all Estavelle endpoints will be withdrawn from clients.</p>}
      <label><input type="checkbox" checked={acknowledged} onChange={(event) => setAcknowledged(event.target.checked)} />I understand this changes client connectivity.</label>
      <div className="actions"><button disabled={saving} onClick={() => setPreview(undefined)}>Cancel</button><button disabled={!acknowledged || saving} onClick={async () => { setSaving(true); if (await run(() => api.setEstavellePublication("services"), "Estavelle service publication enabled.")) setPreview(undefined); setSaving(false); }}>Publish services</button></div>
    </Dialog>
  </section>;
}
