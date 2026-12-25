// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

import { useState } from "react";
import { Dialog, EmptyState, Observed } from "@karst-net/ui";
import type { ApprovedImage, InfrastructureConnectionPlacement, InfrastructureConnection } from "@karst-net/api-client";
import { api } from "../api";
import { Failure, Notice, Rows, useMutation, useResource } from "../common";
import { recentKarstReleases } from "../karst-releases";
import { TutorialHint } from "../tutorial";

type ConnectionType = InfrastructureConnection["type"];
type ConnectionMode = InfrastructureConnection["mode"];

/** Draft for the "Launch defaults" dialog -- ADR-0045's 2026-11-04
 *  addendum; ADR-0067's CloudFormation actuation path. Security groups are
 *  entered newline/comma-separated and split on submit, matching how every
 *  multi-value field elsewhere in this console (e.g. GroupPicker) avoids
 *  inventing a tag-input widget for a short, rarely-edited list. This
 *  actuates as an ECS Fargate Spot service, not an EC2 instance: there is
 *  no AMI id field here -- an allocation's own desired/running image
 *  already supplies a real ghcr.io/karst-net/karst-estavelle:<tag>. */
type LaunchDefaultsDraft = {
  region: string; clusterArn: string; executionRoleArn: string; cpu: string; memory: string;
  logGroup: string; subnetId: string; securityGroupIds: string; pullCredentialsSecretArn: string;
  computeType: "fargate" | "ec2"; ec2CapacityProvider: string;
};
/** A placement's fields as a draft (ADR-0072): blank to add one, or an
 *  existing placement's to replace it. */
function blankLaunchDefaultsDraft(placement?: InfrastructureConnectionPlacement): LaunchDefaultsDraft {
  return {
    region: placement?.region ?? "", clusterArn: placement?.cluster_arn ?? "",
    executionRoleArn: placement?.execution_role_arn ?? "", cpu: placement?.cpu ?? "256",
    memory: placement?.memory ?? "512", logGroup: placement?.log_group ?? "",
    subnetId: placement?.subnet_id ?? "",
    securityGroupIds: (placement?.security_group_ids ?? []).join(", "),
    pullCredentialsSecretArn: placement?.pull_credentials_secret_arn ?? "",
    computeType: placement?.compute_type ?? "ec2",
    ec2CapacityProvider: placement?.ec2_capacity_provider ?? "",
  };
}

/** Draft for the "Launch defaults" dialog's Nomad analog (ADR-0067) -- a
 *  pre-registered parameterized job ID and datacenter, the Nomad shape of
 *  the same "set once in Settings, never on the allocation request"
 *  principle the AWS fields above already follow. */
type NomadLaunchDefaultsDraft = { jobId: string; datacenter: string; avenJobId: string };
function blankNomadLaunchDefaultsDraft(connection: InfrastructureConnection): NomadLaunchDefaultsDraft {
  return { jobId: connection.launch_nomad_job_id ?? "", datacenter: connection.launch_nomad_datacenter ?? "", avenJobId: connection.launch_nomad_aven_job_id ?? "" };
}

/** Draft for the "Launch defaults" dialog's Kubernetes analog (ADR-0067).
 *  Unlike Nomad, there is no pre-registered job to dispatch -- this
 *  connection's own driver builds the Pod itself from these fields, so
 *  they describe the Pod's shape directly (image, plus a single cpu/
 *  memory figure used as both request and limit). */
type KubernetesLaunchDefaultsDraft = { namespace: string; image: string; cpu: string; memory: string; serviceAccount: string; storageClass: string; privilegedAven: boolean };
function blankKubernetesLaunchDefaultsDraft(connection: InfrastructureConnection): KubernetesLaunchDefaultsDraft {
  return {
    namespace: connection.launch_kubernetes_namespace ?? "", image: connection.launch_kubernetes_image ?? "",
    cpu: connection.launch_kubernetes_cpu ?? "", memory: connection.launch_kubernetes_memory ?? "",
    serviceAccount: connection.launch_kubernetes_service_account ?? "",
    storageClass: connection.launch_kubernetes_storage_class ?? "",
    privilegedAven: connection.launch_kubernetes_privileged_aven ?? false,
  };
}

/** Draft for the "Launch defaults" dialog's Azure analog (issue #527): the
 *  VM every estavelle or aven allocated against the connection becomes. */
type AzureLaunchDefaultsDraft = { resourceGroup: string; location: string; vmSize: string; image: string; subnetId: string; networkSecurityGroupId: string; sshPublicKey: string };
function blankAzureLaunchDefaultsDraft(connection: InfrastructureConnection): AzureLaunchDefaultsDraft {
  return {
    resourceGroup: connection.launch_azure_resource_group ?? "", location: connection.launch_azure_location ?? "",
    vmSize: connection.launch_azure_vm_size ?? "", image: connection.launch_azure_image ?? "",
    subnetId: connection.launch_azure_subnet_id ?? "", networkSecurityGroupId: connection.launch_azure_network_security_group_id ?? "",
    sshPublicKey: connection.launch_azure_ssh_public_key ?? "",
  };
}
/** Draft for the "Launch defaults" dialog's GCP analog (issue #528): the
 *  Compute Engine instance shape every estavelle or aven launches with. */
type GCPLaunchDefaultsDraft = { zone: string; machineType: string; image: string; network: string; subnetwork: string };
function blankGCPLaunchDefaultsDraft(connection: InfrastructureConnection): GCPLaunchDefaultsDraft {
  return {
    zone: connection.launch_gcp_zone ?? "", machineType: connection.launch_gcp_machine_type ?? "",
    image: connection.launch_gcp_image ?? "", network: connection.launch_gcp_network ?? "",
    subnetwork: connection.launch_gcp_subnetwork ?? "",
  };
}

type ConnectionDraft = {
  type: ConnectionType;
  mode: ConnectionMode;
  label: string;
  awsAccessKeyId: string; awsSecretAccessKey: string; awsSessionToken: string; awsPartition: "aws" | "aws-us-gov";
  azureTenantId: string; azureClientId: string; azureClientSecret: string; azureSubscriptionId: string; azureCloud: "public" | "usgovernment";
  gcpProjectId: string; gcpServiceAccountKey: string;
  kubeconfig: string;
  nomadAddress: string; nomadRegion: string; nomadNamespace: string; nomadToken: string;
  nomadCaCert: string; nomadClientCert: string; nomadClientKey: string;
  lxdAddress: string; lxdProject: string;
  lxdServerCert: string; lxdClientCert: string; lxdClientKey: string;
  lat: string; lon: string; locationLabel: string;
};
const blankConnectionDraft: ConnectionDraft = {
  type: "aws", mode: "read_only", label: "",
  awsAccessKeyId: "", awsSecretAccessKey: "", awsSessionToken: "", awsPartition: "aws",
  azureTenantId: "", azureClientId: "", azureClientSecret: "", azureSubscriptionId: "", azureCloud: "public",
  gcpProjectId: "", gcpServiceAccountKey: "",
  kubeconfig: "",
  nomadAddress: "", nomadRegion: "", nomadNamespace: "", nomadToken: "",
  nomadCaCert: "", nomadClientCert: "", nomadClientKey: "",
  lxdAddress: "", lxdProject: "",
  lxdServerCert: "", lxdClientCert: "", lxdClientKey: "",
  lat: "", lon: "", locationLabel: "",
};

/** Builds the type-shaped secret object infraconnections.CreateRequest
 *  expects -- see server/management/internals/karst/infraconnections/
 *  {aws,azure,gcp,kubernetes,nomad,lxd}.go for the exact field names each
 *  type's validator requires. Throws a plain Error with user-facing text
 *  on a malformed GCP key, since that is the one field a paste error is
 *  likely in. */
function connectionSecretFor(draft: ConnectionDraft): Record<string, unknown> {
  switch (draft.type) {
    case "aws":
      return { access_key_id: draft.awsAccessKeyId.trim(), secret_access_key: draft.awsSecretAccessKey.trim(), session_token: draft.awsSessionToken.trim() || undefined, partition: draft.awsPartition === "aws" ? undefined : draft.awsPartition };
    case "azure":
      return { tenant_id: draft.azureTenantId.trim(), client_id: draft.azureClientId.trim(), client_secret: draft.azureClientSecret.trim(), subscription_id: draft.azureSubscriptionId.trim(), cloud: draft.azureCloud === "public" ? undefined : draft.azureCloud };
    case "gcp":
      try { return { project_id: draft.gcpProjectId.trim(), service_account_key: JSON.parse(draft.gcpServiceAccountKey) }; }
      catch { throw new Error("The service account key must be the exact JSON contents of the downloaded key file."); }
    case "kubernetes":
      return { kubeconfig: draft.kubeconfig };
    case "nomad":
      return {
        address: draft.nomadAddress.trim(), region: draft.nomadRegion.trim() || undefined, namespace: draft.nomadNamespace.trim() || undefined,
        token: draft.nomadToken.trim() || undefined, ca_cert: draft.nomadCaCert.trim() || undefined,
        client_cert: draft.nomadClientCert.trim() || undefined, client_key: draft.nomadClientKey.trim() || undefined,
      };
    case "lxd":
      return {
        address: draft.lxdAddress.trim(), project: draft.lxdProject.trim() || undefined,
        server_cert: draft.lxdServerCert.trim() || undefined,
        client_cert: draft.lxdClientCert.trim() || undefined, client_key: draft.lxdClientKey.trim() || undefined,
      };
    default:
      throw new Error(`Unknown connection type ${draft.type}`);
  }
}

export function InfrastructureConnections() {
  const infraConnections = useResource(api.infrastructureConnections);
  const { message, setMessage, run } = useMutation(infraConnections.reload);
  const [connectionDraft, setConnectionDraft] = useState<ConnectionDraft>();
  const [launchDefaultsFor, setLaunchDefaultsFor] = useState<InfrastructureConnection>();
  const [launchDefaultsDraft, setLaunchDefaultsDraft] = useState<LaunchDefaultsDraft>();
  const [nomadLaunchDefaultsFor, setNomadLaunchDefaultsFor] = useState<InfrastructureConnection>();
  const [nomadLaunchDefaultsDraft, setNomadLaunchDefaultsDraft] = useState<NomadLaunchDefaultsDraft>();
  const [kubernetesLaunchDefaultsFor, setKubernetesLaunchDefaultsFor] = useState<InfrastructureConnection>();
  const [kubernetesLaunchDefaultsDraft, setKubernetesLaunchDefaultsDraft] = useState<KubernetesLaunchDefaultsDraft>();
  const [azureLaunchDefaultsFor, setAzureLaunchDefaultsFor] = useState<InfrastructureConnection>();
  const [azureLaunchDefaultsDraft, setAzureLaunchDefaultsDraft] = useState<AzureLaunchDefaultsDraft>();
  const [gcpLaunchDefaultsFor, setGCPLaunchDefaultsFor] = useState<InfrastructureConnection>();
  const [gcpLaunchDefaultsDraft, setGCPLaunchDefaultsDraft] = useState<GCPLaunchDefaultsDraft>();
  // Issue #561/ADR-0077: the images/versions an admin has approved this
  // connection to launch -- the server actually validates an allocation's
  // or replacement's `image` against this list, not a free-form string.
  const [approvedImagesFor, setApprovedImagesFor] = useState<InfrastructureConnection>();
  const approvedImages = useResource(() => approvedImagesFor ? api.approvedImages(approvedImagesFor.id) : Promise.resolve([] as ApprovedImage[]), [approvedImagesFor?.id]);
  const [newApprovedImage, setNewApprovedImage] = useState("");
  const [newApprovedImageLabel, setNewApprovedImageLabel] = useState("");
  // karst-releases.ts's GitHub-releases fetch, kept only as this dialog's
  // own prefill convenience -- an admin still reviews/edits Image/Label
  // before approving, so this never flows into provisioning directly.
  const githubReleases = useResource(() => approvedImagesFor ? recentKarstReleases() : Promise.resolve([] as string[]), [approvedImagesFor?.id]);

  const addConnection = async () => {
    if (!connectionDraft) return;
    let secret: Record<string, unknown>;
    try { secret = connectionSecretFor(connectionDraft); }
    catch (e) { setMessage(e instanceof Error ? e.message : "Invalid credential."); return; }
    let lat: number | undefined, lon: number | undefined;
    if ((connectionDraft.type === "kubernetes" || connectionDraft.type === "nomad" || connectionDraft.type === "lxd") && (connectionDraft.lat.trim() || connectionDraft.lon.trim())) {
      lat = Number(connectionDraft.lat); lon = Number(connectionDraft.lon);
      if (!Number.isFinite(lat) || lat < -90 || lat > 90) { setMessage("Latitude must be a number between -90 and 90."); return; }
      if (!Number.isFinite(lon) || lon < -180 || lon > 180) { setMessage("Longitude must be a number between -180 and 180."); return; }
    }
    const entry = {
      type: connectionDraft.type, mode: connectionDraft.mode, label: connectionDraft.label.trim() || undefined, secret,
      lat, lon, location_label: connectionDraft.locationLabel.trim() || undefined,
    };
    if (await run(() => api.createInfrastructureConnection(entry), `${connectionDraft.label || connectionDraft.type} was added.`)) setConnectionDraft(undefined);
  };
  const removeConnection = (connection: InfrastructureConnection) => {
    if (!confirm(`Remove ${connection.label || connection.type}? Any Authorized Locations entries already added from it stay as plain declared points.`)) return;
    void run(() => api.deleteInfrastructureConnection(connection.id), `${connection.label || connection.type} was removed.`);
  };

  const saveLaunchDefaults = async () => {
    if (!launchDefaultsFor || !launchDefaultsDraft) return;
    const defaults = {
      region: launchDefaultsDraft.region.trim(), cluster_arn: launchDefaultsDraft.clusterArn.trim(),
      execution_role_arn: launchDefaultsDraft.executionRoleArn.trim(), cpu: launchDefaultsDraft.cpu.trim(),
      memory: launchDefaultsDraft.memory.trim(), log_group: launchDefaultsDraft.logGroup.trim(),
      subnet_id: launchDefaultsDraft.subnetId.trim(),
      security_group_ids: launchDefaultsDraft.securityGroupIds.split(/[\n,]/).map((id) => id.trim()).filter(Boolean),
      pull_credentials_secret_arn: launchDefaultsDraft.pullCredentialsSecretArn.trim(),
      compute_type: launchDefaultsDraft.computeType,
      ec2_capacity_provider: launchDefaultsDraft.ec2CapacityProvider.trim(),
    };
    if (await run(() => api.putInfrastructureConnectionPlacement(launchDefaultsFor.id, defaults), `The placement for ${launchDefaultsFor.label || launchDefaultsFor.type} was saved.`)) {
      setLaunchDefaultsDraft(undefined);
    }
  };

  // The dialog reads placements from the reloaded list, so a save or a
  // removal shows at once.
  const placementsConnection = (infraConnections.value ?? []).find((c) => c.id === launchDefaultsFor?.id) ?? launchDefaultsFor;
  const removePlacement = (placement: InfrastructureConnectionPlacement) => {
    if (!launchDefaultsFor) return;
    const where = placement.location || "the unresolved placement";
    if (!confirm(`Remove the ${where} placement? Allocations can no longer be requested there. Refused while one still runs there.`)) return;
    void run(() => api.deleteInfrastructureConnectionPlacement(launchDefaultsFor.id, placement.location), `The ${where} placement was removed.`);
  };

  const addApprovedImage = async () => {
    if (!approvedImagesFor || !newApprovedImage.trim()) return;
    if (await run(() => api.approveImage(approvedImagesFor.id, newApprovedImage.trim(), newApprovedImageLabel.trim() || undefined), `${newApprovedImageLabel.trim() || newApprovedImage.trim()} was approved for ${approvedImagesFor.label || approvedImagesFor.type}.`)) {
      setNewApprovedImage(""); setNewApprovedImageLabel(""); approvedImages.reload();
    }
  };
  const retireApprovedImage = (image: ApprovedImage) => {
    if (!approvedImagesFor) return;
    if (!confirm(`Retire ${image.label || image.image}? It can no longer be picked for a new allocation or replacement, but one already running it is unaffected.`)) return;
    void run(() => api.retireApprovedImage(approvedImagesFor.id, image.id), `${image.label || image.image} was retired.`).then((ok) => { if (ok) approvedImages.reload(); });
  };

  const saveNomadLaunchDefaults = async () => {
    if (!nomadLaunchDefaultsFor || !nomadLaunchDefaultsDraft) return;
    const defaults = { job_id: nomadLaunchDefaultsDraft.jobId.trim(), datacenter: nomadLaunchDefaultsDraft.datacenter.trim(), aven_job_id: nomadLaunchDefaultsDraft.avenJobId.trim() };
    if (await run(() => api.updateInfrastructureConnectionNomadLaunchDefaults(nomadLaunchDefaultsFor.id, defaults), `Launch defaults for ${nomadLaunchDefaultsFor.label || nomadLaunchDefaultsFor.type} were saved.`)) {
      setNomadLaunchDefaultsFor(undefined);
    }
  };

  const saveKubernetesLaunchDefaults = async () => {
    if (!kubernetesLaunchDefaultsFor || !kubernetesLaunchDefaultsDraft) return;
    const defaults = {
      namespace: kubernetesLaunchDefaultsDraft.namespace.trim(), image: kubernetesLaunchDefaultsDraft.image.trim(),
      cpu: kubernetesLaunchDefaultsDraft.cpu.trim(), memory: kubernetesLaunchDefaultsDraft.memory.trim(),
      service_account: kubernetesLaunchDefaultsDraft.serviceAccount.trim() || undefined,
      storage_class: kubernetesLaunchDefaultsDraft.storageClass.trim() || undefined,
      privileged_aven: kubernetesLaunchDefaultsDraft.privilegedAven || undefined,
    };
    if (await run(() => api.updateInfrastructureConnectionKubernetesLaunchDefaults(kubernetesLaunchDefaultsFor.id, defaults), `Launch defaults for ${kubernetesLaunchDefaultsFor.label || kubernetesLaunchDefaultsFor.type} were saved.`)) {
      setKubernetesLaunchDefaultsFor(undefined);
    }
  };
  const saveAzureLaunchDefaults = async () => {
    if (!azureLaunchDefaultsFor || !azureLaunchDefaultsDraft) return;
    const draft = azureLaunchDefaultsDraft;
    const defaults = {
      resource_group: draft.resourceGroup.trim(), location: draft.location.trim(), vm_size: draft.vmSize.trim(),
      image: draft.image.trim() || undefined, subnet_id: draft.subnetId.trim(),
      network_security_group_id: draft.networkSecurityGroupId.trim() || undefined, ssh_public_key: draft.sshPublicKey.trim() || undefined,
    };
    if (await run(() => api.updateInfrastructureConnectionAzureLaunchDefaults(azureLaunchDefaultsFor.id, defaults), `Launch defaults for ${azureLaunchDefaultsFor.label || azureLaunchDefaultsFor.type} were saved.`)) {
      setAzureLaunchDefaultsFor(undefined);
    }
  };
  const saveGCPLaunchDefaults = async () => {
    if (!gcpLaunchDefaultsFor || !gcpLaunchDefaultsDraft) return;
    const draft = gcpLaunchDefaultsDraft;
    const defaults = {
      zone: draft.zone.trim(), machine_type: draft.machineType.trim(), image: draft.image.trim() || undefined,
      network: draft.network.trim() || undefined, subnetwork: draft.subnetwork.trim() || undefined,
    };
    if (await run(() => api.updateInfrastructureConnectionGcpLaunchDefaults(gcpLaunchDefaultsFor.id, defaults), `Launch defaults for ${gcpLaunchDefaultsFor.label || gcpLaunchDefaultsFor.type} were saved.`)) {
      setGCPLaunchDefaultsFor(undefined);
    }
  };

  return <section>
    <h2>Infrastructure connections</h2>
    <TutorialHint>Lets Authorized Locations offer real regions, local zones, Kubernetes namespaces, Nomad datacenters, and LXD cluster members instead of typing coordinates by hand. "Read-only" connections can only ever discover (list regions/namespaces/datacenters/cluster-members) — they cannot place an order or create a workload. "Read-write" connections may make live changes and incur costs: enabling an AWS Local Zone that exists but isn't opted into use yet, and — once its own launch defaults below are set — actuating an estavelle allocated against it on the Estavelle allocations page. Secrets are encrypted at rest and never shown again once saved. Status shows whether the last discovery call succeeded.</TutorialHint>
    <div className="actions"><button className="primary" onClick={() => setConnectionDraft(blankConnectionDraft)}>Add infrastructure connection</button></div>
    <Notice message={message} />
    {infraConnections.loading ? <p>Loading infrastructure connections…</p> : infraConnections.error
      ? <Failure message={infraConnections.error} retry={infraConnections.reload} />
      : (infraConnections.value ?? []).length === 0
        ? <EmptyState title="No infrastructure connections configured">Add one to pick real regions, namespaces, datacenters, or cluster members in Authorized Locations.</EmptyState>
        : <Rows head={<><th>Type</th><th>Mode</th><th>Label</th><th>Status</th><th>Added</th><th>Actions</th></>}>
          {(infraConnections.value ?? []).map((connection) => <tr key={connection.id}>
            <td>{connection.type.toUpperCase()}</td>
            <td>{connection.mode === "read_write" ? "Read-write (may make live changes and incur costs)" : "Read-only"}</td>
            <td>{connection.label || <span className="lede">—</span>}</td>
            <td>{connection.status === "error" ? connection.last_error : connection.status === "ok" ? "OK" : <span className="lede">Not yet validated</span>}</td>
            <td><Observed at={connection.created_at} /></td>
            <td>
              {connection.type === "aws" && connection.mode === "read_write" &&
                <button onClick={() => { setLaunchDefaultsFor(connection); setLaunchDefaultsDraft((connection.placements ?? []).length === 0 ? blankLaunchDefaultsDraft() : undefined); }}>Placements ({(connection.placements ?? []).length})</button>}
              {connection.type === "nomad" && connection.mode === "read_write" &&
                <button onClick={() => { setNomadLaunchDefaultsFor(connection); setNomadLaunchDefaultsDraft(blankNomadLaunchDefaultsDraft(connection)); }}>Launch defaults</button>}
              {connection.type === "kubernetes" && connection.mode === "read_write" &&
                <button onClick={() => { setKubernetesLaunchDefaultsFor(connection); setKubernetesLaunchDefaultsDraft(blankKubernetesLaunchDefaultsDraft(connection)); }}>Launch defaults</button>}
              {connection.type === "azure" && connection.mode === "read_write" &&
                <button onClick={() => { setAzureLaunchDefaultsFor(connection); setAzureLaunchDefaultsDraft(blankAzureLaunchDefaultsDraft(connection)); }}>Launch defaults</button>}
              {connection.type === "gcp" && connection.mode === "read_write" &&
                <button onClick={() => { setGCPLaunchDefaultsFor(connection); setGCPLaunchDefaultsDraft(blankGCPLaunchDefaultsDraft(connection)); }}>Launch defaults</button>}
              {" "}{connection.supports_allocation && connection.mode === "read_write" &&
                <button onClick={() => { setNewApprovedImage(""); setNewApprovedImageLabel(""); setApprovedImagesFor(connection); }}>Approved images</button>}
              {" "}<button className="danger" onClick={() => removeConnection(connection)}>Remove</button>
            </td>
          </tr>)}
        </Rows>}

    <Dialog open={Boolean(connectionDraft)} title="Add infrastructure connection" onClose={() => setConnectionDraft(undefined)}>
      <form onSubmit={(event) => { event.preventDefault(); void addConnection(); }}>
        <label>Connection type<select aria-label="Connection type" value={connectionDraft?.type ?? "aws"} onChange={(event) => setConnectionDraft((current) => current && { ...current, type: event.target.value as ConnectionType })}>
          <option value="aws">AWS</option>
          <option value="azure">Azure</option>
          <option value="gcp">GCP</option>
          <option value="kubernetes">Kubernetes</option>
          <option value="nomad">Nomad</option>
          <option value="lxd">LXD</option>
        </select></label>
        <label>Mode<select aria-label="Connection mode" value={connectionDraft?.mode ?? "read_only"} onChange={(event) => setConnectionDraft((current) => current && { ...current, mode: event.target.value as ConnectionMode })}>
          <option value="read_only">Read-only (status/discovery only)</option>
          <option value="read_write">Read-write (may make live changes — e.g. enabling an AWS local zone — and can incur costs)</option>
        </select></label>
        <label>Label<input aria-label="Connection label" placeholder="prod-aws" value={connectionDraft?.label ?? ""} onChange={(event) => setConnectionDraft((current) => current && { ...current, label: event.target.value })} /></label>

        {connectionDraft?.type === "aws" && <>
          <label>Access key ID<input aria-label="AWS access key ID" value={connectionDraft.awsAccessKeyId} onChange={(event) => setConnectionDraft((current) => current && { ...current, awsAccessKeyId: event.target.value })} /></label>
          <label>Secret access key<input aria-label="AWS secret access key" type="password" value={connectionDraft.awsSecretAccessKey} onChange={(event) => setConnectionDraft((current) => current && { ...current, awsSecretAccessKey: event.target.value })} /></label>
          <label>Session token (optional)<input aria-label="AWS session token" type="password" value={connectionDraft.awsSessionToken} onChange={(event) => setConnectionDraft((current) => current && { ...current, awsSessionToken: event.target.value })} /></label>
          <label>Partition<select aria-label="AWS partition" value={connectionDraft.awsPartition} onChange={(event) => setConnectionDraft((current) => current && { ...current, awsPartition: event.target.value as ConnectionDraft["awsPartition"] })}>
            <option value="aws">AWS (commercial)</option>
            <option value="aws-us-gov">AWS GovCloud (US)</option>
          </select></label>
        </>}
        {connectionDraft?.type === "azure" && <>
          <label>Tenant ID<input aria-label="Azure tenant ID" value={connectionDraft.azureTenantId} onChange={(event) => setConnectionDraft((current) => current && { ...current, azureTenantId: event.target.value })} /></label>
          <label>Client ID<input aria-label="Azure client ID" value={connectionDraft.azureClientId} onChange={(event) => setConnectionDraft((current) => current && { ...current, azureClientId: event.target.value })} /></label>
          <label>Client secret<input aria-label="Azure client secret" type="password" value={connectionDraft.azureClientSecret} onChange={(event) => setConnectionDraft((current) => current && { ...current, azureClientSecret: event.target.value })} /></label>
          <label>Subscription ID<input aria-label="Azure subscription ID" value={connectionDraft.azureSubscriptionId} onChange={(event) => setConnectionDraft((current) => current && { ...current, azureSubscriptionId: event.target.value })} /></label>
          <label>Cloud<select aria-label="Azure cloud" value={connectionDraft.azureCloud} onChange={(event) => setConnectionDraft((current) => current && { ...current, azureCloud: event.target.value as ConnectionDraft["azureCloud"] })}>
            <option value="public">Azure (public)</option>
            <option value="usgovernment">Azure Government</option>
          </select></label>
        </>}
        {connectionDraft?.type === "gcp" && <>
          <label>Project ID<input aria-label="GCP project ID" value={connectionDraft.gcpProjectId} onChange={(event) => setConnectionDraft((current) => current && { ...current, gcpProjectId: event.target.value })} /></label>
          <label>Service account key (JSON)<textarea aria-label="GCP service account key JSON" rows={6} value={connectionDraft.gcpServiceAccountKey} onChange={(event) => setConnectionDraft((current) => current && { ...current, gcpServiceAccountKey: event.target.value })} placeholder='{"type": "service_account", ...}' /></label>
        </>}
        {connectionDraft?.type === "kubernetes" && <>
          <label>Kubeconfig<textarea aria-label="Kubeconfig" rows={6} value={connectionDraft.kubeconfig} onChange={(event) => setConnectionDraft((current) => current && { ...current, kubeconfig: event.target.value })} placeholder={"apiVersion: v1\nkind: Config\n..."} /></label>
          <p className="lede">Only the kubeconfig's current-context cluster is used. It needs an https server and inline credentials, such as a service account token; exec plugins and file paths aren't accepted.</p>
        </>}
        {connectionDraft?.type === "nomad" && <>
          <label>Address<input aria-label="Nomad address" placeholder="https://nomad.internal:4646" value={connectionDraft.nomadAddress} onChange={(event) => setConnectionDraft((current) => current && { ...current, nomadAddress: event.target.value })} /></label>
          <label>Region (optional)<input aria-label="Nomad region" placeholder="us-east" value={connectionDraft.nomadRegion} onChange={(event) => setConnectionDraft((current) => current && { ...current, nomadRegion: event.target.value })} /></label>
          <label>Namespace (optional)<input aria-label="Nomad namespace" placeholder="prod" value={connectionDraft.nomadNamespace} onChange={(event) => setConnectionDraft((current) => current && { ...current, nomadNamespace: event.target.value })} /></label>
          <label>ACL token (optional)<input aria-label="Nomad ACL token" type="password" value={connectionDraft.nomadToken} onChange={(event) => setConnectionDraft((current) => current && { ...current, nomadToken: event.target.value })} /></label>
          <label>CA certificate (optional, PEM)<textarea aria-label="Nomad CA certificate" rows={4} value={connectionDraft.nomadCaCert} onChange={(event) => setConnectionDraft((current) => current && { ...current, nomadCaCert: event.target.value })} placeholder={"-----BEGIN CERTIFICATE-----\n..."} /></label>
          <label>Client certificate (optional, PEM)<textarea aria-label="Nomad client certificate" rows={4} value={connectionDraft.nomadClientCert} onChange={(event) => setConnectionDraft((current) => current && { ...current, nomadClientCert: event.target.value })} placeholder={"-----BEGIN CERTIFICATE-----\n..."} /></label>
          <label>Client key (optional, PEM)<textarea aria-label="Nomad client key" rows={4} value={connectionDraft.nomadClientKey} onChange={(event) => setConnectionDraft((current) => current && { ...current, nomadClientKey: event.target.value })} placeholder={"-----BEGIN PRIVATE KEY-----\n..."} /></label>
        </>}
        {connectionDraft?.type === "lxd" && <>
          <label>Address<input aria-label="LXD address" placeholder="https://lxd.internal:8443" value={connectionDraft.lxdAddress} onChange={(event) => setConnectionDraft((current) => current && { ...current, lxdAddress: event.target.value })} /></label>
          <label>Project (optional)<input aria-label="LXD project" placeholder="default" value={connectionDraft.lxdProject} onChange={(event) => setConnectionDraft((current) => current && { ...current, lxdProject: event.target.value })} /></label>
          <label>Server certificate (optional, PEM)<textarea aria-label="LXD server certificate" rows={4} value={connectionDraft.lxdServerCert} onChange={(event) => setConnectionDraft((current) => current && { ...current, lxdServerCert: event.target.value })} placeholder={"-----BEGIN CERTIFICATE-----\n..."} /></label>
          <p className="lede">Pins this LXD server's own certificate, since its default is self-signed with no real CA behind it — paste the server's own cert here rather than a CA's.</p>
          <label>Client certificate (PEM)<textarea aria-label="LXD client certificate" rows={4} value={connectionDraft.lxdClientCert} onChange={(event) => setConnectionDraft((current) => current && { ...current, lxdClientCert: event.target.value })} placeholder={"-----BEGIN CERTIFICATE-----\n..."} /></label>
          {/* Deliberately no illustrative PEM-header placeholder here,
              unlike the cert fields above: a second literal occurrence of
              the private-key PEM marker in this file (Nomad's client key
              field above already has one) trips the secret scanner's
              private-key rule, even though neither is a real key -- see
              the commit message. */}
          <label>Client key (PEM)<textarea aria-label="LXD client key" rows={4} value={connectionDraft.lxdClientKey} onChange={(event) => setConnectionDraft((current) => current && { ...current, lxdClientKey: event.target.value })} placeholder="Paste the client key's PEM contents" /></label>
          <p className="lede">LXD authenticates the client by certificate (<code>lxc config trust add</code>) rather than a token.</p>
        </>}
        {(connectionDraft?.type === "kubernetes" || connectionDraft?.type === "nomad" || connectionDraft?.type === "lxd") && <>
          <p className="lede">A private cluster, scheduler, or hypervisor environment has no provider-supplied location — declare one below if you'd like it to appear on the NOC map and feed Authorized Locations.</p>
          <label>Latitude (optional)<input aria-label="Connection latitude" placeholder="37.7749" value={connectionDraft.lat} onChange={(event) => setConnectionDraft((current) => current && { ...current, lat: event.target.value })} /></label>
          <label>Longitude (optional)<input aria-label="Connection longitude" placeholder="-122.4194" value={connectionDraft.lon} onChange={(event) => setConnectionDraft((current) => current && { ...current, lon: event.target.value })} /></label>
          <label>Location label (optional)<input aria-label="Connection location label" placeholder="homelab" value={connectionDraft.locationLabel} onChange={(event) => setConnectionDraft((current) => current && { ...current, locationLabel: event.target.value })} /></label>
        </>}

        <div className="actions"><button type="button" onClick={() => setConnectionDraft(undefined)}>Cancel</button><button className="primary" type="submit">Add connection</button></div>
      </form>
    </Dialog>

    <Dialog open={Boolean(launchDefaultsFor)} title="Placements" onClose={() => setLaunchDefaultsFor(undefined)}>
      <p>The locations {launchDefaultsFor?.label || launchDefaultsFor?.type} launches estavelles and avens in: one per launch-defaults stack (<code>estavelle-launch-defaults.yaml</code>), keyed by the location of its subnet. Allocations can only be requested where there is a placement. Any placement takes an aven: each runs on an EC2 instance of its own.</p>
      {(placementsConnection?.placements ?? []).length > 0 && <table>
        <thead><tr><th>Location</th><th>Compute</th><th>Subnet</th><th /></tr></thead>
        <tbody>{(placementsConnection?.placements ?? []).map((placement) => <tr key={placement.location || "unresolved"}>
          <td>{placement.location ? <code>{placement.location}</code> : <span className="lede">Not resolved yet (serves any location)</span>}</td>
          <td>{placement.compute_type === "ec2" ? "EC2" : "Fargate"}</td>
          <td><code>{placement.subnet_id}</code></td>
          <td><button onClick={() => setLaunchDefaultsDraft(blankLaunchDefaultsDraft(placement))}>Edit</button>{" "}<button className="danger" onClick={() => removePlacement(placement)}>Remove</button></td>
        </tr>)}</tbody>
      </table>}
      {!launchDefaultsDraft && <div className="actions"><button type="button" onClick={() => setLaunchDefaultsFor(undefined)}>Close</button><button className="primary" onClick={() => setLaunchDefaultsDraft(blankLaunchDefaultsDraft())}>Add placement</button></div>}
      {launchDefaultsDraft && <p className="lede">Paste the stack's outputs. The location comes from the subnet; saving a subnet in a location that already has a placement replaces it.</p>}
      {launchDefaultsDraft && <form onSubmit={(event) => { event.preventDefault(); void saveLaunchDefaults(); }}>
        <label>Region<input aria-label="Launch region" placeholder="us-east-1" required value={launchDefaultsDraft.region} onChange={(event) => setLaunchDefaultsDraft((current) => current && { ...current, region: event.target.value })} /></label>
        <label>Cluster ARN<input aria-label="Launch cluster ARN" placeholder="arn:aws:ecs:us-east-1:111111111111:cluster/karst-estavelle-launch-defaults-cluster" required value={launchDefaultsDraft.clusterArn} onChange={(event) => setLaunchDefaultsDraft((current) => current && { ...current, clusterArn: event.target.value })} /></label>
        <label>Execution role ARN<input aria-label="Launch execution role ARN" placeholder="arn:aws:iam::111111111111:role/karst-estavelle-execution-..." required value={launchDefaultsDraft.executionRoleArn} onChange={(event) => setLaunchDefaultsDraft((current) => current && { ...current, executionRoleArn: event.target.value })} /></label>
        <label>CPU<input aria-label="Launch CPU" placeholder="256" required value={launchDefaultsDraft.cpu} onChange={(event) => setLaunchDefaultsDraft((current) => current && { ...current, cpu: event.target.value })} /></label>
        <label>Memory<input aria-label="Launch memory" placeholder="512" required value={launchDefaultsDraft.memory} onChange={(event) => setLaunchDefaultsDraft((current) => current && { ...current, memory: event.target.value })} /></label>
        <label>Log group<input aria-label="Launch log group" placeholder="/karst/estavelle/karst-estavelle-launch-defaults" required value={launchDefaultsDraft.logGroup} onChange={(event) => setLaunchDefaultsDraft((current) => current && { ...current, logGroup: event.target.value })} /></label>
        <label>Subnet ID<input aria-label="Launch subnet ID" placeholder="subnet-0123456789abcdef0" required value={launchDefaultsDraft.subnetId} onChange={(event) => setLaunchDefaultsDraft((current) => current && { ...current, subnetId: event.target.value })} /></label>
        <label>Security group IDs<textarea aria-label="Launch security group IDs" rows={3} placeholder={"sg-0123456789abcdef0\nsg-0123456789abcdef1"} required value={launchDefaultsDraft.securityGroupIds} onChange={(event) => setLaunchDefaultsDraft((current) => current && { ...current, securityGroupIds: event.target.value })} /></label>
        <label>Pull credentials secret ARN (optional)<input aria-label="Launch pull credentials secret ARN" placeholder="arn:aws:secretsmanager:us-east-1:111111111111:secret:karst-estavelle-ghcr-pull" value={launchDefaultsDraft.pullCredentialsSecretArn} onChange={(event) => setLaunchDefaultsDraft((current) => current && { ...current, pullCredentialsSecretArn: event.target.value })} /></label>
        <label>Compute type<select aria-label="Launch compute type" value={launchDefaultsDraft.computeType} onChange={(event) => setLaunchDefaultsDraft((current) => current && { ...current, computeType: event.target.value as "fargate" | "ec2" })}>
          <option value="ec2">EC2 (runs avens and estavelles; required in a Local Zone)</option>
          <option value="fargate">Fargate (estavelles only, regular zones only)</option>
        </select></label>
        <label>EC2 capacity provider (required if compute type is EC2)<input aria-label="Launch EC2 capacity provider" placeholder="karst-estavelle-launch-defaults-asg" value={launchDefaultsDraft.ec2CapacityProvider} onChange={(event) => setLaunchDefaultsDraft((current) => current && { ...current, ec2CapacityProvider: event.target.value })} /></label>
        <p className="lede">One per line or comma-separated.</p>
        <div className="actions"><button type="button" onClick={() => (placementsConnection?.placements ?? []).length > 0 ? setLaunchDefaultsDraft(undefined) : setLaunchDefaultsFor(undefined)}>Cancel</button><button className="primary" type="submit">Save placement</button></div>
      </form>}
    </Dialog>

    <Dialog open={Boolean(nomadLaunchDefaultsFor)} title="Launch defaults" onClose={() => setNomadLaunchDefaultsFor(undefined)}>
      <p>The Nomad job an estavelle allocated against {nomadLaunchDefaultsFor?.label || nomadLaunchDefaultsFor?.type} on the Estavelle allocations page actually dispatches — set once here, not on the allocation itself.</p>
      {nomadLaunchDefaultsDraft && <form onSubmit={(event) => { event.preventDefault(); void saveNomadLaunchDefaults(); }}>
        <label>Job ID<input aria-label="Launch Nomad job ID" placeholder="karst-estavelle" required value={nomadLaunchDefaultsDraft.jobId} onChange={(event) => setNomadLaunchDefaultsDraft((current) => current && { ...current, jobId: event.target.value })} /></label>
        <p className="lede">A parameterized job already registered against this connection's Nomad cluster. This dialog does not register or validate it. Its estavelle task must publish TCP 443 and UDP 3478 (the reflector that lets nodes behind NAT find a direct path), or use host networking.</p>
        <label>Datacenter<input aria-label="Launch Nomad datacenter" placeholder="dc1" required value={nomadLaunchDefaultsDraft.datacenter} onChange={(event) => setNomadLaunchDefaultsDraft((current) => current && { ...current, datacenter: event.target.value })} /></label>
        <label>Aven job ID (optional)<input aria-label="Launch Nomad aven job ID" placeholder="karst-aven" value={nomadLaunchDefaultsDraft.avenJobId} onChange={(event) => setNomadLaunchDefaultsDraft((current) => current && { ...current, avenJobId: event.target.value })} /></label>
        <p className="lede">A second parameterized job for provisioned avens (exit and subnet nodes): <code>ghcr.io/karst-net/karstd</code> with <code>cap_add = ["NET_ADMIN"]</code>, <code>/dev/net/tun</code>, forwarding enabled, and <code>KARST_INVITATION</code> set from <code>NOMAD_META_invitation</code> (and its image tag from <code>NOMAD_META_image</code>). Leave empty if this connection should not launch avens.</p>
        <div className="actions"><button type="button" onClick={() => setNomadLaunchDefaultsFor(undefined)}>Cancel</button><button className="primary" type="submit">Save launch defaults</button></div>
      </form>}
    </Dialog>

    <Dialog open={Boolean(kubernetesLaunchDefaultsFor)} title="Launch defaults" onClose={() => setKubernetesLaunchDefaultsFor(undefined)}>
      <p>How the avens provisioned on {kubernetesLaunchDefaultsFor?.label || kubernetesLaunchDefaultsFor?.type} run — set once here, not on each allocation. An aven needs only a namespace: its image comes from its allocation.</p>
      {kubernetesLaunchDefaultsDraft && <form onSubmit={(event) => { event.preventDefault(); void saveKubernetesLaunchDefaults(); }}>
        <label>Namespace<input aria-label="Launch Kubernetes namespace" placeholder="default" required value={kubernetesLaunchDefaultsDraft.namespace} onChange={(event) => setKubernetesLaunchDefaultsDraft((current) => current && { ...current, namespace: event.target.value })} /></label>
        <label>CPU (optional)<input aria-label="Launch Kubernetes CPU" placeholder="250m" value={kubernetesLaunchDefaultsDraft.cpu} onChange={(event) => setKubernetesLaunchDefaultsDraft((current) => current && { ...current, cpu: event.target.value })} /></label>
        <label>Memory (optional)<input aria-label="Launch Kubernetes memory" placeholder="256Mi" value={kubernetesLaunchDefaultsDraft.memory} onChange={(event) => setKubernetesLaunchDefaultsDraft((current) => current && { ...current, memory: event.target.value })} /></label>
        <p className="lede">CPU and memory apply to every pod Karst launches here. They use Kubernetes's own quantity syntax and are both the pod's request and its limit; leave them empty for no limit.</p>
        <label>Service account (optional)<input aria-label="Launch Kubernetes service account" value={kubernetesLaunchDefaultsDraft.serviceAccount} onChange={(event) => setKubernetesLaunchDefaultsDraft((current) => current && { ...current, serviceAccount: event.target.value })} /></label>
        <label>Aven storage class (optional)<input aria-label="Launch Kubernetes storage class" placeholder="cluster default" value={kubernetesLaunchDefaultsDraft.storageClass} onChange={(event) => setKubernetesLaunchDefaultsDraft((current) => current && { ...current, storageClass: event.target.value })} /></label>
        <p className="lede">An aven keeps its enrollment on a small persistent volume, so it survives its pod being evicted or rescheduled. Leave this empty to use the cluster's default StorageClass.</p>
        <label><input type="checkbox" aria-label="Privileged aven setup" checked={kubernetesLaunchDefaultsDraft.privilegedAven} onChange={(event) => setKubernetesLaunchDefaultsDraft((current) => current && { ...current, privilegedAven: event.target.checked })} />Privileged aven setup</label>
        <p className="lede">Off, an aven's pod has no privileged container and no host volume: it needs only the NET_ADMIN and MKNOD capabilities, and forwards IPv4 but not IPv6. On, a privileged init container enables IPv4 and IPv6 forwarding and the node's /dev/net/tun is mounted in. Turn it on for IPv6 forwarding, or if avens can't create their TUN device. It applies to avens launched or re-keyed afterwards.</p>
        <details open={Boolean(kubernetesLaunchDefaultsDraft.image)}><summary>Estavelles (advanced)</summary>
          <p className="lede">Running an estavelle on Kubernetes is an advanced setup. A relay must be reachable from the internet on TCP and UDP 443 and UDP 3478, at a stable address, and Karst creates only its pod: you expose it yourself, with <code>hostNetwork</code> on nodes that have public addresses, or a LoadBalancer Service with <code>externalTrafficPolicy: Local</code> so its reflector sees clients' real addresses. Most deployments run estavelles on an AWS, Azure or GCP connection instead.</p>
          <label>Estavelle image (optional)<input aria-label="Launch Kubernetes image" placeholder="ghcr.io/karst-net/karst-estavelle:dev" value={kubernetesLaunchDefaultsDraft.image} onChange={(event) => setKubernetesLaunchDefaultsDraft((current) => current && { ...current, image: event.target.value })} /></label>
          <p className="lede">Used only when an estavelle allocation names no version of its own.</p>
        </details>
        <div className="actions"><button type="button" onClick={() => setKubernetesLaunchDefaultsFor(undefined)}>Cancel</button><button className="primary" type="submit">Save launch defaults</button></div>
      </form>}
    </Dialog>

    <Dialog open={Boolean(azureLaunchDefaultsFor)} title="Launch defaults" onClose={() => setAzureLaunchDefaultsFor(undefined)}>
      <p>The virtual machine each estavelle or aven allocated against {azureLaunchDefaultsFor?.label || azureLaunchDefaultsFor?.type} becomes — set once here, not on the allocation itself. Each one gets its own static public IP and runs the release's container under Docker.</p>
      {azureLaunchDefaultsDraft && <form onSubmit={(event) => { event.preventDefault(); void saveAzureLaunchDefaults(); }}>
        <label>Resource group<input aria-label="Launch Azure resource group" placeholder="karst" required value={azureLaunchDefaultsDraft.resourceGroup} onChange={(event) => setAzureLaunchDefaultsDraft((current) => current && { ...current, resourceGroup: event.target.value })} /></label>
        <label>Location<input aria-label="Launch Azure location" placeholder="eastus" required value={azureLaunchDefaultsDraft.location} onChange={(event) => setAzureLaunchDefaultsDraft((current) => current && { ...current, location: event.target.value })} /></label>
        <p className="lede">The subnet's own region. Allocations against this connection must pick this location.</p>
        <label>VM size<input aria-label="Launch Azure VM size" placeholder="Standard_B1s" required value={azureLaunchDefaultsDraft.vmSize} onChange={(event) => setAzureLaunchDefaultsDraft((current) => current && { ...current, vmSize: event.target.value })} /></label>
        <label>Subnet ID<input aria-label="Launch Azure subnet ID" placeholder="/subscriptions/…/resourceGroups/karst/providers/Microsoft.Network/virtualNetworks/karst/subnets/default" required value={azureLaunchDefaultsDraft.subnetId} onChange={(event) => setAzureLaunchDefaultsDraft((current) => current && { ...current, subnetId: event.target.value })} /></label>
        <label>Network security group ID (optional)<input aria-label="Launch Azure network security group ID" value={azureLaunchDefaultsDraft.networkSecurityGroupId} onChange={(event) => setAzureLaunchDefaultsDraft((current) => current && { ...current, networkSecurityGroupId: event.target.value })} /></label>
        <p className="lede">A Standard public IP lets nothing in unless a network security group on the interface or the subnet allows it: TCP and UDP 443 and UDP 3478 for estavelles, UDP 51820 for avens.</p>
        <label>Image (optional)<input aria-label="Launch Azure image" placeholder="Canonical:ubuntu-24_04-lts:server:latest" value={azureLaunchDefaultsDraft.image} onChange={(event) => setAzureLaunchDefaultsDraft((current) => current && { ...current, image: event.target.value })} /></label>
        <label>SSH public key (optional)<input aria-label="Launch Azure SSH public key" value={azureLaunchDefaultsDraft.sshPublicKey} onChange={(event) => setAzureLaunchDefaultsDraft((current) => current && { ...current, sshPublicKey: event.target.value })} /></label>
        <p className="lede">Without a key, nobody can log in to the VMs.</p>
        <div className="actions"><button type="button" onClick={() => setAzureLaunchDefaultsFor(undefined)}>Cancel</button><button className="primary" type="submit">Save launch defaults</button></div>
      </form>}
    </Dialog>
    <Dialog open={Boolean(gcpLaunchDefaultsFor)} title="Launch defaults" onClose={() => setGCPLaunchDefaultsFor(undefined)}>
      <p>The Compute Engine instance each estavelle or aven allocated against {gcpLaunchDefaultsFor?.label || gcpLaunchDefaultsFor?.type} becomes — set once here, not on the allocation itself. Each one gets an ephemeral external IP, no service account, and runs the release's container under Docker.</p>
      {gcpLaunchDefaultsDraft && <form onSubmit={(event) => { event.preventDefault(); void saveGCPLaunchDefaults(); }}>
        <label>Zone<input aria-label="Launch GCP zone" placeholder="us-central1-a" required value={gcpLaunchDefaultsDraft.zone} onChange={(event) => setGCPLaunchDefaultsDraft((current) => current && { ...current, zone: event.target.value })} /></label>
        <p className="lede">Allocations against this connection must pick the zone's region (us-central1 for us-central1-a).</p>
        <label>Machine type<input aria-label="Launch GCP machine type" placeholder="e2-small" required value={gcpLaunchDefaultsDraft.machineType} onChange={(event) => setGCPLaunchDefaultsDraft((current) => current && { ...current, machineType: event.target.value })} /></label>
        <label>Network (optional)<input aria-label="Launch GCP network" placeholder="default" value={gcpLaunchDefaultsDraft.network} onChange={(event) => setGCPLaunchDefaultsDraft((current) => current && { ...current, network: event.target.value })} /></label>
        <label>Subnetwork (optional)<input aria-label="Launch GCP subnetwork" value={gcpLaunchDefaultsDraft.subnetwork} onChange={(event) => setGCPLaunchDefaultsDraft((current) => current && { ...current, subnetwork: event.target.value })} /></label>
        <p className="lede">A subnetwork is needed on a custom-mode network. Firewall rules must let in TCP and UDP 443 and UDP 3478 to instances tagged karst-estavelle, and UDP 51820 to instances tagged karst-aven.</p>
        <label>Image (optional)<input aria-label="Launch GCP image" placeholder="projects/ubuntu-os-cloud/global/images/family/ubuntu-2404-lts-amd64" value={gcpLaunchDefaultsDraft.image} onChange={(event) => setGCPLaunchDefaultsDraft((current) => current && { ...current, image: event.target.value })} /></label>
        <div className="actions"><button type="button" onClick={() => setGCPLaunchDefaultsFor(undefined)}>Cancel</button><button className="primary" type="submit">Save launch defaults</button></div>
      </form>}
    </Dialog>

    <Dialog open={Boolean(approvedImagesFor)} title="Approved images" onClose={() => setApprovedImagesFor(undefined)}>
      <p>The images {approvedImagesFor?.label || approvedImagesFor?.type} may launch: an allocation's or replacement's image must match one of these exactly, or the server refuses it (issue #561).</p>
      {approvedImages.error && <Failure message={approvedImages.error} retry={approvedImages.reload} />}
      {!approvedImages.error && (approvedImages.value ?? []).length > 0 && <table>
        <thead><tr><th>Image</th><th>Label</th><th>Status</th><th>Added</th><th /></tr></thead>
        <tbody>{(approvedImages.value ?? []).map((image) => <tr key={image.id}>
          <td><code>{image.image}</code></td>
          <td>{image.label || <span className="lede">—</span>}</td>
          <td>{image.retired_at ? "Retired" : "Active"}</td>
          <td><Observed at={image.created_at} /></td>
          <td>{!image.retired_at && <button className="danger" onClick={() => retireApprovedImage(image)}>Retire</button>}</td>
        </tr>)}</tbody>
      </table>}
      {!approvedImages.error && !approvedImages.loading && (approvedImages.value ?? []).length === 0 && <p className="lede">No images approved yet.</p>}
      <form onSubmit={(event) => { event.preventDefault(); void addApprovedImage(); }}>
        {!githubReleases.error && (githubReleases.value ?? []).length > 0 && <label>Import from GitHub release (optional)<select aria-label="Import from GitHub release" value="" onChange={(event) => { const tag = event.target.value; if (tag) { setNewApprovedImage(`ghcr.io/karst-net/karst-estavelle:${tag}`); setNewApprovedImageLabel(tag); } }}>
          <option value="">Choose a recent karst-net/karst release…</option>
          {(githubReleases.value ?? []).map((tag) => <option key={tag} value={tag}>{tag}</option>)}
        </select></label>}
        <label>Image<input aria-label="Approved image" required placeholder="ghcr.io/karst-net/karst-estavelle:v1.4.0" value={newApprovedImage} onChange={(event) => setNewApprovedImage(event.target.value)} /></label>
        <label>Label (optional)<input aria-label="Approved image label" placeholder="v1.4.0" value={newApprovedImageLabel} onChange={(event) => setNewApprovedImageLabel(event.target.value)} /></label>
        <div className="actions"><button type="button" onClick={() => setApprovedImagesFor(undefined)}>Close</button><button className="primary" type="submit" disabled={!newApprovedImage.trim()}>Approve image</button></div>
      </form>
    </Dialog>
  </section>;
}
