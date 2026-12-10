<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Azure: launch defaults for estavelle and aven allocations

An Azure infrastructure connection in read-write mode can launch
estavelles and avens from the console (GitHub issue #527; ADR-0067). Each
allocation becomes one Linux VM in the connection's resource group, with:

- its own static Standard public IP and network interface, named
  `karst-estavelle-<id>` or `karst-aven-<id>` with `-ip` and `-nic`
  suffixes, all tagged `karst-pool=<allocation id>`;
- cloud-init (the VM's custom data) that installs Docker and runs the
  allocation's release image on the host network under a systemd unit.

Deprovisioning deletes the VM (its OS disk and interface go with it) and
then its public IP.

## One-time setup

[`launch-defaults.json`](launch-defaults.json) is an ARM template that
creates what the launch defaults point at. Deploy it into an empty
resource group used only by Karst:

```sh
az group create --name karst --location eastus
az deployment group create --resource-group karst \
  --template-file deploy/azure/launch-defaults.json \
  --parameters allocatorPrincipalId=<service principal object id>
```

You can also deploy it from the Azure portal under **Deploy a custom
template**.

It creates:

- a virtual network with one subnet, `allocations`;
- a network security group on that subnet. A Standard public IP lets
  nothing in until a network security group allows it, so this one admits
  TCP and UDP 443 and UDP 3478 (estavelles) and UDP 51820 (avens), plus
  TCP 22 from `sshSourcePrefix` if you set it;
- when `allocatorPrincipalId` is set, a Contributor role assignment on the
  resource group for the service principal the connection signs in as.
  Allocating creates and deletes VMs, interfaces and public IPs there, and
  runs commands on VMs to re-key avens.

The service principal itself (tenant, client ID and secret) is created in
Microsoft Entra ID, not by this template. It's the same credential the
connection's "Add connection" form asks for.

For Azure Government, set the connection's cloud to "Azure Government" when
adding it, and deploy the template with the Azure CLI signed in to that cloud
(`az cloud set --name AzureUSGovernment`). Locations are then `usgovvirginia`,
`usgovtexas` or `usgovarizona` (or `usdodeast` and `usdodcentral` for a DoD
subscription).

## Launch defaults

In **Settings → Infrastructure connections**, open the read-write Azure
connection's **Launch defaults** and copy in the deployment's outputs:

| Field | From |
|---|---|
| Resource group | `resourceGroup` |
| Location | `location`. Allocations against the connection must pick this location; any other is refused. |
| VM size | Your choice, e.g. `Standard_B1s`. |
| Subnet ID | `subnetId` |
| Network security group ID | Optional: the subnet already has `networkSecurityGroupId`. |
| Image | Optional. Leave empty for `Canonical:ubuntu-24_04-lts:server:latest`. Any image you use instead must run cloud-init and offer Docker as the `docker.io` package. |
| SSH public key | Optional. Leave empty and nobody can log in to the VMs. |

Also approve the release images allocations may use, as for every other
connection type.

## Limits

- The VM pulls the image anonymously. A private registry isn't supported
  yet.
- An estavelle enrolls once, when its VM first boots: its enroll token is
  single-use, so the unit is not restarted. If its container stops, the
  allocation is replaced rather than restarted in place.
- An aven keeps its enrolled state in `/var/lib/karst-aven` on the VM, so it
  survives a container or VM restart. Re-keying (ADR-0073) uses Azure Run
  Command to install the new invitation and restart the container.
- None of this has run against a real Azure subscription in CI. Expect the
  same honest `provisioning`/`failed` states as the other drivers.
