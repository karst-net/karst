<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# GCP: launch defaults for estavelle and aven allocations

A GCP infrastructure connection in read-write mode can launch estavelles
and avens from the console (GitHub issue #528; ADR-0067). Each allocation
becomes one Compute Engine instance in the launch defaults' zone:

- named `karst-estavelle-<id>` or `karst-aven-<id>`, labelled
  `karst-pool=<allocation id>`, and network-tagged `karst-estavelle` or
  `karst-aven`;
- with an ephemeral external IP, a boot disk deleted with the instance, and
  no service account (nothing on it calls a GCP API);
- booted by cloud-init, from the instance's `user-data` metadata, which
  installs Docker and runs the allocation's release image on the host
  network under a systemd unit.

Deprovisioning deletes the instance; its disk and IP go with it.

## One-time setup

There is nothing to deploy beyond firewall rules and a role. With the
project's `default` network:

```sh
gcloud config set project <project>

# Estavelles: TCP and UDP 443, UDP 3478.
gcloud compute firewall-rules create karst-estavelle \
  --network default --direction INGRESS --target-tags karst-estavelle \
  --allow tcp:443,udp:443,udp:3478

# Avens: UDP 51820.
gcloud compute firewall-rules create karst-aven \
  --network default --direction INGRESS --target-tags karst-aven \
  --allow udp:51820
```

On another network, pass its name to `--network`, and set it (or, on a
custom-mode network, a subnetwork in the zone's region) in the launch
defaults.

The connection's service account (the key its "Add connection" form asks
for) needs to create, stop, reset and delete instances and set their
metadata. `roles/compute.instanceAdmin.v1` on the project covers that:

```sh
gcloud projects add-iam-policy-binding <project> \
  --member serviceAccount:<account>@<project>.iam.gserviceaccount.com \
  --role roles/compute.instanceAdmin.v1
```

A subnetwork in a Shared VPC host project also needs
`roles/compute.networkUser` on that subnetwork.

## Launch defaults

In **Settings → Infrastructure connections**, open the read-write GCP
connection's **Launch defaults**:

| Field | Value |
|---|---|
| Zone | e.g. `us-central1-a`. Allocations against the connection must pick its region (`us-central1`); any other is refused. |
| Machine type | e.g. `e2-small`. |
| Network | Optional; empty means `default`. A name or `projects/<host>/global/networks/<name>`. Ignored when a subnetwork is set. |
| Subnetwork | Optional; required on a custom-mode network. A name in the zone's region or `projects/<host>/regions/<region>/subnetworks/<name>`. |
| Image | Optional; empty means `projects/ubuntu-os-cloud/global/images/family/ubuntu-2404-lts-amd64`. Another image must run cloud-init from `user-data` and package Docker as `docker.io`. |

## On the instance

- `systemctl status karst-estavelle` or `karst-aven`, and
  `journalctl -u karst-estavelle` (or `karst-aven`), show the container.
- The environment file is `/etc/karst/estavelle.env` or
  `/etc/karst/aven.env`; the launch script is
  `/usr/local/sbin/karst-estavelle-run` or `karst-aven-run`. An aven keeps
  its state in `/var/lib/karst-aven`.
- An estavelle reads its public address from the metadata server at start
  and registers it as `KARST_ADDRESS`. An aven reads its invitation and
  image from the `karst-invitation` and `karst-image` metadata keys at
  every start, so re-keying it (ADR-0073) rewrites those keys and resets
  the instance.
- Any process on the instance can read its metadata, including
  `user-data` (with an estavelle's single-use enroll token) and an aven's
  invitation. The instance runs only the allocation's container.
