# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright the Karst contributors.
#
# The co-located deployment, run under Nomad instead of docker compose: one
# coordination server and one estavelle, on one host, sharing one directory.
# This is a direct Nomad translation of ../compose/docker-compose.yml -- same
# images, same env vars, same ./state layout, same bootstrap.sh. Run
# ./bootstrap.sh (../compose/bootstrap.sh -- it is orchestrator-agnostic,
# nothing compose-specific in it) once before `nomad job run` here.
#
# Host networking, not Nomad's bridge/CNI networking: this is a single-node
# deployment and CNI reference plugins are an extra dependency this doesn't
# need. Each task binds directly to the host's ports.
#
# See README.md for how this differs operationally from the compose path,
# and for the unrelated "Nomad" meaning elsewhere in this repo (the
# Infrastructure Connections Nomad connection type is karst's scaler treating
# a Nomad cluster as a placement *target* -- a different concern from this
# file, which runs karst's own control-plane *under* Nomad as orchestrator).

variable "deploy_dir" {
  type        = string
  default     = "."
  description = "Directory holding ./state (and, if present, .env-equivalent values below). Defaults to the directory nomad job run is invoked from, matching compose's own cwd-relative ./state convention."
}

variable "node_name" {
  type        = string
  default     = "shannon"
  description = "The Nomad node (by attr.unique.hostname) this deployment is pinned to. A co-located deployment's state only exists on one host; unlike the generic self-hoster default this isn't meant to float across a multi-node cluster."
}

variable "karst_overlay_ipv4_pool" {
  type        = string
  default     = ""
  description = "Comma-separated IPv4 CIDRs (each /16 or wider) new accounts draw their overlay network from. Sets KARST_OVERLAY_IPV4_POOL; empty means 100.64.0.0/10. Set a range outside 100.64.0.0/10 before the first account exists if hosts also run Tailscale or another CGNAT-range VPN (#585). Existing accounts are never moved."
}

variable "karst_overlay_ipv4_allowed" {
  type        = string
  default     = ""
  description = "Comma-separated IPv4 CIDRs an account admin may move their account's overlay network into (console first-run step or Settings). Sets KARST_OVERLAY_IPV4_ALLOWED; empty means karst_overlay_ipv4_pool, or 100.64.0.0/10 if that is empty too (#586)."
}

variable "karst_aquifer" {
  type    = string
  default = ""
}

job "karst" {
  datacenters = ["dc1"]
  type        = "service"

  group "control" {
    count = 1

    constraint {
      attribute = "${attr.unique.hostname}"
      value     = var.node_name
    }

    task "control" {
      driver = "docker"

      config {
        image        = "ghcr.io/karst-net/karst-control:dev"
        network_mode = "host"
        volumes = [
          "${var.deploy_dir}/state:/var/lib/karst",
          "${var.deploy_dir}/state/netbird:/var/lib/netbird",
          # Read-write, not read-only: the daemon generates a store
          # encryption key on first boot and saves it back into this file.
          "${var.deploy_dir}/state/management.json:/etc/netbird/management.json",
        ]
      }

      env {
        NB_DISABLE_GEOLOCATION        = "true"
        KARST_ESTAVELLE_ROSTER_FILE   = "/var/lib/karst/roster.toml"
        KARST_AQUIFER                 = var.karst_aquifer
        KARST_ESTAVELLE_REGISTRY_FILE = "/var/lib/karst/estavelles.json"
        KARST_POLICY_FILE             = "/var/lib/karst/policy.json"
        KARST_BOOTSTRAP_SETUP_KEY_FILE = "/var/lib/karst/bootstrap.key"
        KARST_OVERLAY_IPV4_POOL        = var.karst_overlay_ipv4_pool
        KARST_OVERLAY_IPV4_ALLOWED     = var.karst_overlay_ipv4_allowed
      }

      resources {
        cpu    = 1000
        memory = 1024
      }
    }
  }

  group "estavelle" {
    count = 1

    constraint {
      attribute = "${attr.unique.hostname}"
      value     = var.node_name
    }

    task "estavelle" {
      driver = "docker"

      config {
        image        = "ghcr.io/karst-net/karst-estavelle:dev"
        network_mode = "host"
        args         = ["--config", "/var/lib/karst/estavelle.toml"]
        volumes = [
          "${var.deploy_dir}/state:/var/lib/karst",
        ]
      }

      resources {
        cpu    = 500
        memory = 512
      }
    }
  }
}
