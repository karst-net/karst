# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright the Karst contributors.
#
# One Aven (karstd as an exit-node/subnet-router gateway) on the prod host,
# enrolled from a karst-invite-v1 invitation on first start (ADR-0071). It
# reports its own CPU/memory/bytes to the control plane over its control
# channel (ADR-0078), which the NOC view shows once the gateway group it joins
# has a declared location.
#
# This is the hand-run counterpart of the console's Aven allocation against a
# Nomad connection (docs/operations/aven-allocation.md): same container
# settings, but a plain service job, pinned to this host, with its state kept
# on a host directory so a restart stays enrolled.
#
#   nomad job run -var-file=<vars> deploy/nomad/prod/karst-aven.nomad.hcl
#
# The invitation is single-use and short-lived; after the first start it can be
# cleared, because the enrolled state is on the volume.

variable "node_name" {
  type        = string
  default     = "shannon"
  description = "The Nomad node (attr.unique.hostname) this runs on."
}

variable "karstd_image_digest" {
  type        = string
  description = "sha256:... digest of a cosign-verified ghcr.io/karst-net/karstd image."
}

variable "aven_state_dir" {
  type        = string
  description = "Host directory for karstd's config and keys; survives restarts, so the node stays enrolled."
}

variable "aven_invitation" {
  type        = string
  default     = ""
  description = "A karst-invite-v1: invitation, needed only for the first start (empty once the state dir holds an enrolled node). Pass with a vars file, never commit a real value here."
}

variable "aven_wireguard_port" {
  type        = number
  default     = 51820
  description = "Host UDP port karstd listens on. Change it if something else on the host already holds 51820."
}

job "karst-aven" {
  datacenters = ["dc1"]
  type        = "service"

  group "aven" {
    count = 1

    constraint {
      attribute = "${attr.unique.hostname}"
      value     = var.node_name
    }

    network {
      port "wireguard" {
        static = var.aven_wireguard_port
        to     = 51820
      }
    }

    task "karstd" {
      driver = "docker"

      config {
        image   = "ghcr.io/karst-net/karstd@${var.karstd_image_digest}"
        args    = ["--config", "/var/lib/karst/karstd.toml"]
        cap_add = ["NET_ADMIN"]
        devices = [{ host_path = "/dev/net/tun" }]
        sysctl = {
          "net.ipv4.ip_forward"          = "1"
          "net.ipv6.conf.all.forwarding" = "1"
        }
        ports   = ["wireguard"]
        volumes = ["${var.aven_state_dir}:/var/lib/karst"]
      }

      # Rendered only while an invitation is set: karstd treats a set-but-empty
      # KARST_INVITATION as an (invalid) invitation, not as "none", so after the
      # first start the variable has to be absent. Never an empty template,
      # which Nomad refuses.
      template {
        destination = "secrets/invitation.env"
        env         = true
        data        = <<-EOT
# karst-invite-v1 invitation for first-start enrollment; absent once enrolled.
%{ if var.aven_invitation != "" ~}
KARST_INVITATION=${var.aven_invitation}
%{ endif ~}
EOT
      }

      resources {
        cpu    = 500
        memory = 256
      }
    }
  }
}
