# SPDX-License-Identifier: MIT OR Apache-2.0
# Copyright the Karst contributors.
#
# The Caddy + Keycloak variant this file documents is the same deployment
# shape as ../../compose/prod/docker-compose.yml: the console and Keycloak
# share one externally-forwarded port, karst-control is not published to the
# host at all (only reachable from Caddy over a private network), and
# control/estavelle/console are pinned by image digest to a cosign-verified release
# rather than a mutable tag. See that compose file's own header comment for
# why this shape exists (ADR pentest / real production posture, not
# disposable test infra) -- unchanged by running it under Nomad instead of
# compose.
#
# Networking is split, matching compose's own architecture rather than
# flattening everything to the host:
#   - control, keycloak, console: join the pre-created `karst` Docker network
#     (`docker network create karst`, once) with a network alias, same as
#     compose's bridge network + service-name DNS. No ports published to the
#     host at all -- control is genuinely unreachable except from Caddy, and
#     keycloak likewise.
#   - estavelle: network_mode = "host". It needs the real host port 443 and has
#     no service-to-service dependency on the others (it only reads shared
#     state files), so there's nothing it needs the `karst` network for.
#   - caddy: on the `karst` network (to resolve control/keycloak/console by name,
#     exactly as the Caddyfile expects) *and* publishes host port 33073.
# This is why control/keycloak must NOT also use host networking: under host
# networking every task shares one real network namespace, so control's own
# default listen port (33073) would collide with Caddy's externally
# published 33073 -- a real conflict, not a style choice, caught during
# `nomad job plan` before this was ever run for real.
#
# This job reuses an *existing* compose deployment's state in place -- point
# the variables below at a live deploy/compose/prod checkout (its ./state,
# ./release, ./versions, ./config.json) and the shared deploy/compose/state
# both compose and this job read bootstrap.sh's output from. Zero data
# migration, same as compose itself never needing one across its own
# releases.

variable "node_name" {
  type        = string
  default     = "shannon"
  description = "This deployment's bind-mounted state only exists on one host -- the Nomad node (attr.unique.hostname) it must be pinned to."
}

variable "repo_root" {
  type        = string
  default     = "/home/adrian/code/karst"
  description = "Checkout root for web/portal/dist, served by Caddy. The console is a versioned container."
}

variable "shared_state_dir" {
  type        = string
  default     = "/home/adrian/code/karst/deploy/compose/state"
  description = "The state directory compose's control+estavelle services share (bootstrap.sh's output: roster.toml, estavelles.json, policy.json, bootstrap.key, tls/, netbird/, management.json) -- deploy/compose/prod/docker-compose.yml's own `../state`."
}

variable "prod_dir" {
  type        = string
  default     = "/home/adrian/code/karst/deploy/compose/prod"
  description = "This prod deployment's own directory -- ./state/keycloak, ./state/keycloak-realm.json, ./state/caddy, ./release, ./versions, ./config.json."
}

variable "jobspec_dir" {
  type        = string
  default     = "/home/adrian/code/mycelium/deploy/nomad/prod"
  description = "Where this job file (and its sibling Caddyfile) actually live on the host -- Nomad docker volumes need an absolute host path, unlike compose's cwd-relative ./Caddyfile."
}

variable "keycloak_theme_dir" {
  type        = string
  default     = "/home/adrian/code/mycelium/deploy/keycloak/themes/karst"
  description = "Absolute host path of this checkout's deploy/keycloak/themes/karst -- the Karst login theme, mounted read-only into Keycloak. See deploy/keycloak/README.md."
}

variable "docker_network" {
  type        = string
  default     = "karst"
  description = "Pre-created via `docker network create karst` -- Nomad's docker driver can join an existing user-defined network but does not create one itself."
}

variable "control_image_digest" {
  type        = string
  default     = "sha256:aeb3f72381c3575541f9909e5e16a477f2802cc6443f5c89fea5bbbfeb5d086e"
  description = "cosign-verified against deliverables.yml -- see docs/OPERATIONS.md §7 before changing this."
}

variable "estavelle_image_digest" {
  type    = string
  default = "sha256:45a72850a7f3864c5200f3d147998f8e291c0ceb8aaa5f81e045a3eba93c1404"
}

variable "console_image_digest" {
  type        = string
  description = "Required sha256 digest of ghcr.io/karst-net/karst-console, verified with Cosign against the release tag; see README.md."
  validation {
    condition     = strlen(var.console_image_digest) == 71 && substr(var.console_image_digest, 0, 7) == "sha256:"
    error_message = "The console image must be an immutable sha256 image digest."
  }
}

variable "karst_console_host" {
  type        = string
  description = "Public hostname or IP, no scheme/port -- Caddy's TLS SNI identity and Keycloak's issuer URL both depend on this."
}

variable "karst_overlay_ipv4_pool" {
  type        = string
  default     = ""
  description = "Comma-separated IPv4 CIDRs (each /16 or wider) new accounts draw their overlay network from. Sets KARST_OVERLAY_IPV4_POOL; empty means 100.64.0.0/10. Set a range outside 100.64.0.0/10 before the first account exists if hosts also run Tailscale or another CGNAT-range VPN (#585). Existing accounts are never moved."
}

variable "enrollment_relay_ca_file" {
  type        = string
  default     = "/var/lib/karst/tls/estavelle.crt"
  description = "The co-located estavelle's self-signed certificate, inside the control task. Control hands it out as relay_ca in console invitations and aven allocation invitations (#592) so enrolled nodes can complete TLS to the estavelle. Sets KARST_ENROLLMENT_RELAY_CA_FILE; a missing file is logged and skipped. Empty disables it (an estavelle with a publicly trusted certificate needs none)."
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

variable "kc_master_admin_password" {
  type        = string
  description = "Pass with -var, never commit a real value here."
}

variable "estavelle_allocate_control_api_base" {
  type        = string
  default     = ""
  description = "ADR-0045's 2026-11-04 addendum (ADR-0063): this deployment's own externally-reachable control API base, embedded in an estavelle allocation's launched instance's own enroll bundle. Sets KARST_ESTAVELLE_ALLOCATE_CONTROL_API_BASE on the control task -- the in-process allocate worker always runs, but every allocation fails closed with a clear reason while this is empty. See docs/OPERATIONS.md's Scaler section."
}

variable "estavelle_allocate_control_api_ca_pem" {
  type        = string
  default     = ""
  description = "Optional, additional trust anchor (PEM text) for every allocated instance's own enroll call to estavelle_allocate_control_api_base -- needed only when that base is not already covered by a publicly-issued certificate (e.g. a self-signed/internal-CA deployment). Sets KARST_ESTAVELLE_ALLOCATE_CONTROL_API_CA_PEM; empty (the default) is unchanged behavior. Not a secret: a CA certificate, unlike an enroll token, is public by design."
}

variable "estavelle_state_dir" {
  type        = string
  default     = ""
  description = "Self-enroll mode (ADR-0078): a dedicated directory for this estavelle's own config, identity and enrolled marker, created on first boot. Empty (the default) keeps today's behavior -- the estavelle shares shared_state_dir's operator-written estavelle.toml. A pre-existing tls.crt/tls.key here is reused, so clients that already trust that certificate keep working."
}

variable "estavelle_enroll_token" {
  type        = string
  default     = ""
  description = "Self-enroll mode: a single-use estavelle enroll token. Set together with estavelle_state_dir, estavelle_tls_server_name and estavelle_allocate_control_api_base. The estavelle enrolls once, learns the control server's pins from the response and writes its own [telemetry]; it then writes an enrolled marker, so the token may be cleared (and is not needed) on later deploys. Pass with -var or a vars file, never commit a real value here."
}

variable "estavelle_tls_server_name" {
  type        = string
  default     = ""
  description = "Self-enroll mode: the correlation label the estavelle registers (not a resolved name; see TLSServerNameFor)."
}

variable "estavelle_address" {
  type        = string
  default     = ""
  description = "Self-enroll mode: the public host:port to register, e.g. 203.0.113.7:443. Needed off-cloud, where there is no instance metadata to learn it from."
}

variable "estavelle_allocate_max_concurrent" {
  type        = number
  default     = 0
  description = "ADR-0045 §6 bullet 4's mandatory per-account concurrency ceiling on non-terminal estavelle allocations, applied to this in-process actuator by that ADR's 2026-11-04 addendum -- no \"unlimited\" value. Sets KARST_ESTAVELLE_ALLOCATE_MAX_CONCURRENT; 0 (the default) means every allocation request is refused, not unlimited."
}

job "karst" {
  datacenters = ["dc1"]
  type        = "service"

  # A deployment whose new allocations never become healthy (e.g. an image
  # the docker driver cannot pull) reverts to the last stable job version
  # instead of leaving the stopped services down. No task defines a service
  # check, so health is judged on task state. No canaries: control and
  # estavelle share bind-mounted state and estavelle uses host networking,
  # so two copies cannot run side by side.
  #
  # healthy_deadline counts from allocation placement, so it includes the
  # image pull. Pulling the control image from GHCR has taken ~230s, and at
  # 3m a correct release was marked unhealthy before it ever started and
  # reverted silently (v0.1.0-rc.85, and rc.87's first attempt). 10m leaves
  # room for a slow pull; pre-pulling (README) still avoids the downtime.
  update {
    max_parallel      = 1
    health_check      = "task_states"
    min_healthy_time  = "10s"
    healthy_deadline  = "10m"
    progress_deadline = "15m"
    auto_revert       = true
  }

  group "control" {
    count = 1

    constraint {
      attribute = "${attr.unique.hostname}"
      value     = var.node_name
    }

    task "control" {
      driver = "docker"

      config {
        image           = "ghcr.io/karst-net/karst-control@${var.control_image_digest}"
        network_mode    = var.docker_network
        network_aliases = ["control"]
        volumes = [
          "${var.shared_state_dir}:/var/lib/karst",
          "${var.shared_state_dir}/netbird:/var/lib/netbird",
          "${var.shared_state_dir}/management.json:/etc/netbird/management.json",
          "${var.prod_dir}/versions:/run/karst-versions:ro",
        ]
      }

      env {
        NB_DISABLE_GEOLOCATION         = "true"
        KARST_ESTAVELLE_ROSTER_FILE    = "/var/lib/karst/roster.toml"
        # Binds the roster writer to the co-located estavelle's identity
        # (bootstrap.sh writes this file). Without it the estavelle has no
        # live identity-bound admission writer, so in "services" publication
        # mode it can't be published as an estavelle service at all, and
        # nodes behind NAT get no relay and no reflexive address. A missing
        # file is ignored, leaving admission exactly as before.
        KARST_ESTAVELLE_ROSTER_ID_FILE = "/var/lib/karst/estavelle-roster.id"
        KARST_AQUIFER                  = var.karst_aquifer
        KARST_ESTAVELLE_REGISTRY_FILE  = "/var/lib/karst/estavelles.json"
        KARST_POLICY_FILE              = "/var/lib/karst/policy.json"
        KARST_BOOTSTRAP_SETUP_KEY_FILE = "/var/lib/karst/bootstrap.key"
        KARST_OVERLAY_IPV4_POOL        = var.karst_overlay_ipv4_pool
        KARST_OVERLAY_IPV4_ALLOWED     = var.karst_overlay_ipv4_allowed
        KARST_ENROLLMENT_RELAY_CA_FILE = var.enrollment_relay_ca_file
        KARST_COMPONENT_VERSIONS_FILE  = "/run/karst-versions/components.json"
        # ADR-0045's 2026-11-04 addendum (ADR-0063): the in-process estavelle-
        # allocation allocate worker always runs inside this task; these two
        # just configure it. Empty/0 (the defaults) mean every allocation
        # fails closed with a clear reason -- no separate task, binary, or
        # opt-in flag the way the now-removed scaler-allocate group needed.
        KARST_ESTAVELLE_ALLOCATE_CONTROL_API_BASE     = var.estavelle_allocate_control_api_base
        KARST_ESTAVELLE_ALLOCATE_CONTROL_API_CA_PEM   = var.estavelle_allocate_control_api_ca_pem
        KARST_ESTAVELLE_ALLOCATE_MAX_CONCURRENT       = var.estavelle_allocate_max_concurrent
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
        image        = "ghcr.io/karst-net/karst-estavelle@${var.estavelle_image_digest}"
        network_mode = "host"
        args         = ["--config", "/var/lib/karst/estavelle.toml"]
        volumes = [
          "${var.estavelle_state_dir != "" ? var.estavelle_state_dir : var.shared_state_dir}:/var/lib/karst",
        ]
      }

      # Trust anchor for the self-enroll call (empty = none, which the
      # estavelle treats as no override). Not a secret. Set here, not in the
      # env-file template below, because a PEM is multi-line.
      env {
        KARST_CONTROL_API_CA_PEM = var.estavelle_allocate_control_api_ca_pem
      }

      # Self-enroll mode (ADR-0078): rendered only while a token is set. The
      # estavelle enrolls on first boot and writes its own [telemetry] from the
      # control server's response; the enrolled marker in its state dir makes
      # later boots skip this, so the token can then be dropped.
      template {
        destination = "secrets/enroll.env"
        env         = true
        data        = <<-EOT
# ADR-0078 self-enroll env; empty unless estavelle_enroll_token is set. Never an empty template, which Nomad refuses.
%{ if var.estavelle_enroll_token != "" ~}
KARST_CONTROL_API_BASE=${var.estavelle_allocate_control_api_base}
KARST_ENROLL_TOKEN=${var.estavelle_enroll_token}
KARST_TLS_SERVER_NAME=${var.estavelle_tls_server_name}
%{ if var.estavelle_address != "" ~}
KARST_ADDRESS=${var.estavelle_address}
%{ endif ~}
%{ endif ~}
EOT
      }

      resources {
        cpu    = 500
        memory = 512
      }
    }
  }

  group "keycloak" {
    count = 1

    constraint {
      attribute = "${attr.unique.hostname}"
      value     = var.node_name
    }

    task "keycloak" {
      driver = "docker"

      config {
        image           = "quay.io/keycloak/keycloak:26.4"
        network_mode    = var.docker_network
        network_aliases = ["keycloak"]
        args            = ["start-dev", "--import-realm", "--http-relative-path=/auth"]
        volumes = [
          "${var.prod_dir}/state/keycloak:/opt/keycloak/data",
          "${var.prod_dir}/state/keycloak-realm.json:/opt/keycloak/data/import/karst-realm.json:ro",
          "${var.keycloak_theme_dir}:/opt/keycloak/themes/karst:ro",
        ]
      }

      env {
        KEYCLOAK_ADMIN          = "admin"
        KEYCLOAK_ADMIN_PASSWORD = var.kc_master_admin_password
        # Caddy terminates TLS and forwards plaintext. KC_HOSTNAME pins the
        # issuer and frontend URLs to one externally-visible origin, however
        # the browser reached Caddy (IP or DNS name), so tokens always carry
        # the single issuer control's AuthIssuer and the console's
        # oidcAuthority expect. Keycloak 26 (hostname v2) ignores the old
        # KC_HOSTNAME_URL/KC_HOSTNAME_ADMIN_URL options; with them the issuer
        # silently followed the request's Host header instead.
        KC_HOSTNAME           = "https://${var.karst_console_host}:33073/auth"
        KC_HOSTNAME_ADMIN     = "https://${var.karst_console_host}:33073/auth"
        KC_PROXY_HEADERS      = "xforwarded"
        KC_HTTP_ENABLED       = "true"
      }

      resources {
        cpu    = 1000
        memory = 1536
      }
    }
  }

  group "console" {
    count = 1

    constraint {
      attribute = "${attr.unique.hostname}"
      value     = var.node_name
    }

    task "console" {
      driver = "docker"

      config {
        image           = "ghcr.io/karst-net/karst-console@${var.console_image_digest}"
        network_mode    = var.docker_network
        network_aliases = ["console"]
      }

      resources {
        cpu    = 200
        memory = 128
      }
    }
  }

  group "caddy" {
    count = 1

    constraint {
      attribute = "${attr.unique.hostname}"
      value     = var.node_name
    }

    network {
      port "https" {
        static = 33073
      }
    }

    task "caddy" {
      driver = "docker"

      config {
        image        = "caddy:2.10"
        network_mode = var.docker_network
        ports        = ["https"]
        volumes = [
          "${var.jobspec_dir}/Caddyfile:/etc/caddy/Caddyfile:ro",
          "${var.repo_root}/web/portal/dist:/srv/portal:ro",
          "${var.prod_dir}/release:/srv/releases:ro",
          "${var.prod_dir}/state/caddy:/data",
          "${var.prod_dir}/config.json:/etc/karst/config.json:ro",
        ]
      }

      env {
        KARST_CONSOLE_HOST = var.karst_console_host
      }

      resources {
        cpu    = 200
        memory = 256
      }
    }
  }

  # ADR-0063's admin-triggered estavelle allocation is driven in-process by
  # the control task above (ADR-0045's 2026-11-04 addendum) -- there used to
  # be a separate, opt-in "scaler-allocate" raw_exec group here (ADR-0063/#525)
  # that ran an external `karst-scaler allocate` binary; that process, its
  # opt-in flag, and its hand-written TOML config are gone. Nothing to
  # deploy here now beyond the two KARST_ESTAVELLE_ALLOCATE_* env vars on
  # control, and the AWS launch defaults an operator sets once in the
  # console's Settings page.
}
