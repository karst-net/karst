// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package azuredriver

import (
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
)

// The VM-side layout both workloads share: a root-only environment file
// for the container, a launch script, and a systemd unit running it.
// Docker runs the container on the host's network, so its ports are the
// VM's own: TCP/UDP 443 and UDP 3478 for an estavelle, UDP 51820 for an
// aven.
const (
	estavelleUnit   = "karst-estavelle"
	estavelleEnv    = "/etc/karst/estavelle.env"
	estavelleCAFile = "/etc/karst/control-api-ca.pem"
	estavelleRun    = "/usr/local/sbin/karst-estavelle-run"

	avenUnit     = "karst-aven"
	avenEnv      = "/etc/karst/aven.env"
	avenRun      = "/usr/local/sbin/karst-aven-run"
	avenStateDir = "/var/lib/karst-aven"
	avenSysctl   = "/etc/sysctl.d/90-karst-aven.conf"
)

// cloudFile is one write_files entry. Content is always base64-encoded, so
// nothing an allocation supplies needs YAML quoting.
type cloudFile struct {
	path, permissions, content string
}

func cloudConfig(files []cloudFile, runcmd []string) string {
	var b strings.Builder
	b.WriteString("#cloud-config\npackage_update: true\npackages:\n  - docker.io\nwrite_files:\n")
	for _, f := range files {
		fmt.Fprintf(&b, "  - path: %s\n    permissions: %q\n    owner: root:root\n    encoding: b64\n    content: %s\n",
			f.path, f.permissions, base64.StdEncoding.EncodeToString([]byte(f.content)))
	}
	b.WriteString("runcmd:\n")
	for _, c := range runcmd {
		fmt.Fprintf(&b, "  - %s\n", c)
	}
	return b.String()
}

// envFile renders KEY=value lines for docker run --env-file, which reads
// each value verbatim to the end of its line, so none may span lines.
func envFile(pairs ...string) (string, error) {
	var b strings.Builder
	for i := 0; i+1 < len(pairs); i += 2 {
		if strings.ContainsAny(pairs[i+1], "\r\n") {
			return "", fmt.Errorf("%s may not contain a line break", pairs[i])
		}
		fmt.Fprintf(&b, "%s=%s\n", pairs[i], pairs[i+1])
	}
	return b.String(), nil
}

func unitFile(unit, description, run, restart string) string {
	return fmt.Sprintf(`[Unit]
Description=%s
Wants=network-online.target
After=network-online.target docker.service
Requires=docker.service

[Service]
ExecStart=%s
ExecStop=/usr/bin/docker stop %s
Restart=%s
RestartSec=5

[Install]
WantedBy=multi-user.target
`, description, run, unit, restart)
}

// estavelleCloudConfig starts karst-estavelle once. It enrolls on every
// start and its token is single-use, so the unit is never restarted: an
// estavelle that stops is replaced by its allocation, as kubernetesdriver's
// RestartPolicyNever pod is.
func estavelleCloudConfig(req infraprovision.CreateRequest, tlsServerName, publicIP string) (string, error) {
	env, err := envFile(
		"KARST_CONTROL_API_BASE", req.ControlAPIBase,
		"KARST_ENROLL_TOKEN", req.Token,
		"KARST_TLS_SERVER_NAME", tlsServerName,
		"KARST_ADDRESS", publicIP+":443",
	)
	if err != nil {
		return "", err
	}
	// The CA is PEM text over several lines, which an env file cannot
	// hold, so the launch script reads it from its own file.
	run := fmt.Sprintf(`#!/bin/sh
set -eu
/usr/bin/docker rm -f %[1]s >/dev/null 2>&1 || true
ca=""
if [ -f %[2]s ]; then ca="$(cat %[2]s)"; fi
exec /usr/bin/docker run --rm --name %[1]s --network host --env-file %[3]s -e KARST_CONTROL_API_CA_PEM="$ca" '%[4]s'
`, estavelleUnit, estavelleCAFile, estavelleEnv, req.Image)
	files := []cloudFile{
		{path: estavelleEnv, permissions: "0600", content: env},
		{path: estavelleRun, permissions: "0700", content: run},
		{path: "/etc/systemd/system/" + estavelleUnit + ".service", permissions: "0644", content: unitFile(estavelleUnit, "Karst estavelle", estavelleRun, "no")},
	}
	if req.ControlAPICACertPEM != "" {
		files = append(files, cloudFile{path: estavelleCAFile, permissions: "0644", content: req.ControlAPICACertPEM})
	}
	return cloudConfig(files, []string{
		"[systemctl, daemon-reload]",
		"[systemctl, enable, --now, " + estavelleUnit + ".service]",
	}), nil
}

// avenFiles are the environment file and launch script for an aven: karstd
// with NET_ADMIN and the host's /dev/net/tun, its configuration and keys on
// a host directory so a restart (of the container or the VM) comes back
// enrolled, and the invitation it enrolls from.
func avenFiles(req infraprovision.CreateRequest) (env, run string, err error) {
	env, err = envFile(
		"KARST_INVITATION", req.Invitation,
		"KARST_STATE_DIR", "/data/karst",
	)
	if err != nil {
		return "", "", err
	}
	run = fmt.Sprintf(`#!/bin/sh
set -eu
/usr/bin/docker rm -f %[1]s >/dev/null 2>&1 || true
exec /usr/bin/docker run --rm --name %[1]s --network host --cap-add NET_ADMIN --device /dev/net/tun -v %[2]s:/data --env-file %[3]s '%[4]s' --config /data/karst/karstd.toml
`, avenUnit, avenStateDir, avenEnv, req.Image)
	return env, run, nil
}

// avenCloudConfig also switches on forwarding on the host, whose network
// the container shares.
func avenCloudConfig(req infraprovision.CreateRequest) (string, error) {
	env, run, err := avenFiles(req)
	if err != nil {
		return "", err
	}
	return cloudConfig([]cloudFile{
		{path: avenEnv, permissions: "0600", content: env},
		{path: avenRun, permissions: "0700", content: run},
		{path: avenSysctl, permissions: "0644", content: "net.ipv4.ip_forward = 1\nnet.ipv6.conf.all.forwarding = 1\n"},
		{path: "/etc/systemd/system/" + avenUnit + ".service", permissions: "0644", content: unitFile(avenUnit, "Karst aven", avenRun, "always")},
	}, []string{
		"[sysctl, --system]",
		"[install, -d, -m, \"0700\", " + avenStateDir + "]",
		"[systemctl, daemon-reload]",
		"[systemctl, enable, --now, " + avenUnit + ".service]",
	}), nil
}

// rekeyDone is the last thing avenRekeyScript prints: with set -e, seeing
// it means every step before it succeeded.
const rekeyDone = "karst-aven-rekeyed"

// avenRekeyScript is the Run Command script Rekey sends: the new
// environment file and launch script, then a restart.
func avenRekeyScript(req infraprovision.CreateRequest) ([]string, error) {
	env, run, err := avenFiles(req)
	if err != nil {
		return nil, err
	}
	write := func(path, mode, content string) string {
		return fmt.Sprintf("echo %s | base64 -d > %s.new && chmod %s %s.new && mv %s.new %s",
			base64.StdEncoding.EncodeToString([]byte(content)), path, mode, path, path, path)
	}
	return []string{
		"set -eu",
		"umask 077",
		write(avenEnv, "0600", env),
		write(avenRun, "0700", run),
		"systemctl restart " + avenUnit + ".service",
		"echo " + rekeyDone,
	}, nil
}
