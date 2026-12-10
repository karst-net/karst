// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package vmboot

import (
	"encoding/base64"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
)

var gceOptions = Options{
	Fetch:          `curl -fsS -H 'Metadata-Flavor: Google' "http://metadata.google.internal/computeMetadata/v1/instance/$1"`,
	PublicIPPath:   "network-interfaces/0/access-configs/0/external-ip",
	InvitationPath: "attributes/karst-invitation",
	ImagePath:      "attributes/karst-image",
}

var estavelle = infraprovision.CreateRequest{Image: "ghcr.io/karst-net/karst-estavelle:v1", Token: "tok", ControlAPIBase: "https://c"}
var aven = infraprovision.CreateRequest{Workload: infraprovision.WorkloadAven, Image: "ghcr.io/karst-net/karstd:v1", Invitation: "karst-invite-v1:abc"}

var fileEntry = regexp.MustCompile(`(?m)^  - path: (\S+)\n(?:    .*\n)*?    content: (\S+)$`)

// files decodes a cloud-config document's write_files.
func files(t *testing.T, doc string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, m := range fileEntry.FindAllStringSubmatch(doc, -1) {
		b, err := base64.StdEncoding.DecodeString(m[2])
		if err != nil {
			t.Fatalf("decode %s: %v", m[1], err)
		}
		out[m[1]] = string(b)
	}
	return out
}

// checkShell has sh parse script without running it.
func checkShell(t *testing.T, name, script string) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	cmd := exec.Command(sh, "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%s does not parse: %v\n%s\n%s", name, err, out, script)
	}
}

func TestLaunchScriptsParse(t *testing.T) {
	cases := map[string]func() (string, error){
		"estavelle, static IP": func() (string, error) {
			return EstavelleCloudConfig(estavelle, "x.gcp.karst.internal", Options{PublicIP: "203.0.113.7"})
		},
		"estavelle, metadata": func() (string, error) { return EstavelleCloudConfig(estavelle, "x.gcp.karst.internal", gceOptions) },
		"aven":                func() (string, error) { return AvenCloudConfig(aven, Options{}) },
		"aven, metadata":      func() (string, error) { return AvenCloudConfig(aven, gceOptions) },
	}
	for name, build := range cases {
		t.Run(name, func(t *testing.T) {
			doc, err := build()
			if err != nil {
				t.Fatal(err)
			}
			fs := files(t, doc)
			run := fs[estavelleRun] + fs[avenRun]
			if run == "" {
				t.Fatalf("no launch script in:\n%s", doc)
			}
			checkShell(t, name, run)
		})
	}
	script, err := AvenRekeyScript(aven)
	if err != nil {
		t.Fatal(err)
	}
	checkShell(t, "rekey", strings.Join(script, "\n"))
}

func TestEstavelleAddress(t *testing.T) {
	doc, _ := EstavelleCloudConfig(estavelle, "n", Options{PublicIP: "203.0.113.7"})
	fs := files(t, doc)
	if !strings.Contains(fs[estavelleEnv], "KARST_ADDRESS=203.0.113.7:443\n") || strings.Contains(fs[estavelleRun], "meta") {
		t.Errorf("static address: env %q, run %q", fs[estavelleEnv], fs[estavelleRun])
	}
	doc, _ = EstavelleCloudConfig(estavelle, "n", gceOptions)
	fs = files(t, doc)
	if strings.Contains(fs[estavelleEnv], "KARST_ADDRESS") || !strings.Contains(fs[estavelleRun], `-e KARST_ADDRESS="$addr:443"`) {
		t.Errorf("metadata address: env %q, run %q", fs[estavelleEnv], fs[estavelleRun])
	}
	doc, _ = EstavelleCloudConfig(estavelle, "n", Options{})
	if strings.Contains(doc, "KARST_ADDRESS") {
		t.Error("no address source, yet KARST_ADDRESS is set")
	}
}

func TestAvenInvitationSource(t *testing.T) {
	doc, _ := AvenCloudConfig(aven, Options{})
	fs := files(t, doc)
	if !strings.Contains(fs[avenEnv], "KARST_INVITATION=karst-invite-v1:abc\n") || !strings.Contains(fs[avenRun], "'ghcr.io/karst-net/karstd:v1'") {
		t.Errorf("baked in: env %q, run %q", fs[avenEnv], fs[avenRun])
	}
	doc, _ = AvenCloudConfig(aven, gceOptions)
	if strings.Contains(doc, "karst-invite-v1:abc") || strings.Contains(doc, "karstd:v1") {
		t.Error("metadata-sourced aven still carries its invitation or image in its files")
	}
}

func TestEnvFileRefusesLineBreaks(t *testing.T) {
	req := estavelle
	req.Token = "tok\nKARST_X=1"
	if _, err := EstavelleCloudConfig(req, "n", Options{}); err == nil {
		t.Fatal("a token with a line break was accepted")
	}
}
