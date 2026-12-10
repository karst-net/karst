// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package gcpdriver

import (
	"context"
	"encoding/base64"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/compute/apiv1/computepb"
	"google.golang.org/protobuf/proto"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
)

// fakeOp is a started operation: it finishes with err, or blocks until
// its context ends when hang is set.
type fakeOp struct {
	err  error
	hang bool
}

func (o fakeOp) Wait(ctx context.Context) error {
	if o.hang {
		<-ctx.Done()
		return ctx.Err()
	}
	return o.err
}

type fakeGCE struct {
	instances map[string]*computepb.Instance // keyed zone/name
	calls     []string

	insertErr, insertOpErr error
	deleteErr              error
	deleteHangs            bool
	stopErr                error
	fingerprint            string
}

func newFake() *fakeGCE {
	return &fakeGCE{instances: map[string]*computepb.Instance{}, fingerprint: "fp1"}
}

func (f *fakeGCE) record(call string) { f.calls = append(f.calls, call) }

func (f *fakeGCE) Get(_ context.Context, zone, name string) (*computepb.Instance, error) {
	f.record("get " + zone + "/" + name)
	if i, ok := f.instances[zone+"/"+name]; ok {
		return proto.Clone(i).(*computepb.Instance), nil
	}
	return nil, errNotFound
}

func (f *fakeGCE) Insert(_ context.Context, zone string, instance *computepb.Instance) (operation, error) {
	f.record("insert " + zone + "/" + instance.GetName())
	if f.insertErr != nil {
		return nil, f.insertErr
	}
	if f.insertOpErr == nil {
		stored := proto.Clone(instance).(*computepb.Instance)
		stored.Status = proto.String("PROVISIONING")
		stored.Metadata.Fingerprint = proto.String(f.fingerprint)
		f.instances[zone+"/"+instance.GetName()] = stored
	}
	return fakeOp{err: f.insertOpErr}, nil
}

func (f *fakeGCE) setStatus(id, status string) { f.instances[id].Status = proto.String(status) }

func (f *fakeGCE) Stop(_ context.Context, zone, name string) (operation, error) {
	f.record("stop " + zone + "/" + name)
	if f.stopErr != nil {
		return nil, f.stopErr
	}
	i, ok := f.instances[zone+"/"+name]
	if !ok {
		return nil, errNotFound
	}
	i.Status = proto.String("TERMINATED")
	return fakeOp{}, nil
}

func (f *fakeGCE) Delete(_ context.Context, zone, name string) (operation, error) {
	f.record("delete " + zone + "/" + name)
	if f.deleteErr != nil {
		return nil, f.deleteErr
	}
	if _, ok := f.instances[zone+"/"+name]; !ok {
		return nil, errNotFound
	}
	if f.deleteHangs {
		return fakeOp{hang: true}, nil
	}
	delete(f.instances, zone+"/"+name)
	return fakeOp{}, nil
}

func (f *fakeGCE) SetMetadata(_ context.Context, zone, name string, metadata *computepb.Metadata) (operation, error) {
	f.record("setMetadata " + zone + "/" + name)
	i, ok := f.instances[zone+"/"+name]
	if !ok {
		return nil, errNotFound
	}
	if metadata.GetFingerprint() != i.GetMetadata().GetFingerprint() {
		return nil, errors.New("fingerprint mismatch")
	}
	i.Metadata = proto.Clone(metadata).(*computepb.Metadata)
	f.fingerprint += "'"
	i.Metadata.Fingerprint = proto.String(f.fingerprint)
	return fakeOp{}, nil
}

func (f *fakeGCE) Reset(_ context.Context, zone, name string) (operation, error) {
	f.record("reset " + zone + "/" + name)
	if _, ok := f.instances[zone+"/"+name]; !ok {
		return nil, errNotFound
	}
	return fakeOp{}, nil
}

var testDefaults = LaunchDefaults{Project: "proj", Zone: "us-central1-a", MachineType: "e2-small"}

func newTestDriver(f *fakeGCE) *Driver { return &Driver{api: f, defaults: testDefaults} }

func estavelleRequest() infraprovision.CreateRequest {
	return infraprovision.CreateRequest{
		Image:               "ghcr.io/karst-net/karst-estavelle:v1",
		Token:               "tok-123",
		ControlAPIBase:      "https://control.example:8443",
		ControlAPICACertPEM: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
	}
}

func avenRequest(invitation string) infraprovision.CreateRequest {
	return infraprovision.CreateRequest{
		Workload:   infraprovision.WorkloadAven,
		Image:      "ghcr.io/karst-net/karstd:v1",
		Invitation: invitation,
	}
}

var b64Content = regexp.MustCompile(`content: (\S+)`)

// userData is the instance's cloud-init document with every base64 file
// decoded inline.
func userData(t *testing.T, instance *computepb.Instance) string {
	t.Helper()
	data := metadataValue(instance, userDataKey)
	if !strings.HasPrefix(data, "#cloud-config\n") {
		t.Fatalf("user-data is not a cloud-config document: %q", data)
	}
	return b64Content.ReplaceAllStringFunc(data, func(m string) string {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(m, "content: "))
		if err != nil {
			t.Fatalf("decode %q: %v", m, err)
		}
		return "content: |\n" + string(decoded)
	})
}

func TestCreateEstavelle(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	inst, err := d.Create(context.Background(), "alloc1", estavelleRequest())
	if err != nil {
		t.Fatal(err)
	}
	if inst.ID != "us-central1-a/karst-estavelle-alloc1" {
		t.Fatalf("ID = %q", inst.ID)
	}
	want := infraprovision.TLSServerNameFor("alloc1", "tok-123", tlsServerNameSuffix)
	if inst.TLSServerName != want {
		t.Fatalf("TLSServerName = %q, want %q", inst.TLSServerName, want)
	}
	i := f.instances[inst.ID]
	if i.GetMachineType() != "zones/us-central1-a/machineTypes/e2-small" {
		t.Errorf("machine type = %q", i.GetMachineType())
	}
	if i.GetCanIpForward() {
		t.Error("an estavelle must not forward")
	}
	if i.GetLabels()[poolLabel] != "alloc1" || i.GetLabels()[workloadLabel] != "estavelle" {
		t.Errorf("labels = %v", i.GetLabels())
	}
	if got := i.GetTags().GetItems(); len(got) != 1 || got[0] != "karst-estavelle" {
		t.Errorf("network tags = %v", got)
	}
	if len(i.GetServiceAccounts()) != 0 {
		t.Error("the instance must run without a service account")
	}
	disk := i.GetDisks()[0]
	if !disk.GetBoot() || !disk.GetAutoDelete() || disk.GetInitializeParams().GetSourceImage() != DefaultImage {
		t.Errorf("boot disk = %v", disk)
	}
	nic := i.GetNetworkInterfaces()[0]
	if nic.GetNetwork() != "global/networks/default" || nic.GetAccessConfigs()[0].GetType() != "ONE_TO_ONE_NAT" {
		t.Errorf("interface = %v", nic)
	}
	if metadataValue(i, tlsServerNameKey) != want {
		t.Errorf("metadata TLS server name = %q", metadataValue(i, tlsServerNameKey))
	}
	data := userData(t, i)
	for _, s := range []string{
		"KARST_ENROLL_TOKEN=tok-123",
		"KARST_CONTROL_API_BASE=https://control.example:8443",
		"KARST_TLS_SERVER_NAME=" + want,
		"Restart=no",
		`addr="$(meta 'network-interfaces/0/access-configs/0/external-ip')"`,
		`-e KARST_ADDRESS="$addr:443"`,
		"Metadata-Flavor: Google",
		"'ghcr.io/karst-net/karst-estavelle:v1'",
		"BEGIN CERTIFICATE",
	} {
		if !strings.Contains(data, s) {
			t.Errorf("user-data lacks %q:\n%s", s, data)
		}
	}
}

func TestCreateAven(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	d.defaults.Subnetwork = "karst"
	inst, err := d.Create(context.Background(), "alloc2", avenRequest("karst-invite-v1:first"))
	if err != nil {
		t.Fatal(err)
	}
	if inst.ID != "us-central1-a/karst-aven-alloc2" || inst.TLSServerName != "" {
		t.Fatalf("instance = %+v", inst)
	}
	i := f.instances[inst.ID]
	if !i.GetCanIpForward() {
		t.Error("an aven must forward")
	}
	if got := i.GetNetworkInterfaces()[0].GetSubnetwork(); got != "regions/us-central1/subnetworks/karst" {
		t.Errorf("subnetwork = %q", got)
	}
	if metadataValue(i, invitationKey) != "karst-invite-v1:first" || metadataValue(i, imageKey) != "ghcr.io/karst-net/karstd:v1" {
		t.Errorf("metadata = %v", i.GetMetadata())
	}
	data := userData(t, i)
	if strings.Contains(data, "karst-invite-v1:first") {
		t.Error("the invitation belongs in its metadata key, not in user-data")
	}
	for _, s := range []string{
		"Restart=always",
		`inv="$(meta 'attributes/karst-invitation')"`,
		`image="$(meta 'attributes/karst-image')"`,
		`-e KARST_INVITATION="$inv" "$image"`,
		"--cap-add NET_ADMIN",
		"net.ipv4.ip_forward = 1",
	} {
		if !strings.Contains(data, s) {
			t.Errorf("user-data lacks %q:\n%s", s, data)
		}
	}
}

func TestCreateIsCrashSafe(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	first, err := d.Create(context.Background(), "alloc1", estavelleRequest())
	if err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	second, err := d.Create(context.Background(), "alloc1", estavelleRequest())
	if err != nil {
		t.Fatal(err)
	}
	if second != first {
		t.Fatalf("second Create = %+v, want %+v", second, first)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "insert") {
			t.Fatalf("second Create inserted again: %v", f.calls)
		}
	}
}

func TestCreateTreatsAConcurrentInsertAsDone(t *testing.T) {
	f := newFake()
	f.insertErr = errAlreadyExists
	inst, err := newTestDriver(f).Create(context.Background(), "alloc1", estavelleRequest())
	if err != nil || inst.ID != "us-central1-a/karst-estavelle-alloc1" {
		t.Fatalf("Create = %+v, %v", inst, err)
	}
}

func TestCreateReportsAFailedInsert(t *testing.T) {
	f := newFake()
	f.insertOpErr = errors.New("QUOTA_EXCEEDED")
	_, err := newTestDriver(f).Create(context.Background(), "alloc1", estavelleRequest())
	var de *infraprovision.DriverError
	if !errors.As(err, &de) || !strings.Contains(err.Error(), "QUOTA_EXCEEDED") {
		t.Fatalf("err = %v", err)
	}
}

func TestCreateDoesNotWaitPastItsBound(t *testing.T) {
	old := createTimeout
	createTimeout = 10 * time.Millisecond
	t.Cleanup(func() { createTimeout = old })
	f := &hangingInsert{fakeGCE: newFake()}
	d := &Driver{api: f, defaults: testDefaults}
	inst, err := d.Create(context.Background(), "alloc1", estavelleRequest())
	if err != nil || inst.ID == "" {
		t.Fatalf("Create = %+v, %v", inst, err)
	}
}

type hangingInsert struct{ *fakeGCE }

func (h *hangingInsert) Insert(ctx context.Context, zone string, i *computepb.Instance) (operation, error) {
	if _, err := h.fakeGCE.Insert(ctx, zone, i); err != nil {
		return nil, err
	}
	return fakeOp{hang: true}, nil
}

func TestCreateRefusesBadRequests(t *testing.T) {
	cases := map[string]infraprovision.CreateRequest{
		"no image":         {Token: "t", ControlAPIBase: "https://c"},
		"no token":         {Image: "img:v1", ControlAPIBase: "https://c"},
		"shell in image":   {Image: "img:v1';reboot'", Token: "t", ControlAPIBase: "https://c"},
		"aven, invitation": {Workload: infraprovision.WorkloadAven, Image: "img:v1"},
		"newline in base":  {Image: "img:v1", Token: "t", ControlAPIBase: "https://c\nX=1"},
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFake()
			if _, err := newTestDriver(f).Create(context.Background(), "alloc1", req); err == nil {
				t.Fatal("Create accepted a bad request")
			}
			if len(f.instances) != 0 {
				t.Fatal("Create inserted an instance for a bad request")
			}
		})
	}
	d := newTestDriver(newFake())
	d.defaults.MachineType = ""
	if _, err := d.Create(context.Background(), "alloc1", estavelleRequest()); err == nil || !strings.Contains(err.Error(), "machine type") {
		t.Fatalf("incomplete defaults: err = %v", err)
	}
}

func TestTLSServerNameFollowsStatus(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	inst, err := d.Create(context.Background(), "alloc1", estavelleRequest())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		status, want string
		wantErr      bool
	}{
		{"PROVISIONING", "", false},
		{"STAGING", "", false},
		{"RUNNING", inst.TLSServerName, false},
		{"TERMINATED", "", true},
	} {
		f.setStatus(inst.ID, tc.status)
		got, err := d.TLSServerName(context.Background(), inst.ID)
		if got != tc.want || (err != nil) != tc.wantErr {
			t.Errorf("%s: TLSServerName = %q, %v", tc.status, got, err)
		}
	}
	if got, err := d.TLSServerName(context.Background(), "us-central1-a/karst-estavelle-gone"); got != "" || err != nil {
		t.Errorf("gone: TLSServerName = %q, %v", got, err)
	}
	if _, err := d.TLSServerName(context.Background(), "no-zone"); err == nil {
		t.Error("a malformed instance ID was accepted")
	}
}

func TestDrain(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	inst, _ := d.Create(context.Background(), "alloc1", estavelleRequest())
	if err := d.Drain(context.Background(), inst.ID); err != nil {
		t.Fatal(err)
	}
	if f.instances[inst.ID].GetStatus() != "TERMINATED" {
		t.Fatal("Drain did not stop the instance")
	}
	if err := d.Drain(context.Background(), "us-central1-a/karst-estavelle-gone"); err != nil {
		t.Fatalf("drain of a gone instance: %v", err)
	}
	f.stopErr = errNotReady
	if err := d.Drain(context.Background(), inst.ID); err != nil {
		t.Fatalf("drain of a busy instance: %v", err)
	}
}

func TestDestroy(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	inst, _ := d.Create(context.Background(), "alloc1", estavelleRequest())
	name, err := d.Destroy(context.Background(), inst.ID)
	if err != nil || name != inst.TLSServerName {
		t.Fatalf("Destroy = %q, %v", name, err)
	}
	if len(f.instances) != 0 {
		t.Fatal("instance still exists")
	}
	if name, err := d.Destroy(context.Background(), inst.ID); err != nil || name != "" {
		t.Fatalf("second Destroy = %q, %v", name, err)
	}
}

func TestDestroyReportsStillDeleting(t *testing.T) {
	old := destroyTimeout
	destroyTimeout = 10 * time.Millisecond
	t.Cleanup(func() { destroyTimeout = old })
	f := newFake()
	d := newTestDriver(f)
	inst, _ := d.Create(context.Background(), "alloc1", estavelleRequest())

	f.deleteHangs = true
	name, err := d.Destroy(context.Background(), inst.ID)
	if !errors.Is(err, infraprovision.ErrStillDeleting) || name != inst.TLSServerName {
		t.Fatalf("hanging delete: Destroy = %q, %v", name, err)
	}
	f.deleteHangs, f.deleteErr = false, errNotReady
	if _, err := d.Destroy(context.Background(), inst.ID); !errors.Is(err, infraprovision.ErrStillDeleting) {
		t.Fatalf("busy instance: err = %v", err)
	}
	f.deleteErr = errors.New("permission denied")
	if _, err := d.Destroy(context.Background(), inst.ID); err == nil || errors.Is(err, infraprovision.ErrStillDeleting) {
		t.Fatalf("failed delete: err = %v", err)
	}
}

func TestRekeyRewritesMetadataAndResets(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	inst, _ := d.Create(context.Background(), "alloc2", avenRequest("karst-invite-v1:first"))
	f.setStatus(inst.ID, "RUNNING")
	userDataBefore := metadataValue(f.instances[inst.ID], userDataKey)

	req := avenRequest("karst-invite-v1:second")
	req.Image = "ghcr.io/karst-net/karstd:v2"
	f.calls = nil
	got, err := d.Rekey(context.Background(), inst.ID, "alloc2", req)
	if err != nil || got.ID != inst.ID {
		t.Fatalf("Rekey = %+v, %v", got, err)
	}
	i := f.instances[inst.ID]
	if metadataValue(i, invitationKey) != "karst-invite-v1:second" || metadataValue(i, imageKey) != "ghcr.io/karst-net/karstd:v2" {
		t.Errorf("metadata = %v", i.GetMetadata())
	}
	if metadataValue(i, userDataKey) != userDataBefore {
		t.Error("Rekey changed user-data")
	}
	want := []string{"get " + inst.ID, "setMetadata " + inst.ID, "reset " + inst.ID}
	if strings.Join(f.calls, ",") != strings.Join(want, ",") {
		t.Errorf("calls = %v, want %v", f.calls, want)
	}
	// Again, with the fingerprint SetMetadata changed.
	if _, err := d.Rekey(context.Background(), inst.ID, "alloc2", req); err != nil {
		t.Fatalf("second Rekey: %v", err)
	}
}

func TestRekeyRefusesAnInstanceNotRunning(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	inst, _ := d.Create(context.Background(), "alloc2", avenRequest("karst-invite-v1:first"))
	if _, err := d.Rekey(context.Background(), inst.ID, "alloc2", avenRequest("karst-invite-v1:second")); err == nil {
		t.Fatal("Rekey of a provisioning instance succeeded")
	}
}

func TestRekeyRecreatesAMissingInstance(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	got, err := d.Rekey(context.Background(), "us-central1-a/karst-aven-alloc2", "alloc2", avenRequest("karst-invite-v1:second"))
	if err != nil || got.ID != "us-central1-a/karst-aven-alloc2" {
		t.Fatalf("Rekey = %+v, %v", got, err)
	}
	if metadataValue(f.instances[got.ID], invitationKey) != "karst-invite-v1:second" {
		t.Fatal("recreated instance lacks the new invitation")
	}
}

func TestRekeyRefusesAnotherAllocationsInstance(t *testing.T) {
	d := newTestDriver(newFake())
	for _, id := range []string{"us-central1-a/karst-aven-other", "us-central1-a/karst-estavelle-alloc2", "karst-aven-alloc2"} {
		if _, err := d.Rekey(context.Background(), id, "alloc2", avenRequest("x")); err == nil {
			t.Errorf("Rekey(%q) succeeded", id)
		}
	}
}

func TestValidators(t *testing.T) {
	for _, z := range []string{"us-central1-a", "europe-west4-b", "northamerica-northeast1-c"} {
		if err := ValidateZone(z); err != nil {
			t.Errorf("ValidateZone(%q): %v", z, err)
		}
	}
	for _, z := range []string{"us-central1", "US-CENTRAL1-A", ""} {
		if ValidateZone(z) == nil {
			t.Errorf("ValidateZone(%q) accepted", z)
		}
	}
	for _, i := range []string{DefaultImage, "projects/debian-cloud/global/images/debian-12-bookworm-v20240110", "global/images/my-image", "https://www.googleapis.com/compute/v1/projects/p/global/images/family/f"} {
		if err := ValidateImage(i); err != nil {
			t.Errorf("ValidateImage(%q): %v", i, err)
		}
	}
	for _, i := range []string{"ubuntu", "projects/p/zones/z/images/x"} {
		if ValidateImage(i) == nil {
			t.Errorf("ValidateImage(%q) accepted", i)
		}
	}
	for _, n := range []string{"default", "projects/host/global/networks/shared"} {
		if err := ValidateNetwork(n); err != nil {
			t.Errorf("ValidateNetwork(%q): %v", n, err)
		}
	}
	for _, s := range []string{"karst", "projects/host/regions/us-central1/subnetworks/karst"} {
		if err := ValidateSubnetwork(s); err != nil {
			t.Errorf("ValidateSubnetwork(%q): %v", s, err)
		}
	}
	if ValidateSubnetwork("projects/host/global/networks/shared") == nil {
		t.Error("ValidateSubnetwork accepted a network path")
	}
	if RegionOf("us-central1-a") != "us-central1" {
		t.Error("RegionOf")
	}
}
