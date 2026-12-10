// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package azuredriver

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v7"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v7"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
	"github.com/netbirdio/netbird/management/internals/karst/infraprovision/vmboot"
)

// fakeAzure is an in-memory resource group. A VM is created "Creating" and
// moves to "Succeeded" when the test says so; deletes take effect at once
// unless slowDelete is set, which leaves the resource "Deleting".
type fakeAzure struct {
	mu         sync.Mutex
	vms        map[string]*armcompute.VirtualMachine
	ips        map[string]*armnetwork.PublicIPAddress
	nics       map[string]*armnetwork.Interface
	slowDelete bool
	createErr  error
	scripts    [][]string
	scriptOut  string
	poweredOff []string
	calls      []string
}

func newFake() *fakeAzure {
	return &fakeAzure{
		vms:       map[string]*armcompute.VirtualMachine{},
		ips:       map[string]*armnetwork.PublicIPAddress{},
		nics:      map[string]*armnetwork.Interface{},
		scriptOut: "[stdout]\n" + vmboot.RekeyDone + "\n",
	}
}

func (f *fakeAzure) record(call string) { f.calls = append(f.calls, call) }

func (f *fakeAzure) GetVM(_ context.Context, name string) (*armcompute.VirtualMachine, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if vm, ok := f.vms[name]; ok {
		return vm, nil
	}
	return nil, errNotFound
}

func (f *fakeAzure) StartCreateVM(_ context.Context, name string, vm armcompute.VirtualMachine) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("create-vm " + name)
	if f.createErr != nil {
		return f.createErr
	}
	vm.Properties.ProvisioningState = to.Ptr("Creating")
	f.vms[name] = &vm
	return nil
}

func (f *fakeAzure) setVMState(name, state string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.vms[name].Properties.ProvisioningState = to.Ptr(state)
}

func (f *fakeAzure) PowerOffVM(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.poweredOff = append(f.poweredOff, name)
	return nil
}

func (f *fakeAzure) StartDeleteVM(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("delete-vm " + name)
	if f.slowDelete {
		f.vms[name].Properties.ProvisioningState = to.Ptr("Deleting")
		return nil
	}
	delete(f.vms, name)
	// The VM's interface goes with it (DeleteOption: Delete).
	delete(f.nics, nicName(name))
	return nil
}

func (f *fakeAzure) RunShellScript(_ context.Context, name string, script []string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scripts = append(f.scripts, script)
	return f.scriptOut, nil
}

func (f *fakeAzure) GetPublicIP(_ context.Context, name string) (*armnetwork.PublicIPAddress, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ip, ok := f.ips[name]; ok {
		return ip, nil
	}
	return nil, errNotFound
}

func (f *fakeAzure) CreatePublicIP(_ context.Context, name string, ip armnetwork.PublicIPAddress) (*armnetwork.PublicIPAddress, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("create-ip " + name)
	ip.ID = to.Ptr("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/publicIPAddresses/" + name)
	ip.Properties.IPAddress = to.Ptr("203.0.113.7")
	f.ips[name] = &ip
	return &ip, nil
}

func (f *fakeAzure) StartDeletePublicIP(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("delete-ip " + name)
	delete(f.ips, name)
	return nil
}

func (f *fakeAzure) GetNIC(_ context.Context, name string) (*armnetwork.Interface, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if nic, ok := f.nics[name]; ok {
		return nic, nil
	}
	return nil, errNotFound
}

func (f *fakeAzure) CreateNIC(_ context.Context, name string, nic armnetwork.Interface) (*armnetwork.Interface, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("create-nic " + name)
	nic.ID = to.Ptr("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/" + name)
	f.nics[name] = &nic
	return &nic, nil
}

func (f *fakeAzure) StartDeleteNIC(_ context.Context, name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("delete-nic " + name)
	delete(f.nics, name)
	return nil
}

var testDefaults = LaunchDefaults{
	ResourceGroup:          "karst",
	Location:               "eastus",
	VMSize:                 "Standard_B1s",
	SubnetID:               "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/v/subnets/default",
	NetworkSecurityGroupID: "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkSecurityGroups/karst",
	SSHPublicKey:           "ssh-ed25519 AAAAtest admin",
}

func newTestDriver(f *fakeAzure) *Driver { return &Driver{api: f, defaults: testDefaults} }

func estavelleRequest() infraprovision.CreateRequest {
	return infraprovision.CreateRequest{
		ControlAPIBase:      "https://control.example.test",
		Token:               "single-use-token",
		Image:               "ghcr.io/karst-net/karst-estavelle:v1.2.3",
		ControlAPICACertPEM: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
	}
}

func avenRequest(invitation string) infraprovision.CreateRequest {
	return infraprovision.CreateRequest{
		Workload:   infraprovision.WorkloadAven,
		Image:      "ghcr.io/karst-net/karstd:v1.2.3",
		Invitation: invitation,
	}
}

// customData decodes the VM's cloud-init document and every base64 file
// in it, so tests can search the files' content.
func customData(t *testing.T, vm *armcompute.VirtualMachine) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(*vm.Properties.OSProfile.CustomData)
	if err != nil {
		t.Fatalf("custom data is not base64: %v", err)
	}
	var out strings.Builder
	out.Write(raw)
	for _, line := range strings.Split(string(raw), "\n") {
		if content, ok := strings.CutPrefix(strings.TrimSpace(line), "content: "); ok {
			decoded, err := base64.StdEncoding.DecodeString(content)
			if err != nil {
				t.Fatalf("file content is not base64: %v", err)
			}
			out.WriteString("\n--- file ---\n")
			out.Write(decoded)
		}
	}
	return out.String()
}

func TestCreateEstavelle(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	inst, err := d.Create(context.Background(), "alloc1", estavelleRequest())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	wantTLS := infraprovision.TLSServerNameFor("alloc1", "single-use-token", tlsServerNameSuffix)
	if inst.ID != "karst-estavelle-alloc1" || inst.TLSServerName != wantTLS {
		t.Fatalf("instance = %+v, want karst-estavelle-alloc1 / %s", inst, wantTLS)
	}
	vm := f.vms["karst-estavelle-alloc1"]
	if got := tag(vm.Tags, tlsServerNameTagKey); got != wantTLS {
		t.Errorf("tls tag = %q", got)
	}
	if got := tag(vm.Tags, poolTagKey); got != "alloc1" {
		t.Errorf("pool tag = %q", got)
	}
	if *vm.Location != "eastus" || string(*vm.Properties.HardwareProfile.VMSize) != "Standard_B1s" {
		t.Errorf("vm location/size = %s/%s", *vm.Location, *vm.Properties.HardwareProfile.VMSize)
	}
	img := vm.Properties.StorageProfile.ImageReference
	if *img.Publisher != "Canonical" || *img.Offer != "ubuntu-24_04-lts" {
		t.Errorf("default image = %+v", img)
	}
	if ref := vm.Properties.NetworkProfile.NetworkInterfaces[0]; *ref.Properties.DeleteOption != armcompute.DeleteOptionsDelete {
		t.Errorf("interface is not deleted with the VM")
	}
	if *vm.Properties.StorageProfile.OSDisk.DeleteOption != armcompute.DiskDeleteOptionTypesDelete {
		t.Errorf("OS disk is not deleted with the VM")
	}
	if key := *vm.Properties.OSProfile.LinuxConfiguration.SSH.PublicKeys[0].KeyData; key != testDefaults.SSHPublicKey {
		t.Errorf("ssh key = %q", key)
	}
	nic := f.nics["karst-estavelle-alloc1-nic"]
	if *nic.Properties.NetworkSecurityGroup.ID != testDefaults.NetworkSecurityGroupID {
		t.Errorf("nsg not attached")
	}
	if *nic.Properties.EnableIPForwarding {
		t.Errorf("an estavelle's interface should not forward")
	}
	data := customData(t, vm)
	for _, want := range []string{
		"KARST_CONTROL_API_BASE=https://control.example.test",
		"KARST_ENROLL_TOKEN=single-use-token",
		"KARST_TLS_SERVER_NAME=" + wantTLS,
		"KARST_ADDRESS=203.0.113.7:443",
		"'ghcr.io/karst-net/karst-estavelle:v1.2.3'",
		"--network host",
		"MIIB",
		"Restart=no",
		"docker.io",
	} {
		if !strings.Contains(data, want) {
			t.Errorf("custom data is missing %q:\n%s", want, data)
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
	// A retry after a crash mints a new token; it must find the first VM,
	// not launch a second one under a different name.
	retry := estavelleRequest()
	retry.Token = "another-token"
	second, err := d.Create(context.Background(), "alloc1", retry)
	if err != nil {
		t.Fatal(err)
	}
	if second != first {
		t.Fatalf("retry = %+v, want %+v", second, first)
	}
	creates := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, "create-vm") {
			creates++
		}
	}
	if creates != 1 {
		t.Fatalf("created %d VMs, want 1 (%v)", creates, f.calls)
	}
}

func TestCreateReusesNetworkLeftByACrash(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	f.createErr = errors.New("quota exceeded")
	if _, err := d.Create(context.Background(), "alloc1", estavelleRequest()); err == nil || !strings.Contains(err.Error(), "quota exceeded") {
		t.Fatalf("Create = %v, want the VM error", err)
	}
	if _, ok := f.nics["karst-estavelle-alloc1-nic"]; ok {
		t.Fatalf("interface left behind after a failed VM create")
	}
	f.createErr = nil
	if _, err := d.Create(context.Background(), "alloc1", estavelleRequest()); err != nil {
		t.Fatal(err)
	}
	ipCreates := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, "create-ip") {
			ipCreates++
		}
	}
	if ipCreates != 1 {
		t.Fatalf("public IP created %d times, want once and reused", ipCreates)
	}
}

func TestCreateAven(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	inst, err := d.Create(context.Background(), "alloc2", avenRequest("karst-invite-v1:first"))
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if inst.ID != "karst-aven-alloc2" || inst.TLSServerName != "" {
		t.Fatalf("instance = %+v", inst)
	}
	vm := f.vms["karst-aven-alloc2"]
	if tag(vm.Tags, workloadTagKey) != "aven" {
		t.Errorf("workload tag = %q", tag(vm.Tags, workloadTagKey))
	}
	if !*f.nics["karst-aven-alloc2-nic"].Properties.EnableIPForwarding {
		t.Errorf("an aven's interface must forward")
	}
	data := customData(t, vm)
	for _, want := range []string{
		"KARST_INVITATION=karst-invite-v1:first",
		"KARST_STATE_DIR=/data/karst",
		"--cap-add NET_ADMIN",
		"--device /dev/net/tun",
		"-v /var/lib/karst-aven:/data",
		"'ghcr.io/karst-net/karstd:v1.2.3' --config /data/karst/karstd.toml",
		"net.ipv4.ip_forward = 1",
		"Restart=always",
	} {
		if !strings.Contains(data, want) {
			t.Errorf("custom data is missing %q:\n%s", want, data)
		}
	}
	if strings.Contains(data, "KARST_ENROLL_TOKEN") {
		t.Errorf("an aven got an estavelle's enrollment")
	}
}

func TestCreateRefusesBadRequests(t *testing.T) {
	cases := map[string]func(*infraprovision.CreateRequest, *LaunchDefaults){
		"aven without invitation": func(r *infraprovision.CreateRequest, _ *LaunchDefaults) {
			*r = avenRequest("")
		},
		"estavelle without image": func(r *infraprovision.CreateRequest, _ *LaunchDefaults) { r.Image = "" },
		"image with shell":        func(r *infraprovision.CreateRequest, _ *LaunchDefaults) { r.Image = "x'; rm -rf /; '" },
		"token with newline":      func(r *infraprovision.CreateRequest, _ *LaunchDefaults) { r.Token = "a\nKARST_X=1" },
		"no subnet":               func(_ *infraprovision.CreateRequest, d *LaunchDefaults) { d.SubnetID = "" },
		"bad image urn":           func(_ *infraprovision.CreateRequest, d *LaunchDefaults) { d.Image = "Canonical:ubuntu" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			f := newFake()
			req, defaults := estavelleRequest(), testDefaults
			mutate(&req, &defaults)
			d := &Driver{api: f, defaults: defaults}
			_, err := d.Create(context.Background(), "alloc1", req)
			var de *infraprovision.DriverError
			if !errors.As(err, &de) {
				t.Fatalf("Create = %v, want a DriverError", err)
			}
			if len(f.vms) != 0 {
				t.Fatalf("a VM was created")
			}
		})
	}
}

func TestTLSServerNameFollowsProvisioning(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	inst, err := d.Create(context.Background(), "alloc1", estavelleRequest())
	if err != nil {
		t.Fatal(err)
	}
	if name, err := d.TLSServerName(context.Background(), inst.ID); name != "" || err != nil {
		t.Fatalf("while creating: %q, %v; want not yet", name, err)
	}
	f.setVMState(inst.ID, "Succeeded")
	if name, err := d.TLSServerName(context.Background(), inst.ID); name != inst.TLSServerName || err != nil {
		t.Fatalf("once created: %q, %v", name, err)
	}
	f.setVMState(inst.ID, "Failed")
	if _, err := d.TLSServerName(context.Background(), inst.ID); err == nil {
		t.Fatalf("a failed VM must be reported")
	}
	if name, err := d.TLSServerName(context.Background(), "karst-estavelle-gone"); name != "" || err != nil {
		t.Fatalf("missing VM: %q, %v; want not yet", name, err)
	}
}

func TestCreateRefusesAFailedVM(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	inst, _ := d.Create(context.Background(), "alloc1", estavelleRequest())
	f.setVMState(inst.ID, "Failed")
	if _, err := d.Create(context.Background(), "alloc1", estavelleRequest()); err == nil {
		t.Fatalf("Create over a failed VM must fail")
	}
}

func TestDrain(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	inst, _ := d.Create(context.Background(), "alloc1", estavelleRequest())
	if err := d.Drain(context.Background(), inst.ID); err != nil {
		t.Fatal(err)
	}
	if len(f.poweredOff) != 1 || f.poweredOff[0] != inst.ID {
		t.Fatalf("powered off %v", f.poweredOff)
	}
	if err := d.Drain(context.Background(), "karst-estavelle-gone"); err != nil {
		t.Fatalf("draining a missing VM: %v", err)
	}
}

func TestDestroyRemovesEverythingInOrder(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	inst, _ := d.Create(context.Background(), "alloc1", estavelleRequest())
	f.calls = nil
	name, err := d.Destroy(context.Background(), inst.ID)
	if err != nil {
		t.Fatal(err)
	}
	if name != inst.TLSServerName {
		t.Errorf("Destroy returned %q, want %q", name, inst.TLSServerName)
	}
	if len(f.vms)+len(f.nics)+len(f.ips) != 0 {
		t.Fatalf("left behind: %d VMs, %d NICs, %d IPs", len(f.vms), len(f.nics), len(f.ips))
	}
	want := []string{"delete-vm karst-estavelle-alloc1", "delete-ip karst-estavelle-alloc1-ip"}
	if fmt.Sprint(f.calls) != fmt.Sprint(want) {
		t.Fatalf("calls = %v, want %v (the interface goes with the VM)", f.calls, want)
	}
	// Idempotent: a second Destroy finds nothing and succeeds.
	if _, err := d.Destroy(context.Background(), inst.ID); err != nil {
		t.Fatalf("second Destroy: %v", err)
	}
}

func TestDestroyReportsStillDeleting(t *testing.T) {
	oldTimeout, oldPoll := destroyTimeout, pollInterval
	destroyTimeout, pollInterval = 10*time.Millisecond, time.Millisecond
	t.Cleanup(func() { destroyTimeout, pollInterval = oldTimeout, oldPoll })

	f := newFake()
	d := newTestDriver(f)
	inst, _ := d.Create(context.Background(), "alloc1", estavelleRequest())
	f.slowDelete = true
	name, err := d.Destroy(context.Background(), inst.ID)
	if !errors.Is(err, infraprovision.ErrStillDeleting) {
		t.Fatalf("Destroy = %v, want ErrStillDeleting", err)
	}
	if name != inst.TLSServerName {
		t.Errorf("name = %q, want it returned alongside ErrStillDeleting", name)
	}
	deletes := 0
	for _, c := range f.calls {
		if strings.HasPrefix(c, "delete-vm") {
			deletes++
		}
	}
	if deletes != 1 {
		t.Fatalf("delete issued %d times; a VM already deleting must not be deleted again", deletes)
	}
}

func TestRekeyRestartsTheAvenInPlace(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	inst, _ := d.Create(context.Background(), "alloc2", avenRequest("karst-invite-v1:first"))
	if _, err := d.Rekey(context.Background(), inst.ID, "alloc2", avenRequest("karst-invite-v1:second")); err == nil {
		t.Fatalf("re-keying a VM still being created must wait")
	}
	f.setVMState(inst.ID, "Succeeded")
	got, err := d.Rekey(context.Background(), inst.ID, "alloc2", avenRequest("karst-invite-v1:second"))
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != inst.ID {
		t.Fatalf("rekey moved the aven to %s", got.ID)
	}
	if len(f.scripts) != 1 {
		t.Fatalf("ran %d scripts", len(f.scripts))
	}
	script := strings.Join(f.scripts[0], "\n")
	wantEnv := base64.StdEncoding.EncodeToString([]byte("KARST_INVITATION=karst-invite-v1:second\nKARST_STATE_DIR=/data/karst\n"))
	if !strings.Contains(script, wantEnv) || !strings.Contains(script, "systemctl restart karst-aven.service") {
		t.Fatalf("script does not install the new invitation and restart:\n%s", script)
	}

	f.scriptOut = "[stderr]\nFailed to restart karst-aven.service\n"
	if _, err := d.Rekey(context.Background(), inst.ID, "alloc2", avenRequest("karst-invite-v1:second")); err == nil {
		t.Fatalf("a script that did not finish must be reported")
	}
}

func TestRekeyRecreatesAMissingVM(t *testing.T) {
	f := newFake()
	d := newTestDriver(f)
	got, err := d.Rekey(context.Background(), "karst-aven-alloc2", "alloc2", avenRequest("karst-invite-v1:second"))
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "karst-aven-alloc2" {
		t.Fatalf("got %+v", got)
	}
	if !strings.Contains(customData(t, f.vms["karst-aven-alloc2"]), "KARST_INVITATION=karst-invite-v1:second") {
		t.Fatalf("recreated VM does not carry the new invitation")
	}
}

func TestRekeyRefusesAnotherAllocationsVM(t *testing.T) {
	d := newTestDriver(newFake())
	if _, err := d.Rekey(context.Background(), "karst-estavelle-alloc2", "alloc2", avenRequest("x")); err == nil {
		t.Fatalf("re-keying an estavelle VM must be refused")
	}
}

func TestImageReference(t *testing.T) {
	ref, err := imageReference("/subscriptions/s/resourceGroups/rg/providers/Microsoft.Compute/images/karst")
	if err != nil || ref.ID == nil {
		t.Fatalf("resource ID: %+v, %v", ref, err)
	}
	ref, err = imageReference("Debian:debian-12:12-gen2:latest")
	if err != nil || *ref.SKU != "12-gen2" {
		t.Fatalf("urn: %+v, %v", ref, err)
	}
}

func TestThrowawaySSHKeyWhenNoneConfigured(t *testing.T) {
	f := newFake()
	defaults := testDefaults
	defaults.SSHPublicKey = ""
	d := &Driver{api: f, defaults: defaults}
	if _, err := d.Create(context.Background(), "alloc1", estavelleRequest()); err != nil {
		t.Fatal(err)
	}
	key := *f.vms["karst-estavelle-alloc1"].Properties.OSProfile.LinuxConfiguration.SSH.PublicKeys[0].KeyData
	if !strings.HasPrefix(key, "ssh-rsa ") {
		t.Fatalf("key = %q", key)
	}
}
