// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package azuredriver is the infraprovision.Driver implementation backing
// an Azure infrastructure connection (ADR-0067; GitHub issue #527). It
// launches both workloads -- an estavelle and an aven (ADR-0071) -- as one
// Linux virtual machine per allocation, each running the release's own
// container image under Docker, started by cloud-init from the VM's custom
// data. Azure Container Instances were not used: they cannot grant an aven
// NET_ADMIN or /dev/net/tun, the same reason the CloudFormation driver runs
// an aven on EC2 rather than Fargate.
//
// Every resource is named deterministically from the allocation ID
// (karst-estavelle-<id> or karst-aven-<id>, plus -ip and -nic for its public
// IP and network interface), so, as in kubernetesdriver, Create's
// crash-safe "look before you create" is a Get by name, not a tag search.
//
// The public IP is created before the VM, so the driver knows the address
// an estavelle must register: Azure's instance metadata service does not
// report a Standard SKU public IP, so karst-estavelle cannot learn it the
// way it does on EC2. The address goes to the container as KARST_ADDRESS,
// alongside the three KARST_* variables kubernetesdriver documents. An aven
// enrolls from KARST_INVITATION exactly as in the other drivers, with its
// state on a host directory so a restart comes back already enrolled.
package azuredriver

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v7"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v7"
	"golang.org/x/crypto/ssh"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
	"github.com/netbirdio/netbird/management/internals/karst/infraprovision/vmboot"
)

// Tag keys on every resource this driver creates. Azure tag names may not
// contain '/', so these are dashed rather than AWS's karst:pool.
const (
	poolTagKey          = "karst-pool"
	workloadTagKey      = "karst-workload"
	tlsServerNameTagKey = "karst-tls-server-name"
	tlsServerNameSuffix = "azure.karst.internal"
)

// DefaultImage is the VM image used when the connection's launch defaults
// name none: an Ubuntu LTS marketplace image, which has cloud-init and
// packages Docker as docker.io.
const DefaultImage = "Canonical:ubuntu-24_04-lts:server:latest"

// adminUsername is the VM's only login. Its SSH key is the connection's
// own, or a throwaway one whose private half is never kept.
const adminUsername = "karst"

// Bounded waits, so one call never holds the reconciliation tick for long.
var (
	drainTimeout   = 120 * time.Second
	destroyTimeout = 120 * time.Second
	rekeyTimeout   = 120 * time.Second
	// createNetworkTimeout bounds the public IP and network interface
	// creation Create waits for before it starts the VM.
	createNetworkTimeout = 90 * time.Second
	pollInterval         = 5 * time.Second
)

// LaunchDefaults is the Azure VM shape every Create uses; infraconnections
// fills it from the connection's launch defaults.
type LaunchDefaults struct {
	// ResourceGroup holds every resource the driver creates.
	ResourceGroup string
	// Location is the Azure region (eastus, westeurope, ...) the VM, its
	// IP and its interface are created in -- SubnetID's own region.
	Location string
	// VMSize is the VM size, e.g. Standard_B1s.
	VMSize string
	// Image is a marketplace URN (publisher:offer:sku:version) or an image
	// resource ID. Empty means DefaultImage. It must run cloud-init and
	// offer Docker as the docker.io package.
	Image string
	// SubnetID is the full resource ID of the subnet the VM joins.
	SubnetID string
	// NetworkSecurityGroupID, when set, is attached to the VM's interface.
	// A Standard public IP admits no inbound traffic unless a network
	// security group (on the interface or on the subnet) allows it.
	NetworkSecurityGroupID string
	// SSHPublicKey, when set, is authorized for the VM's karst user; empty
	// means a throwaway key, so nobody can log in.
	SSHPublicKey string
}

// cloudAPI is every Azure call this driver makes, narrowed so tests can
// fake it -- the same pattern as the other drivers' narrow interfaces. The
// SDK's long-running operations are folded in: the *Start methods return
// once Azure has accepted the request, the others once it has finished.
// A missing resource is reported as errNotFound.
type cloudAPI interface {
	GetVM(ctx context.Context, name string) (*armcompute.VirtualMachine, error)
	StartCreateVM(ctx context.Context, name string, vm armcompute.VirtualMachine) error
	PowerOffVM(ctx context.Context, name string) error
	StartDeleteVM(ctx context.Context, name string) error
	RunShellScript(ctx context.Context, name string, script []string) (string, error)

	GetPublicIP(ctx context.Context, name string) (*armnetwork.PublicIPAddress, error)
	CreatePublicIP(ctx context.Context, name string, ip armnetwork.PublicIPAddress) (*armnetwork.PublicIPAddress, error)
	StartDeletePublicIP(ctx context.Context, name string) error

	GetNIC(ctx context.Context, name string) (*armnetwork.Interface, error)
	CreateNIC(ctx context.Context, name string, nic armnetwork.Interface) (*armnetwork.Interface, error)
	StartDeleteNIC(ctx context.Context, name string) error
}

var errNotFound = errors.New("not found")

// Driver implements infraprovision.Driver and infraprovision.Rekeyer
// against one resource group.
type Driver struct {
	api      cloudAPI
	defaults LaunchDefaults
}

var (
	_ infraprovision.Driver  = (*Driver)(nil)
	_ infraprovision.Rekeyer = (*Driver)(nil)
)

// New builds a Driver from ready SDK clients, all for the connection's
// subscription; infraconnections builds them from its decrypted secret.
func New(vms *armcompute.VirtualMachinesClient, ips *armnetwork.PublicIPAddressesClient, nics *armnetwork.InterfacesClient, defaults LaunchDefaults) *Driver {
	return &Driver{api: &sdkAPI{resourceGroup: defaults.ResourceGroup, vms: vms, ips: ips, nics: nics}, defaults: defaults}
}

func vmName(allocationID string, workload infraprovision.Workload) string {
	if workload == infraprovision.WorkloadAven {
		return "karst-aven-" + allocationID
	}
	return "karst-estavelle-" + allocationID
}

func publicIPName(vm string) string { return vm + "-ip" }
func nicName(vm string) string      { return vm + "-nic" }

func driverErr(format string, args ...any) error {
	return &infraprovision.DriverError{Msg: fmt.Sprintf(format, args...)}
}

// provisioningState is a VM's (or other resource's) ProvisioningState, ""
// when Azure reported none.
func provisioningState(vm *armcompute.VirtualMachine) string {
	if vm == nil || vm.Properties == nil || vm.Properties.ProvisioningState == nil {
		return ""
	}
	return *vm.Properties.ProvisioningState
}

func tag(tags map[string]*string, key string) string {
	if v := tags[key]; v != nil {
		return *v
	}
	return ""
}

// Create starts allocationID's VM, or returns the one a previous call
// already started. It waits for the VM's public IP and network interface,
// which take seconds, but not for the VM itself: TLSServerName reports it
// once Azure has finished creating it.
func (d *Driver) Create(ctx context.Context, allocationID string, req infraprovision.CreateRequest) (infraprovision.Instance, error) {
	name := vmName(allocationID, req.Workload)
	existing, err := d.api.GetVM(ctx, name)
	switch {
	case err == nil:
		if provisioningState(existing) == "Failed" {
			return infraprovision.Instance{}, driverErr("virtual machine %s failed to provision", name)
		}
		return infraprovision.Instance{ID: name, TLSServerName: tag(existing.Tags, tlsServerNameTagKey)}, nil
	case !errors.Is(err, errNotFound):
		return infraprovision.Instance{}, driverErr("get virtual machine: %s", err)
	}
	if err := d.defaults.validate(); err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	if err := validateRequest(req); err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	tags := map[string]*string{poolTagKey: to.Ptr(allocationID), workloadTagKey: to.Ptr(workloadName(req.Workload))}
	var tlsServerName string
	if req.Workload != infraprovision.WorkloadAven {
		tlsServerName = infraprovision.TLSServerNameFor(allocationID, req.Token, tlsServerNameSuffix)
		tags[tlsServerNameTagKey] = to.Ptr(tlsServerName)
	}

	netCtx, cancel := context.WithTimeout(ctx, createNetworkTimeout)
	defer cancel()
	ip, err := d.ensurePublicIP(netCtx, publicIPName(name), tags)
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	nicID, err := d.ensureNIC(netCtx, nicName(name), *ip.ID, req.Workload == infraprovision.WorkloadAven, tags)
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	address := ""
	if ip.Properties != nil && ip.Properties.IPAddress != nil {
		address = *ip.Properties.IPAddress
	}
	var customData string
	if req.Workload == infraprovision.WorkloadAven {
		customData, err = vmboot.AvenCloudConfig(req, vmboot.Options{})
	} else {
		if address == "" {
			return infraprovision.Instance{}, driverErr("public IP %s has no address yet", publicIPName(name))
		}
		customData, err = vmboot.EstavelleCloudConfig(req, tlsServerName, vmboot.Options{PublicIP: address})
	}
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	vm, err := d.buildVM(name, nicID, customData, tags)
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	if err := d.api.StartCreateVM(ctx, name, vm); err != nil {
		msg := fmt.Sprintf("create virtual machine: %s", err)
		// No VM will use them, and nothing records them: don't leave a
		// billable public IP behind. The interface goes first, since the
		// address can't be deleted while attached.
		if cleanupErr := d.api.StartDeleteNIC(ctx, nicName(name)); cleanupErr != nil && !errors.Is(cleanupErr, errNotFound) {
			msg += "; delete network interface: " + cleanupErr.Error()
		}
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: msg}
	}
	return infraprovision.Instance{ID: name, TLSServerName: tlsServerName}, nil
}

func workloadName(w infraprovision.Workload) string {
	if w == infraprovision.WorkloadAven {
		return "aven"
	}
	return "estavelle"
}

// ensurePublicIP returns name's public IP, creating a static Standard one
// if it does not exist yet.
func (d *Driver) ensurePublicIP(ctx context.Context, name string, tags map[string]*string) (*armnetwork.PublicIPAddress, error) {
	ip, err := d.api.GetPublicIP(ctx, name)
	if err == nil && ip.ID != nil {
		return ip, nil
	}
	if err != nil && !errors.Is(err, errNotFound) {
		return nil, fmt.Errorf("get public IP: %w", err)
	}
	ip, err = d.api.CreatePublicIP(ctx, name, armnetwork.PublicIPAddress{
		Location: to.Ptr(d.defaults.Location),
		Tags:     tags,
		SKU:      &armnetwork.PublicIPAddressSKU{Name: to.Ptr(armnetwork.PublicIPAddressSKUNameStandard)},
		Properties: &armnetwork.PublicIPAddressPropertiesFormat{
			PublicIPAllocationMethod: to.Ptr(armnetwork.IPAllocationMethodStatic),
			PublicIPAddressVersion:   to.Ptr(armnetwork.IPVersionIPv4),
		},
	})
	if err != nil {
		return nil, fmt.Errorf("create public IP: %w", err)
	}
	if ip.ID == nil {
		return nil, fmt.Errorf("create public IP: Azure returned no resource ID")
	}
	return ip, nil
}

// ensureNIC returns name's network interface ID, creating it in the
// launch defaults' subnet with publicIPID if it does not exist yet. An
// aven's interface forwards traffic that is not addressed to it.
func (d *Driver) ensureNIC(ctx context.Context, name, publicIPID string, forwarding bool, tags map[string]*string) (string, error) {
	nic, err := d.api.GetNIC(ctx, name)
	if err == nil && nic.ID != nil {
		return *nic.ID, nil
	}
	if err != nil && !errors.Is(err, errNotFound) {
		return "", fmt.Errorf("get network interface: %w", err)
	}
	props := &armnetwork.InterfacePropertiesFormat{
		EnableIPForwarding: to.Ptr(forwarding),
		IPConfigurations: []*armnetwork.InterfaceIPConfiguration{{
			Name: to.Ptr("primary"),
			Properties: &armnetwork.InterfaceIPConfigurationPropertiesFormat{
				Primary:                   to.Ptr(true),
				Subnet:                    &armnetwork.Subnet{ID: to.Ptr(d.defaults.SubnetID)},
				PrivateIPAllocationMethod: to.Ptr(armnetwork.IPAllocationMethodDynamic),
				PublicIPAddress:           &armnetwork.PublicIPAddress{ID: to.Ptr(publicIPID)},
			},
		}},
	}
	if d.defaults.NetworkSecurityGroupID != "" {
		props.NetworkSecurityGroup = &armnetwork.SecurityGroup{ID: to.Ptr(d.defaults.NetworkSecurityGroupID)}
	}
	nic, err = d.api.CreateNIC(ctx, name, armnetwork.Interface{Location: to.Ptr(d.defaults.Location), Tags: tags, Properties: props})
	if err != nil {
		return "", fmt.Errorf("create network interface: %w", err)
	}
	if nic.ID == nil {
		return "", fmt.Errorf("create network interface: Azure returned no resource ID")
	}
	return *nic.ID, nil
}

// buildVM is the VM resource: the launch defaults' size and image, the
// interface (deleted with the VM), an OS disk deleted with it too, and
// customData for cloud-init.
func (d *Driver) buildVM(name, nicID, customData string, tags map[string]*string) (armcompute.VirtualMachine, error) {
	image, err := imageReference(d.defaults.Image)
	if err != nil {
		return armcompute.VirtualMachine{}, err
	}
	key := strings.TrimSpace(d.defaults.SSHPublicKey)
	if key == "" {
		if key, err = throwawaySSHKey(); err != nil {
			return armcompute.VirtualMachine{}, err
		}
	}
	return armcompute.VirtualMachine{
		Location: to.Ptr(d.defaults.Location),
		Tags:     tags,
		Properties: &armcompute.VirtualMachineProperties{
			HardwareProfile: &armcompute.HardwareProfile{VMSize: to.Ptr(armcompute.VirtualMachineSizeTypes(d.defaults.VMSize))},
			StorageProfile: &armcompute.StorageProfile{
				ImageReference: image,
				OSDisk: &armcompute.OSDisk{
					Name:         to.Ptr(name + "-osdisk"),
					CreateOption: to.Ptr(armcompute.DiskCreateOptionTypesFromImage),
					DeleteOption: to.Ptr(armcompute.DiskDeleteOptionTypesDelete),
					ManagedDisk:  &armcompute.ManagedDiskParameters{StorageAccountType: to.Ptr(armcompute.StorageAccountTypesStandardSSDLRS)},
				},
			},
			OSProfile: &armcompute.OSProfile{
				ComputerName:  to.Ptr(name),
				AdminUsername: to.Ptr(adminUsername),
				CustomData:    to.Ptr(base64.StdEncoding.EncodeToString([]byte(customData))),
				LinuxConfiguration: &armcompute.LinuxConfiguration{
					DisablePasswordAuthentication: to.Ptr(true),
					SSH: &armcompute.SSHConfiguration{PublicKeys: []*armcompute.SSHPublicKey{{
						Path:    to.Ptr("/home/" + adminUsername + "/.ssh/authorized_keys"),
						KeyData: to.Ptr(key),
					}}},
				},
			},
			NetworkProfile: &armcompute.NetworkProfile{NetworkInterfaces: []*armcompute.NetworkInterfaceReference{{
				ID: to.Ptr(nicID),
				Properties: &armcompute.NetworkInterfaceReferenceProperties{
					Primary:      to.Ptr(true),
					DeleteOption: to.Ptr(armcompute.DeleteOptionsDelete),
				},
			}}},
		},
	}, nil
}

// imageReference parses a marketplace URN or an image resource ID.
func imageReference(image string) (*armcompute.ImageReference, error) {
	if image == "" {
		image = DefaultImage
	}
	if strings.HasPrefix(image, "/") {
		return &armcompute.ImageReference{ID: to.Ptr(image)}, nil
	}
	parts := strings.Split(image, ":")
	if len(parts) != 4 {
		return nil, fmt.Errorf("image %q is neither publisher:offer:sku:version nor an image resource ID", image)
	}
	for _, p := range parts {
		if p == "" {
			return nil, fmt.Errorf("image %q has an empty publisher, offer, sku or version", image)
		}
	}
	return &armcompute.ImageReference{Publisher: &parts[0], Offer: &parts[1], SKU: &parts[2], Version: &parts[3]}, nil
}

// ValidateImage reports whether image is a VM image this driver can use:
// a marketplace URN (publisher:offer:sku:version) or an image resource ID.
func ValidateImage(image string) error {
	_, err := imageReference(image)
	return err
}

// throwawaySSHKey is an RSA public key whose private half is dropped:
// Azure requires a key (or a password) on every Linux VM.
func throwawaySSHKey() (string, error) {
	private, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return "", fmt.Errorf("generate SSH key: %w", err)
	}
	public, err := ssh.NewPublicKey(&private.PublicKey)
	if err != nil {
		return "", fmt.Errorf("encode SSH key: %w", err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public))), nil
}

func (d LaunchDefaults) validate() error {
	var missing []string
	if d.ResourceGroup == "" {
		missing = append(missing, "a resource group")
	}
	if d.Location == "" {
		missing = append(missing, "a location")
	}
	if d.VMSize == "" {
		missing = append(missing, "a VM size")
	}
	if d.SubnetID == "" {
		missing = append(missing, "a subnet")
	}
	if len(missing) > 0 {
		return fmt.Errorf("this Azure connection's launch defaults need %s", strings.Join(missing, ", "))
	}
	return nil
}

// TLSServerName reports the VM's correlation tag once Azure has finished
// creating it: "", nil while it is still being created or is gone, an
// error once it failed. An aven's VM has no such tag; the error is what
// avenalloc reads.
func (d *Driver) TLSServerName(ctx context.Context, instanceID string) (string, error) {
	vm, err := d.api.GetVM(ctx, instanceID)
	if err != nil {
		if errors.Is(err, errNotFound) {
			return "", nil
		}
		return "", driverErr("get virtual machine: %s", err)
	}
	switch provisioningState(vm) {
	case "Succeeded":
		return tag(vm.Tags, tlsServerNameTagKey), nil
	case "Failed":
		return "", driverErr("virtual machine %s failed to provision", instanceID)
	default:
		return "", nil
	}
}

// Drain shuts the VM down gracefully (its container gets SIGTERM from
// Docker as the OS stops), waiting at most drainTimeout. A VM that no
// longer exists has nothing to drain.
func (d *Driver) Drain(ctx context.Context, instanceID string) error {
	vm, err := d.api.GetVM(ctx, instanceID)
	if err != nil {
		if errors.Is(err, errNotFound) {
			return nil
		}
		return driverErr("get virtual machine: %s", err)
	}
	if provisioningState(vm) == "Deleting" {
		return nil
	}
	powerCtx, cancel := context.WithTimeout(ctx, drainTimeout)
	defer cancel()
	if err := d.api.PowerOffVM(powerCtx, instanceID); err != nil && !errors.Is(err, errNotFound) {
		return driverErr("power off virtual machine %s: %s", instanceID, err)
	}
	return nil
}

// Destroy deletes the VM (taking its OS disk and interface with it), then
// its public IP, and returns the VM's TLS server name read beforehand.
// Each resource is deleted only once the one holding it is gone; running
// out of destroyTimeout first reports infraprovision.ErrStillDeleting, and
// a later call picks up where this one stopped.
func (d *Driver) Destroy(ctx context.Context, instanceID string) (string, error) {
	var tlsServerName string
	if vm, err := d.api.GetVM(ctx, instanceID); err == nil {
		tlsServerName = tag(vm.Tags, tlsServerNameTagKey)
	}
	deadline := time.Now().Add(destroyTimeout)
	lastStarted := ""
	for {
		done, started, err := d.deleteStep(ctx, instanceID)
		if err != nil {
			return "", &infraprovision.DriverError{Msg: err.Error()}
		}
		if done {
			return tlsServerName, nil
		}
		// Look again at once after starting a resource's deletion, which
		// Azure may have finished while accepting it -- but only once per
		// resource, so one slow to report Deleting is not asked to delete
		// in a tight loop.
		if started != "" && started != lastStarted {
			lastStarted = started
			continue
		}
		if time.Now().After(deadline) {
			return tlsServerName, fmt.Errorf("virtual machine %s and its network resources are still being deleted after %s: %w", instanceID, destroyTimeout, infraprovision.ErrStillDeleting)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}

// deleteStep starts deleting the first of VM, interface, public IP that
// still exists, unless its deletion is already under way. It reports
// whether all three are gone, and which resource it started deleting, if
// any.
func (d *Driver) deleteStep(ctx context.Context, name string) (done bool, started string, err error) {
	vm, err := d.api.GetVM(ctx, name)
	switch {
	case err == nil:
		if provisioningState(vm) != "Deleting" {
			started = "vm"
			if err := d.api.StartDeleteVM(ctx, name); err != nil && !errors.Is(err, errNotFound) {
				return false, "", fmt.Errorf("delete virtual machine: %w", err)
			}
		}
		return false, started, nil
	case !errors.Is(err, errNotFound):
		return false, "", fmt.Errorf("get virtual machine: %w", err)
	}
	nic, err := d.api.GetNIC(ctx, nicName(name))
	switch {
	case err == nil:
		if nic.Properties == nil || nic.Properties.ProvisioningState == nil || *nic.Properties.ProvisioningState != armnetwork.ProvisioningStateDeleting {
			started = "nic"
			if err := d.api.StartDeleteNIC(ctx, nicName(name)); err != nil && !errors.Is(err, errNotFound) {
				return false, "", fmt.Errorf("delete network interface: %w", err)
			}
		}
		return false, started, nil
	case !errors.Is(err, errNotFound):
		return false, "", fmt.Errorf("get network interface: %w", err)
	}
	ip, err := d.api.GetPublicIP(ctx, publicIPName(name))
	switch {
	case err == nil:
		if ip.Properties == nil || ip.Properties.ProvisioningState == nil || *ip.Properties.ProvisioningState != armnetwork.ProvisioningStateDeleting {
			started = "ip"
			if err := d.api.StartDeletePublicIP(ctx, publicIPName(name)); err != nil && !errors.Is(err, errNotFound) {
				return false, "", fmt.Errorf("delete public IP: %w", err)
			}
		}
		return false, started, nil
	case !errors.Is(err, errNotFound):
		return false, "", fmt.Errorf("get public IP: %w", err)
	}
	return true, "", nil
}

// Rekey restarts an aven on its VM with a new invitation (ADR-0073): Run
// Command rewrites the container's environment and launch script and
// restarts it, and karstd, seeing an invitation it did not enroll from,
// replaces its identity. Running it again with the same request restarts
// the same enrolled karstd. A VM that is gone is created again.
func (d *Driver) Rekey(ctx context.Context, instanceID, allocationID string, req infraprovision.CreateRequest) (infraprovision.Instance, error) {
	name := vmName(allocationID, infraprovision.WorkloadAven)
	if allocationID == "" || instanceID != name {
		return infraprovision.Instance{}, driverErr("%s is not allocation %s's aven virtual machine", instanceID, allocationID)
	}
	req.Workload = infraprovision.WorkloadAven
	if err := validateRequest(req); err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	vm, err := d.api.GetVM(ctx, name)
	if errors.Is(err, errNotFound) {
		return d.Create(ctx, allocationID, req)
	}
	if err != nil {
		return infraprovision.Instance{}, driverErr("get virtual machine: %s", err)
	}
	if state := provisioningState(vm); state != "Succeeded" {
		return infraprovision.Instance{}, driverErr("virtual machine %s is %s, not ready to re-key", name, strings.ToLower(state))
	}
	script, err := vmboot.AvenRekeyScript(req)
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	runCtx, cancel := context.WithTimeout(ctx, rekeyTimeout)
	defer cancel()
	output, err := d.api.RunShellScript(runCtx, name, script)
	if err != nil {
		return infraprovision.Instance{}, driverErr("restart the aven on %s: %s", name, err)
	}
	if !strings.Contains(output, vmboot.RekeyDone) {
		return infraprovision.Instance{}, driverErr("restart the aven on %s: the script did not finish: %s", name, strings.TrimSpace(output))
	}
	return infraprovision.Instance{ID: name}, nil
}

// imagePattern is what a container image reference may contain: it is
// written into a shell script, so anything else is refused.
var imagePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)

func validateRequest(req infraprovision.CreateRequest) error {
	if req.Workload == infraprovision.WorkloadAven {
		if req.Image == "" {
			return fmt.Errorf("an aven needs an image (ghcr.io/karst-net/karstd:<tag>)")
		}
		if req.Invitation == "" {
			return fmt.Errorf("an aven needs an invitation")
		}
	} else {
		if req.Image == "" {
			return fmt.Errorf("an image (ghcr.io/karst-net/karst-estavelle:<tag>) is required")
		}
		if req.Token == "" || req.ControlAPIBase == "" {
			return fmt.Errorf("an estavelle needs an enroll token and the control API base")
		}
	}
	if !imagePattern.MatchString(req.Image) {
		return fmt.Errorf("image %q is not a container image reference", req.Image)
	}
	return nil
}
