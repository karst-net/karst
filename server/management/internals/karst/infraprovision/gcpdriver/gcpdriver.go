// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package gcpdriver is the infraprovision.Driver implementation backing a
// GCP infrastructure connection (ADR-0067; GitHub issue #528). Like
// azuredriver, it launches both workloads -- an estavelle and an aven
// (ADR-0071) -- as one Linux VM per allocation: a Compute Engine instance
// running the release's container image under Docker, booted by cloud-init
// from the instance's user-data metadata (vmboot renders the same document
// for both clouds).
//
// An allocation is a single instance, named deterministically from its ID
// (karst-estavelle-<id> or karst-aven-<id>), with an ephemeral external IP
// and a boot disk deleted with it, so teardown is one delete. The instance
// ID the driver hands back is "<zone>/<name>": an allocation stays
// reachable for teardown if the connection's launch zone changes later.
//
// The GCE metadata server reports an instance's external IP, so, unlike on
// Azure, nothing is reserved ahead of time: an estavelle's launch script
// reads its address from the metadata server and passes it as
// KARST_ADDRESS. An aven's launch script reads its invitation and image
// from two instance metadata keys on every start, so a re-key (ADR-0073) is
// a metadata update followed by a reset -- GCE has no Run Command.
//
// The instance runs with no service account: nothing on it calls a GCP
// API. Its network tag (karst-estavelle or karst-aven) is what the
// firewall rules in docs/operations/aven-allocation.md target.
package gcpdriver

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"cloud.google.com/go/compute/apiv1/computepb"
	"google.golang.org/protobuf/proto"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
	"github.com/netbirdio/netbird/management/internals/karst/infraprovision/vmboot"
)

// Labels on every instance, and the metadata keys the driver writes.
// Label values may not contain dots, so the TLS server name is metadata.
const (
	poolLabel        = "karst-pool"
	workloadLabel    = "karst-workload"
	userDataKey      = "user-data"
	tlsServerNameKey = "karst-tls-server-name"
	invitationKey    = "karst-invitation"
	imageKey         = "karst-image"

	tlsServerNameSuffix = "gcp.karst.internal"
)

// DefaultImage is the boot image used when the connection's launch defaults
// name none: Ubuntu LTS, which runs cloud-init from user-data and packages
// Docker as docker.io.
const DefaultImage = "projects/ubuntu-os-cloud/global/images/family/ubuntu-2404-lts-amd64"

// metadataFetch is vmboot's Fetch for the GCE metadata server.
const metadataFetch = `curl -fsS -H 'Metadata-Flavor: Google' "http://metadata.google.internal/computeMetadata/v1/instance/$1"`

var bootOptions = vmboot.Options{
	Fetch:          metadataFetch,
	PublicIPPath:   "network-interfaces/0/access-configs/0/external-ip",
	InvitationPath: "attributes/" + invitationKey,
	ImagePath:      "attributes/" + imageKey,
}

// Bounded waits, so one call never holds the reconciliation tick for long.
var (
	createTimeout  = 90 * time.Second
	drainTimeout   = 120 * time.Second
	destroyTimeout = 120 * time.Second
	rekeyTimeout   = 120 * time.Second
)

// LaunchDefaults is the instance shape every Create uses; infraconnections
// fills it from the connection's launch defaults.
type LaunchDefaults struct {
	// Project is the connection's GCP project, from its secret.
	Project string
	// Zone is where instances are created, e.g. us-central1-a.
	Zone string
	// MachineType is a machine type name, e.g. e2-small.
	MachineType string
	// Image is a boot image or image family path; empty means
	// DefaultImage. It must run cloud-init from user-data and offer Docker
	// as the docker.io package.
	Image string
	// Network is a VPC network name or path; empty means the project's
	// default network. Ignored when Subnetwork is set.
	Network string
	// Subnetwork is a subnetwork name (in Zone's region) or path; empty
	// lets GCE pick the network's subnetwork in Zone's region, which only
	// an auto-mode network has.
	Subnetwork string
}

// operation is a started GCE operation.
type operation interface {
	Wait(ctx context.Context) error
}

// cloudAPI is every Compute Engine call this driver makes, narrowed so
// tests can fake it. A missing instance is reported as errNotFound.
type cloudAPI interface {
	Get(ctx context.Context, zone, name string) (*computepb.Instance, error)
	Insert(ctx context.Context, zone string, instance *computepb.Instance) (operation, error)
	Stop(ctx context.Context, zone, name string) (operation, error)
	Delete(ctx context.Context, zone, name string) (operation, error)
	SetMetadata(ctx context.Context, zone, name string, metadata *computepb.Metadata) (operation, error)
	Reset(ctx context.Context, zone, name string) (operation, error)
}

var (
	errNotFound      = errors.New("not found")
	errAlreadyExists = errors.New("already exists")
	// errNotReady is GCE refusing an operation on an instance another
	// operation (a delete, a stop) is still working on.
	errNotReady = errors.New("resource not ready")
)

// Driver implements infraprovision.Driver and infraprovision.Rekeyer
// against one project.
type Driver struct {
	api      cloudAPI
	defaults LaunchDefaults
}

var (
	_ infraprovision.Driver  = (*Driver)(nil)
	_ infraprovision.Rekeyer = (*Driver)(nil)
)

func instanceName(allocationID string, workload infraprovision.Workload) string {
	if workload == infraprovision.WorkloadAven {
		return "karst-aven-" + allocationID
	}
	return "karst-estavelle-" + allocationID
}

func workloadName(w infraprovision.Workload) string {
	if w == infraprovision.WorkloadAven {
		return "aven"
	}
	return "estavelle"
}

// splitID parses an instance ID, "<zone>/<name>".
func splitID(instanceID string) (zone, name string, err error) {
	zone, name, ok := strings.Cut(instanceID, "/")
	if !ok || zone == "" || name == "" || strings.Contains(name, "/") {
		return "", "", driverErr("%q is not a <zone>/<name> instance ID", instanceID)
	}
	return zone, name, nil
}

func driverErr(format string, args ...any) error {
	return &infraprovision.DriverError{Msg: fmt.Sprintf(format, args...)}
}

func metadataValue(instance *computepb.Instance, key string) string {
	for _, item := range instance.GetMetadata().GetItems() {
		if item.GetKey() == key {
			return item.GetValue()
		}
	}
	return ""
}

// waitBounded waits for op at most timeout. A wait that ran out reports
// timedOut rather than an error: the operation carries on without us.
func waitBounded(ctx context.Context, op operation, timeout time.Duration) (timedOut bool, err error) {
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	err = op.Wait(waitCtx)
	if err != nil && ctx.Err() == nil && errors.Is(waitCtx.Err(), context.DeadlineExceeded) {
		return true, nil
	}
	return false, err
}

// Create inserts allocationID's instance, or returns the one a previous
// call already inserted. It waits (at most createTimeout) for GCE to accept
// the instance, so a quota or configuration error fails the allocation
// now; TLSServerName reports the instance once it is running.
func (d *Driver) Create(ctx context.Context, allocationID string, req infraprovision.CreateRequest) (infraprovision.Instance, error) {
	if err := d.defaults.validate(); err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	name := instanceName(allocationID, req.Workload)
	id := d.defaults.Zone + "/" + name
	existing, err := d.api.Get(ctx, d.defaults.Zone, name)
	switch {
	case err == nil:
		return infraprovision.Instance{ID: id, TLSServerName: metadataValue(existing, tlsServerNameKey)}, nil
	case !errors.Is(err, errNotFound):
		return infraprovision.Instance{}, driverErr("get instance: %s", err)
	}
	if err := validateRequest(req); err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	var tlsServerName string
	if req.Workload != infraprovision.WorkloadAven {
		tlsServerName = infraprovision.TLSServerNameFor(allocationID, req.Token, tlsServerNameSuffix)
	}
	instance, err := d.buildInstance(name, allocationID, tlsServerName, req)
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	op, err := d.api.Insert(ctx, d.defaults.Zone, instance)
	if errors.Is(err, errAlreadyExists) {
		// Inserted by a concurrent call since the Get above.
		return infraprovision.Instance{ID: id, TLSServerName: tlsServerName}, nil
	}
	if err != nil {
		return infraprovision.Instance{}, driverErr("create instance: %s", err)
	}
	if _, err := waitBounded(ctx, op, createTimeout); err != nil {
		return infraprovision.Instance{}, driverErr("create instance %s: %s", name, err)
	}
	return infraprovision.Instance{ID: id, TLSServerName: tlsServerName}, nil
}

// buildInstance is the instance resource: the launch defaults' machine
// type and image, a boot disk deleted with it, one interface with an
// ephemeral external IP, and the metadata its launch script reads.
func (d *Driver) buildInstance(name, allocationID, tlsServerName string, req infraprovision.CreateRequest) (*computepb.Instance, error) {
	aven := req.Workload == infraprovision.WorkloadAven
	var userData string
	var err error
	items := []*computepb.Items{}
	if aven {
		userData, err = vmboot.AvenCloudConfig(req, bootOptions)
		items = append(items,
			&computepb.Items{Key: proto.String(invitationKey), Value: proto.String(req.Invitation)},
			&computepb.Items{Key: proto.String(imageKey), Value: proto.String(req.Image)})
	} else {
		userData, err = vmboot.EstavelleCloudConfig(req, tlsServerName, bootOptions)
		items = append(items, &computepb.Items{Key: proto.String(tlsServerNameKey), Value: proto.String(tlsServerName)})
	}
	if err != nil {
		return nil, err
	}
	items = append(items, &computepb.Items{Key: proto.String(userDataKey), Value: proto.String(userData)})

	image := d.defaults.Image
	if image == "" {
		image = DefaultImage
	}
	nic := &computepb.NetworkInterface{
		AccessConfigs: []*computepb.AccessConfig{{
			Name: proto.String("External NAT"),
			Type: proto.String(computepb.AccessConfig_ONE_TO_ONE_NAT.String()),
		}},
	}
	if d.defaults.Subnetwork != "" {
		nic.Subnetwork = proto.String(subnetworkPath(d.defaults.Subnetwork, d.defaults.Zone))
	} else {
		nic.Network = proto.String(networkPath(d.defaults.Network))
	}
	return &computepb.Instance{
		Name:         proto.String(name),
		MachineType:  proto.String("zones/" + d.defaults.Zone + "/machineTypes/" + d.defaults.MachineType),
		CanIpForward: proto.Bool(aven),
		Labels:       map[string]string{poolLabel: allocationID, workloadLabel: workloadName(req.Workload)},
		Tags:         &computepb.Tags{Items: []string{"karst-" + workloadName(req.Workload)}},
		Metadata:     &computepb.Metadata{Items: items},
		Disks: []*computepb.AttachedDisk{{
			Boot:             proto.Bool(true),
			AutoDelete:       proto.Bool(true),
			InitializeParams: &computepb.AttachedDiskInitializeParams{SourceImage: proto.String(image)},
		}},
		NetworkInterfaces: []*computepb.NetworkInterface{nic},
	}, nil
}

// networkPath turns a bare network name into the project-relative path
// GCE takes; a path is used as given.
func networkPath(network string) string {
	switch {
	case network == "":
		return "global/networks/default"
	case strings.Contains(network, "/"):
		return network
	default:
		return "global/networks/" + network
	}
}

// subnetworkPath turns a bare subnetwork name into a path in zone's
// region; a path is used as given.
func subnetworkPath(subnetwork, zone string) string {
	if strings.Contains(subnetwork, "/") {
		return subnetwork
	}
	return "regions/" + RegionOf(zone) + "/subnetworks/" + subnetwork
}

// RegionOf is zone's region: us-central1 for us-central1-a.
func RegionOf(zone string) string {
	if i := strings.LastIndex(zone, "-"); i > 0 {
		return zone[:i]
	}
	return zone
}

var (
	zonePattern        = regexp.MustCompile(`^[a-z]+-[a-z]+[0-9]+-[a-z]$`)
	machineTypePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	resourcePattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	pathPattern        = regexp.MustCompile(`^(https://www\.googleapis\.com/compute/v1/)?(projects/[a-z0-9.:-]+/)?(global|regions/[a-z0-9-]+)/[a-zA-Z]+/[a-z0-9-]+(/[a-z0-9-]+)?$`)
	imagePathPattern   = regexp.MustCompile(`^(https://www\.googleapis\.com/compute/v1/)?(projects/[a-z0-9.:-]+/)?global/images/(family/)?[a-z0-9-]+$`)
)

// ValidateZone, ValidateMachineType, ValidateImage, ValidateNetwork and
// ValidateSubnetwork check one launch-defaults field's shape (not that it
// exists), for infraconnections to refuse a typo when it is entered.
func ValidateZone(zone string) error {
	if !zonePattern.MatchString(zone) {
		return fmt.Errorf("zone %q is not a GCE zone name such as us-central1-a", zone)
	}
	return nil
}

func ValidateMachineType(machineType string) error {
	if !machineTypePattern.MatchString(machineType) {
		return fmt.Errorf("machine type %q is not a GCE machine type name such as e2-small", machineType)
	}
	return nil
}

func ValidateImage(image string) error {
	if !imagePathPattern.MatchString(image) {
		return fmt.Errorf("image %q is not an image path such as %s", image, DefaultImage)
	}
	return nil
}

func ValidateNetwork(network string) error {
	if !resourcePattern.MatchString(network) && !(pathPattern.MatchString(network) && strings.Contains(network, "global/networks/")) {
		return fmt.Errorf("network %q is neither a network name nor a network path (projects/<project>/global/networks/<name>)", network)
	}
	return nil
}

func ValidateSubnetwork(subnetwork string) error {
	if !resourcePattern.MatchString(subnetwork) && !(pathPattern.MatchString(subnetwork) && strings.Contains(subnetwork, "/subnetworks/")) {
		return fmt.Errorf("subnetwork %q is neither a subnetwork name nor a subnetwork path (projects/<project>/regions/<region>/subnetworks/<name>)", subnetwork)
	}
	return nil
}

func (d LaunchDefaults) validate() error {
	var missing []string
	if d.Project == "" {
		missing = append(missing, "a project")
	}
	if d.Zone == "" {
		missing = append(missing, "a zone")
	}
	if d.MachineType == "" {
		missing = append(missing, "a machine type")
	}
	if len(missing) > 0 {
		return fmt.Errorf("this GCP connection's launch defaults need %s", strings.Join(missing, ", "))
	}
	return nil
}

// TLSServerName reports the instance's correlation label once it is
// running: "", nil while it is still starting or is gone, an error once it
// stopped. An aven's instance has no such label; the error is what
// avenalloc reads.
func (d *Driver) TLSServerName(ctx context.Context, instanceID string) (string, error) {
	zone, name, err := splitID(instanceID)
	if err != nil {
		return "", err
	}
	instance, err := d.api.Get(ctx, zone, name)
	if err != nil {
		if errors.Is(err, errNotFound) {
			return "", nil
		}
		return "", driverErr("get instance: %s", err)
	}
	switch status := instance.GetStatus(); status {
	case "RUNNING":
		return metadataValue(instance, tlsServerNameKey), nil
	case "", "PROVISIONING", "STAGING", "REPAIRING":
		return "", nil
	default:
		return "", driverErr("instance %s is %s", name, strings.ToLower(status))
	}
}

// Drain stops the instance (GCE shuts the guest down, and Docker gives its
// container SIGTERM), waiting at most drainTimeout. An instance that no
// longer exists has nothing to drain.
func (d *Driver) Drain(ctx context.Context, instanceID string) error {
	zone, name, err := splitID(instanceID)
	if err != nil {
		return err
	}
	op, err := d.api.Stop(ctx, zone, name)
	if errors.Is(err, errNotFound) || errors.Is(err, errNotReady) {
		// Gone, or already being stopped or deleted.
		return nil
	}
	if err != nil {
		return driverErr("stop instance %s: %s", name, err)
	}
	if _, err := waitBounded(ctx, op, drainTimeout); err != nil && !errors.Is(err, errNotFound) {
		return driverErr("stop instance %s: %s", name, err)
	}
	return nil
}

// Destroy deletes the instance (its boot disk and ephemeral IP go with it)
// and returns its TLS server name, read beforehand. Running out of
// destroyTimeout first reports infraprovision.ErrStillDeleting, as does
// an instance GCE is still busy deleting (or stopping): a later call
// deletes again.
func (d *Driver) Destroy(ctx context.Context, instanceID string) (string, error) {
	zone, name, err := splitID(instanceID)
	if err != nil {
		return "", err
	}
	instance, err := d.api.Get(ctx, zone, name)
	if errors.Is(err, errNotFound) {
		return "", nil
	}
	if err != nil {
		return "", driverErr("get instance: %s", err)
	}
	tlsServerName := metadataValue(instance, tlsServerNameKey)
	op, err := d.api.Delete(ctx, zone, name)
	if errors.Is(err, errNotFound) {
		return tlsServerName, nil
	}
	if errors.Is(err, errNotReady) {
		return tlsServerName, fmt.Errorf("instance %s is busy with another operation: %w", name, infraprovision.ErrStillDeleting)
	}
	if err != nil {
		return "", driverErr("delete instance %s: %s", name, err)
	}
	timedOut, err := waitBounded(ctx, op, destroyTimeout)
	switch {
	case timedOut:
		return tlsServerName, fmt.Errorf("instance %s is still being deleted after %s: %w", name, destroyTimeout, infraprovision.ErrStillDeleting)
	case err != nil && !errors.Is(err, errNotFound):
		return "", driverErr("delete instance %s: %s", name, err)
	}
	return tlsServerName, nil
}

// Rekey restarts an aven on its instance with a new invitation (ADR-0073):
// it writes the invitation and image to the instance's metadata and resets
// the instance, whose launch script reads both on every start; karstd,
// seeing an invitation it did not enroll from, replaces its identity. A
// reset keeps the instance's disk and external IP. Running it again with
// the same request restarts the same enrolled karstd. An instance that is
// gone is created again.
func (d *Driver) Rekey(ctx context.Context, instanceID, allocationID string, req infraprovision.CreateRequest) (infraprovision.Instance, error) {
	zone, name, err := splitID(instanceID)
	if err != nil {
		return infraprovision.Instance{}, err
	}
	if allocationID == "" || name != instanceName(allocationID, infraprovision.WorkloadAven) {
		return infraprovision.Instance{}, driverErr("%s is not allocation %s's aven instance", instanceID, allocationID)
	}
	req.Workload = infraprovision.WorkloadAven
	if err := validateRequest(req); err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	instance, err := d.api.Get(ctx, zone, name)
	if errors.Is(err, errNotFound) {
		return d.Create(ctx, allocationID, req)
	}
	if err != nil {
		return infraprovision.Instance{}, driverErr("get instance: %s", err)
	}
	if status := instance.GetStatus(); status != "RUNNING" {
		return infraprovision.Instance{}, driverErr("instance %s is %s, not ready to re-key", name, strings.ToLower(status))
	}
	metadata := withItems(instance.GetMetadata(), map[string]string{invitationKey: req.Invitation, imageKey: req.Image})
	op, err := d.api.SetMetadata(ctx, zone, name, metadata)
	if err != nil {
		return infraprovision.Instance{}, driverErr("set instance %s's metadata: %s", name, err)
	}
	if timedOut, err := waitBounded(ctx, op, rekeyTimeout); err != nil || timedOut {
		return infraprovision.Instance{}, driverErr("set instance %s's metadata: %s", name, waitFailure(err))
	}
	op, err = d.api.Reset(ctx, zone, name)
	if err != nil {
		return infraprovision.Instance{}, driverErr("reset instance %s: %s", name, err)
	}
	if timedOut, err := waitBounded(ctx, op, rekeyTimeout); err != nil || timedOut {
		return infraprovision.Instance{}, driverErr("reset instance %s: %s", name, waitFailure(err))
	}
	return infraprovision.Instance{ID: instanceID}, nil
}

func waitFailure(err error) string {
	if err == nil {
		return fmt.Sprintf("not finished after %s", rekeyTimeout)
	}
	return err.Error()
}

// withItems is metadata with set's keys replaced or added, keeping its
// fingerprint, which SetMetadata requires to match the current one.
func withItems(metadata *computepb.Metadata, set map[string]string) *computepb.Metadata {
	out := &computepb.Metadata{Fingerprint: metadata.Fingerprint}
	seen := map[string]bool{}
	for _, item := range metadata.GetItems() {
		value := item.GetValue()
		if v, ok := set[item.GetKey()]; ok {
			value, seen[item.GetKey()] = v, true
		}
		out.Items = append(out.Items, &computepb.Items{Key: proto.String(item.GetKey()), Value: proto.String(value)})
	}
	for _, key := range []string{invitationKey, imageKey} {
		if v, ok := set[key]; ok && !seen[key] {
			out.Items = append(out.Items, &computepb.Items{Key: proto.String(key), Value: proto.String(v)})
		}
	}
	return out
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
