// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package infraconnections stores admin-entered AWS/Azure/GCP/Kubernetes/
// Nomad/LXD credentials for the console's Settings page, and uses them to
// discover an account's enabled regions/local-zones/namespaces/datacenters/
// cluster-members for the Authorized Locations picker (cloudcatalog
// supplies the coordinates the cloud providers' own APIs don't return; a
// Kubernetes, Nomad, or LXD connection may instead carry an
// operator-declared point, since a private cluster/scheduler/hypervisor
// environment has no provider-supplied geography).
//
// This package was, until the "Infrastructure Connections" rename (issue
// #406), named cloudaccounts and covered only the three cloud providers. The
// rename is additive: the same database table/columns and row IDs are kept
// (see Account's gorm tags), and the pre-existing /cloud-accounts API routes
// (package karstapi) keep working unchanged -- see LegacyCreateRequest/
// LegacyResponse/DiscoveredRegion/DiscoverLegacy, which freeze that wire
// shape. The new, generalized CreateRequest/Response/DiscoveredResource/
// Discover is what /infrastructure-connections uses.
//
// ADR-0045 §6 says the control plane "must not gain cloud-account
// credentials as a side effect of this feature... A compromise of the
// control plane must not yield the ability to spend the operator's money."
// This package is a deliberate, scoped amendment to that boundary -- see
// docs/adr/0045-cost-aware-geographic-scaling-across-providers.md's
// addenda: 2026-10-19 for AWS/Azure/GCP, 2026-10-20 for AWS's
// EnableLocalZone, 2026-10-21 (two addenda) for the Infrastructure
// Connections rename plus Kubernetes, then Nomad, and 2026-10-24 for LXD.
// Three consequences follow directly from the ADR text:
//
//   - Mode exists so an operator can hand over read-only (status/discovery
//     only, can never place an order or create a workload) credentials and
//     keep read-write ones elsewhere, or out entirely.
//   - Storing ModeReadWrite here records intent for a future actuation
//     path, with exactly one narrow, named exception carved out ahead of
//     it: EnableLocalZone, which opts an AWS Local Zone's group into use
//     (ModifyAvailabilityZoneGroup) and nothing else -- no create/destroy
//     of a compute resource. Real create/destroy actuation is still
//     ADR-0045 §5/§7 Phase 2 (drivers, signed enrollment, a budget circuit
//     breaker) -- unbuilt, on purpose. Nothing in this package should grow
//     a further provisioning call without that phase's safeguards landing
//     first; EnableLocalZone is the one call the ADR's second addendum
//     deliberately lets through ahead of it, not a precedent for adding
//     more the same way.
//   - Status/LastValidatedAt/LastError record whether the last Discover
//     call succeeded, as a narrow, concrete fact -- not a generic
//     capability bitmask on the credential. ADR-0016 explicitly rejected a
//     capability-bitmask-on-a-credential design ("enforces scoping by
//     rule... a verifier remembered to check a mask"); this package follows
//     that lesson by keeping Mode and Status as the only two capability-
//     adjacent fields, both narrow and both already reasoned about above.
//
// The issue that drove this generalization (#406) also asks to stay within
// ADR-0056's four component families: this package belongs to "control
// services" in that ADR's terms (it explicitly names "transport
// discovery/credentials" there), and Kubernetes/Nomad/LXD/Compose adapters
// are integrations, not new component families -- see the ADR-0045
// addendum.
package infraconnections

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/rs/xid"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/karst/egress"
	"github.com/netbirdio/netbird/management/internals/karst/geo"
	"github.com/netbirdio/netbird/util/crypt"
)

var (
	ErrNoAccount          = errors.New("cloud accounts: account scope missing")
	ErrNotFound           = errors.New("cloud accounts: not found")
	ErrEncryptionRequired = errors.New("cloud accounts: the server has no data-store encryption key configured -- cloud credentials cannot be stored unencrypted")
	// ErrCredentialsRejected means the provider itself rejected the stored
	// secret (expired/revoked/wrong keys) -- a precondition on this
	// connection's own state, not a Karst server fault, so handlers should
	// surface it as a 4xx rather than let it fall through to a generic
	// "internal server error" (see discoverAWS).
	ErrCredentialsRejected = errors.New("cloud accounts: the provider rejected the stored credentials")
	ErrInvalid             = errors.New("cloud accounts: invalid request")
	// ErrUnsupportedType means ActuationDriver was asked to actuate a
	// connection whose Type has no infraprovision.Driver implementation
	// registered yet -- see SupportsActuation and ADR-0067. Distinct from
	// ErrInvalid so a caller (estavellealloc.Store.Create) can give a clearer,
	// type-naming message than ErrInvalid's generic one.
	ErrUnsupportedType = errors.New("cloud accounts: this connection type does not support estavelle allocation yet")
)

// Type identifies what kind of infrastructure a connection authenticates
// to. The legacy /cloud-accounts surface only ever sees the first three --
// every later type can only be created/listed/discovered through
// /infrastructure-connections (see LegacyCreateRequest.toCreateRequest and
// IsLegacy, which the handler-level filtering in package karstapi calls
// rather than naming each non-legacy type itself).
//
// Kept as an explicit case list (here, in Valid, and in every switch over
// Type in this package) rather than a set, so adding a type is a small,
// local diff rather than a design change -- TypeNomad was the second time
// this paid off, TypeLXD the third.
type Type string

const (
	TypeAWS        Type = "aws"
	TypeAzure      Type = "azure"
	TypeGCP        Type = "gcp"
	TypeKubernetes Type = "kubernetes"
	TypeNomad      Type = "nomad"
	TypeLXD        Type = "lxd"
)

func (t Type) Valid() bool {
	return t == TypeAWS || t == TypeAzure || t == TypeGCP || t == TypeKubernetes || t == TypeNomad || t == TypeLXD
}

// SupportsActuation reports whether t has a registered
// infraprovision.Driver implementation at all -- a static, credential-
// free fact, never an API call, so estavellealloc.Store.Create can check it
// inside its own transaction without violating ADR-0058's "no provider
// call inside a transaction" rule (ADR-0067). TypeLXD has no driver yet;
// see ActuationDriver and ADR-0067's "v1 driver scope" for why. TypeAzure
// gained one in GitHub issue #527, TypeGCP in #528.
func (t Type) SupportsActuation() bool {
	return t == TypeAWS || t == TypeNomad || t == TypeKubernetes || t == TypeAzure || t == TypeGCP
}

// IsLegacy reports whether t is one of the three types the /cloud-accounts
// surface understands. Exported so callers outside this package (the
// handler-level filtering in package karstapi) can exclude every
// non-legacy type without naming each one -- see Type's own doc comment.
func (t Type) IsLegacy() bool {
	return t == TypeAWS || t == TypeAzure || t == TypeGCP
}

// Mode says what a credential may be used for. ModeReadOnly stays
// discovery-only, provably incapable of actuating anything. ModeReadWrite
// may additionally drive an ADR-0063 estavelle allocation against this
// connection's own LaunchDefaults (ADR-0045's 2026-11-04 addendum) -- but
// only once those defaults are set; a read_write connection with no launch
// defaults configured yet is not distinguishable in behavior from
// read_only until an admin sets them.
type Mode string

const (
	ModeReadOnly  Mode = "read_only"
	ModeReadWrite Mode = "read_write"
)

func (m Mode) Valid() bool {
	return m == ModeReadOnly || m == ModeReadWrite
}

// Status is the outcome of the most recent Discover/DiscoverLegacy call for
// a connection -- empty until the first such call completes. A narrow,
// concrete fact, not a capability matrix; see the package doc comment.
type Status string

const (
	StatusUnknown Status = ""
	StatusOK      Status = "ok"
	StatusError   Status = "error"
)

type accountContextKey struct{}

func WithAccount(ctx context.Context, accountID string) context.Context {
	return context.WithValue(ctx, accountContextKey{}, accountID)
}

func accountFromContext(ctx context.Context) (string, error) {
	accountID, _ := ctx.Value(accountContextKey{}).(string)
	if accountID == "" {
		return "", ErrNoAccount
	}
	return accountID, nil
}

// Account is one admin-entered infrastructure connection. Secret is a
// type-shaped JSON blob -- see awsSecret/azureSecret/gcpSecret/
// kubernetesSecret in aws.go/azure.go/gcp.go/kubernetes.go -- encrypted at
// rest and never serialized back to the console.
//
// Type keeps the pre-rename "provider" column name via its gorm tag --
// AutoMigrate matches on the tag, not the Go field name, so this rename
// needs no data migration and no column is orphaned. Lat/Lon/LocationLabel
// and Status/LastValidatedAt/LastError are new, nullable columns: existing
// rows get zero values for them, which is exactly "no declared location"/
// "not yet validated".
//
// LaunchRegion/LaunchClusterARN/LaunchExecutionRoleARN/LaunchCPU/
// LaunchMemory/LaunchLogGroup/LaunchSubnetID/LaunchSecurityGroupIDs
// (ADR-0045's 2026-11-04 addendum; ADR-0067's CloudFormation actuation
// path) are the AWS launch shape ADR-0063's reconciliation loop actuates a
// named estavelle allocation against -- set once here, in Settings, never
// by an allocation request itself. Meaningful only for Type TypeAWS, Mode
// ModeReadWrite; zero value on every other row, including pre-existing
// ones, which is exactly "no launch defaults configured yet". This
// actuates as an ECS Fargate Spot service (cloudformationdriver), not an
// EC2 instance: there is no AMI id here, since an allocation's own
// desired/running image already supplies a real
// ghcr.io/karst-net/karst-estavelle:<tag> reference (every release
// publishes one), and no instance type either -- Fargate sizes a task by
// Cpu/Memory instead, which is why this needs a cluster and a task
// execution role neither an EC2-based mechanism would.
//
// LaunchNomadJobID/LaunchNomadDatacenter (ADR-0067) are the Nomad analog:
// a pre-registered, parameterized job this connection dispatches an estavelle
// instance from, plus an optional datacenter passed through as dispatch
// Meta. Meaningful only for Type TypeNomad, Mode ModeReadWrite, the same
// gating the AWS fields already follow. LaunchNomadAvenJobID is the second
// parameterized job an aven allocation dispatches (ADR-0071) -- karstd with
// NET_ADMIN and /dev/net/tun rather than karst-estavelle; empty means the
// connection launches no avens.
//
// LaunchKubernetesNamespace/LaunchKubernetesImage/LaunchKubernetesCPU/
// LaunchKubernetesMemory/LaunchKubernetesServiceAccount (ADR-0067) are the
// Kubernetes analog: unlike Nomad, there is no pre-registered job to
// dispatch -- this driver builds the Pod itself, so its shape (image,
// a single CPU/memory figure used as both request and limit, an optional
// service account) is launch-defaults data the same way AMI/instance-type
// is for AWS. LaunchKubernetesStorageClass is the StorageClass of an aven's
// state volume (empty: the cluster's default); LaunchKubernetesPrivilegedAven
// opts avens back into a privileged forwarding init container and the node's
// /dev/net/tun. Meaningful only for Type TypeKubernetes, Mode ModeReadWrite.
//
// LaunchAzure* (GitHub issue #527) are the Azure analog: azuredriver creates
// one Linux VM per allocation, estavelle or aven, in LaunchAzureResourceGroup
// and LaunchAzureLocation, of size LaunchAzureVMSize, from image
// LaunchAzureImage (empty: azuredriver.DefaultImage), joined to
// LaunchAzureSubnetID with an optional LaunchAzureNetworkSecurityGroupID on
// its interface and an optional LaunchAzureSSHPublicKey for its karst user.
// Meaningful only for Type TypeAzure, Mode ModeReadWrite.
//
// LaunchGCP* (GitHub issue #528) are the GCP analog: gcpdriver creates one
// Compute Engine instance per allocation in LaunchGCPZone, of machine type
// LaunchGCPMachineType, from image LaunchGCPImage (empty:
// gcpdriver.DefaultImage), on LaunchGCPSubnetwork, or else LaunchGCPNetwork
// (empty: the project's default network). The project is the secret's.
// Meaningful only for Type TypeGCP, Mode ModeReadWrite.
type Account struct {
	ID                             string `gorm:"primaryKey"`
	AccountID                      string `gorm:"index"`
	Type                           Type   `gorm:"column:provider"`
	Mode                           Mode
	Label                          string
	Secret                         string
	CreatedAt                      time.Time
	Lat                            *float64
	Lon                            *float64
	LocationLabel                  string
	Status                         Status
	LastValidatedAt                *time.Time
	LastError                      string
	LaunchRegion                   string   `gorm:"column:launch_region"`
	LaunchClusterARN               string   `gorm:"column:launch_cluster_arn"`
	LaunchExecutionRoleARN         string   `gorm:"column:launch_execution_role_arn"`
	LaunchCPU                      string   `gorm:"column:launch_cpu"`
	LaunchMemory                   string   `gorm:"column:launch_memory"`
	LaunchLogGroup                 string   `gorm:"column:launch_log_group"`
	LaunchSubnetID                 string   `gorm:"column:launch_subnet_id"`
	LaunchSecurityGroupIDs         []string `gorm:"column:launch_security_group_ids;serializer:json"`
	LaunchPullCredentialsSecretARN string   `gorm:"column:launch_pull_credentials_secret_arn"`
	LaunchComputeType              string   `gorm:"column:launch_compute_type"`
	LaunchEc2CapacityProvider      string   `gorm:"column:launch_ec2_capacity_provider"`
	// LaunchLocation is where LaunchSubnetID actually is: its region for a
	// regular availability zone (us-west-2), or its zone group for a Local
	// Zone (us-west-2-den-1) -- the same codes an allocation's location
	// uses. Derived from the subnet, never set by hand (GitHub issue #607):
	// LaunchRegion alone cannot tell a Local Zone from its parent region.
	// Empty means not resolved yet, and allocations are then not checked
	// against it.
	LaunchLocation string `gorm:"column:launch_location"`
	// Placements are this connection's AWS placements (ADR-0072), filled by
	// List and get; not a column.
	Placements                        []Placement `gorm:"-"`
	LaunchNomadJobID                  string      `gorm:"column:launch_nomad_job_id"`
	LaunchNomadDatacenter             string      `gorm:"column:launch_nomad_datacenter"`
	LaunchNomadAvenJobID              string      `gorm:"column:launch_nomad_aven_job_id"`
	LaunchKubernetesNamespace         string      `gorm:"column:launch_kubernetes_namespace"`
	LaunchKubernetesImage             string      `gorm:"column:launch_kubernetes_image"`
	LaunchKubernetesCPU               string      `gorm:"column:launch_kubernetes_cpu"`
	LaunchKubernetesMemory            string      `gorm:"column:launch_kubernetes_memory"`
	LaunchKubernetesServiceAccount    string      `gorm:"column:launch_kubernetes_service_account"`
	LaunchKubernetesStorageClass      string      `gorm:"column:launch_kubernetes_storage_class"`
	LaunchKubernetesPrivilegedAven    bool        `gorm:"column:launch_kubernetes_privileged_aven"`
	LaunchAzureResourceGroup          string      `gorm:"column:launch_azure_resource_group"`
	LaunchAzureLocation               string      `gorm:"column:launch_azure_location"`
	LaunchAzureVMSize                 string      `gorm:"column:launch_azure_vm_size"`
	LaunchAzureImage                  string      `gorm:"column:launch_azure_image"`
	LaunchAzureSubnetID               string      `gorm:"column:launch_azure_subnet_id"`
	LaunchAzureNetworkSecurityGroupID string      `gorm:"column:launch_azure_network_security_group_id"`
	LaunchAzureSSHPublicKey           string      `gorm:"column:launch_azure_ssh_public_key"`
	LaunchGCPZone                     string      `gorm:"column:launch_gcp_zone"`
	LaunchGCPMachineType              string      `gorm:"column:launch_gcp_machine_type"`
	LaunchGCPImage                    string      `gorm:"column:launch_gcp_image"`
	LaunchGCPNetwork                  string      `gorm:"column:launch_gcp_network"`
	LaunchGCPSubnetwork               string      `gorm:"column:launch_gcp_subnetwork"`
}

func (Account) TableName() string { return "karst_cloud_accounts" }

// AllocationReferenceChecker lets Delete refuse to remove a connection a
// live ADR-0063 estavelle allocation still depends on, without this package
// importing estavellealloc -- estavellealloc already imports infraconnections the
// other way, for its own Create's reverse validation, so the dependency
// has to run through a narrow interface instead. nil (the default) means
// "nothing wired yet": Delete behaves exactly as it did before this
// existed. Wired once, at boot, by SetAllocationReferenceChecker.
type AllocationReferenceChecker interface {
	// HasNonTerminalAllocations reports whether accountID has any
	// estavelle allocation referencing connectionID that is not yet fully
	// deprovisioned. accountID is passed explicitly rather than carried on
	// ctx: estavellealloc's own WithAccount uses a different, unexported
	// context key than this package's, so ctx alone cannot carry it across
	// the package boundary.
	HasNonTerminalAllocations(ctx context.Context, accountID, connectionID string) (bool, error)
}

// LegacyResponse is byte-for-byte what this package used to serialize as
// cloudaccounts.Response, before the rename -- the /cloud-accounts routes
// keep emitting exactly this, deprecated but unchanged.
type LegacyResponse struct {
	ID        string    `json:"id"`
	Provider  Type      `json:"provider"`
	Mode      Mode      `json:"mode"`
	Label     string    `json:"label,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

func (a *Account) ToLegacyResponse() LegacyResponse {
	return LegacyResponse{ID: a.ID, Provider: a.Type, Mode: a.Mode, Label: a.Label, CreatedAt: a.CreatedAt}
}

// Response is the generalized /infrastructure-connections wire shape.
type Response struct {
	ID                                string     `json:"id"`
	Type                              Type       `json:"type"`
	Mode                              Mode       `json:"mode"`
	Label                             string     `json:"label,omitempty"`
	CreatedAt                         time.Time  `json:"created_at"`
	Lat                               *float64   `json:"lat,omitempty"`
	Lon                               *float64   `json:"lon,omitempty"`
	LocationLabel                     string     `json:"location_label,omitempty"`
	Status                            Status     `json:"status,omitempty"`
	LastValidatedAt                   *time.Time `json:"last_validated_at,omitempty"`
	LastError                         string     `json:"last_error,omitempty"`
	LaunchRegion                      string     `json:"launch_region,omitempty"`
	LaunchClusterARN                  string     `json:"launch_cluster_arn,omitempty"`
	LaunchExecutionRoleARN            string     `json:"launch_execution_role_arn,omitempty"`
	LaunchCPU                         string     `json:"launch_cpu,omitempty"`
	LaunchMemory                      string     `json:"launch_memory,omitempty"`
	LaunchLogGroup                    string     `json:"launch_log_group,omitempty"`
	LaunchSubnetID                    string     `json:"launch_subnet_id,omitempty"`
	LaunchSecurityGroupIDs            []string   `json:"launch_security_group_ids,omitempty"`
	LaunchPullCredentialsSecretARN    string     `json:"launch_pull_credentials_secret_arn,omitempty"`
	LaunchComputeType                 string     `json:"launch_compute_type,omitempty"`
	LaunchEc2CapacityProvider         string     `json:"launch_ec2_capacity_provider,omitempty"`
	LaunchLocation                    string     `json:"launch_location,omitempty"`
	LaunchNomadJobID                  string     `json:"launch_nomad_job_id,omitempty"`
	LaunchNomadDatacenter             string     `json:"launch_nomad_datacenter,omitempty"`
	LaunchNomadAvenJobID              string     `json:"launch_nomad_aven_job_id,omitempty"`
	LaunchKubernetesNamespace         string     `json:"launch_kubernetes_namespace,omitempty"`
	LaunchKubernetesImage             string     `json:"launch_kubernetes_image,omitempty"`
	LaunchKubernetesCPU               string     `json:"launch_kubernetes_cpu,omitempty"`
	LaunchKubernetesMemory            string     `json:"launch_kubernetes_memory,omitempty"`
	LaunchKubernetesServiceAccount    string     `json:"launch_kubernetes_service_account,omitempty"`
	LaunchKubernetesStorageClass      string     `json:"launch_kubernetes_storage_class,omitempty"`
	LaunchKubernetesPrivilegedAven    bool       `json:"launch_kubernetes_privileged_aven,omitempty"`
	LaunchAzureResourceGroup          string     `json:"launch_azure_resource_group,omitempty"`
	LaunchAzureLocation               string     `json:"launch_azure_location,omitempty"`
	LaunchAzureVMSize                 string     `json:"launch_azure_vm_size,omitempty"`
	LaunchAzureImage                  string     `json:"launch_azure_image,omitempty"`
	LaunchAzureSubnetID               string     `json:"launch_azure_subnet_id,omitempty"`
	LaunchAzureNetworkSecurityGroupID string     `json:"launch_azure_network_security_group_id,omitempty"`
	LaunchAzureSSHPublicKey           string     `json:"launch_azure_ssh_public_key,omitempty"`
	LaunchGCPZone                     string     `json:"launch_gcp_zone,omitempty"`
	LaunchGCPMachineType              string     `json:"launch_gcp_machine_type,omitempty"`
	LaunchGCPImage                    string     `json:"launch_gcp_image,omitempty"`
	LaunchGCPNetwork                  string     `json:"launch_gcp_network,omitempty"`
	LaunchGCPSubnetwork               string     `json:"launch_gcp_subnetwork,omitempty"`
	// SupportsAllocation mirrors Type.SupportsActuation() -- a derived,
	// read-only convenience so a console caller never has to duplicate
	// that type-list itself (ADR-0067).
	SupportsAllocation bool `json:"supports_allocation"`
	// AvenCapable reports whether control can launch an aven here: an AWS
	// connection needs a placement (any compute type: an aven is an EC2
	// instance of its own, #768), a Nomad connection an aven job ID, a Kubernetes connection a namespace,
	// an Azure or GCP connection complete launch defaults.
	AvenCapable bool `json:"aven_capable"`
	// Placements are the locations an AWS connection launches in (ADR-0072).
	Placements []PlacementResponse `json:"placements,omitempty"`
}

// avenCapable is true when ActuationDriver and the driver's aven path
// would both accept an aven launch (GitHub issue #631).
func (a *Account) avenCapable() bool {
	if !a.Type.SupportsActuation() {
		return false
	}
	switch a.Type {
	case TypeNomad:
		return a.LaunchNomadAvenJobID != ""
	case TypeKubernetes:
		return a.LaunchKubernetesNamespace != ""
	case TypeAzure:
		return a.azureLaunchDefaultsComplete()
	case TypeGCP:
		return a.gcpLaunchDefaultsComplete()
	case TypeAWS:
	default:
		return true
	}
	for _, p := range a.Placements {
		if p.AvenCapable() {
			return true
		}
	}
	return false
}

func placementResponses(placements []Placement) []PlacementResponse {
	if len(placements) == 0 {
		return nil
	}
	out := make([]PlacementResponse, len(placements))
	for i, p := range placements {
		out[i] = p.ToResponse()
	}
	return out
}

func (a *Account) ToResponse() Response {
	return Response{
		ID: a.ID, Type: a.Type, Mode: a.Mode, Label: a.Label, CreatedAt: a.CreatedAt,
		Lat: a.Lat, Lon: a.Lon, LocationLabel: a.LocationLabel,
		Status: a.Status, LastValidatedAt: a.LastValidatedAt, LastError: a.LastError,
		LaunchRegion: a.LaunchRegion, LaunchClusterARN: a.LaunchClusterARN, LaunchExecutionRoleARN: a.LaunchExecutionRoleARN,
		LaunchCPU: a.LaunchCPU, LaunchMemory: a.LaunchMemory, LaunchLogGroup: a.LaunchLogGroup,
		LaunchSubnetID: a.LaunchSubnetID, LaunchSecurityGroupIDs: a.LaunchSecurityGroupIDs,
		LaunchPullCredentialsSecretARN: a.LaunchPullCredentialsSecretARN,
		LaunchComputeType:              a.LaunchComputeType, LaunchEc2CapacityProvider: a.LaunchEc2CapacityProvider,
		LaunchNomadJobID: a.LaunchNomadJobID, LaunchNomadDatacenter: a.LaunchNomadDatacenter,
		LaunchNomadAvenJobID:      a.LaunchNomadAvenJobID,
		LaunchKubernetesNamespace: a.LaunchKubernetesNamespace, LaunchKubernetesImage: a.LaunchKubernetesImage,
		LaunchKubernetesCPU: a.LaunchKubernetesCPU, LaunchKubernetesMemory: a.LaunchKubernetesMemory,
		LaunchKubernetesServiceAccount: a.LaunchKubernetesServiceAccount,
		LaunchKubernetesStorageClass:   a.LaunchKubernetesStorageClass,
		LaunchKubernetesPrivilegedAven: a.LaunchKubernetesPrivilegedAven,
		LaunchAzureResourceGroup:       a.LaunchAzureResourceGroup, LaunchAzureLocation: a.LaunchAzureLocation,
		LaunchAzureVMSize: a.LaunchAzureVMSize, LaunchAzureImage: a.LaunchAzureImage,
		LaunchAzureSubnetID: a.LaunchAzureSubnetID, LaunchAzureNetworkSecurityGroupID: a.LaunchAzureNetworkSecurityGroupID,
		LaunchAzureSSHPublicKey: a.LaunchAzureSSHPublicKey,
		LaunchGCPZone:           a.LaunchGCPZone, LaunchGCPMachineType: a.LaunchGCPMachineType,
		LaunchGCPImage: a.LaunchGCPImage, LaunchGCPNetwork: a.LaunchGCPNetwork,
		LaunchGCPSubnetwork: a.LaunchGCPSubnetwork,
		SupportsAllocation:  a.Type.SupportsActuation(),
		LaunchLocation:      a.LaunchLocation,
		AvenCapable:         a.avenCapable(),
		Placements:          placementResponses(a.Placements),
	}
}

// LegacyCreateRequest is decoded by the /cloud-accounts POST handler --
// same wire shape (field "provider") as before the rename.
type LegacyCreateRequest struct {
	Provider Type            `json:"provider"`
	Mode     Mode            `json:"mode"`
	Label    string          `json:"label,omitempty"`
	Secret   json.RawMessage `json:"secret"`
}

// toCreateRequest refuses TypeKubernetes so a kubernetes-typed row can never
// be created through the legacy surface -- it can only ever come from
// /infrastructure-connections.
func (r LegacyCreateRequest) toCreateRequest() (CreateRequest, error) {
	if !r.Provider.IsLegacy() {
		return CreateRequest{}, fmt.Errorf("provider must be one of %q, %q, %q", TypeAWS, TypeAzure, TypeGCP)
	}
	return CreateRequest{Type: r.Provider, Mode: r.Mode, Label: r.Label, Secret: r.Secret}, nil
}

// CreateRequest is the generalized add-connection form. Secret is the raw,
// type-shaped credential object -- its exact fields depend on Type (see
// awsSecret/azureSecret/gcpSecret/kubernetesSecret). Lat/Lon/LocationLabel
// are an optional operator-declared location, meaningful for a type with no
// provider-supplied geography (Kubernetes today); both-or-neither.
type CreateRequest struct {
	Type          Type            `json:"type"`
	Mode          Mode            `json:"mode"`
	Label         string          `json:"label,omitempty"`
	Secret        json.RawMessage `json:"secret"`
	Lat           *float64        `json:"lat,omitempty"`
	Lon           *float64        `json:"lon,omitempty"`
	LocationLabel string          `json:"location_label,omitempty"`
}

func (r CreateRequest) validate() error {
	if !r.Type.Valid() {
		return fmt.Errorf("type must be one of %q, %q, %q, %q, %q", TypeAWS, TypeAzure, TypeGCP, TypeKubernetes, TypeNomad)
	}
	if !r.Mode.Valid() {
		return fmt.Errorf("mode must be %q or %q", ModeReadOnly, ModeReadWrite)
	}
	if len(r.Secret) == 0 {
		return fmt.Errorf("secret must not be empty")
	}
	if (r.Lat == nil) != (r.Lon == nil) {
		return fmt.Errorf("lat and lon must both be set or both omitted")
	}
	if r.Lat != nil {
		if err := geo.ValidLocation(*r.Lat, *r.Lon); err != nil {
			return err
		}
	}
	return validateSecretShape(r.Type, r.Secret)
}

type Store struct {
	db          *gorm.DB
	enc         *crypt.FieldEncrypt
	allocations AllocationReferenceChecker
	// egress limits where a tenant-supplied LXD, Nomad or Kubernetes
	// address may connect (see package egress); nil allows public
	// addresses only.
	egress *egress.Policy
	// subnetZone looks up a subnet's availability zone name -- awsSubnetZone,
	// except in tests.
	subnetZone func(ctx context.Context, rawSecret, region, subnetID string) (string, error)
}

// SetAllocationReferenceChecker wires Delete's cross-package reference
// check (see AllocationReferenceChecker's own doc comment). Called once,
// at boot (internals/karst/bootstrap), after both this Store and
// estavellealloc's own Store exist -- never from NewStore itself, so adding
// this dependency needed no change to NewStore's signature or any of its
// existing callers.
func (s *Store) SetAllocationReferenceChecker(checker AllocationReferenceChecker) {
	s.allocations = checker
}

// SetEgressPolicy sets which addresses an LXD, Nomad or Kubernetes
// connection may reach, for discovery and actuation alike (see package
// egress). Called once, at boot, from the operator's
// KARST_EGRESS_ALLOW_PRIVATE setting; the default allows public addresses
// only.
func (s *Store) SetEgressPolicy(policy *egress.Policy) {
	s.egress = policy
}

// NewStore migrates the table. enc must be non-nil -- see
// ErrEncryptionRequired -- the one deliberate hardening over the
// agentnetwork provider precedent this package otherwise mirrors.
func NewStore(db *gorm.DB, enc *crypt.FieldEncrypt) (*Store, error) {
	if db == nil {
		return nil, fmt.Errorf("cloud accounts: nil database")
	}
	if err := db.AutoMigrate(&Account{}, &Placement{}, &ApprovedImage{}); err != nil {
		return nil, fmt.Errorf("cloud accounts: migrate: %w", err)
	}
	if err := migrateLaunchDefaultsToPlacements(db); err != nil {
		return nil, fmt.Errorf("cloud accounts: migrate launch defaults to placements: %w", err)
	}
	return &Store{db: db, enc: enc, subnetZone: awsSubnetZone}, nil
}

// Create validates, encrypts, and stores a new connection.
func (s *Store) Create(ctx context.Context, req CreateRequest) (*Account, error) {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if s.enc == nil {
		return nil, ErrEncryptionRequired
	}
	if err := req.validate(); err != nil {
		return nil, err
	}
	encrypted, err := s.enc.Encrypt(string(req.Secret))
	if err != nil {
		return nil, fmt.Errorf("cloud accounts: encrypt secret: %w", err)
	}
	record := &Account{
		ID:            xid.New().String(),
		AccountID:     accountID,
		Type:          req.Type,
		Mode:          req.Mode,
		Label:         req.Label,
		Secret:        encrypted,
		CreatedAt:     time.Now().UTC(),
		Lat:           req.Lat,
		Lon:           req.Lon,
		LocationLabel: req.LocationLabel,
	}
	if err := s.db.WithContext(ctx).Create(record).Error; err != nil {
		return nil, fmt.Errorf("cloud accounts: create: %w", err)
	}
	return record, nil
}

// CreateLegacy is the /cloud-accounts POST handler's entry point -- see
// LegacyCreateRequest.toCreateRequest for why it can never create a
// TypeKubernetes row.
func (s *Store) CreateLegacy(ctx context.Context, req LegacyCreateRequest) (*Account, error) {
	converted, err := req.toCreateRequest()
	if err != nil {
		return nil, err
	}
	return s.Create(ctx, converted)
}

// List returns every connection for the account, secrets still encrypted --
// callers that only render Response/LegacyResponse never need to decrypt at
// all. Deliberately unfiltered by Type: the /cloud-accounts handler is
// responsible for filtering out TypeKubernetes rows before responding (see
// its own doc comment), since that is a wire-compatibility concern of that
// one route, not a property of the underlying store.
func (s *Store) List(ctx context.Context) ([]Account, error) {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	var rows []Account
	if err := s.db.WithContext(ctx).Where("account_id = ?", accountID).Order("created_at").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("cloud accounts: list: %w", err)
	}
	if err := s.attachPlacements(ctx, rows); err != nil {
		return nil, fmt.Errorf("cloud accounts: list placements: %w", err)
	}
	return rows, nil
}

// Delete removes a connection, scoped to the caller's account so one
// account can never delete another's row by guessing an id. Deliberately
// type-agnostic: unlike List/Create/Discover, delete never echoes the row's
// type back on the wire, so there is no legacy-schema compatibility concern
// to gate here. Refuses while an estavelle allocation (ADR-0063) still
// references this connection and has not finished deprovisioning -- see
// AllocationReferenceChecker; a nil checker (nothing wired yet) skips this
// check entirely, unchanged from before it existed.
func (s *Store) Delete(ctx context.Context, id string) error {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return err
	}
	if s.allocations != nil {
		inUse, err := s.allocations.HasNonTerminalAllocations(ctx, accountID, id)
		if err != nil {
			return fmt.Errorf("cloud accounts: checking estavelle allocation references: %w", err)
		}
		if inUse {
			return fmt.Errorf("%w: an estavelle or aven allocation still references this connection; deprovision it first, or forget it if its cloud is gone", ErrInvalid)
		}
	}
	result := s.db.WithContext(ctx).Where("account_id = ? AND id = ?", accountID, id).Delete(&Account{})
	if result.Error != nil {
		return fmt.Errorf("cloud accounts: delete: %w", result.Error)
	}
	if result.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateLaunchDefaultsRequest is Settings' own way to set or change the AWS
// launch shape (ADR-0063; ADR-0045's 2026-11-04 addendum) a named estavelle
// allocation actuates against -- deliberately separate from CreateRequest
// so an admin can change these without re-entering the connection's secret.
// Every field replaces the stored value, including to empty; there is no
// partial-update shape here, matching this package's other full-replace
// writes (Create itself never merges either).
type UpdateLaunchDefaultsRequest struct {
	Region           string   `json:"region,omitempty"`
	ClusterARN       string   `json:"cluster_arn,omitempty"`
	ExecutionRoleARN string   `json:"execution_role_arn,omitempty"`
	CPU              string   `json:"cpu,omitempty"`
	Memory           string   `json:"memory,omitempty"`
	LogGroup         string   `json:"log_group,omitempty"`
	SubnetID         string   `json:"subnet_id,omitempty"`
	SecurityGroupIDs []string `json:"security_group_ids,omitempty"`
	// PullCredentialsSecretARN is optional: an AWS Secrets Manager secret
	// ARN (holding {"username","password"}) the task execution role may
	// read to pull a private ghcr.io/karst-net/karst-estavelle image --
	// empty means an anonymous/public pull, unchanged from before this
	// field existed. The secret itself, and the execution role's
	// permission to read it, are provisioned out-of-band by
	// estavelle-launch-defaults.yaml -- this field only ever carries the
	// ARN through to the per-allocation instance stack.
	PullCredentialsSecretARN string `json:"pull_credentials_secret_arn,omitempty"`
	// ComputeType is "fargate" (the default) or "ec2". AWS Fargate is not
	// supported in Local Zones at all; "ec2" actuates against an EC2
	// capacity provider (estavelle-launch-defaults.yaml's own
	// Ec2CapacityProviderName output, named here by EC2CapacityProvider)
	// instead, for exactly that case.
	ComputeType string `json:"compute_type,omitempty"`
	// EC2CapacityProvider is required when ComputeType is "ec2",
	// meaningless (and left empty) for the default, fargate, path.
	EC2CapacityProvider string `json:"ec2_capacity_provider,omitempty"`
}

// UpdateLaunchDefaults sets this connection's AWS launch shape. Refused for
// any connection that is not currently a read-write AWS connection --
// launch defaults have no meaning on any other type/mode, and
// ActuationDriver (actuation.go) re-validates both anyway, so this is a
// clearer error at write time rather than the only check.
func (s *Store) UpdateLaunchDefaults(ctx context.Context, id string, req UpdateLaunchDefaultsRequest) (*Account, error) {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	var record Account
	if err := s.db.WithContext(ctx).Where("account_id = ? AND id = ?", accountID, id).First(&record).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("cloud accounts: get: %w", err)
	}
	if record.Type != TypeAWS || record.Mode != ModeReadWrite {
		return nil, fmt.Errorf("%w: launch defaults only apply to a read-write AWS connection", ErrInvalid)
	}
	// ADR-0072: this endpoint manages a connection's only placement.
	if count, err := s.countPlacements(ctx, record.ID); err != nil {
		return nil, fmt.Errorf("cloud accounts: count placements: %w", err)
	} else if count > 1 {
		return nil, fmt.Errorf("%w: this connection has %d placements -- change them under placements instead", ErrInvalid, count)
	}
	update := Account{
		LaunchRegion:                   req.Region,
		LaunchClusterARN:               req.ClusterARN,
		LaunchExecutionRoleARN:         req.ExecutionRoleARN,
		LaunchCPU:                      req.CPU,
		LaunchMemory:                   req.Memory,
		LaunchLogGroup:                 req.LogGroup,
		LaunchSubnetID:                 req.SubnetID,
		LaunchSecurityGroupIDs:         req.SecurityGroupIDs,
		LaunchPullCredentialsSecretARN: req.PullCredentialsSecretARN,
		LaunchComputeType:              req.ComputeType,
		LaunchEc2CapacityProvider:      req.EC2CapacityProvider,
	}
	// Cleared with the rest and re-resolved below: the subnet may have
	// changed, and a stale location would wrongly refuse or admit requests.
	err = s.db.WithContext(ctx).Model(&record).
		Select("LaunchRegion", "LaunchClusterARN", "LaunchExecutionRoleARN", "LaunchCPU", "LaunchMemory",
			"LaunchLogGroup", "LaunchSubnetID", "LaunchSecurityGroupIDs", "LaunchPullCredentialsSecretARN",
			"LaunchComputeType", "LaunchEc2CapacityProvider", "LaunchLocation").
		Updates(update).Error
	if err != nil {
		return nil, fmt.Errorf("cloud accounts: update launch defaults: %w", err)
	}
	record.LaunchRegion, record.LaunchClusterARN, record.LaunchExecutionRoleARN = update.LaunchRegion, update.LaunchClusterARN, update.LaunchExecutionRoleARN
	record.LaunchCPU, record.LaunchMemory, record.LaunchLogGroup = update.LaunchCPU, update.LaunchMemory, update.LaunchLogGroup
	record.LaunchSubnetID, record.LaunchSecurityGroupIDs = update.LaunchSubnetID, update.LaunchSecurityGroupIDs
	record.LaunchPullCredentialsSecretARN = update.LaunchPullCredentialsSecretARN
	record.LaunchComputeType, record.LaunchEc2CapacityProvider = update.LaunchComputeType, update.LaunchEc2CapacityProvider
	if err := s.replaceSolePlacement(ctx, &record, req); err != nil {
		return nil, fmt.Errorf("cloud accounts: update placement: %w", err)
	}
	record.LaunchLocation = s.resolveLaunchLocation(ctx, &record)
	return s.withPlacements(ctx, &record)
}

// resolveLaunchLocation looks up where record's launch subnet is and
// persists it as LaunchLocation, returning it. Best-effort: a connection
// whose lookup fails (no subnet yet, a permission or network error) keeps
// an empty LaunchLocation and is retried at the next boot's
// BackfillLaunchLocations; allocations against it are simply not checked
// against a location meanwhile, which is how every connection behaved
// before GitHub issue #607.
func (s *Store) resolveLaunchLocation(ctx context.Context, record *Account) string {
	if record.Type != TypeAWS || record.Mode != ModeReadWrite || record.LaunchSubnetID == "" || record.LaunchRegion == "" || s.enc == nil {
		return ""
	}
	secret, err := s.enc.Decrypt(record.Secret)
	if err != nil {
		log.WithContext(ctx).Warnf("karst: connection %s: cannot resolve its launch location: decrypt secret: %v", record.ID, err)
		return ""
	}
	zone, err := s.subnetZone(ctx, secret, record.LaunchRegion, record.LaunchSubnetID)
	if err != nil {
		log.WithContext(ctx).Warnf("karst: connection %s: cannot resolve its launch location from subnet %s: %v", record.ID, record.LaunchSubnetID, err)
		return ""
	}
	location := launchLocationFromZone(zone)
	if location == "" {
		log.WithContext(ctx).Warnf("karst: connection %s: subnet %s reports an unrecognized availability zone %q", record.ID, record.LaunchSubnetID, zone)
		return ""
	}
	if err := s.db.WithContext(ctx).Model(&Account{}).Where("account_id = ? AND id = ?", record.AccountID, record.ID).
		Update("launch_location", location).Error; err != nil {
		log.WithContext(ctx).Warnf("karst: connection %s: cannot record its launch location: %v", record.ID, err)
		return ""
	}
	// Key the unkeyed placement the legacy endpoint or the migration made
	// for this same subnet (ADR-0072). Fails only if the connection already
	// has a placement at that location, which then keeps serving it.
	if err := s.db.WithContext(ctx).Model(&Placement{}).
		Where("connection_id = ? AND location = '' AND subnet_id = ?", record.ID, record.LaunchSubnetID).
		Update("location", location).Error; err != nil {
		log.WithContext(ctx).Warnf("karst: connection %s: cannot key its placement as %s: %v", record.ID, location, err)
	}
	return location
}

// BackfillLaunchLocations resolves LaunchLocation for every read-write AWS
// connection that has launch defaults but no location yet -- connections
// configured before GitHub issue #607, or whose last lookup failed. One
// DescribeSubnets call per such connection; run once at boot, across all
// accounts.
func (s *Store) BackfillLaunchLocations(ctx context.Context) {
	var pending []Account
	if err := s.db.WithContext(ctx).
		Where("provider = ? AND mode = ? AND launch_subnet_id <> '' AND (launch_location IS NULL OR launch_location = '')", TypeAWS, ModeReadWrite).
		Find(&pending).Error; err != nil {
		log.WithContext(ctx).Warnf("karst: cannot list connections to backfill launch locations: %v", err)
		return
	}
	for i := range pending {
		if location := s.resolveLaunchLocation(ctx, &pending[i]); location != "" {
			log.WithContext(ctx).Infof("karst: connection %s launches in %s", pending[i].ID, location)
		}
	}
}

// UpdateNomadLaunchDefaultsRequest is Settings' own way to set or change
// the Nomad launch shape (ADR-0067) a named estavelle allocation actuates
// against -- the Nomad analog of UpdateLaunchDefaultsRequest, same
// full-replace semantics.
type UpdateNomadLaunchDefaultsRequest struct {
	JobID      string `json:"job_id,omitempty"`
	Datacenter string `json:"datacenter,omitempty"`
	// AvenJobID is the parameterized karstd job aven allocations dispatch
	// (ADR-0071). Optional: empty means this connection launches no avens.
	AvenJobID string `json:"aven_job_id,omitempty"`
}

// UpdateNomadLaunchDefaults sets this connection's Nomad launch shape.
// Refused for any connection that is not currently a read-write Nomad
// connection -- see UpdateLaunchDefaults's own doc comment for why this
// is a clearer error at write time rather than the only check;
// ActuationDriver re-validates both anyway.
func (s *Store) UpdateNomadLaunchDefaults(ctx context.Context, id string, req UpdateNomadLaunchDefaultsRequest) (*Account, error) {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	var record Account
	if err := s.db.WithContext(ctx).Where("account_id = ? AND id = ?", accountID, id).First(&record).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("cloud accounts: get: %w", err)
	}
	if record.Type != TypeNomad || record.Mode != ModeReadWrite {
		return nil, fmt.Errorf("%w: launch defaults only apply to a read-write Nomad connection", ErrInvalid)
	}
	update := Account{LaunchNomadJobID: req.JobID, LaunchNomadDatacenter: req.Datacenter, LaunchNomadAvenJobID: req.AvenJobID}
	err = s.db.WithContext(ctx).Model(&record).
		Select("LaunchNomadJobID", "LaunchNomadDatacenter", "LaunchNomadAvenJobID").
		Updates(update).Error
	if err != nil {
		return nil, fmt.Errorf("cloud accounts: update nomad launch defaults: %w", err)
	}
	record.LaunchNomadJobID, record.LaunchNomadDatacenter = update.LaunchNomadJobID, update.LaunchNomadDatacenter
	record.LaunchNomadAvenJobID = update.LaunchNomadAvenJobID
	return &record, nil
}

// UpdateKubernetesLaunchDefaultsRequest is Settings' own way to set or
// change the Kubernetes launch shape (ADR-0067) a named estavelle allocation
// actuates against -- the Kubernetes analog of UpdateLaunchDefaultsRequest,
// same full-replace semantics. CPU/Memory are parsed with Kubernetes's own
// resource.Quantity syntax (e.g. "250m", "256Mi") by
// kubernetesdriver.New's caller, not here; this just stores the strings.
type UpdateKubernetesLaunchDefaultsRequest struct {
	Namespace      string `json:"namespace,omitempty"`
	Image          string `json:"image,omitempty"`
	CPU            string `json:"cpu,omitempty"`
	Memory         string `json:"memory,omitempty"`
	ServiceAccount string `json:"service_account,omitempty"`
	// StorageClass is the StorageClass of an aven's state volume; empty
	// uses the cluster's default.
	StorageClass string `json:"storage_class,omitempty"`
	// PrivilegedAven runs avens with a privileged forwarding init container
	// and the node's /dev/net/tun, as they first ran; see
	// kubernetesdriver.LaunchDefaults.
	PrivilegedAven bool `json:"privileged_aven,omitempty"`
}

// UpdateKubernetesLaunchDefaults sets this connection's Kubernetes launch
// shape. Refused for any connection that is not currently a read-write
// Kubernetes connection -- see UpdateLaunchDefaults's own doc comment for
// why this is a clearer error at write time rather than the only check;
// ActuationDriver re-validates both anyway.
func (s *Store) UpdateKubernetesLaunchDefaults(ctx context.Context, id string, req UpdateKubernetesLaunchDefaultsRequest) (*Account, error) {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	var record Account
	if err := s.db.WithContext(ctx).Where("account_id = ? AND id = ?", accountID, id).First(&record).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("cloud accounts: get: %w", err)
	}
	if record.Type != TypeKubernetes || record.Mode != ModeReadWrite {
		return nil, fmt.Errorf("%w: launch defaults only apply to a read-write Kubernetes connection", ErrInvalid)
	}
	update := Account{
		LaunchKubernetesNamespace: req.Namespace, LaunchKubernetesImage: req.Image,
		LaunchKubernetesCPU: req.CPU, LaunchKubernetesMemory: req.Memory,
		LaunchKubernetesServiceAccount: req.ServiceAccount, LaunchKubernetesStorageClass: req.StorageClass,
		LaunchKubernetesPrivilegedAven: req.PrivilegedAven,
	}
	err = s.db.WithContext(ctx).Model(&record).
		Select("LaunchKubernetesNamespace", "LaunchKubernetesImage", "LaunchKubernetesCPU", "LaunchKubernetesMemory", "LaunchKubernetesServiceAccount", "LaunchKubernetesStorageClass", "LaunchKubernetesPrivilegedAven").
		Updates(update).Error
	if err != nil {
		return nil, fmt.Errorf("cloud accounts: update kubernetes launch defaults: %w", err)
	}
	record.LaunchKubernetesNamespace, record.LaunchKubernetesImage = update.LaunchKubernetesNamespace, update.LaunchKubernetesImage
	record.LaunchKubernetesCPU, record.LaunchKubernetesMemory = update.LaunchKubernetesCPU, update.LaunchKubernetesMemory
	record.LaunchKubernetesServiceAccount, record.LaunchKubernetesStorageClass = update.LaunchKubernetesServiceAccount, update.LaunchKubernetesStorageClass
	record.LaunchKubernetesPrivilegedAven = update.LaunchKubernetesPrivilegedAven
	return &record, nil
}

// get fetches one connection, scoped, with its secret decrypted -- used
// only by Discover/DiscoverLegacy, never returned to a handler directly.
func (s *Store) get(ctx context.Context, id string) (*Account, error) {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if s.enc == nil {
		return nil, ErrEncryptionRequired
	}
	var record Account
	err = s.db.WithContext(ctx).Where("account_id = ? AND id = ?", accountID, id).First(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("cloud accounts: get: %w", err)
	}
	decrypted, err := s.enc.Decrypt(record.Secret)
	if err != nil {
		return nil, fmt.Errorf("cloud accounts: decrypt secret: %w", err)
	}
	record.Secret = decrypted
	return &record, nil
}

// withPlacements fills record.Placements.
func (s *Store) withPlacements(ctx context.Context, record *Account) (*Account, error) {
	rows := []Account{*record}
	if err := s.attachPlacements(ctx, rows); err != nil {
		return nil, fmt.Errorf("cloud accounts: list placements: %w", err)
	}
	return &rows[0], nil
}

// recordDiscoveryResult updates a row's Status/LastValidatedAt/LastError
// after a Discover/DiscoverLegacy call, success or failure. Best-effort: a
// failure to persist the status is logged nowhere and returned nowhere --
// it must never override discoverErr, which is what the caller actually
// asked about.
func (s *Store) recordDiscoveryResult(ctx context.Context, id string, discoverErr error) {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return
	}
	now := time.Now().UTC()
	updates := map[string]any{"last_validated_at": now}
	if discoverErr != nil {
		updates["status"] = StatusError
		updates["last_error"] = discoverErr.Error()
	} else {
		updates["status"] = StatusOK
		updates["last_error"] = ""
	}
	s.db.WithContext(ctx).Model(&Account{}).Where("account_id = ? AND id = ?", accountID, id).Updates(updates)
}
