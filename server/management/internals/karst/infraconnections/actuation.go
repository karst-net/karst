// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraconnections

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/compute/armcompute/v7"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/network/armnetwork/v7"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
	"github.com/netbirdio/netbird/management/internals/karst/infraprovision/azuredriver"
	"github.com/netbirdio/netbird/management/internals/karst/infraprovision/cloudformationdriver"
	"github.com/netbirdio/netbird/management/internals/karst/infraprovision/kubernetesdriver"
	"github.com/netbirdio/netbird/management/internals/karst/infraprovision/nomaddriver"
)

// ActuationDriver returns a ready infraprovision.Driver for connection id,
// for estavellealloc's reconciliation loop (ADR-0063; ADR-0067) -- replacing
// the pre-ADR-0067 AWS-only AWSActuationClient. Built fresh on every call,
// deliberately never cached: a rotated or edited secret, or changed launch
// defaults, takes effect on the very next call, matching every other
// actuating caller in this package.
//
// Returns ErrUnsupportedType for any connection whose Type has no driver
// registered (see Type.SupportsActuation) -- LXD today.
//
// location picks an AWS connection's placement (ADR-0072); the Nomad,
// Kubernetes, Azure and GCP drivers ignore it (an Azure or GCP connection
// launches in its one launch-defaults location or zone, which
// CheckPlacement holds an allocation's location to).
func (s *Store) ActuationDriver(ctx context.Context, id, location string) (infraprovision.Driver, error) {
	record, err := s.get(ctx, id)
	if err != nil {
		return nil, err
	}
	if record.Mode != ModeReadWrite {
		return nil, fmt.Errorf("%w: connection is not read-write", ErrInvalid)
	}
	if !record.Type.SupportsActuation() {
		return nil, fmt.Errorf("%w: %q", ErrUnsupportedType, record.Type)
	}
	switch record.Type {
	case TypeAWS:
		return s.awsActuationDriver(ctx, record, location)
	case TypeNomad:
		return s.nomadActuationDriver(record)
	case TypeKubernetes:
		return s.kubernetesActuationDriver(record)
	case TypeAzure:
		return s.azureActuationDriver(record)
	case TypeGCP:
		return s.gcpActuationDriver(ctx, record)
	default:
		// Unreachable: SupportsActuation's case list and this switch's
		// case list must stay in lockstep -- a mismatch here is a bug in
		// this package, not a user-facing condition, so it fails loudly
		// rather than falling through to ErrUnsupportedType a second time.
		return nil, fmt.Errorf("infraconnections: actuation driver: type %q reported supported but has no case", record.Type)
	}
}

// awsActuationDriver builds cloudformationdriver (ADR-0067's CloudFormation
// actuation path, deploy/aws/scaler/estavelle-instance.yaml) -- the only AWS
// actuation mechanism -- for the connection's placement in location
// (ADR-0072), calling AWS in that placement's region.
func (s *Store) awsActuationDriver(ctx context.Context, record *Account, location string) (infraprovision.Driver, error) {
	placement, err := s.placementFor(ctx, record, location)
	if err != nil {
		return nil, err
	}
	if err := placement.validate(); err != nil {
		return nil, err
	}
	cfg, err := awsConfig(ctx, record.Secret, placement.Region)
	if err != nil {
		return nil, fmt.Errorf("aws: configure client: %w", err)
	}
	defaults := cloudformationdriver.LaunchDefaults{
		ClusterARN:               placement.ClusterARN,
		ExecutionRoleARN:         placement.ExecutionRoleARN,
		CPU:                      placement.CPU,
		Memory:                   placement.Memory,
		LogGroup:                 placement.LogGroup,
		SubnetID:                 placement.SubnetID,
		SecurityGroupIDs:         placement.SecurityGroupIDs,
		PullCredentialsSecretARN: placement.PullCredentialsSecretARN,
		ComputeType:              placement.ComputeType,
		Ec2CapacityProviderName:  placement.Ec2CapacityProvider,
	}
	return cloudformationdriver.New(cloudformation.NewFromConfig(cfg), ecs.NewFromConfig(cfg), secretsmanager.NewFromConfig(cfg), ec2.NewFromConfig(cfg), defaults), nil
}

// nomadActuationDriver needs at least one job to dispatch. Which one a
// workload needs is checked by the driver itself: an estavelle needs the
// estavelle job ID, an aven the aven job ID (GitHub issue #631), so a
// connection used only for avens doesn't need an estavelle job.
func (s *Store) nomadActuationDriver(record *Account) (infraprovision.Driver, error) {
	if record.LaunchNomadJobID == "" && record.LaunchNomadAvenJobID == "" {
		return nil, fmt.Errorf("%w: configure launch defaults for this connection before allocating against it: an estavelle job ID for estavelles, an aven job ID for avens", ErrInvalid)
	}
	client, _, err := nomadClient(record.Secret, s.egress)
	if err != nil {
		return nil, fmt.Errorf("nomad: configure client: %w", err)
	}
	return nomaddriver.New(client, record.LaunchNomadJobID, record.LaunchNomadDatacenter, record.LaunchNomadAvenJobID), nil
}

func (s *Store) kubernetesActuationDriver(record *Account) (infraprovision.Driver, error) {
	defaults := kubernetesdriver.LaunchDefaults{
		Image: record.LaunchKubernetesImage, CPU: record.LaunchKubernetesCPU,
		Memory: record.LaunchKubernetesMemory, ServiceAccount: record.LaunchKubernetesServiceAccount,
		StorageClass: record.LaunchKubernetesStorageClass, PrivilegedAven: record.LaunchKubernetesPrivilegedAven,
	}
	// Only the namespace is needed by every workload. The estavelle image is
	// checked when an estavelle is built; an aven's image always comes from
	// its allocation (GitHub issue #631).
	if record.LaunchKubernetesNamespace == "" {
		return nil, fmt.Errorf("%w: configure launch defaults for this connection before allocating against it: a namespace", ErrInvalid)
	}
	clientset, err := kubernetesClient(record.Secret, s.egress)
	if err != nil {
		return nil, fmt.Errorf("kubernetes: configure client: %w", err)
	}
	return kubernetesdriver.New(clientset, record.LaunchKubernetesNamespace, defaults), nil
}

// azureActuationDriver needs only the resource group, which every
// operation -- teardown included -- is scoped to: the rest of the launch
// shape is checked by the driver when it creates a VM, so changing launch
// defaults never strands an existing allocation's teardown.
func (s *Store) azureActuationDriver(record *Account) (infraprovision.Driver, error) {
	if record.LaunchAzureResourceGroup == "" {
		return nil, fmt.Errorf("%w: configure launch defaults for this connection before allocating against it: a resource group, location, VM size and subnet", ErrInvalid)
	}
	var secret azureSecret
	if err := json.Unmarshal([]byte(record.Secret), &secret); err != nil {
		return nil, fmt.Errorf("azure secret: %w", err)
	}
	cred, opts, err := azureClient(secret)
	if err != nil {
		return nil, err
	}
	vms, err := armcompute.NewVirtualMachinesClient(secret.SubscriptionID, cred, opts)
	if err != nil {
		return nil, fmt.Errorf("azure: build compute client: %w", err)
	}
	ips, err := armnetwork.NewPublicIPAddressesClient(secret.SubscriptionID, cred, opts)
	if err != nil {
		return nil, fmt.Errorf("azure: build network client: %w", err)
	}
	nics, err := armnetwork.NewInterfacesClient(secret.SubscriptionID, cred, opts)
	if err != nil {
		return nil, fmt.Errorf("azure: build network client: %w", err)
	}
	return azuredriver.New(vms, ips, nics, azuredriver.LaunchDefaults{
		ResourceGroup:          record.LaunchAzureResourceGroup,
		Location:               record.LaunchAzureLocation,
		VMSize:                 record.LaunchAzureVMSize,
		Image:                  record.LaunchAzureImage,
		SubnetID:               record.LaunchAzureSubnetID,
		NetworkSecurityGroupID: record.LaunchAzureNetworkSecurityGroupID,
		SSHPublicKey:           record.LaunchAzureSSHPublicKey,
	}), nil
}
