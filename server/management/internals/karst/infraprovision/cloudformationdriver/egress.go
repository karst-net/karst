// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package cloudformationdriver

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
)

// An aven's egress address on AWS (#688) is an Elastic IP on its instance's
// primary network interface (aven-instance.yaml gives each aven an EC2
// instance of its own, #768). The instance boots with an auto-assigned public
// IP, which the allocation's Elastic IP replaces once associated. ECS-managed
// task interfaces, which avens ran on before, refuse Elastic IPs (#763).
//
// An Elastic IP comes from a network border group, and can only go on an
// interface in a zone of that group: a Local Zone (us-west-2-den-1a) has a
// group of its own (us-west-2-den-1), not the region's. Addresses are
// allocated in the instance's zone's group.
//
// Every address carries karst:pool, the allocation's ID, which is what the
// allocator's policy lets it change or release, and karst:egress, which says
// whose it is:
//
//   - egressAllocation: the allocation's own, one per allocation, moved from
//     instance to instance and released only by ReleaseEgressAddress.
//   - egressInstance: an interim address for one stack's instance, also
//     tagged karst:instance with the stack's name, released once the
//     allocation's address is associated with that instance or the stack is
//     destroyed. Only needed by an instance with no public IP of its own,
//     which aven-instance.yaml never launches.
const (
	egressTagKey         = "karst:egress"
	egressInstanceTagKey = "karst:instance"
	egressAllocation     = "allocation"
	egressInstance       = "instance"
)

// ec2API is the handful of EC2 calls this driver makes: Elastic IPs, finding
// an aven's instance and zone, and rebooting it for a re-key.
type ec2API interface {
	DescribeSubnets(ctx context.Context, in *ec2.DescribeSubnetsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error)
	DescribeInstanceTypeOfferings(ctx context.Context, in *ec2.DescribeInstanceTypeOfferingsInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstanceTypeOfferingsOutput, error)
	DescribeInstances(ctx context.Context, in *ec2.DescribeInstancesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
	DescribeAvailabilityZones(ctx context.Context, in *ec2.DescribeAvailabilityZonesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeAvailabilityZonesOutput, error)
	RebootInstances(ctx context.Context, in *ec2.RebootInstancesInput, optFns ...func(*ec2.Options)) (*ec2.RebootInstancesOutput, error)
	AllocateAddress(ctx context.Context, in *ec2.AllocateAddressInput, optFns ...func(*ec2.Options)) (*ec2.AllocateAddressOutput, error)
	AssociateAddress(ctx context.Context, in *ec2.AssociateAddressInput, optFns ...func(*ec2.Options)) (*ec2.AssociateAddressOutput, error)
	DisassociateAddress(ctx context.Context, in *ec2.DisassociateAddressInput, optFns ...func(*ec2.Options)) (*ec2.DisassociateAddressOutput, error)
	ReleaseAddress(ctx context.Context, in *ec2.ReleaseAddressInput, optFns ...func(*ec2.Options)) (*ec2.ReleaseAddressOutput, error)
	DescribeAddresses(ctx context.Context, in *ec2.DescribeAddressesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error)
}

var _ infraprovision.EgressAddresser = (*Driver)(nil)

// AttachEgressAddress associates an Elastic IP of owner's with the instance
// of stackName, one of allocationID's aven stacks, and returns its public IP.
// "", nil while the stack has no running instance yet. An aven from before
// #768 runs as an ECS service, whose interface cannot take an address:
// ErrEgressAddressUnsupported. An error EC2 will repeat on every retry (a
// permission, the Elastic IP quota) wraps infraprovision.ErrRefused, so the
// allocation fails with it at once.
func (d *Driver) AttachEgressAddress(ctx context.Context, allocationID, stackName string, owner infraprovision.EgressAddressOwner) (string, error) {
	if !avenStackOf(allocationID, stackName) {
		return "", &infraprovision.DriverError{Msg: fmt.Sprintf("%s is not one of allocation %s's aven stacks", stackName, allocationID)}
	}
	nic, err := d.avenInterface(ctx, stackName)
	if err != nil {
		if errors.Is(err, infraprovision.ErrEgressAddressUnsupported) {
			return "", err
		}
		return "", driverError(err)
	}
	if nic.id == "" {
		return "", nil
	}
	onInterface, err := d.addresses(ctx, ec2types.Filter{Name: aws.String("network-interface-id"), Values: []string{nic.id}})
	if err != nil {
		return "", driverError(err)
	}

	if owner == infraprovision.InstanceAddress {
		// Whatever the instance already has, the allocation's address
		// included, stays: an interim address never displaces it.
		if len(onInterface) > 0 {
			return aws.ToString(onInterface[0].PublicIp), nil
		}
		if nic.publicIP != "" {
			return nic.publicIP, nil
		}
		interim, err := d.ensureAddress(ctx, allocationID, egressInstance, stackName, nic.zone)
		if err != nil {
			return "", driverError(err)
		}
		if err := d.associate(ctx, interim, nic); err != nil {
			return "", driverError(err)
		}
		return aws.ToString(interim.PublicIp), nil
	}

	address, err := d.ensureAddress(ctx, allocationID, egressAllocation, "", nic.zone)
	if err != nil {
		return "", driverError(err)
	}
	if aws.ToString(address.NetworkInterfaceId) != nic.id {
		// The interface's primary private IP takes one Elastic IP, so an
		// interim one comes off first. The allocation's address moves
		// straight from the old instance (AllowReassociation): the old aven
		// loses its way out at the same moment the new one gains it.
		for _, held := range onInterface {
			if held.AssociationId == nil {
				continue
			}
			if _, err := d.ec2.DisassociateAddress(ctx, &ec2.DisassociateAddressInput{AssociationId: held.AssociationId}); err != nil && !isAddressGone(err) {
				return "", driverError(fmt.Errorf("disassociate %s from %s: %w", aws.ToString(held.PublicIp), nic.id, err))
			}
		}
		if err := d.associate(ctx, address, nic); err != nil {
			return "", driverError(err)
		}
	}
	if err := d.releaseInterimAddresses(ctx, stackName); err != nil {
		return "", driverError(err)
	}
	return aws.ToString(address.PublicIp), nil
}

// driverError reports err as a DriverError, marked refused when EC2 refused
// the request outright.
func driverError(err error) error {
	return &infraprovision.DriverError{Msg: err.Error(), Err: refusal(err)}
}

// retryableEC2Codes are the EC2 errors that trying again can cure: throttles,
// outages, and an instance or interface that is not ready or not yet visible
// (EC2 is eventually consistent).
var retryableEC2Codes = map[string]bool{
	"RequestLimitExceeded":   true,
	"Throttling":             true,
	"ThrottlingException":    true,
	"InternalError":          true,
	"InternalFailure":        true,
	"ServiceUnavailable":     true,
	"Unavailable":            true,
	"IncorrectInstanceState": true,
	"IncorrectState":         true,
}

// refusal is infraprovision.ErrRefused for an error EC2 will repeat however
// often it is retried, and nil for anything else: a retryable code, any
// .NotFound (an instance or address not yet visible), or no EC2 error at all
// (a network failure on the way to it).
func refusal(err error) error {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) {
		return nil
	}
	code := apiErr.ErrorCode()
	if retryableEC2Codes[code] || strings.HasSuffix(code, ".NotFound") {
		return nil
	}
	return infraprovision.ErrRefused
}

// ReleaseEgressAddress releases every Elastic IP of allocationID's, its own
// and any interim one a destroyed stack left behind.
func (d *Driver) ReleaseEgressAddress(ctx context.Context, allocationID string) error {
	owned, err := d.addresses(ctx,
		ec2types.Filter{Name: aws.String("tag:" + poolTagKey), Values: []string{allocationID}},
		ec2types.Filter{Name: aws.String("tag-key"), Values: []string{egressTagKey}})
	if err != nil {
		return &infraprovision.DriverError{Msg: err.Error()}
	}
	for _, address := range owned {
		if err := d.release(ctx, address); err != nil {
			return &infraprovision.DriverError{Msg: err.Error()}
		}
	}
	return nil
}

// avenStackOf reports whether stackName is one of allocationID's aven
// stacks: its first, or a replacement's (avenalloc names those
// <allocation>-r<n>).
func avenStackOf(allocationID, stackName string) bool {
	correlation, ok := strings.CutPrefix(stackName, avenStackNamePrefix)
	if !ok || allocationID == "" {
		return false
	}
	return correlation == allocationID || strings.HasPrefix(correlation, allocationID+"-r")
}

// avenNIC is an aven instance's primary network interface.
type avenNIC struct {
	id        string
	privateIP string
	// publicIP is whatever public address it has now: the one it was
	// launched with, or an Elastic IP.
	publicIP string
	// zone is the instance's Availability Zone (or Local Zone).
	zone string
}

// avenInterface is the primary network interface of stackName's instance.
// The zero value, with no error, while the stack or its instance is still
// starting.
func (d *Driver) avenInterface(ctx context.Context, stackName string) (avenNIC, error) {
	stack, err := describeStack(ctx, d.cfn, stackName)
	if err != nil {
		return avenNIC{}, err
	}
	if isFailedStatus(stack.StackStatus) {
		return avenNIC{}, d.stackFailure(ctx, stack)
	}
	if stack.StackStatus != cftypes.StackStatusCreateComplete && stack.StackStatus != cftypes.StackStatusUpdateComplete {
		return avenNIC{}, nil
	}
	instanceID := stackOutput(stack, avenInstanceOutput)
	if instanceID == "" {
		return avenNIC{}, fmt.Errorf("%w: %s is an ECS service, from before avens ran on instances of their own, and its interface cannot take an Elastic IP; replacing it moves the aven to an instance", infraprovision.ErrEgressAddressUnsupported, stackName)
	}
	if d.ec2 == nil {
		return avenNIC{}, errors.New("this driver has no EC2 client")
	}
	out, err := d.ec2.DescribeInstances(ctx, &ec2.DescribeInstancesInput{InstanceIds: []string{instanceID}})
	if err != nil {
		return avenNIC{}, fmt.Errorf("describe instance %s: %w", instanceID, err)
	}
	for _, reservation := range out.Reservations {
		for _, instance := range reservation.Instances {
			if instance.State == nil || instance.State.Name != ec2types.InstanceStateNameRunning {
				state := "unknown"
				if instance.State != nil {
					state = string(instance.State.Name)
				}
				if state == string(ec2types.InstanceStateNamePending) {
					return avenNIC{}, nil
				}
				return avenNIC{}, fmt.Errorf("instance %s of %s is %s", instanceID, stackName, state)
			}
			for _, nic := range instance.NetworkInterfaces {
				if nic.Attachment == nil || aws.ToInt32(nic.Attachment.DeviceIndex) != 0 {
					continue
				}
				found := avenNIC{id: aws.ToString(nic.NetworkInterfaceId), privateIP: aws.ToString(nic.PrivateIpAddress)}
				if nic.Association != nil {
					found.publicIP = aws.ToString(nic.Association.PublicIp)
				}
				if instance.Placement != nil {
					found.zone = aws.ToString(instance.Placement.AvailabilityZone)
				}
				return found, nil
			}
		}
	}
	return avenNIC{}, nil
}

// borderGroup is the network border group of zone, the one an Elastic IP
// for an interface there must come from.
func (d *Driver) borderGroup(ctx context.Context, zone string) (string, error) {
	out, err := d.ec2.DescribeAvailabilityZones(ctx, &ec2.DescribeAvailabilityZonesInput{
		ZoneNames:            []string{zone},
		AllAvailabilityZones: aws.Bool(true),
	})
	if err != nil {
		return "", fmt.Errorf("describe zone %s: %w", zone, err)
	}
	for _, z := range out.AvailabilityZones {
		if group := aws.ToString(z.NetworkBorderGroup); group != "" {
			return group, nil
		}
	}
	return "", fmt.Errorf("zone %s has no network border group", zone)
}

// ensureAddress returns the allocation's address of kind (for an interim
// one, stackName's), allocating it if there is none yet, in zone's network
// border group. Allocation tags it in the same call, so an address allocated
// just before a crash is found again rather than allocated twice.
func (d *Driver) ensureAddress(ctx context.Context, allocationID, kind, stackName, zone string) (ec2types.Address, error) {
	filters := []ec2types.Filter{
		{Name: aws.String("tag:" + poolTagKey), Values: []string{allocationID}},
		{Name: aws.String("tag:" + egressTagKey), Values: []string{kind}},
	}
	tags := []ec2types.Tag{
		{Key: aws.String(poolTagKey), Value: aws.String(allocationID)},
		{Key: aws.String(egressTagKey), Value: aws.String(kind)},
		{Key: aws.String("Name"), Value: aws.String(avenStackNamePrefix + allocationID + "-egress")},
	}
	if kind == egressInstance {
		filters = append(filters, ec2types.Filter{Name: aws.String("tag:" + egressInstanceTagKey), Values: []string{stackName}})
		tags = append(tags, ec2types.Tag{Key: aws.String(egressInstanceTagKey), Value: aws.String(stackName)})
		tags[2].Value = aws.String(stackName + "-interim")
	}
	found, err := d.addresses(ctx, filters...)
	if err != nil {
		return ec2types.Address{}, err
	}
	if len(found) > 0 {
		return found[0], nil
	}
	group, err := d.borderGroup(ctx, zone)
	if err != nil {
		return ec2types.Address{}, err
	}
	out, err := d.ec2.AllocateAddress(ctx, &ec2.AllocateAddressInput{
		Domain:             ec2types.DomainTypeVpc,
		NetworkBorderGroup: aws.String(group),
		TagSpecifications:  []ec2types.TagSpecification{{ResourceType: ec2types.ResourceTypeElasticIp, Tags: tags}},
	})
	if err != nil {
		return ec2types.Address{}, fmt.Errorf("allocate an elastic IP in %s: %w", group, err)
	}
	return ec2types.Address{AllocationId: out.AllocationId, PublicIp: out.PublicIp, NetworkBorderGroup: out.NetworkBorderGroup, Tags: tags}, nil
}

func (d *Driver) associate(ctx context.Context, address ec2types.Address, nic avenNIC) error {
	_, err := d.ec2.AssociateAddress(ctx, &ec2.AssociateAddressInput{
		AllocationId:       address.AllocationId,
		NetworkInterfaceId: aws.String(nic.id),
		PrivateIpAddress:   aws.String(nic.privateIP),
		AllowReassociation: aws.Bool(true),
	})
	if err != nil {
		return fmt.Errorf("associate %s with %s: %w", aws.ToString(address.PublicIp), nic.id, err)
	}
	return nil
}

// releaseInterimAddresses releases stackName's interim addresses.
func (d *Driver) releaseInterimAddresses(ctx context.Context, stackName string) error {
	interim, err := d.addresses(ctx,
		ec2types.Filter{Name: aws.String("tag:" + egressTagKey), Values: []string{egressInstance}},
		ec2types.Filter{Name: aws.String("tag:" + egressInstanceTagKey), Values: []string{stackName}})
	if err != nil {
		return err
	}
	for _, address := range interim {
		if err := d.release(ctx, address); err != nil {
			return err
		}
	}
	return nil
}

func (d *Driver) release(ctx context.Context, address ec2types.Address) error {
	if address.AssociationId != nil {
		if _, err := d.ec2.DisassociateAddress(ctx, &ec2.DisassociateAddressInput{AssociationId: address.AssociationId}); err != nil && !isAddressGone(err) {
			return fmt.Errorf("disassociate %s: %w", aws.ToString(address.PublicIp), err)
		}
	}
	// An address outside the region's own border group (a Local Zone's)
	// is released in its group.
	if _, err := d.ec2.ReleaseAddress(ctx, &ec2.ReleaseAddressInput{AllocationId: address.AllocationId, NetworkBorderGroup: address.NetworkBorderGroup}); err != nil && !isAddressGone(err) {
		return fmt.Errorf("release %s: %w", aws.ToString(address.PublicIp), err)
	}
	return nil
}

func (d *Driver) addresses(ctx context.Context, filters ...ec2types.Filter) ([]ec2types.Address, error) {
	if d.ec2 == nil {
		return nil, errors.New("this driver has no EC2 client for elastic IPs")
	}
	out, err := d.ec2.DescribeAddresses(ctx, &ec2.DescribeAddressesInput{Filters: filters})
	if err != nil {
		return nil, fmt.Errorf("describe elastic IPs: %w", err)
	}
	return out.Addresses, nil
}

// isAddressGone matches EC2's errors for an association or address that no
// longer exists, which releasing or disassociating again treats as done.
func isAddressGone(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "InvalidAssociationID.NotFound") || strings.Contains(msg, "InvalidAllocationID.NotFound")
}
