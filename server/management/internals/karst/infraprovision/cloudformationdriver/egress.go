// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package cloudformationdriver

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
)

// An aven's egress address on AWS (#688) is an Elastic IP on its task's own
// network interface (aven-instance.yaml runs it in awsvpc mode). ECS gives
// such a task no public IP, so until one is associated the aven cannot reach
// anything, control included.
//
// Every address carries karst:pool, the allocation's ID, which is what the
// allocator's policy lets it change or release, and karst:egress, which says
// whose it is:
//
//   - egressAllocation: the allocation's own, one per allocation, moved from
//     task to task and released only by ReleaseEgressAddress.
//   - egressInstance: an interim address for one stack's task, also tagged
//     karst:instance with the stack's name, released once the allocation's
//     address is associated with that task or the stack is destroyed.
const (
	egressTagKey         = "karst:egress"
	egressInstanceTagKey = "karst:instance"
	egressAllocation     = "allocation"
	egressInstance       = "instance"
)

// ec2API is the handful of Elastic IP calls this driver makes.
type ec2API interface {
	AllocateAddress(ctx context.Context, in *ec2.AllocateAddressInput, optFns ...func(*ec2.Options)) (*ec2.AllocateAddressOutput, error)
	AssociateAddress(ctx context.Context, in *ec2.AssociateAddressInput, optFns ...func(*ec2.Options)) (*ec2.AssociateAddressOutput, error)
	DisassociateAddress(ctx context.Context, in *ec2.DisassociateAddressInput, optFns ...func(*ec2.Options)) (*ec2.DisassociateAddressOutput, error)
	ReleaseAddress(ctx context.Context, in *ec2.ReleaseAddressInput, optFns ...func(*ec2.Options)) (*ec2.ReleaseAddressOutput, error)
	DescribeAddresses(ctx context.Context, in *ec2.DescribeAddressesInput, optFns ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error)
}

var _ infraprovision.EgressAddresser = (*Driver)(nil)

// AttachEgressAddress associates an Elastic IP of owner's with the running
// task of stackName, one of allocationID's aven stacks, and returns its
// public IP. "", nil while the stack has no running task with a network
// interface. A stack from before avens ran in awsvpc mode egresses from its
// host, which cannot take an address of its own: ErrEgressAddressUnsupported.
func (d *Driver) AttachEgressAddress(ctx context.Context, allocationID, stackName string, owner infraprovision.EgressAddressOwner) (string, error) {
	if !avenStackOf(allocationID, stackName) {
		return "", &infraprovision.DriverError{Msg: fmt.Sprintf("%s is not one of allocation %s's aven stacks", stackName, allocationID)}
	}
	eni, privateIP, err := d.taskInterface(ctx, stackName)
	if err != nil {
		if errors.Is(err, infraprovision.ErrEgressAddressUnsupported) {
			return "", err
		}
		return "", &infraprovision.DriverError{Msg: err.Error()}
	}
	if eni == "" {
		return "", nil
	}
	onInterface, err := d.addresses(ctx, ec2types.Filter{Name: aws.String("network-interface-id"), Values: []string{eni}})
	if err != nil {
		return "", &infraprovision.DriverError{Msg: err.Error()}
	}

	if owner == infraprovision.InstanceAddress {
		// Whatever the task already has, the allocation's address included,
		// stays: an interim address never displaces it.
		if len(onInterface) > 0 {
			return aws.ToString(onInterface[0].PublicIp), nil
		}
		interim, err := d.ensureAddress(ctx, allocationID, egressInstance, stackName)
		if err != nil {
			return "", &infraprovision.DriverError{Msg: err.Error()}
		}
		if err := d.associate(ctx, interim, eni, privateIP); err != nil {
			return "", &infraprovision.DriverError{Msg: err.Error()}
		}
		return aws.ToString(interim.PublicIp), nil
	}

	address, err := d.ensureAddress(ctx, allocationID, egressAllocation, "")
	if err != nil {
		return "", &infraprovision.DriverError{Msg: err.Error()}
	}
	if aws.ToString(address.NetworkInterfaceId) != eni {
		// The interface's primary private IP takes one Elastic IP, so the
		// interim one comes off first. The allocation's address moves
		// straight from the old task (AllowReassociation): the old aven
		// loses its way out at the same moment the new one gains it.
		for _, held := range onInterface {
			if held.AssociationId == nil {
				continue
			}
			if _, err := d.ec2.DisassociateAddress(ctx, &ec2.DisassociateAddressInput{AssociationId: held.AssociationId}); err != nil && !isAddressGone(err) {
				return "", &infraprovision.DriverError{Msg: fmt.Sprintf("disassociate %s from %s: %s", aws.ToString(held.PublicIp), eni, err)}
			}
		}
		if err := d.associate(ctx, address, eni, privateIP); err != nil {
			return "", &infraprovision.DriverError{Msg: err.Error()}
		}
	}
	if err := d.releaseInterimAddresses(ctx, stackName); err != nil {
		return "", &infraprovision.DriverError{Msg: err.Error()}
	}
	return aws.ToString(address.PublicIp), nil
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

// taskInterface is the network interface and primary private IPv4 address
// of stackName's newest running task. "", "", nil while the service or a
// running task with an attached interface doesn't exist yet.
func (d *Driver) taskInterface(ctx context.Context, stackName string) (eni, privateIP string, err error) {
	serviceArn, _, err := d.resolveInstance(ctx, stackName)
	if err != nil || serviceArn == "" {
		return "", "", err
	}
	services, err := d.ecs.DescribeServices(ctx, &ecs.DescribeServicesInput{
		Cluster:  aws.String(d.defaults.ClusterARN),
		Services: []string{stackName},
	})
	if err != nil {
		return "", "", fmt.Errorf("describe services: %w", err)
	}
	for _, svc := range services.Services {
		if svc.NetworkConfiguration == nil || svc.NetworkConfiguration.AwsvpcConfiguration == nil {
			return "", "", fmt.Errorf("%w: %s runs in bridge mode and egresses from its EC2 host; replacing it moves the aven to awsvpc mode", infraprovision.ErrEgressAddressUnsupported, stackName)
		}
	}
	listed, err := d.ecs.ListTasks(ctx, &ecs.ListTasksInput{
		Cluster:       aws.String(d.defaults.ClusterARN),
		ServiceName:   aws.String(stackName),
		DesiredStatus: ecstypes.DesiredStatusRunning,
	})
	if err != nil {
		return "", "", fmt.Errorf("list tasks: %w", err)
	}
	if len(listed.TaskArns) == 0 {
		return "", "", nil
	}
	described, err := d.ecs.DescribeTasks(ctx, &ecs.DescribeTasksInput{Cluster: aws.String(d.defaults.ClusterARN), Tasks: listed.TaskArns})
	if err != nil {
		return "", "", fmt.Errorf("describe tasks: %w", err)
	}
	// A forced deployment (a re-key) runs the new task next to the old one
	// for a while; the newest is the one that will stay.
	var newest *ecstypes.Task
	for i := range described.Tasks {
		task := &described.Tasks[i]
		if aws.ToString(task.LastStatus) != "RUNNING" {
			continue
		}
		if newest == nil || (task.StartedAt != nil && (newest.StartedAt == nil || task.StartedAt.After(*newest.StartedAt))) {
			newest = task
		}
	}
	if newest == nil {
		return "", "", nil
	}
	for _, attachment := range newest.Attachments {
		if aws.ToString(attachment.Type) != "ElasticNetworkInterface" || aws.ToString(attachment.Status) != "ATTACHED" {
			continue
		}
		for _, detail := range attachment.Details {
			switch aws.ToString(detail.Name) {
			case "networkInterfaceId":
				eni = aws.ToString(detail.Value)
			case "privateIPv4Address":
				privateIP = aws.ToString(detail.Value)
			}
		}
	}
	if eni == "" || privateIP == "" {
		return "", "", nil
	}
	return eni, privateIP, nil
}

// ensureAddress returns the allocation's address of kind (for an interim
// one, stackName's), allocating it if there is none yet. Allocation tags it
// in the same call, so an address allocated just before a crash is found
// again rather than allocated twice.
func (d *Driver) ensureAddress(ctx context.Context, allocationID, kind, stackName string) (ec2types.Address, error) {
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
	out, err := d.ec2.AllocateAddress(ctx, &ec2.AllocateAddressInput{
		Domain:            ec2types.DomainTypeVpc,
		TagSpecifications: []ec2types.TagSpecification{{ResourceType: ec2types.ResourceTypeElasticIp, Tags: tags}},
	})
	if err != nil {
		return ec2types.Address{}, fmt.Errorf("allocate an elastic IP: %w", err)
	}
	return ec2types.Address{AllocationId: out.AllocationId, PublicIp: out.PublicIp, Tags: tags}, nil
}

func (d *Driver) associate(ctx context.Context, address ec2types.Address, eni, privateIP string) error {
	_, err := d.ec2.AssociateAddress(ctx, &ec2.AssociateAddressInput{
		AllocationId:       address.AllocationId,
		NetworkInterfaceId: aws.String(eni),
		PrivateIpAddress:   aws.String(privateIP),
		AllowReassociation: aws.Bool(true),
	})
	if err != nil {
		return fmt.Errorf("associate %s with %s: %w", aws.ToString(address.PublicIp), eni, err)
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
	if _, err := d.ec2.ReleaseAddress(ctx, &ec2.ReleaseAddressInput{AllocationId: address.AllocationId}); err != nil && !isAddressGone(err) {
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
