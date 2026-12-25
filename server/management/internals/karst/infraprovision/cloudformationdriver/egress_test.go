// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package cloudformationdriver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/smithy-go"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
)

// fakeEC2 models what the driver reads and changes in EC2: aven instances,
// each with one primary network interface and an auto-assigned public IP,
// and Elastic IPs, with one association per address, one address per
// interface's private IP, no release of an associated address and no
// re-association without AllowReassociation, as EC2 enforces them.
type fakeEC2 struct {
	addresses   map[string]*ec2types.Address // allocation ID -> address
	next        int
	allocations int
	released    []string
	// allocatedIn and releasedIn are the network border groups that
	// AllocateAddress and ReleaseAddress were called with.
	allocatedIn []string
	releasedIn  []string

	instances map[string]*fakeInstance // instance ID -> instance
	// subnetZones and zoneGroups place subnets in zones and zones in
	// network border groups; offered is the instance types each zone has.
	subnetZones map[string]string
	zoneGroups  map[string]string
	offered     map[string][]string
	rebooted    []string
	// associateErr, when set, is what AssociateAddress fails with.
	associateErr error
}

type fakeInstance struct {
	eni, privateIP, autoIP, zone string
	state                        ec2types.InstanceStateName
	// tags are the instance's own tags, beyond what DescribeInstances
	// always reports: karst:boot-error (#777).
	tags map[string]string
}

func newFakeEC2() *fakeEC2 {
	return &fakeEC2{
		addresses:   map[string]*ec2types.Address{},
		instances:   map[string]*fakeInstance{},
		subnetZones: map[string]string{"subnet-test": "us-west-2a", "subnet-den": "us-west-2-den-1a"},
		zoneGroups:  map[string]string{"us-west-2a": "us-west-2", "us-west-2-den-1a": "us-west-2-den-1"},
		offered: map[string][]string{
			"us-west-2a":       {"t3.medium", "t3.small", "t3.micro"},
			"us-west-2-den-1a": {"t3.medium"},
		},
	}
}

// launch starts stackName's instance in subnet, as its stack's creation
// does, and returns its ID.
func (f *fakeEC2) launch(stackName, subnet string) string {
	f.next++
	id := "i-" + stackName
	f.instances[id] = &fakeInstance{
		eni: "eni-" + stackName, privateIP: fmt.Sprintf("10.0.0.%d", f.next), autoIP: fmt.Sprintf("198.51.100.%d", f.next),
		zone: f.subnetZones[subnet], state: ec2types.InstanceStateNameRunning,
	}
	return id
}

func (f *fakeEC2) DescribeSubnets(_ context.Context, in *ec2.DescribeSubnetsInput, _ ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error) {
	out := &ec2.DescribeSubnetsOutput{}
	for _, id := range in.SubnetIds {
		if zone, ok := f.subnetZones[id]; ok {
			out.Subnets = append(out.Subnets, ec2types.Subnet{SubnetId: aws.String(id), AvailabilityZone: aws.String(zone)})
		}
	}
	return out, nil
}

func (f *fakeEC2) DescribeInstanceTypeOfferings(_ context.Context, in *ec2.DescribeInstanceTypeOfferingsInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstanceTypeOfferingsOutput, error) {
	var zone string
	var wanted []string
	for _, filter := range in.Filters {
		switch aws.ToString(filter.Name) {
		case "location":
			zone = filter.Values[0]
		case "instance-type":
			wanted = filter.Values
		}
	}
	out := &ec2.DescribeInstanceTypeOfferingsOutput{}
	for _, offered := range f.offered[zone] {
		for _, want := range wanted {
			if offered == want {
				out.InstanceTypeOfferings = append(out.InstanceTypeOfferings, ec2types.InstanceTypeOffering{InstanceType: ec2types.InstanceType(offered), Location: aws.String(zone)})
			}
		}
	}
	return out, nil
}

func (f *fakeEC2) DescribeInstances(_ context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	out := &ec2.DescribeInstancesOutput{}
	for _, id := range in.InstanceIds {
		instance, ok := f.instances[id]
		if !ok {
			return nil, &smithy.GenericAPIError{Code: "InvalidInstanceID.NotFound", Message: id}
		}
		nic := ec2types.InstanceNetworkInterface{
			NetworkInterfaceId: aws.String(instance.eni),
			PrivateIpAddress:   aws.String(instance.privateIP),
			Attachment:         &ec2types.InstanceNetworkInterfaceAttachment{DeviceIndex: aws.Int32(0)},
		}
		if public := f.heldBy(instance.eni); public != "" {
			nic.Association = &ec2types.InstanceNetworkInterfaceAssociation{PublicIp: aws.String(public)}
		} else if instance.autoIP != "" {
			nic.Association = &ec2types.InstanceNetworkInterfaceAssociation{PublicIp: aws.String(instance.autoIP)}
		}
		var tags []ec2types.Tag
		for key, value := range instance.tags {
			tags = append(tags, ec2types.Tag{Key: aws.String(key), Value: aws.String(value)})
		}
		out.Reservations = append(out.Reservations, ec2types.Reservation{Instances: []ec2types.Instance{{
			InstanceId:        aws.String(id),
			State:             &ec2types.InstanceState{Name: instance.state},
			Placement:         &ec2types.Placement{AvailabilityZone: aws.String(instance.zone)},
			NetworkInterfaces: []ec2types.InstanceNetworkInterface{nic},
			Tags:              tags,
		}}})
	}
	return out, nil
}

func (f *fakeEC2) DescribeAvailabilityZones(_ context.Context, in *ec2.DescribeAvailabilityZonesInput, _ ...func(*ec2.Options)) (*ec2.DescribeAvailabilityZonesOutput, error) {
	out := &ec2.DescribeAvailabilityZonesOutput{}
	for _, zone := range in.ZoneNames {
		if group, ok := f.zoneGroups[zone]; ok {
			out.AvailabilityZones = append(out.AvailabilityZones, ec2types.AvailabilityZone{ZoneName: aws.String(zone), NetworkBorderGroup: aws.String(group)})
		}
	}
	return out, nil
}

func (f *fakeEC2) RebootInstances(_ context.Context, in *ec2.RebootInstancesInput, _ ...func(*ec2.Options)) (*ec2.RebootInstancesOutput, error) {
	for _, id := range in.InstanceIds {
		if _, ok := f.instances[id]; !ok {
			return nil, &smithy.GenericAPIError{Code: "InvalidInstanceID.NotFound", Message: id}
		}
		f.rebooted = append(f.rebooted, id)
	}
	return &ec2.RebootInstancesOutput{}, nil
}

func (f *fakeEC2) AllocateAddress(_ context.Context, in *ec2.AllocateAddressInput, _ ...func(*ec2.Options)) (*ec2.AllocateAddressOutput, error) {
	f.next++
	f.allocations++
	f.allocatedIn = append(f.allocatedIn, aws.ToString(in.NetworkBorderGroup))
	id := fmt.Sprintf("eipalloc-%d", f.next)
	address := &ec2types.Address{AllocationId: aws.String(id), PublicIp: aws.String(fmt.Sprintf("203.0.113.%d", f.next)), Domain: in.Domain, NetworkBorderGroup: in.NetworkBorderGroup}
	for _, spec := range in.TagSpecifications {
		if spec.ResourceType == ec2types.ResourceTypeElasticIp {
			address.Tags = append(address.Tags, spec.Tags...)
		}
	}
	f.addresses[id] = address
	return &ec2.AllocateAddressOutput{AllocationId: address.AllocationId, PublicIp: address.PublicIp, NetworkBorderGroup: address.NetworkBorderGroup}, nil
}

func (f *fakeEC2) AssociateAddress(_ context.Context, in *ec2.AssociateAddressInput, _ ...func(*ec2.Options)) (*ec2.AssociateAddressOutput, error) {
	if f.associateErr != nil {
		return nil, f.associateErr
	}
	address, ok := f.addresses[aws.ToString(in.AllocationId)]
	if !ok {
		return nil, errors.New("InvalidAllocationID.NotFound")
	}
	if address.AssociationId != nil && !aws.ToBool(in.AllowReassociation) {
		return nil, errors.New("Resource.AlreadyAssociated")
	}
	for _, other := range f.addresses {
		if other != address && aws.ToString(other.NetworkInterfaceId) == aws.ToString(in.NetworkInterfaceId) &&
			aws.ToString(other.PrivateIpAddress) == aws.ToString(in.PrivateIpAddress) {
			return nil, fmt.Errorf("test fake: %s already has %s on %s", aws.ToString(in.NetworkInterfaceId), aws.ToString(other.PublicIp), aws.ToString(in.PrivateIpAddress))
		}
	}
	f.next++
	address.AssociationId = aws.String(fmt.Sprintf("eipassoc-%d", f.next))
	address.NetworkInterfaceId, address.PrivateIpAddress = in.NetworkInterfaceId, in.PrivateIpAddress
	return &ec2.AssociateAddressOutput{AssociationId: address.AssociationId}, nil
}

func (f *fakeEC2) DisassociateAddress(_ context.Context, in *ec2.DisassociateAddressInput, _ ...func(*ec2.Options)) (*ec2.DisassociateAddressOutput, error) {
	for _, address := range f.addresses {
		if aws.ToString(address.AssociationId) == aws.ToString(in.AssociationId) {
			address.AssociationId, address.NetworkInterfaceId, address.PrivateIpAddress = nil, nil, nil
			return &ec2.DisassociateAddressOutput{}, nil
		}
	}
	return nil, errors.New("InvalidAssociationID.NotFound")
}

func (f *fakeEC2) ReleaseAddress(_ context.Context, in *ec2.ReleaseAddressInput, _ ...func(*ec2.Options)) (*ec2.ReleaseAddressOutput, error) {
	id := aws.ToString(in.AllocationId)
	address, ok := f.addresses[id]
	if !ok {
		return nil, errors.New("InvalidAllocationID.NotFound")
	}
	if address.AssociationId != nil {
		return nil, errors.New("InvalidIPAddress.InUse")
	}
	delete(f.addresses, id)
	f.released = append(f.released, aws.ToString(address.PublicIp))
	f.releasedIn = append(f.releasedIn, aws.ToString(in.NetworkBorderGroup))
	return &ec2.ReleaseAddressOutput{}, nil
}

func (f *fakeEC2) DescribeAddresses(_ context.Context, in *ec2.DescribeAddressesInput, _ ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error) {
	out := &ec2.DescribeAddressesOutput{}
	for i := 1; i <= f.next; i++ {
		address, ok := f.addresses[fmt.Sprintf("eipalloc-%d", i)]
		if ok && matchesAll(*address, in.Filters) {
			out.Addresses = append(out.Addresses, *address)
		}
	}
	return out, nil
}

func matchesAll(address ec2types.Address, filters []ec2types.Filter) bool {
	for _, filter := range filters {
		name := aws.ToString(filter.Name)
		var have []string
		switch {
		case name == "network-interface-id":
			have = []string{aws.ToString(address.NetworkInterfaceId)}
		case name == "tag-key":
			for _, tag := range address.Tags {
				have = append(have, aws.ToString(tag.Key))
			}
		case strings.HasPrefix(name, "tag:"):
			for _, tag := range address.Tags {
				if aws.ToString(tag.Key) == strings.TrimPrefix(name, "tag:") {
					have = append(have, aws.ToString(tag.Value))
				}
			}
		default:
			panic("test fake: unsupported filter " + name)
		}
		matched := false
		for _, want := range filter.Values {
			for _, h := range have {
				matched = matched || h == want
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

// heldBy is the Elastic IP associated with eni, or "".
func (f *fakeEC2) heldBy(eni string) string {
	for _, address := range f.addresses {
		if aws.ToString(address.NetworkInterfaceId) == eni {
			return aws.ToString(address.PublicIp)
		}
	}
	return ""
}

// avenStack launches correlationID's aven stack, whose instance's interface
// is eni-<stack name>, and returns the stack name.
func avenStack(t *testing.T, d *Driver, correlationID string) string {
	t.Helper()
	inst, err := d.Create(context.Background(), correlationID, avenRequest())
	if err != nil {
		t.Fatalf("create %s: %v", correlationID, err)
	}
	return inst.ID
}

func newEgressRig(t *testing.T) (*Driver, *fakeCFN, *fakeEC2) {
	t.Helper()
	cfn := newFakeCFN(newFakeECS())
	d := testDriver(cfn, cfn.ecs)
	return d, cfn, cfn.ec2
}

// #768: an aven is an instance of its own, in the placement's subnet and
// behind its security groups, with the placement stack's aven instance
// profile, and an auto-assigned public IP until its Elastic IP replaces it.
func TestCreateAven_LaunchesAnInstanceOfItsOwn(t *testing.T) {
	d, cfn, _ := newEgressRig(t)
	if _, err := d.Create(context.Background(), "alloc-1", avenRequest()); err != nil {
		t.Fatalf("create: %v", err)
	}
	for key, want := range map[string]string{
		"SubnetId":            "subnet-test",
		"SecurityGroupIds":    "sg-test",
		"InstanceProfileName": "karst-aven-instance-placement",
		"InstanceType":        "t3.micro",
		"LogGroup":            "/karst/test",
	} {
		if got := cfn.lastParams[key]; got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	for _, want := range []string{
		"Type: AWS::EC2::Instance",
		"AssociatePublicIpAddress: true",
		"SourceDestCheck: false",
		"GroupSet: !Ref SecurityGroupIds",
		"IamInstanceProfile: !Ref InstanceProfileName",
		"/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64",
	} {
		if !strings.Contains(avenTemplate, want) {
			t.Errorf("avenTemplate lacks %q", want)
		}
	}
	for _, gone := range []string{"AWS::ECS::", "awsvpc", "Ec2CapacityProviderName"} {
		if strings.Contains(avenTemplate, gone) {
			t.Errorf("avenTemplate still has %q", gone)
		}
	}

	d.defaults.SubnetID = ""
	if _, err := d.Create(context.Background(), "alloc-2", avenRequest()); err == nil {
		t.Fatal("an aven was launched with no subnet for its instance")
	}
}

// A Local Zone offers nothing below t3.medium; a zone offering none of the
// aven's types is refused before anything is created.
func TestCreateAven_PicksTheCheapestInstanceTypeTheZoneOffers(t *testing.T) {
	d, cfn, ec2Fake := newEgressRig(t)
	d.defaults.SubnetID = "subnet-den"
	if _, err := d.Create(context.Background(), "alloc-1", avenRequest()); err != nil {
		t.Fatalf("create: %v", err)
	}
	if got := cfn.lastParams["InstanceType"]; got != "t3.medium" {
		t.Fatalf("InstanceType in the Local Zone = %q, want t3.medium", got)
	}

	ec2Fake.offered["us-west-2-den-1a"] = []string{"c5.large"}
	if _, err := d.Create(context.Background(), "alloc-2", avenRequest()); err == nil || !strings.Contains(err.Error(), "offers none of") {
		t.Fatalf("err = %v, want a refusal naming the instance types", err)
	}
	if cfn.createCalls != 1 || len(d.secrets.(*fakeSecrets).values) != 1 {
		t.Fatalf("%d stacks and secrets %v; nothing may be created without an instance type", cfn.createCalls, d.secrets.(*fakeSecrets).values)
	}
}

// #688 on AWS: the allocation's Elastic IP goes on the first instance's
// interface, and at cutover moves to the replacement's. The replacement
// meanwhile egresses from the public IP it was launched with, so no interim
// Elastic IP is allocated. The address the exit egresses from is the same
// before and after.
func TestEgress_AReplacementTakesOverTheAllocationsElasticIP(t *testing.T) {
	d, _, ec2Fake := newEgressRig(t)
	ctx := context.Background()
	old := avenStack(t, d, "alloc-1")
	oldENI := "eni-" + old

	before, err := d.AttachEgressAddress(ctx, "alloc-1", old, infraprovision.AllocationAddress)
	if err != nil || before == "" {
		t.Fatalf("attach the allocation's address: %q, %v", before, err)
	}
	if ec2Fake.heldBy(oldENI) != before {
		t.Fatalf("%s holds %q, want %q", oldENI, ec2Fake.heldBy(oldENI), before)
	}
	again, err := d.AttachEgressAddress(ctx, "alloc-1", old, infraprovision.AllocationAddress)
	if err != nil || again != before || ec2Fake.allocations != 1 {
		t.Fatalf("attaching again = %q, %v with %d allocations; want the same address, allocated once", again, err, ec2Fake.allocations)
	}

	replacement := avenStack(t, d, "alloc-1-r7")
	newENI := "eni-" + replacement
	interim, err := d.AttachEgressAddress(ctx, "alloc-1", replacement, infraprovision.InstanceAddress)
	if err != nil || interim != ec2Fake.instances["i-"+replacement].autoIP {
		t.Fatalf("interim address = %q, %v; want the replacement's own launch address", interim, err)
	}
	if ec2Fake.allocations != 1 {
		t.Fatalf("%d Elastic IPs allocated; the replacement's launch address needs no interim one", ec2Fake.allocations)
	}
	if ec2Fake.heldBy(oldENI) != before {
		t.Fatal("giving the replacement an address took the old aven's")
	}

	moved, err := d.AttachEgressAddress(ctx, "alloc-1", replacement, infraprovision.AllocationAddress)
	if err != nil || moved != before {
		t.Fatalf("move = %q, %v; want %q", moved, err, before)
	}
	if ec2Fake.heldBy(newENI) != before || ec2Fake.heldBy(oldENI) != "" {
		t.Fatalf("after the move %s holds %q and %s %q; want only the new one, with %q", oldENI, ec2Fake.heldBy(oldENI), newENI, ec2Fake.heldBy(newENI), before)
	}

	// The old stack goes; the allocation's address does not go with it.
	if _, err := d.Destroy(ctx, old); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	if ec2Fake.heldBy(newENI) != before || len(ec2Fake.released) != 0 {
		t.Fatalf("destroying the old stack took the allocation's address (released %v)", ec2Fake.released)
	}
}

// An instance with no public address of its own still gets an interim
// Elastic IP, released when the allocation's arrives.
func TestEgress_AnInstanceWithoutALaunchAddressGetsAnInterimOne(t *testing.T) {
	d, _, ec2Fake := newEgressRig(t)
	ctx := context.Background()
	stack := avenStack(t, d, "alloc-1-r2")
	ec2Fake.instances["i-"+stack].autoIP = ""

	interim, err := d.AttachEgressAddress(ctx, "alloc-1", stack, infraprovision.InstanceAddress)
	if err != nil || interim == "" || ec2Fake.heldBy("eni-"+stack) != interim {
		t.Fatalf("interim = %q, %v; want an Elastic IP on the interface", interim, err)
	}
	moved, err := d.AttachEgressAddress(ctx, "alloc-1", stack, infraprovision.AllocationAddress)
	if err != nil || moved == interim {
		t.Fatalf("allocation address = %q, %v", moved, err)
	}
	if len(ec2Fake.released) != 1 || ec2Fake.released[0] != interim {
		t.Fatalf("released = %v, want the interim %s", ec2Fake.released, interim)
	}
}

// An Elastic IP for an interface in a Local Zone must come from the zone's
// network border group, not the region's, and is released in it.
func TestEgress_AllocatesInTheZonesNetworkBorderGroup(t *testing.T) {
	d, _, ec2Fake := newEgressRig(t)
	d.defaults.SubnetID = "subnet-den"
	ctx := context.Background()
	stack := avenStack(t, d, "alloc-1")
	if _, err := d.AttachEgressAddress(ctx, "alloc-1", stack, infraprovision.AllocationAddress); err != nil {
		t.Fatalf("attach: %v", err)
	}
	if len(ec2Fake.allocatedIn) != 1 || ec2Fake.allocatedIn[0] != "us-west-2-den-1" {
		t.Fatalf("allocated in %v, want [us-west-2-den-1]", ec2Fake.allocatedIn)
	}
	if _, err := d.Destroy(ctx, stack); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	// Terminating the instance takes the association with it.
	for _, address := range ec2Fake.addresses {
		address.AssociationId, address.NetworkInterfaceId, address.PrivateIpAddress = nil, nil, nil
	}
	if err := d.ReleaseEgressAddress(ctx, "alloc-1"); err != nil {
		t.Fatalf("release: %v", err)
	}
	if len(ec2Fake.releasedIn) != 1 || ec2Fake.releasedIn[0] != "us-west-2-den-1" {
		t.Fatalf("released in %v, want [us-west-2-den-1]", ec2Fake.releasedIn)
	}
}

// Until the stack and its instance are up there is nothing to attach to:
// "not yet", not a failure. A stack whose instance has gone (terminated
// outside the stack) is a failure.
func TestEgress_WaitsForTheInstanceToRun(t *testing.T) {
	d, cfn, ec2Fake := newEgressRig(t)
	ctx := context.Background()
	cfn.instantComplete = false
	stack := avenStack(t, d, "alloc-1")
	if got, err := d.AttachEgressAddress(ctx, "alloc-1", stack, infraprovision.AllocationAddress); err != nil || got != "" {
		t.Fatalf("while the stack is creating = %q, %v; want \"\", nil", got, err)
	}
	cfn.completeStack(stack)
	ec2Fake.instances["i-"+stack].state = ec2types.InstanceStateNamePending
	if got, err := d.AttachEgressAddress(ctx, "alloc-1", stack, infraprovision.AllocationAddress); err != nil || got != "" {
		t.Fatalf("while the instance is pending = %q, %v; want \"\", nil", got, err)
	}
	ec2Fake.instances["i-"+stack].state = ec2types.InstanceStateNameRunning
	if got, err := d.AttachEgressAddress(ctx, "alloc-1", stack, infraprovision.AllocationAddress); err != nil || got == "" {
		t.Fatalf("once running = %q, %v; want the allocation's address", got, err)
	}
	ec2Fake.instances["i-"+stack].state = ec2types.InstanceStateNameTerminated
	if _, err := d.AttachEgressAddress(ctx, "alloc-1", stack, infraprovision.AllocationAddress); err == nil || !strings.Contains(err.Error(), "terminated") {
		t.Fatalf("err = %v, want the terminated instance reported", err)
	}
}

// #763 failed every aven only after the 20-minute enroll timeout. An error
// EC2 will repeat on every retry is marked refused, so the allocation fails
// at once with it; a throttle is not.
func TestEgress_MarksWhatEC2RefusesOutright(t *testing.T) {
	d, _, ec2Fake := newEgressRig(t)
	ctx := context.Background()
	stack := avenStack(t, d, "alloc-1")

	ec2Fake.associateErr = &smithy.GenericAPIError{Code: "AuthFailure", Message: "You do not have permission to access the specified resource."}
	_, err := d.AttachEgressAddress(ctx, "alloc-1", stack, infraprovision.AllocationAddress)
	if !errors.Is(err, infraprovision.ErrRefused) || !strings.Contains(err.Error(), "AuthFailure") {
		t.Fatalf("err = %v, want ErrRefused carrying EC2's reason", err)
	}
	for _, code := range []string{"RequestLimitExceeded", "InvalidNetworkInterfaceID.NotFound", "IncorrectInstanceState"} {
		ec2Fake.associateErr = &smithy.GenericAPIError{Code: code}
		if _, err := d.AttachEgressAddress(ctx, "alloc-1", stack, infraprovision.AllocationAddress); err == nil || errors.Is(err, infraprovision.ErrRefused) {
			t.Errorf("%s: err = %v, want a retryable failure", code, err)
		}
	}
	ec2Fake.associateErr = errors.New("dial tcp: i/o timeout")
	if _, err := d.AttachEgressAddress(ctx, "alloc-1", stack, infraprovision.AllocationAddress); err == nil || errors.Is(err, infraprovision.ErrRefused) {
		t.Errorf("a network error: err = %v, want a retryable failure", err)
	}
}

// An aven stack from before #768 runs as an ECS service, whose interface
// EC2 will not give an Elastic IP: unsupported, not an error to fail on.
func TestEgress_AnECSServiceStackCannotTakeAnAddress(t *testing.T) {
	d, cfn, _ := newEgressRig(t)
	stack := avenStack(t, d, "alloc-1")
	cfn.stacks[stack].outputs = nil
	_, err := d.AttachEgressAddress(context.Background(), "alloc-1", stack, infraprovision.AllocationAddress)
	if !errors.Is(err, infraprovision.ErrEgressAddressUnsupported) {
		t.Fatalf("err = %v, want ErrEgressAddressUnsupported", err)
	}
}

// Another allocation's stack, or an estavelle's, is never given an address.
func TestEgress_RefusesStacksThatAreNotTheAllocations(t *testing.T) {
	d, _, _ := newEgressRig(t)
	stack := avenStack(t, d, "alloc-1")
	for _, tc := range []struct{ allocation, stack string }{
		{"alloc-2", stack},
		{"alloc", stack},
		{"alloc-1", "karst-estavelle-alloc-1"},
	} {
		if _, err := d.AttachEgressAddress(context.Background(), tc.allocation, tc.stack, infraprovision.AllocationAddress); err == nil {
			t.Errorf("attached allocation %s's address to %s", tc.allocation, tc.stack)
		}
	}
}

// Releasing frees the allocation's address, associated or not, and any
// interim one left behind, but no other allocation's; releasing again
// succeeds.
func TestEgress_ReleaseFreesOnlyTheAllocationsAddresses(t *testing.T) {
	d, _, ec2Fake := newEgressRig(t)
	ctx := context.Background()
	mine := avenStack(t, d, "alloc-1")
	theirs := avenStack(t, d, "alloc-2")
	replacement := avenStack(t, d, "alloc-1-r3")
	ec2Fake.instances["i-"+replacement].autoIP = ""
	if _, err := d.AttachEgressAddress(ctx, "alloc-1", mine, infraprovision.AllocationAddress); err != nil {
		t.Fatal(err)
	}
	if _, err := d.AttachEgressAddress(ctx, "alloc-1", replacement, infraprovision.InstanceAddress); err != nil {
		t.Fatal(err)
	}
	other, err := d.AttachEgressAddress(ctx, "alloc-2", theirs, infraprovision.AllocationAddress)
	if err != nil {
		t.Fatal(err)
	}

	if err := d.ReleaseEgressAddress(ctx, "alloc-1"); err != nil {
		t.Fatalf("release: %v", err)
	}
	if len(ec2Fake.released) != 2 {
		t.Fatalf("released = %v, want alloc-1's own and interim address", ec2Fake.released)
	}
	if ec2Fake.heldBy("eni-"+theirs) != other {
		t.Fatal("releasing alloc-1 took alloc-2's address")
	}
	if err := d.ReleaseEgressAddress(ctx, "alloc-1"); err != nil {
		t.Fatalf("releasing again: %v", err)
	}
}

// Destroying a replacement stack that never took the allocation's address
// (a replacement deprovisioned mid-way) releases its interim address.
func TestEgress_DestroyReleasesTheStacksInterimAddress(t *testing.T) {
	d, _, ec2Fake := newEgressRig(t)
	ctx := context.Background()
	replacement := avenStack(t, d, "alloc-1-r3")
	ec2Fake.instances["i-"+replacement].autoIP = ""
	interim, err := d.AttachEgressAddress(ctx, "alloc-1", replacement, infraprovision.InstanceAddress)
	if err != nil {
		t.Fatal(err)
	}
	// Deleting the stack terminates the instance and deletes its
	// interface, and with it the association.
	for _, address := range ec2Fake.addresses {
		address.AssociationId, address.NetworkInterfaceId, address.PrivateIpAddress = nil, nil, nil
	}
	if _, err := d.Destroy(ctx, replacement); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	if len(ec2Fake.released) != 1 || ec2Fake.released[0] != interim {
		t.Fatalf("released = %v, want %s", ec2Fake.released, interim)
	}
}
