// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package cloudformationdriver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
)

func (f *fakeECS) ListTasks(_ context.Context, in *ecs.ListTasksInput, _ ...func(*ecs.Options)) (*ecs.ListTasksOutput, error) {
	out := &ecs.ListTasksOutput{}
	if svc, ok := f.services[aws.ToString(in.ServiceName)]; ok {
		for _, task := range svc.tasks {
			out.TaskArns = append(out.TaskArns, aws.ToString(task.TaskArn))
		}
	}
	return out, nil
}

func (f *fakeECS) DescribeTasks(_ context.Context, in *ecs.DescribeTasksInput, _ ...func(*ecs.Options)) (*ecs.DescribeTasksOutput, error) {
	out := &ecs.DescribeTasksOutput{}
	for _, svc := range f.services {
		for _, task := range svc.tasks {
			for _, arn := range in.Tasks {
				if arn == aws.ToString(task.TaskArn) {
					out.Tasks = append(out.Tasks, task)
				}
			}
		}
	}
	return out, nil
}

// runTask starts a task for service on its own network interface, as an
// awsvpc task gets one; the newest task is started last.
func (f *fakeECS) runTask(service, eni, privateIP string) {
	svc := f.services[service]
	started := time.Now().Add(time.Duration(len(svc.tasks)) * time.Second)
	svc.tasks = append(svc.tasks, ecstypes.Task{
		TaskArn:    aws.String(fmt.Sprintf("arn:aws:ecs:test:task/%s/%d", service, len(svc.tasks))),
		LastStatus: aws.String("RUNNING"),
		StartedAt:  &started,
		Attachments: []ecstypes.Attachment{{
			Type:   aws.String("ElasticNetworkInterface"),
			Status: aws.String("ATTACHED"),
			Details: []ecstypes.KeyValuePair{
				{Name: aws.String("networkInterfaceId"), Value: aws.String(eni)},
				{Name: aws.String("privateIPv4Address"), Value: aws.String(privateIP)},
			},
		}},
	})
}

// stopTasks stops every task of service, as a task restart does before
// its replacement starts.
func (f *fakeECS) stopTasks(service string) { f.services[service].tasks = nil }

// fakeEC2 models Elastic IPs: one association per address, one address per
// network interface's private IP, no release of an associated address and
// no re-association without AllowReassociation, as EC2 enforces them.
type fakeEC2 struct {
	addresses   map[string]*ec2types.Address // allocation ID -> address
	next        int
	allocations int
	released    []string
}

func newFakeEC2() *fakeEC2 { return &fakeEC2{addresses: map[string]*ec2types.Address{}} }

func (f *fakeEC2) AllocateAddress(_ context.Context, in *ec2.AllocateAddressInput, _ ...func(*ec2.Options)) (*ec2.AllocateAddressOutput, error) {
	f.next++
	f.allocations++
	id := fmt.Sprintf("eipalloc-%d", f.next)
	address := &ec2types.Address{AllocationId: aws.String(id), PublicIp: aws.String(fmt.Sprintf("203.0.113.%d", f.next)), Domain: in.Domain}
	for _, spec := range in.TagSpecifications {
		if spec.ResourceType == ec2types.ResourceTypeElasticIp {
			address.Tags = append(address.Tags, spec.Tags...)
		}
	}
	f.addresses[id] = address
	return &ec2.AllocateAddressOutput{AllocationId: address.AllocationId, PublicIp: address.PublicIp}, nil
}

func (f *fakeEC2) AssociateAddress(_ context.Context, in *ec2.AssociateAddressInput, _ ...func(*ec2.Options)) (*ec2.AssociateAddressOutput, error) {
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

// heldBy is the public IP associated with eni, or "".
func (f *fakeEC2) heldBy(eni string) string {
	for _, address := range f.addresses {
		if aws.ToString(address.NetworkInterfaceId) == eni {
			return aws.ToString(address.PublicIp)
		}
	}
	return ""
}

// avenStack launches correlationID's aven stack with one running task on
// eni.
func avenStack(t *testing.T, d *Driver, ecsFake *fakeECS, correlationID, eni string) string {
	t.Helper()
	inst, err := d.Create(context.Background(), correlationID, avenRequest())
	if err != nil {
		t.Fatalf("create %s: %v", correlationID, err)
	}
	ecsFake.runTask(inst.ID, eni, "10.0.0."+strings.TrimPrefix(eni, "eni-"))
	return inst.ID
}

func newEgressRig(t *testing.T) (*Driver, *fakeECS, *fakeEC2) {
	t.Helper()
	ecsFake := newFakeECS()
	d := ec2TestDriver(newFakeCFN(ecsFake), ecsFake)
	return d, ecsFake, d.ec2.(*fakeEC2)
}

// An aven's task gets its own network interface in the placement's subnet,
// behind its security groups: what lets it egress from an address that is
// not its host's.
func TestCreateAven_RunsTheTaskOnItsOwnNetworkInterface(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := ec2TestDriver(cfn, ecsFake)
	if _, err := d.Create(context.Background(), "alloc-1", avenRequest()); err != nil {
		t.Fatalf("create: %v", err)
	}
	if cfn.lastParams["SubnetId"] != "subnet-test" || cfn.lastParams["SecurityGroupIds"] != "sg-test" {
		t.Fatalf("network parameters = %q / %q, want the placement's subnet and security groups", cfn.lastParams["SubnetId"], cfn.lastParams["SecurityGroupIds"])
	}
	for _, want := range []string{"NetworkMode: awsvpc", "AssignPublicIp: DISABLED", "Subnets: [!Ref SubnetId]", "SecurityGroups: !Ref SecurityGroupIds"} {
		if !strings.Contains(avenTemplate, want) {
			t.Errorf("avenTemplate lacks %q", want)
		}
	}

	d.defaults.SubnetID = ""
	if _, err := d.Create(context.Background(), "alloc-2", avenRequest()); err == nil {
		t.Fatal("an aven was launched with no subnet for its network interface")
	}
}

// #688 on AWS: the allocation's Elastic IP goes on the first task, an
// interim one on a replacement's task, and at cutover the allocation's
// moves to the replacement and the interim one is released. The address
// the exit egresses from is the same before and after.
func TestEgress_AReplacementTakesOverTheAllocationsElasticIP(t *testing.T) {
	d, ecsFake, ec2Fake := newEgressRig(t)
	ctx := context.Background()
	old := avenStack(t, d, ecsFake, "alloc-1", "eni-1")

	before, err := d.AttachEgressAddress(ctx, "alloc-1", old, infraprovision.AllocationAddress)
	if err != nil || before == "" {
		t.Fatalf("attach the allocation's address: %q, %v", before, err)
	}
	if ec2Fake.heldBy("eni-1") != before {
		t.Fatalf("eni-1 holds %q, want %q", ec2Fake.heldBy("eni-1"), before)
	}
	again, err := d.AttachEgressAddress(ctx, "alloc-1", old, infraprovision.AllocationAddress)
	if err != nil || again != before || ec2Fake.allocations != 1 {
		t.Fatalf("attaching again = %q, %v with %d allocations; want the same address, allocated once", again, err, ec2Fake.allocations)
	}

	replacement := avenStack(t, d, ecsFake, "alloc-1-r7", "eni-2")
	interim, err := d.AttachEgressAddress(ctx, "alloc-1", replacement, infraprovision.InstanceAddress)
	if err != nil || interim == "" || interim == before {
		t.Fatalf("interim address = %q, %v; want one of the replacement's own", interim, err)
	}
	if ec2Fake.heldBy("eni-1") != before {
		t.Fatal("giving the replacement an interim address took the old aven's")
	}

	moved, err := d.AttachEgressAddress(ctx, "alloc-1", replacement, infraprovision.AllocationAddress)
	if err != nil || moved != before {
		t.Fatalf("move = %q, %v; want %q", moved, err, before)
	}
	if ec2Fake.heldBy("eni-2") != before || ec2Fake.heldBy("eni-1") != "" {
		t.Fatalf("after the move eni-1 holds %q and eni-2 %q; want only eni-2, with %q", ec2Fake.heldBy("eni-1"), ec2Fake.heldBy("eni-2"), before)
	}
	if len(ec2Fake.released) != 1 || ec2Fake.released[0] != interim {
		t.Fatalf("released = %v, want the interim %s", ec2Fake.released, interim)
	}

	// The old stack goes; the allocation's address does not go with it.
	if _, err := d.Destroy(ctx, old); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	if ec2Fake.heldBy("eni-2") != before {
		t.Fatal("destroying the old stack took the allocation's address")
	}
}

// A task that restarts comes back on a new network interface without its
// address; attaching again gives the new one the same address. Before the
// new task is running there is nothing to attach to.
func TestEgress_ARestartedTaskGetsTheSameAddressBack(t *testing.T) {
	d, ecsFake, ec2Fake := newEgressRig(t)
	ctx := context.Background()
	stack := avenStack(t, d, ecsFake, "alloc-1", "eni-1")
	before, err := d.AttachEgressAddress(ctx, "alloc-1", stack, infraprovision.AllocationAddress)
	if err != nil {
		t.Fatalf("attach: %v", err)
	}

	ecsFake.stopTasks(stack)
	if got, err := d.AttachEgressAddress(ctx, "alloc-1", stack, infraprovision.AllocationAddress); err != nil || got != "" {
		t.Fatalf("with no task running = %q, %v; want \"\", nil (not yet)", got, err)
	}
	ecsFake.runTask(stack, "eni-9", "10.0.0.9")
	after, err := d.AttachEgressAddress(ctx, "alloc-1", stack, infraprovision.AllocationAddress)
	if err != nil || after != before || ec2Fake.heldBy("eni-9") != before {
		t.Fatalf("after the restart = %q, %v (eni-9 holds %q); want %q", after, err, ec2Fake.heldBy("eni-9"), before)
	}
}

// During a forced deployment (a re-key) the old and new task run side by
// side; the address goes to the newer one, which is the one that stays.
func TestEgress_TheNewestTaskTakesTheAddress(t *testing.T) {
	d, ecsFake, ec2Fake := newEgressRig(t)
	stack := avenStack(t, d, ecsFake, "alloc-1", "eni-1")
	ecsFake.runTask(stack, "eni-2", "10.0.0.2")
	address, err := d.AttachEgressAddress(context.Background(), "alloc-1", stack, infraprovision.AllocationAddress)
	if err != nil || ec2Fake.heldBy("eni-2") != address {
		t.Fatalf("eni-2 holds %q, want %q (%v)", ec2Fake.heldBy("eni-2"), address, err)
	}
}

// An aven stack from before awsvpc egresses from its EC2 host's address,
// which is not this aven's to move: unsupported, not an error to fail on.
func TestEgress_ABridgeModeStackCannotTakeAnAddress(t *testing.T) {
	d, ecsFake, _ := newEgressRig(t)
	stack := avenStack(t, d, ecsFake, "alloc-1", "eni-1")
	ecsFake.services[stack].awsvpc = false
	_, err := d.AttachEgressAddress(context.Background(), "alloc-1", stack, infraprovision.AllocationAddress)
	if !errors.Is(err, infraprovision.ErrEgressAddressUnsupported) {
		t.Fatalf("err = %v, want ErrEgressAddressUnsupported", err)
	}
}

// Another allocation's stack, or an estavelle's, is never given an address.
func TestEgress_RefusesStacksThatAreNotTheAllocations(t *testing.T) {
	d, ecsFake, _ := newEgressRig(t)
	stack := avenStack(t, d, ecsFake, "alloc-1", "eni-1")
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
	d, ecsFake, ec2Fake := newEgressRig(t)
	ctx := context.Background()
	mine := avenStack(t, d, ecsFake, "alloc-1", "eni-1")
	theirs := avenStack(t, d, ecsFake, "alloc-2", "eni-2")
	replacement := avenStack(t, d, ecsFake, "alloc-1-r3", "eni-3")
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
	if ec2Fake.heldBy("eni-2") != other {
		t.Fatal("releasing alloc-1 took alloc-2's address")
	}
	if err := d.ReleaseEgressAddress(ctx, "alloc-1"); err != nil {
		t.Fatalf("releasing again: %v", err)
	}
}

// Destroying a replacement stack that never took the allocation's address
// (a replacement deprovisioned mid-way) releases its interim address.
func TestEgress_DestroyReleasesTheStacksInterimAddress(t *testing.T) {
	d, ecsFake, ec2Fake := newEgressRig(t)
	ctx := context.Background()
	replacement := avenStack(t, d, ecsFake, "alloc-1-r3", "eni-3")
	interim, err := d.AttachEgressAddress(ctx, "alloc-1", replacement, infraprovision.InstanceAddress)
	if err != nil {
		t.Fatal(err)
	}
	// Deleting the stack deletes the task and its interface, and with it
	// the association.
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
