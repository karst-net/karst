// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package cloudformationdriver

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	smtypes "github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
)

// fakeECS holds the DescribeServices/UpdateService surface this driver
// reads and acts on -- it never calls CreateService/DeleteService itself
// (fakeCFN's own CreateStack/DeleteStack simulate those side effects
// instead, exactly as the real CloudFormation service would).
type fakeECS struct {
	services map[string]*fakeService
	forced   []string
}

type fakeService struct {
	arn          string
	runningCount int32
	tags         []ecstypes.Tag
}

func newFakeECS() *fakeECS { return &fakeECS{services: map[string]*fakeService{}} }

func (f *fakeECS) addService(name string, tags []ecstypes.Tag) {
	f.services[name] = &fakeService{arn: "arn:aws:ecs:test:service/" + name, runningCount: 1, tags: tags}
}

func (f *fakeECS) DescribeServices(_ context.Context, in *ecs.DescribeServicesInput, _ ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	var out []ecstypes.Service
	for _, name := range in.Services {
		if svc, ok := f.services[name]; ok {
			out = append(out, ecstypes.Service{
				ServiceArn:   aws.String(svc.arn),
				RunningCount: svc.runningCount,
				Tags:         svc.tags,
			})
		}
	}
	return &ecs.DescribeServicesOutput{Services: out}, nil
}

func (f *fakeECS) UpdateService(_ context.Context, in *ecs.UpdateServiceInput, _ ...func(*ecs.Options)) (*ecs.UpdateServiceOutput, error) {
	name := aws.ToString(in.Service)
	if svc, ok := f.services[name]; ok {
		if in.DesiredCount != nil && *in.DesiredCount == 0 {
			svc.runningCount = 0
		}
	}
	if in.ForceNewDeployment {
		f.forced = append(f.forced, name)
	}
	return &ecs.UpdateServiceOutput{}, nil
}

// fakeCFN simulates just enough of CloudFormation for this driver:
// CreateStack records the stack and, unless instantComplete is false,
// immediately plays out what a real stack would eventually do -- register
// the tagged ECS service (an estavelle) or launch the instance (an aven) and
// mark itself CREATE_COMPLETE. instantComplete = false lets a test observe
// the CREATE_IN_PROGRESS window TLSServerName must treat as "not yet", not a
// failure.
type fakeCFN struct {
	ecs *fakeECS
	ec2 *fakeEC2
	// events are DescribeStackEvents' answer, by stack name.
	events          map[string][]cftypes.StackEvent
	stacks          map[string]*fakeStack
	instantComplete bool
	createErr       error
	createCalls     int
	lastParams      map[string]string
	deletedStacks   []string
	// deleteFails, when set, makes DeleteStack leave the stack behind in
	// DELETE_FAILED instead of removing it -- simulating the real
	// DeregisterTaskDefinition AccessDeniedException found against the
	// live AWS account, where CloudFormation accepts the delete request
	// but a resource inside the stack never actually goes away.
	deleteFails bool
	// deleteSlow, when set, leaves a deleted stack DELETE_IN_PROGRESS --
	// an ECS service drain that outlasts Destroy's own wait (GitHub issue
	// #611). Removing it from stacks finishes the deletion.
	deleteSlow bool
}

type fakeStack struct {
	status  cftypes.StackStatus
	outputs []cftypes.Output
	// aven and subnet are what completing the stack launches: an aven's
	// instance, in subnet.
	aven   bool
	subnet string
}

func newFakeCFN(ecsFake *fakeECS) *fakeCFN {
	return &fakeCFN{ecs: ecsFake, ec2: newFakeEC2(), events: map[string][]cftypes.StackEvent{}, stacks: map[string]*fakeStack{}, instantComplete: true}
}

func (f *fakeCFN) CreateStack(_ context.Context, in *cloudformation.CreateStackInput, _ ...func(*cloudformation.Options)) (*cloudformation.CreateStackOutput, error) {
	f.createCalls++
	if f.createErr != nil {
		return nil, f.createErr
	}
	name := aws.ToString(in.StackName)
	f.lastParams = map[string]string{}
	for _, p := range in.Parameters {
		f.lastParams[aws.ToString(p.ParameterKey)] = aws.ToString(p.ParameterValue)
	}
	f.stacks[name] = &fakeStack{status: cftypes.StackStatusCreateInProgress, aven: aws.ToString(in.TemplateBody) == avenTemplate, subnet: f.lastParams["SubnetId"]}
	if f.instantComplete {
		f.completeStack(name)
	}
	return &cloudformation.CreateStackOutput{}, nil
}

func (f *fakeCFN) DescribeStackEvents(_ context.Context, in *cloudformation.DescribeStackEventsInput, _ ...func(*cloudformation.Options)) (*cloudformation.DescribeStackEventsOutput, error) {
	return &cloudformation.DescribeStackEventsOutput{StackEvents: f.events[aws.ToString(in.StackName)]}, nil
}

func (f *fakeCFN) DescribeStacks(_ context.Context, in *cloudformation.DescribeStacksInput, _ ...func(*cloudformation.Options)) (*cloudformation.DescribeStacksOutput, error) {
	name := aws.ToString(in.StackName)
	stack, ok := f.stacks[name]
	if !ok {
		return nil, fmt.Errorf("ValidationError: Stack with id %s does not exist", name)
	}
	return &cloudformation.DescribeStacksOutput{Stacks: []cftypes.Stack{{StackName: aws.String(name), StackStatus: stack.status, Outputs: stack.outputs}}}, nil
}

func (f *fakeCFN) DeleteStack(_ context.Context, in *cloudformation.DeleteStackInput, _ ...func(*cloudformation.Options)) (*cloudformation.DeleteStackOutput, error) {
	name := aws.ToString(in.StackName)
	f.deletedStacks = append(f.deletedStacks, name)
	if f.deleteFails {
		f.stacks[name].status = cftypes.StackStatusDeleteFailed
		return &cloudformation.DeleteStackOutput{}, nil
	}
	if f.deleteSlow {
		if stack, ok := f.stacks[name]; ok {
			stack.status = cftypes.StackStatusDeleteInProgress
		}
		return &cloudformation.DeleteStackOutput{}, nil
	}
	delete(f.stacks, name)
	return &cloudformation.DeleteStackOutput{}, nil
}

// completeStack flips an in-progress stack to CREATE_COMPLETE and
// registers its service, or launches its aven instance -- simulating a later
// tick after CloudFormation finishes.
func (f *fakeCFN) completeStack(name string) {
	stack := f.stacks[name]
	stack.status = cftypes.StackStatusCreateComplete
	if stack.aven {
		id := f.ec2.launch(name, stack.subnet)
		stack.outputs = []cftypes.Output{{OutputKey: aws.String(avenInstanceOutput), OutputValue: aws.String(id)}}
		return
	}
	f.ecs.addService(name, []ecstypes.Tag{
		{Key: aws.String(poolTagKey), Value: aws.String(f.lastParams["PoolId"])},
		{Key: aws.String(tlsServerNameTagKey), Value: aws.String(f.lastParams["TlsServerName"])},
	})
}

// fakeSecrets is the Secrets Manager surface createAven/Destroy use for an
// aven's invitation, with the real service's name-collision and not-found
// errors.
type fakeSecrets struct {
	values      map[string]string
	createCalls int
	putCalls    int
	deleted     []string
	createErr   error
}

func newFakeSecrets() *fakeSecrets { return &fakeSecrets{values: map[string]string{}} }

func fakeSecretARN(name string) string {
	return "arn:aws:secretsmanager:test:000:secret:" + name + "-AbCdEf"
}

func (f *fakeSecrets) CreateSecret(_ context.Context, in *secretsmanager.CreateSecretInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.CreateSecretOutput, error) {
	f.createCalls++
	if f.createErr != nil {
		return nil, f.createErr
	}
	name := aws.ToString(in.Name)
	if _, ok := f.values[name]; ok {
		return nil, &smtypes.ResourceExistsException{Message: aws.String("already exists")}
	}
	f.values[name] = aws.ToString(in.SecretString)
	return &secretsmanager.CreateSecretOutput{ARN: aws.String(fakeSecretARN(name)), Name: in.Name}, nil
}

func (f *fakeSecrets) PutSecretValue(_ context.Context, in *secretsmanager.PutSecretValueInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.PutSecretValueOutput, error) {
	f.putCalls++
	name := aws.ToString(in.SecretId)
	if _, ok := f.values[name]; !ok {
		return nil, &smtypes.ResourceNotFoundException{Message: aws.String("not found")}
	}
	f.values[name] = aws.ToString(in.SecretString)
	return &secretsmanager.PutSecretValueOutput{ARN: aws.String(fakeSecretARN(name)), Name: in.SecretId}, nil
}

func (f *fakeSecrets) DeleteSecret(_ context.Context, in *secretsmanager.DeleteSecretInput, _ ...func(*secretsmanager.Options)) (*secretsmanager.DeleteSecretOutput, error) {
	name := aws.ToString(in.SecretId)
	if _, ok := f.values[name]; !ok {
		return nil, &smtypes.ResourceNotFoundException{Message: aws.String("not found")}
	}
	if !aws.ToBool(in.ForceDeleteWithoutRecovery) {
		return nil, fmt.Errorf("test expects immediate deletion of %s", name)
	}
	delete(f.values, name)
	f.deleted = append(f.deleted, name)
	return &secretsmanager.DeleteSecretOutput{Name: in.SecretId}, nil
}

func testDriver(cfn cfnAPI, ecsFake ecsAPI) *Driver {
	ec2Fake := newFakeEC2()
	if fake, ok := cfn.(*fakeCFN); ok {
		ec2Fake = fake.ec2
	}
	return &Driver{cfn: cfn, ecs: ecsFake, secrets: newFakeSecrets(), ec2: ec2Fake, defaults: LaunchDefaults{
		ClusterARN: "arn:aws:ecs:test:cluster/karst-test", ExecutionRoleARN: "arn:aws:iam::000000000000:role/karst-estavelle-execution-placement",
		CPU: "256", Memory: "512", LogGroup: "/karst/test", SubnetID: "subnet-test", SecurityGroupIDs: []string{"sg-test"},
	}}
}

const testImage = "ghcr.io/karst-net/karst-estavelle:v0.1.0-rc.49"

func TestCreateLaunchesStackOnceAndFindsExistingOnRetry(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()
	req := infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-1", Image: testImage}

	first, err := d.Create(ctx, "alloc-1", req)
	if err != nil {
		t.Fatalf("first create: %v", err)
	}
	if first.ID != stackNameFor("alloc-1") {
		t.Fatalf("got instance id %q, want the stack name %q", first.ID, stackNameFor("alloc-1"))
	}
	if cfn.createCalls != 1 {
		t.Fatalf("got %d CreateStack calls, want exactly 1", cfn.createCalls)
	}

	second, err := d.Create(ctx, "alloc-1", req)
	if err != nil {
		t.Fatalf("second create (retry): %v", err)
	}
	if second.ID != first.ID {
		t.Fatalf("got %+v on retry, want the same stack id as %+v", second, first)
	}
	if cfn.createCalls != 1 {
		t.Fatalf("got %d CreateStack calls after a retry, want still exactly 1 (find-before-create)", cfn.createCalls)
	}
}

func TestCreateRequiresAnImage(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)

	if _, err := d.Create(context.Background(), "alloc-0", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-0"}); err == nil {
		t.Fatal("got nil error with no Image set, want a failure: there is no connection-wide default image")
	}
	if cfn.createCalls != 0 {
		t.Fatalf("got %d CreateStack calls with no image, want 0", cfn.createCalls)
	}
}

func TestTLSServerNameRetriesWhileStackInProgressThenResolves(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	cfn.instantComplete = false
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()

	created, err := d.Create(ctx, "alloc-2", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-2", Image: testImage})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	name, err := d.TLSServerName(ctx, created.ID)
	if err != nil {
		t.Fatalf("TLSServerName while stack is CREATE_IN_PROGRESS: unexpected error %v", err)
	}
	if name != "" {
		t.Fatalf("got %q while stack is still in progress, want \"\" (not yet, not a failure)", name)
	}

	cfn.completeStack(created.ID)
	name, err = d.TLSServerName(ctx, created.ID)
	if err != nil {
		t.Fatalf("TLSServerName after completion: %v", err)
	}
	if name == "" {
		t.Fatal("got \"\" after the stack completed, want the derived tls server name")
	}
}

func TestTLSServerNameReturnsErrorOnStackFailure(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	cfn.instantComplete = false
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()

	created, err := d.Create(ctx, "alloc-3", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-3", Image: testImage})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	cfn.stacks[created.ID].status = cftypes.StackStatusRollbackComplete

	if _, err := d.TLSServerName(ctx, created.ID); err == nil {
		t.Fatal("got nil error for a ROLLBACK_COMPLETE stack, want a failure surfaced (not a \"retry\" empty string)")
	}
}

func TestDestroyDeletesStackAndReturnsTag(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()

	created, err := d.Create(ctx, "alloc-4", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-4", Image: testImage})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	wantName, err := d.TLSServerName(ctx, created.ID)
	if err != nil || wantName == "" {
		t.Fatalf("precondition: TLSServerName = %q, %v", wantName, err)
	}

	gotName, err := d.Destroy(ctx, created.ID)
	if err != nil {
		t.Fatalf("destroy: %v", err)
	}
	if gotName != wantName {
		t.Fatalf("got tls server name %q, want %q", gotName, wantName)
	}
	if len(cfn.deletedStacks) != 1 || cfn.deletedStacks[0] != created.ID {
		t.Fatalf("got deleted stacks %v, want exactly [%s]", cfn.deletedStacks, created.ID)
	}
}

// TestDestroyReportsAStackThatFailsToDelete pins the fix for a real
// production bug: DeleteStack only starts an asynchronous deletion, and a
// caller that trusted its success without checking back could mark an
// allocation deprovisioned while CloudFormation left the stack DELETE_FAILED
// behind it (seen live when an IAM policy silently denied
// DeregisterTaskDefinition). Destroy must surface that as an error, not a
// quiet success.
func TestDestroyReportsAStackThatFailsToDelete(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	cfn.deleteFails = true
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()

	created, err := d.Create(ctx, "alloc-4b", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-4b", Image: testImage})
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	_, err = d.Destroy(ctx, created.ID)
	if err == nil {
		t.Fatal("destroy: got nil error, want one reporting the stack as DELETE_FAILED")
	}
	if !strings.Contains(err.Error(), "DELETE_FAILED") {
		t.Fatalf("destroy error %q does not mention DELETE_FAILED", err.Error())
	}
}

// shortDestroyTimeout makes Destroy give up waiting at its first check.
func shortDestroyTimeout(t *testing.T) {
	t.Helper()
	saved := destroyTimeout
	destroyTimeout = 0
	t.Cleanup(func() { destroyTimeout = saved })
}

// GitHub issue #611: a stack still DELETE_IN_PROGRESS when Destroy's wait
// runs out is reported as ErrStillDeleting, not as a failure, and with the
// TLS server name it read before deleting. A retry then drains nothing and
// succeeds once the stack is gone.
func TestDestroyReportsAStackStillDeletingAsRetryable(t *testing.T) {
	shortDestroyTimeout(t)
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	cfn.deleteSlow = true
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()

	created, err := d.Create(ctx, "alloc-slow", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-slow", Image: testImage})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	wantName, err := d.TLSServerName(ctx, created.ID)
	if err != nil || wantName == "" {
		t.Fatalf("precondition: TLSServerName = %q, %v", wantName, err)
	}

	gotName, err := d.Destroy(ctx, created.ID)
	if !errors.Is(err, infraprovision.ErrStillDeleting) {
		t.Fatalf("destroy: got %v, want an error wrapping ErrStillDeleting", err)
	}
	var driverErr *infraprovision.DriverError
	if errors.As(err, &driverErr) {
		t.Fatalf("destroy: still deleting must not be reported as a DriverError: %v", err)
	}
	if !strings.Contains(err.Error(), "DELETE_IN_PROGRESS") {
		t.Fatalf("destroy error %q does not say the stack is DELETE_IN_PROGRESS", err)
	}
	if gotName != wantName {
		t.Fatalf("got tls server name %q alongside ErrStillDeleting, want %q", gotName, wantName)
	}

	if err := d.Drain(ctx, created.ID); err != nil {
		t.Fatalf("drain of a stack already deleting: %v, want nil", err)
	}

	delete(cfn.stacks, created.ID) // CloudFormation finishes the deletion.
	if _, err := d.Destroy(ctx, created.ID); err != nil {
		t.Fatalf("destroy once the stack is gone: %v", err)
	}
}

// An aven's invitation secret outlives a slow deletion and goes with the
// stack once it is gone.
func TestDestroyKeepsTheAvenSecretUntilTheStackIsGone(t *testing.T) {
	shortDestroyTimeout(t)
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	cfn.deleteSlow = true
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()

	created, err := d.Create(ctx, "alloc-slow-aven", avenRequest())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	secrets := d.secrets.(*fakeSecrets)
	if _, err := d.Destroy(ctx, created.ID); !errors.Is(err, infraprovision.ErrStillDeleting) {
		t.Fatalf("destroy: got %v, want ErrStillDeleting", err)
	}
	if _, ok := secrets.values["karst-aven-alloc-slow-aven-invitation"]; !ok {
		t.Fatal("invitation secret deleted while its stack is still being deleted")
	}

	delete(cfn.stacks, created.ID)
	if _, err := d.Destroy(ctx, created.ID); err != nil {
		t.Fatalf("destroy once the stack is gone: %v", err)
	}
	if _, ok := secrets.values["karst-aven-alloc-slow-aven-invitation"]; ok {
		t.Fatal("invitation secret still exists after its stack is gone")
	}
}

func TestDrainScalesTheServiceToZero(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()

	created, err := d.Create(ctx, "alloc-5", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-5", Image: testImage})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := d.Drain(ctx, created.ID); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if ecsFake.services[created.ID].runningCount != 0 {
		t.Fatalf("got running count %d after Drain, want 0", ecsFake.services[created.ID].runningCount)
	}
}

// TestDrainIsIdempotentWhenStackAlreadyGone is deprovisionStep's own
// resumability guarantee (drive_loop.go's doc comment: "idempotent ...
// or the Driver reports it already gone"): a stack that Destroy already
// removed -- whether from a prior attempt that crashed between Destroy
// succeeding and the allocation's state advancing, or an operator
// deleting it out of band -- has nothing left to drain. Before this fix,
// Drain reused resolveInstance's "stack no longer exists" error
// (deliberately a hard failure for TLSServerName's own live-allocation
// case), which made a retried deprovision of such an allocation fail the
// exact same way forever.
func TestDrainIsIdempotentWhenStackAlreadyGone(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()

	created, err := d.Create(ctx, "alloc-already-gone", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-gone", Image: testImage})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := d.Destroy(ctx, created.ID); err != nil {
		t.Fatalf("destroy: %v", err)
	}

	if err := d.Drain(ctx, created.ID); err != nil {
		t.Fatalf("drain on an already-destroyed stack: got %v, want nil", err)
	}
}

func TestCreatePropagatesACreateStackFailure(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	cfn.createErr = fmt.Errorf("quota exceeded")
	d := testDriver(cfn, ecsFake)

	if _, err := d.Create(context.Background(), "alloc-6", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-6", Image: testImage}); err == nil {
		t.Fatal("got nil error, want the underlying CreateStack failure surfaced")
	}
}

// TestCreateUsesTheRequestImageDirectly mirrors issue #560's own zero-
// downtime version replacement test shape, except there is no
// connection-wide default to fall back to here: every Create must name
// its own image explicitly.
func TestCreateUsesTheRequestImageDirectly(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()

	if _, err := d.Create(ctx, "alloc-7", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-7", Image: testImage}); err != nil {
		t.Fatalf("create: %v", err)
	}
	if cfn.lastParams["Image"] != testImage {
		t.Fatalf("got Image %q, want %q", cfn.lastParams["Image"], testImage)
	}

	other := "ghcr.io/karst-net/karst-estavelle:v0.1.0-rc.50"
	if _, err := d.Create(ctx, "alloc-8", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-8", Image: other}); err != nil {
		t.Fatalf("create: %v", err)
	}
	if cfn.lastParams["Image"] != other {
		t.Fatalf("got Image %q, want %q", cfn.lastParams["Image"], other)
	}
}

func TestCreatePassesThePullCredentialsSecretArnFromLaunchDefaults(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()

	// Unset in LaunchDefaults (testDriver's own default): the Parameter is
	// still sent, but empty -- the template's own Condition is what turns
	// that into "no RepositoryCredentials", not an empty string here.
	if _, err := d.Create(ctx, "alloc-9", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-9", Image: testImage}); err != nil {
		t.Fatalf("create: %v", err)
	}
	if got := cfn.lastParams["PullCredentialsSecretArn"]; got != "" {
		t.Fatalf("got PullCredentialsSecretArn %q, want empty", got)
	}

	d.defaults.PullCredentialsSecretARN = "arn:aws:secretsmanager:test:secret:karst-estavelle-ghcr-pull"
	if _, err := d.Create(ctx, "alloc-10", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-10", Image: testImage}); err != nil {
		t.Fatalf("create: %v", err)
	}
	if got, want := cfn.lastParams["PullCredentialsSecretArn"], d.defaults.PullCredentialsSecretARN; got != want {
		t.Fatalf("got PullCredentialsSecretArn %q, want %q", got, want)
	}
}

func TestCreateDefaultsComputeTypeToFargateAndPassesEc2ValuesThrough(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()

	// Unset in LaunchDefaults (testDriver's own default, and every
	// connection stored before ComputeType existed): the template's own
	// Parameter must see "fargate" explicitly, not an empty string a
	// stray third case could later be confused with.
	if _, err := d.Create(ctx, "alloc-11", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-11", Image: testImage}); err != nil {
		t.Fatalf("create: %v", err)
	}
	if got := cfn.lastParams["ComputeType"]; got != "fargate" {
		t.Fatalf("got ComputeType %q, want %q", got, "fargate")
	}
	if got := cfn.lastParams["Ec2CapacityProviderName"]; got != "" {
		t.Fatalf("got Ec2CapacityProviderName %q, want empty", got)
	}

	d.defaults.ComputeType = "ec2"
	d.defaults.Ec2CapacityProviderName = "karst-estavelle-launch-defaults-asg"
	if _, err := d.Create(ctx, "alloc-12", infraprovision.CreateRequest{ControlAPIBase: "https://control.example", Token: "tok-12", Image: testImage}); err != nil {
		t.Fatalf("create: %v", err)
	}
	if got := cfn.lastParams["ComputeType"]; got != "ec2" {
		t.Fatalf("got ComputeType %q, want %q", got, "ec2")
	}
	if got, want := cfn.lastParams["Ec2CapacityProviderName"], d.defaults.Ec2CapacityProviderName; got != want {
		t.Fatalf("got Ec2CapacityProviderName %q, want %q", got, want)
	}
}

// TestInstanceTemplateNamesTheServiceAfterItsOwnStack guards a bug no other
// test here could catch, because every fakeECS/fakeCFN double in this file
// already keys its services map by stack name -- an idealized model, not
// real ECS. Left unset, CloudFormation gives AWS::ECS::Service its own
// random-suffixed name (e.g. "...-EstavelleService-BxW8besPZL66") instead
// of the stack's; describeService's real DescribeServices call, a few
// lines above resolveInstance in cloudformationdriver.go, looks the
// service up by the bare stack name and silently treats a mismatch as "not
// created yet" (ECS's own ambiguous ""/nil case) rather than an error. The
// allocation then sits in StateProvisioning forever, even after its
// estavelle enrolls and starts serving -- which is exactly how this one
// surfaced: the very first EC2-backed Local Zone allocation to reach a
// live, listening estavelle all session, stuck anyway because TLSServerName
// could never resolve it.
func TestInstanceTemplateNamesTheServiceAfterItsOwnStack(t *testing.T) {
	i := strings.Index(instanceTemplate, "\n  EstavelleService:")
	if i < 0 {
		t.Fatalf("instanceTemplate has no EstavelleService resource")
	}
	rest := instanceTemplate[i+1:]
	lines := strings.Split(rest, "\n")
	var block []string
	block = append(block, lines[0])
	for _, line := range lines[1:] {
		// A line indented by exactly two spaces starts the next top-level
		// Resources/Outputs key; anything indented further is still inside
		// EstavelleService's own block (including its multi-line comments).
		if line != "" && !strings.HasPrefix(line, "   ") && strings.HasPrefix(line, "  ") {
			break
		}
		block = append(block, line)
	}
	if !strings.Contains(strings.Join(block, "\n"), `ServiceName: !Ref "AWS::StackName"`) {
		t.Fatalf("EstavelleService must set ServiceName: !Ref \"AWS::StackName\" -- "+
			"describeService looks the service up by the stack's own name, and "+
			"without this CloudFormation names it something else entirely:\n%s", strings.Join(block, "\n"))
	}
}

func avenRequest() infraprovision.CreateRequest {
	return infraprovision.CreateRequest{Workload: infraprovision.WorkloadAven, Invitation: "karst-invite-v1:secret", Image: "ghcr.io/karst-net/karstd:v2"}
}

func TestCreateAven_LaunchesTheAvenStackOnce(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()

	first, err := d.Create(ctx, "alloc-1", avenRequest())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if first.ID != "karst-aven-alloc-1" {
		t.Fatalf("instance id = %q, want the aven stack name", first.ID)
	}
	secrets := d.secrets.(*fakeSecrets)
	if cfn.lastParams["InvitationSecretArn"] != fakeSecretARN("karst-aven-alloc-1-invitation") || cfn.lastParams["Image"] != "ghcr.io/karst-net/karstd:v2" {
		t.Fatalf("params = %v", cfn.lastParams)
	}
	if got := secrets.values["karst-aven-alloc-1-invitation"]; got != "karst-invite-v1:secret" {
		t.Fatalf("invitation secret = %q, want the request's invitation", got)
	}
	for key, value := range cfn.lastParams {
		if strings.Contains(value, "karst-invite-v1") {
			t.Fatalf("stack parameter %s carries the invitation itself; it must only name the secret", key)
		}
	}
	if _, ok := cfn.lastParams["EnrollToken"]; ok {
		t.Fatal("an aven stack carries no estavelle enroll token")
	}
	second, err := d.Create(ctx, "alloc-1", avenRequest())
	if err != nil || second.ID != first.ID || cfn.createCalls != 1 || secrets.createCalls != 1 {
		t.Fatalf("retry = %+v, %v after %d CreateStack / %d CreateSecret calls; want the existing stack found and nothing re-created", second, err, cfn.createCalls, secrets.createCalls)
	}
	// Teardown goes through the same stack-name-addressed Drain/Destroy,
	// and takes the invitation secret with the stack.
	if err := d.Drain(ctx, first.ID); err != nil {
		t.Fatalf("drain: %v", err)
	}
	if _, err := d.Destroy(ctx, first.ID); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	if _, ok := cfn.stacks[first.ID]; ok {
		t.Fatal("aven stack still exists after Destroy")
	}
	if _, ok := secrets.values["karst-aven-alloc-1-invitation"]; ok {
		t.Fatal("invitation secret still exists after Destroy")
	}
	// A repeated Destroy (the stack and secret already gone) still succeeds.
	if _, err := d.Destroy(ctx, first.ID); err != nil {
		t.Fatalf("second destroy: %v", err)
	}
}

// The real invitation carries ML-KEM-1024 and ML-DSA-87 public keys, about
// 11 KB encoded: CloudFormation rejects any parameter over 4096 bytes, so
// the stack must never see it.
func TestCreateAven_KeepsAFullSizeInvitationOutOfStackParameters(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	req := avenRequest()
	req.Invitation = "karst-invite-v1:" + strings.Repeat("A", 11*1024)

	if _, err := d.Create(context.Background(), "alloc-big", req); err != nil {
		t.Fatalf("create: %v", err)
	}
	for key, value := range cfn.lastParams {
		if len(value) > 4096 {
			t.Fatalf("stack parameter %s is %d bytes, over CloudFormation's 4096-byte limit", key, len(value))
		}
	}
	if got := d.secrets.(*fakeSecrets).values["karst-aven-alloc-big-invitation"]; got != req.Invitation {
		t.Fatalf("secret holds %d bytes, want the full %d-byte invitation", len(got), len(req.Invitation))
	}
}

func TestCreateAven_DeletesTheSecretWhenCreateStackFails(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	cfn.createErr = fmt.Errorf("ValidationError: boom")
	d := testDriver(cfn, ecsFake)

	_, err := d.Create(context.Background(), "alloc-1", avenRequest())
	if err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("err = %v, want the CreateStack failure", err)
	}
	secrets := d.secrets.(*fakeSecrets)
	if len(secrets.values) != 0 || len(secrets.deleted) != 1 {
		t.Fatalf("secrets left = %v, deleted = %v; want the invitation removed", secrets.values, secrets.deleted)
	}
}

// A secret left by an attempt that crashed before CreateStack holds a stale
// invitation; the next attempt overwrites it rather than launching with it.
func TestCreateAven_OverwritesAStaleInvitationSecret(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	secrets := d.secrets.(*fakeSecrets)
	secrets.values["karst-aven-alloc-1-invitation"] = "karst-invite-v1:stale"

	if _, err := d.Create(context.Background(), "alloc-1", avenRequest()); err != nil {
		t.Fatalf("create: %v", err)
	}
	if got := secrets.values["karst-aven-alloc-1-invitation"]; got != "karst-invite-v1:secret" || secrets.putCalls != 1 {
		t.Fatalf("secret = %q after %d PutSecretValue calls; want the fresh invitation", got, secrets.putCalls)
	}
	if cfn.lastParams["InvitationSecretArn"] != fakeSecretARN("karst-aven-alloc-1-invitation") {
		t.Fatalf("InvitationSecretArn = %q", cfn.lastParams["InvitationSecretArn"])
	}
}

func TestCreateAven_ReportsASecretsManagerFailureWithoutLaunching(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	d.secrets.(*fakeSecrets).createErr = fmt.Errorf("AccessDeniedException: not authorized")

	_, err := d.Create(context.Background(), "alloc-1", avenRequest())
	if err == nil || !strings.Contains(err.Error(), "invitation secret") {
		t.Fatalf("err = %v, want a failure naming the invitation secret", err)
	}
	if cfn.createCalls != 0 {
		t.Fatal("no stack may be created without its invitation secret")
	}
}

// Estavelle stacks keep using env-var enrollment and never touch Secrets
// Manager on teardown.
func TestDestroyLeavesSecretsAloneForEstavelleStacks(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()
	inst, err := d.Create(ctx, "alloc-1", infraprovision.CreateRequest{Token: "tok", Image: testImage})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := d.Destroy(ctx, inst.ID); err != nil {
		t.Fatalf("destroy: %v", err)
	}
	if secrets := d.secrets.(*fakeSecrets); secrets.createCalls != 0 || len(secrets.deleted) != 0 {
		t.Fatalf("estavelle lifecycle touched Secrets Manager: %+v", secrets)
	}
}

// #768: any placement takes an aven, Fargate or ec2, as the instance needs
// neither the placement's cluster nor its capacity provider; what it needs
// is the placement stack's aven instance profile, found from its execution
// role. A placement whose execution role does not follow the launch-defaults
// naming is refused, marked as such, before anything is created.
func TestCreateAven_NeedsThePlacementStacksInstanceProfile(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	d.defaults.ComputeType = "fargate"
	if _, err := d.Create(context.Background(), "alloc-1", avenRequest()); err != nil {
		t.Fatalf("create on a Fargate placement: %v", err)
	}

	d.defaults.ExecutionRoleARN = "arn:aws:iam::000000000000:role/my-own-role"
	_, err := d.Create(context.Background(), "alloc-2", avenRequest())
	if !errors.Is(err, infraprovision.ErrRefused) || !strings.Contains(err.Error(), "karst-aven-instance-") {
		t.Fatalf("err = %v, want a refusal naming the instance profile", err)
	}
	if cfn.createCalls != 1 {
		t.Fatalf("CreateStack calls = %d; none may follow the refusal", cfn.createCalls)
	}
}

func TestAvenInstanceProfile(t *testing.T) {
	for arn, want := range map[string]string{
		"arn:aws:iam::000000000000:role/karst-estavelle-execution-karst-den":           "karst-aven-instance-karst-den",
		"arn:aws-us-gov:iam::000000000000:role/karst-estavelle-execution-p":            "karst-aven-instance-p",
		"arn:aws:iam::000000000000:role/some/path/karst-estavelle-execution-karst-iad": "karst-aven-instance-karst-iad",
		"arn:aws:iam::000000000000:role/karst-estavelle-execution-":                    "",
		"arn:aws:iam::000000000000:role/exec":                                          "",
		"":                                                                             "",
	} {
		got, err := avenInstanceProfile(arn)
		if got != want || (want == "") != (err != nil) {
			t.Errorf("avenInstanceProfile(%q) = %q, %v; want %q", arn, got, err, want)
		}
	}
}

// A stack that failed reports the resource that failed and CloudFormation's
// reason, not only its own status: that is what an operator has to fix.
func TestAStackFailureCarriesTheFailedResourcesReason(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()
	inst, err := d.Create(ctx, "alloc-1", avenRequest())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	cfn.stacks[inst.ID].status = cftypes.StackStatusRollbackComplete
	cfn.events[inst.ID] = []cftypes.StackEvent{
		{LogicalResourceId: aws.String(inst.ID), ResourceStatus: cftypes.ResourceStatusDeleteComplete},
		{LogicalResourceId: aws.String("AvenInstance"), ResourceStatus: cftypes.ResourceStatusDeleteComplete},
		{LogicalResourceId: aws.String(inst.ID), ResourceStatus: cftypes.ResourceStatusCreateFailed, ResourceStatusReason: aws.String("The following resource(s) failed to create: [AvenInstance].")},
		{LogicalResourceId: aws.String("AvenInstance"), ResourceStatus: cftypes.ResourceStatusCreateFailed, ResourceStatusReason: aws.String("Value (karst-aven-instance-placement) for parameter iamInstanceProfile.name is invalid. Invalid IAM Instance Profile name")},
	}
	_, err = d.TLSServerName(ctx, inst.ID)
	if err == nil || !strings.Contains(err.Error(), "ROLLBACK_COMPLETE") || !strings.Contains(err.Error(), "AvenInstance CREATE_FAILED: Value (karst-aven-instance-placement)") {
		t.Fatalf("err = %v, want the stack status and the instance's reason", err)
	}
}

// avenTemplate is aven-instance.yaml minus comments; this keeps the two from
// drifting the way the estavelle template's copy once did.
func TestAvenTemplateMatchesTheReviewedYAML(t *testing.T) {
	raw, err := os.ReadFile("../../../../../../deploy/aws/scaler/aven-instance.yaml")
	if err != nil {
		t.Fatalf("read aven-instance.yaml: %v", err)
	}
	text := string(raw)
	text = text[strings.Index(text, "AWSTemplateFormatVersion"):]
	var kept []string
	for _, line := range strings.Split(text, "\n") {
		// A shebang is user data, not a comment.
		if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "#!") {
			continue
		}
		kept = append(kept, line)
	}
	if want := strings.Join(kept, "\n"); want != avenTemplate {
		t.Fatal("avenTemplate differs from deploy/aws/scaler/aven-instance.yaml (comments aside) -- update the constant")
	}
}

// The instance's user data is what makes it an aven: forwarding on, IPv6 on
// (karstd's mesh address on karst0 is refused without it, and karstd exits),
// karstd under Docker with what it needs, and forwarded packets kept from the
// instance metadata service, which would otherwise answer an exit client as
// the instance itself.
func TestAvenTemplateConfiguresTheHost(t *testing.T) {
	for _, want := range []string{
		"#!/bin/bash",
		"net.ipv4.ip_forward = 1",
		"net.ipv6.conf.all.forwarding = 1",
		"net.ipv6.conf.all.disable_ipv6 = 0",
		"net.ipv6.conf.default.disable_ipv6 = 0",
		"--network host",
		"--cap-add NET_ADMIN --device /dev/net/tun",
		"--volume /var/lib/karst-aven:/data",
		"--secret-id '${InvitationSecretArn}'",
		"add rule inet karst_aven_metadata forward ip daddr 169.254.169.254 drop",
		"add rule inet karst_aven_metadata forward ip6 daddr fd00:ec2::254 drop",
		"VolumeType: gp2",
		"WantedBy=multi-user.target",
		// #777: a start that cannot pull or read a secret says why.
		`report "could not pull $image: $(last_error)$login_note"`,
		`"Key": "karst:boot-error"`,
		"aws logs put-log-events --region \"$region\" --log-group-name '${LogGroup}' --log-stream-name 'aven/${PoolId}'",
	} {
		if !strings.Contains(avenTemplate, want) {
			t.Errorf("avenTemplate lacks %q", want)
		}
	}
	// The metadata table runs before karstd, on every start, so a reboot
	// (a re-key) restores it.
	start := strings.Index(avenTemplate, "cat > /usr/local/sbin/karst-aven-start")
	if nft, run := strings.Index(avenTemplate[start:], "nft -f /etc/karst-aven/metadata.nft"), strings.Index(avenTemplate[start:], "exec docker run"); nft < 0 || run < 0 || nft > run {
		t.Error("karst-aven-start must load the metadata table before it starts karstd")
	}
}

// karst-aven-start is shell inside YAML inside a Go string: have bash parse
// it, with CloudFormation's substitutions made, so a quoting slip fails here
// and not on an instance that then never says why (#777).
func TestAvenStartScriptParses(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	const begin = "cat > /usr/local/sbin/karst-aven-start <<'EOF'\n"
	start := strings.Index(avenTemplate, begin)
	if start < 0 {
		t.Fatal("avenTemplate has no karst-aven-start")
	}
	var lines []string
	for _, line := range strings.Split(avenTemplate[start+len(begin):], "\n") {
		line = strings.TrimPrefix(line, "          ")
		if line == "EOF" {
			break
		}
		lines = append(lines, line)
	}
	script := regexp.MustCompile(`\$\{[A-Za-z:]+\}`).ReplaceAllString(strings.Join(lines, "\n"), "x")
	cmd := exec.Command(bash, "-n")
	cmd.Stdin = strings.NewReader(script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("karst-aven-start does not parse: %v\n%s\n%s", err, out, script)
	}
	// A failure is reported before the start gives up, and the tag is
	// emptied only once the steps that can fail are behind it.
	for _, step := range []string{"docker pull", "--secret-id '${InvitationSecretArn}'"} {
		at := strings.Index(avenTemplate[start:], step)
		if at < 0 || !strings.Contains(avenTemplate[start+at:start+at+400], "report ") {
			t.Errorf("karst-aven-start does not report a failed %q", step)
		}
	}
	if clear, run := strings.Index(avenTemplate[start:], `boot_error ""`), strings.Index(avenTemplate[start:], "exec docker run"); clear < 0 || clear > run {
		t.Error("karst-aven-start must empty karst:boot-error before it starts karstd")
	}
}

// #777: BootFailure is the karst:boot-error tag of an aven's instance, and
// nothing for a stack that has no instance yet or is an estavelle.
func TestBootFailure_ReadsTheInstancesBootErrorTag(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()

	cfn.instantComplete = false
	inst, err := d.Create(ctx, "alloc-1", avenRequest())
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if reason, err := d.BootFailure(ctx, inst.ID); err != nil || reason != "" {
		t.Fatalf("BootFailure of a stack still being created = %q, %v; want nothing", reason, err)
	}
	cfn.completeStack(inst.ID)
	if reason, err := d.BootFailure(ctx, inst.ID); err != nil || reason != "" {
		t.Fatalf("BootFailure of an instance that reported nothing = %q, %v; want nothing", reason, err)
	}
	want := "could not pull ghcr.io/karst-net/karstd:v0.0.0-does-not-exist: manifest unknown"
	cfn.ec2.instances["i-"+inst.ID].tags = map[string]string{bootErrorTagKey: want + "\n"}
	if reason, err := d.BootFailure(ctx, inst.ID); err != nil || reason != want {
		t.Fatalf("BootFailure = %q, %v; want %q", reason, err, want)
	}
	// A later start that got past the pull empties the tag.
	cfn.ec2.instances["i-"+inst.ID].tags[bootErrorTagKey] = ""
	if reason, err := d.BootFailure(ctx, inst.ID); err != nil || reason != "" {
		t.Fatalf("BootFailure after a good start = %q, %v; want nothing", reason, err)
	}

	cfn.instantComplete = true
	estavelle, err := d.Create(ctx, "alloc-2", infraprovision.CreateRequest{Image: "ghcr.io/karst-net/karst-estavelle:v1", Token: "tok"})
	if err != nil {
		t.Fatalf("Create estavelle: %v", err)
	}
	if reason, err := d.BootFailure(ctx, estavelle.ID); err != nil || reason != "" {
		t.Fatalf("BootFailure of an estavelle = %q, %v; want nothing", reason, err)
	}
}

// ADR-0073: Rekey puts the new invitation in the stack's existing secret
// and reboots the instance, whose karst-aven.service reads it on every
// start, leaving the stack itself alone.
func TestRekey_RewritesTheInvitationAndRebootsTheInstance(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()
	inst, err := d.Create(ctx, "alloc-1", avenRequest())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	secrets := d.secrets.(*fakeSecrets)

	got, err := d.Rekey(ctx, inst.ID, "alloc-1", infraprovision.CreateRequest{Workload: infraprovision.WorkloadAven, Invitation: "karst-invite-v1:fresh"})
	if err != nil {
		t.Fatalf("rekey: %v", err)
	}
	if got.ID != inst.ID {
		t.Fatalf("instance = %q, want the same stack %q", got.ID, inst.ID)
	}
	if v := secrets.values["karst-aven-alloc-1-invitation"]; v != "karst-invite-v1:fresh" {
		t.Fatalf("invitation secret = %q, want the new invitation", v)
	}
	if want := "i-" + inst.ID; len(cfn.ec2.rebooted) != 1 || cfn.ec2.rebooted[0] != want {
		t.Fatalf("rebooted = %v, want %s", cfn.ec2.rebooted, want)
	}
	if len(ecsFake.forced) != 0 {
		t.Fatalf("forced deployments = %v; an aven on an instance has no service", ecsFake.forced)
	}
	if cfn.createCalls != 1 {
		t.Fatalf("CreateStack calls = %d; Rekey must not launch another stack", cfn.createCalls)
	}
}

// An aven stack from before #768 is an ECS service, and is re-keyed as one:
// a forced new deployment.
func TestRekey_RestartsAnAvenFromBeforeInstancesAsAService(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()
	inst, err := d.Create(ctx, "alloc-1", avenRequest())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	cfn.stacks[inst.ID].outputs = []cftypes.Output{{OutputKey: aws.String("ServiceArn"), OutputValue: aws.String("arn:aws:ecs:test:service/" + inst.ID)}}
	ecsFake.addService(inst.ID, nil)

	if _, err := d.Rekey(ctx, inst.ID, "alloc-1", infraprovision.CreateRequest{Workload: infraprovision.WorkloadAven, Invitation: "karst-invite-v1:fresh"}); err != nil {
		t.Fatalf("rekey: %v", err)
	}
	if len(ecsFake.forced) != 1 || ecsFake.forced[0] != inst.ID || len(cfn.ec2.rebooted) != 0 {
		t.Fatalf("forced = %v, rebooted = %v; want one forced deployment of %s", ecsFake.forced, cfn.ec2.rebooted, inst.ID)
	}
}

func TestRekey_RefusesWhatItCannotRestart(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)
	ctx := context.Background()
	req := infraprovision.CreateRequest{Workload: infraprovision.WorkloadAven, Invitation: "karst-invite-v1:x"}
	if _, err := d.Rekey(ctx, "karst-estavelle-alloc-1", "alloc-1", req); err == nil {
		t.Fatal("an estavelle stack was re-keyed")
	}
	if _, err := d.Rekey(ctx, "karst-aven-missing", "missing", req); err == nil {
		t.Fatal("a stack that does not exist was re-keyed")
	}
	inst, err := d.Create(ctx, "alloc-1", avenRequest())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := d.Rekey(ctx, inst.ID, "alloc-1", infraprovision.CreateRequest{Workload: infraprovision.WorkloadAven}); err == nil {
		t.Fatal("re-keyed without an invitation")
	}
	if len(ecsFake.forced) != 0 || len(cfn.ec2.rebooted) != 0 {
		t.Fatalf("forced deployments = %v, reboots = %v after refusals", ecsFake.forced, cfn.ec2.rebooted)
	}
}
