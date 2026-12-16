// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package cloudformationdriver

import (
	"context"
	"errors"
	"fmt"
	"os"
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
	// awsvpc is an aven service from aven-instance.yaml, whose tasks each
	// get their own network interface; tasks are its running tasks.
	awsvpc bool
	tasks  []ecstypes.Task
}

func newFakeECS() *fakeECS { return &fakeECS{services: map[string]*fakeService{}} }

func (f *fakeECS) addService(name string, tags []ecstypes.Tag) {
	f.services[name] = &fakeService{arn: "arn:aws:ecs:test:service/" + name, runningCount: 1, tags: tags}
}

func (f *fakeECS) DescribeServices(_ context.Context, in *ecs.DescribeServicesInput, _ ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error) {
	var out []ecstypes.Service
	for _, name := range in.Services {
		if svc, ok := f.services[name]; ok {
			service := ecstypes.Service{
				ServiceArn:   aws.String(svc.arn),
				RunningCount: svc.runningCount,
				Tags:         svc.tags,
			}
			if svc.awsvpc {
				service.NetworkConfiguration = &ecstypes.NetworkConfiguration{AwsvpcConfiguration: &ecstypes.AwsVpcConfiguration{Subnets: []string{"subnet-test"}}}
			}
			out = append(out, service)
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
// the tagged ECS service and mark itself CREATE_COMPLETE. instantComplete
// = false lets a test observe the CREATE_IN_PROGRESS window TLSServerName
// must treat as "not yet", not a failure.
type fakeCFN struct {
	ecs             *fakeECS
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
	status cftypes.StackStatus
}

func newFakeCFN(ecsFake *fakeECS) *fakeCFN {
	return &fakeCFN{ecs: ecsFake, stacks: map[string]*fakeStack{}, instantComplete: true}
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
	status := cftypes.StackStatusCreateInProgress
	if f.instantComplete {
		status = cftypes.StackStatusCreateComplete
		f.ecs.addService(name, []ecstypes.Tag{
			{Key: aws.String(poolTagKey), Value: aws.String(f.lastParams["PoolId"])},
			{Key: aws.String(tlsServerNameTagKey), Value: aws.String(f.lastParams["TlsServerName"])},
		})
	}
	if svc, ok := f.ecs.services[name]; ok && aws.ToString(in.TemplateBody) == avenTemplate {
		svc.awsvpc = true
	}
	f.stacks[name] = &fakeStack{status: status}
	return &cloudformation.CreateStackOutput{}, nil
}

func (f *fakeCFN) DescribeStacks(_ context.Context, in *cloudformation.DescribeStacksInput, _ ...func(*cloudformation.Options)) (*cloudformation.DescribeStacksOutput, error) {
	name := aws.ToString(in.StackName)
	stack, ok := f.stacks[name]
	if !ok {
		return nil, fmt.Errorf("ValidationError: Stack with id %s does not exist", name)
	}
	return &cloudformation.DescribeStacksOutput{Stacks: []cftypes.Stack{{StackName: aws.String(name), StackStatus: stack.status}}}, nil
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
// registers its service -- simulating a later tick after CloudFormation
// finishes.
func (f *fakeCFN) completeStack(name string) {
	f.stacks[name].status = cftypes.StackStatusCreateComplete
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
	return &Driver{cfn: cfn, ecs: ecsFake, secrets: newFakeSecrets(), ec2: newFakeEC2(), defaults: LaunchDefaults{
		ClusterARN: "arn:aws:ecs:test:cluster/karst-test", ExecutionRoleARN: "arn:aws:iam::test:role/exec",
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
	d := ec2TestDriver(cfn, ecsFake)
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

func ec2TestDriver(cfn cfnAPI, ecsFake ecsAPI) *Driver {
	d := testDriver(cfn, ecsFake)
	d.defaults.ComputeType = "ec2"
	d.defaults.Ec2CapacityProviderName = "karst-ec2"
	return d
}

func avenRequest() infraprovision.CreateRequest {
	return infraprovision.CreateRequest{Workload: infraprovision.WorkloadAven, Invitation: "karst-invite-v1:secret", Image: "ghcr.io/karst-net/karstd:v2"}
}

func TestCreateAven_LaunchesTheAvenStackOnceOnEc2Capacity(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := ec2TestDriver(cfn, ecsFake)
	ctx := context.Background()

	first, err := d.Create(ctx, "alloc-1", avenRequest())
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if first.ID != "karst-aven-alloc-1" {
		t.Fatalf("instance id = %q, want the aven stack name", first.ID)
	}
	secrets := d.secrets.(*fakeSecrets)
	if cfn.lastParams["InvitationSecretArn"] != fakeSecretARN("karst-aven-alloc-1-invitation") || cfn.lastParams["Image"] != "ghcr.io/karst-net/karstd:v2" || cfn.lastParams["Ec2CapacityProviderName"] != "karst-ec2" {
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
	d := ec2TestDriver(cfn, ecsFake)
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
	d := ec2TestDriver(cfn, ecsFake)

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
	d := ec2TestDriver(cfn, ecsFake)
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
	d := ec2TestDriver(cfn, ecsFake)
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

func TestCreateAven_RefusesFargateOnlyConnections(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := testDriver(cfn, ecsFake)

	_, err := d.Create(context.Background(), "alloc-1", avenRequest())
	if err == nil || !strings.Contains(err.Error(), "Fargate") {
		t.Fatalf("err = %v, want a refusal naming Fargate", err)
	}
	if cfn.createCalls != 0 {
		t.Fatal("no stack may be created for an aven on Fargate-only capacity")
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
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		kept = append(kept, line)
	}
	if want := strings.Join(kept, "\n"); want != avenTemplate {
		t.Fatal("avenTemplate differs from deploy/aws/scaler/aven-instance.yaml (comments aside) -- update the constant")
	}
}

// A task's network namespace can start with IPv6 disabled (Docker's bridge
// mode, which avens ran in before awsvpc, does); without these karstd cannot
// put its IPv6 mesh address on karst0 and exits on every start.
func TestAvenTemplateEnablesIPv6InTheContainer(t *testing.T) {
	for _, sysctl := range []string{"net.ipv6.conf.all.disable_ipv6", "net.ipv6.conf.default.disable_ipv6"} {
		want := "- Namespace: " + sysctl + "\n              Value: \"0\""
		if !strings.Contains(avenTemplate, want) {
			t.Errorf("avenTemplate does not set %s to 0", sysctl)
		}
	}
}

// ADR-0073: Rekey puts the new invitation in the stack's existing secret
// and forces a new deployment, leaving the stack itself alone.
func TestRekey_RewritesTheInvitationAndRestartsTheService(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := ec2TestDriver(cfn, ecsFake)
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
	if len(ecsFake.forced) != 1 || ecsFake.forced[0] != inst.ID {
		t.Fatalf("forced deployments = %v, want one of %s", ecsFake.forced, inst.ID)
	}
	if cfn.createCalls != 1 {
		t.Fatalf("CreateStack calls = %d; Rekey must not launch another stack", cfn.createCalls)
	}
}

func TestRekey_RefusesWhatItCannotRestart(t *testing.T) {
	ecsFake := newFakeECS()
	cfn := newFakeCFN(ecsFake)
	d := ec2TestDriver(cfn, ecsFake)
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
	if len(ecsFake.forced) != 0 {
		t.Fatalf("forced deployments = %v after refusals", ecsFake.forced)
	}
}
