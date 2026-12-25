// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package cloudformationdriver is the infraprovision.Driver implementation
// for every AWS infrastructure connection (ADR-0063; ADR-0067) -- the only
// AWS actuation mechanism; there used to be a direct ec2.RunInstances one
// (infraprovision/awsdriver, removed once this replaced it) and a
// per-connection toggle between the two, but CloudFormation is not an
// option among several here, so neither the toggle nor the driver it would
// have selected away from were kept. The admin console's own request for
// an estavelle is unchanged either way: this is purely the actuation
// mechanism behind the same POST /estavelle-allocations call and the same
// in-process allocate worker (estavellealloc's drive_loop.go), never
// something the console or that worker calls the AWS CloudFormation API
// directly itself.
//
// This actuates an estavelle as one ECS Fargate Spot service, not an EC2
// instance: a direct ec2.RunInstances/CloudFormation-EC2-instance approach
// was tried first and dropped before ever shipping, once it became clear
// it needed an operator-baked AMI (karst-relay/karst-estavelle
// preinstalled, enroll wired into its own boot path) that nothing in this
// repo builds -- Fargate needs no AMI at all, since every release already
// publishes a real, signed ghcr.io/karst-net/karst-estavelle:<tag>
// container image (.github/workflows/deliverables.yml) a task pulls
// directly. An allocation's desired_image/running_image is exactly that
// tag for this mechanism, never an AMI id.
//
// Create launches estavelle-instance.yaml (duplicated below as
// instanceTemplate -- see that constant's own doc comment for why) as one
// stack per allocation, named karst-estavelle-<allocationID>, and does not
// wait for it to finish: CreateStack is asynchronous, unlike a direct
// RunTask, so TLSServerName -- already polled every tick by estavellealloc's
// grantStep for every driver, "" meaning "not yet, retry" -- is what
// discovers the stack's own completion, exactly the same retry path a
// provider's ordinary boot-time delay already uses. Both the service this
// launches and the stack itself are tagged karst:pool=<allocationID>.
//
// Unlike an EC2 instance, a Fargate task has no boot script of its own to
// decode a UserData bundle in: enrollment instead happens in-binary, via
// the three KARST_* container environment variables
// kubernetesdriver.go's own doc comment already documents --
// bins/karst-estavelle/src/main.rs's command_run checks for them and
// self-enrolls before serving.
package cloudformationdriver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudformation"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudformation/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/ecs"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	smtypes "github.com/aws/aws-sdk-go-v2/service/secretsmanager/types"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
)

// poolTagKey/tlsServerNameTagKey/tlsServerNameSuffix/stackNamePrefix are
// awsdriver's own constants, duplicated rather than imported: the two
// driver packages must never depend on each other (infraconnections picks
// exactly one per connection), and nothing about tagging is specific to
// either transport, so there's nothing to factor out into without a
// third, "shared AWS driver bits" package neither needs anywhere else.
const (
	poolTagKey          = "karst:pool"
	tlsServerNameTagKey = "karst:tls-server-name"
	tlsServerNameSuffix = "aws.karst.internal"
	stackNamePrefix     = "karst-estavelle-"
)

// drainTimeout/drainPollInterval bound how long Drain waits for the
// service's own running task count to reach zero after UpdateService
// requests DesiredCount=0 -- ECS's own graceful stop (SIGTERM, then its
// task definition's stopTimeout before SIGKILL) is the same
// shutdown_signal -> announce_restart path bins/karstd/src/server.rs
// already handles for the Kubernetes driver's own pod deletion.
const (
	drainTimeout      = 120 * time.Second
	drainPollInterval = 5 * time.Second
)

// destroyTimeout/destroyPollInterval bound how long Destroy waits for
// DeleteStack's own asynchronous deletion to actually finish. DeleteStack
// itself only *starts* deletion; without this poll, Destroy returning as
// soon as the API call is accepted means a real failure partway through
// (DELETE_FAILED -- seen in practice from an IAM policy that denied
// DeregisterTaskDefinition) is invisible to the caller, which goes on to
// mark the allocation deprovisioned anyway.
//
// Running out of destroyTimeout while the stack is still DELETE_IN_PROGRESS
// is not a failure (GitHub issue #611): draining an ECS service and removing
// its capacity provider routinely takes longer. Destroy reports it as
// infraprovision.ErrStillDeleting and the caller polls again on a later
// tick. A var only so tests need not wait two minutes.
var destroyTimeout = 120 * time.Second

const destroyPollInterval = 5 * time.Second

// instanceTemplate is deploy/aws/scaler/estavelle-instance.yaml, verbatim.
// go:embed cannot reach outside this Go module's own tree (server/go.mod)
// up to deploy/, so the two are kept byte-identical by hand.
const instanceTemplate = `AWSTemplateFormatVersion: "2010-09-09"

Description: >
  One estavelle ECS service (Fargate Spot, or EC2-backed for a Local Zone)
  for one estavellealloc allocation -- driven only by cloudformationdriver,
  never deployed by hand.

Parameters:
  ClusterArn:
    Type: String
  ExecutionRoleArn:
    Type: String
  Cpu:
    Type: String
  Memory:
    Type: String
  LogGroup:
    Type: String
  SubnetId:
    Type: AWS::EC2::Subnet::Id
  SecurityGroupIds:
    Type: List<AWS::EC2::SecurityGroup::Id>
  Image:
    Type: String
  PoolId:
    Type: String
  TlsServerName:
    Type: String
  ControlApiBase:
    Type: String
  EnrollToken:
    Type: String
    NoEcho: true
  ControlApiCaPem:
    Type: String
    Default: ""
  PullCredentialsSecretArn:
    Type: String
    Default: ""
  ComputeType:
    Type: String
    Default: fargate
    AllowedValues: [fargate, ec2]
  Ec2CapacityProviderName:
    Type: String
    Default: ""

Conditions:
  HasPullCredentials: !Not [!Equals [!Ref PullCredentialsSecretArn, ""]]
  UseEc2Capacity: !Equals [!Ref ComputeType, ec2]

Resources:
  EstavelleTaskDefinition:
    Type: AWS::ECS::TaskDefinition
    Properties:
      Family: !Sub "karst-estavelle-${PoolId}"
      RequiresCompatibilities: !If [UseEc2Capacity, [EC2], [FARGATE]]
      NetworkMode: !If [UseEc2Capacity, bridge, awsvpc]
      Cpu: !Ref Cpu
      Memory: !Ref Memory
      ExecutionRoleArn: !Ref ExecutionRoleArn
      ContainerDefinitions:
        - Name: karst-estavelle
          Image: !Ref Image
          Essential: true
          RepositoryCredentials: !If
            - HasPullCredentials
            - CredentialsParameter: !Ref PullCredentialsSecretArn
            - !Ref "AWS::NoValue"
          PortMappings:
            - ContainerPort: 443
              HostPort: 443
              Protocol: tcp
            - ContainerPort: 443
              HostPort: 443
              Protocol: udp
            # The Resurgence reflector (#590): karst-estavelle's self-enroll
            # bootstrap configures it on UDP 3478 and advertises it at the
            # public IP enrollment learns.
            - ContainerPort: 3478
              HostPort: 3478
              Protocol: udp
          Environment:
            - Name: KARST_CONTROL_API_BASE
              Value: !Ref ControlApiBase
            - Name: KARST_ENROLL_TOKEN
              Value: !Ref EnrollToken
            - Name: KARST_TLS_SERVER_NAME
              Value: !Ref TlsServerName
            - Name: KARST_CONTROL_API_CA_PEM
              Value: !Ref ControlApiCaPem
          LogConfiguration:
            LogDriver: awslogs
            Options:
              awslogs-group: !Ref LogGroup
              awslogs-region: !Ref AWS::Region
              awslogs-stream-prefix: estavelle

  EstavelleService:
    Type: AWS::ECS::Service
    Properties:
      ServiceName: !Ref "AWS::StackName"
      Cluster: !Ref ClusterArn
      TaskDefinition: !Ref EstavelleTaskDefinition
      DesiredCount: 1
      CapacityProviderStrategy: !If
        - UseEc2Capacity
        - - CapacityProvider: !Ref Ec2CapacityProviderName
            Weight: 1
        - - CapacityProvider: FARGATE_SPOT
            Weight: 1
      NetworkConfiguration: !If
        - UseEc2Capacity
        - !Ref "AWS::NoValue"
        - AwsvpcConfiguration:
            Subnets: [!Ref SubnetId]
            SecurityGroups: !Ref SecurityGroupIds
            AssignPublicIp: ENABLED
      EnableECSManagedTags: true
      PropagateTags: SERVICE
      Tags:
        - Key: "karst:pool"
          Value: !Ref PoolId
        - Key: "karst:tls-server-name"
          Value: !Ref TlsServerName

Outputs:
  ServiceArn:
    Value: !Ref EstavelleService
`

// avenStackNamePrefix names an aven allocation's stack (ADR-0071) --
// distinct from stackNamePrefix so an estavelle and an aven allocation can
// never resolve to each other's stack, and matched by
// estavelle-launch-defaults.yaml's AllocatorPolicy.
const avenStackNamePrefix = "karst-aven-"

// avenTemplate is deploy/aws/scaler/aven-instance.yaml without its comment
// lines (a shebang is not one) -- see that file for why an aven runs on an EC2
// instance of its own (#768), and egresses from an Elastic IP this driver
// associates with that instance's interface (egress.go).
const avenTemplate = `AWSTemplateFormatVersion: "2010-09-09"

Description: >
  One aven (karstd exit/subnet node) on an EC2 instance of its own for one
  aven allocation -- driven only by cloudformationdriver, never deployed by
  hand.

Parameters:
  Image:
    Type: String
    Description: ghcr.io/karst-net/karstd:<release tag>, the allocation's own image.
  PoolId:
    Type: String
    Description: The aven allocation's id -- the karst:pool tag value.
  InvitationSecretArn:
    Type: String
    Description: >
      Secrets Manager secret (karst-aven-<allocation id>-invitation) holding
      the karst-invite-v1 invitation around a single-use, minutes-scoped
      aven-enroll key. Read by the instance on every start of karstd.
  PullCredentialsSecretArn:
    Type: String
    Default: ""
    Description: >
      The placement's GHCR pull-credentials secret, {"username":..,
      "password":..}; empty for an anonymous pull.
  SubnetId:
    Type: AWS::EC2::Subnet::Id
  SecurityGroupIds:
    Type: List<AWS::EC2::SecurityGroup::Id>
  InstanceType:
    Type: String
  InstanceProfileName:
    Type: String
    Description: karst-aven-instance-<placement stack>, from estavelle-launch-defaults.yaml.
  LogGroup:
    Type: String
  ImageId:
    Type: AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>
    Default: /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64

Resources:
  AvenInstance:
    Type: AWS::EC2::Instance
    Properties:
      ImageId: !Ref ImageId
      InstanceType: !Ref InstanceType
      IamInstanceProfile: !Ref InstanceProfileName
      SourceDestCheck: false
      NetworkInterfaces:
        - DeviceIndex: "0"
          SubnetId: !Ref SubnetId
          GroupSet: !Ref SecurityGroupIds
          AssociatePublicIpAddress: true
          DeleteOnTermination: true
      BlockDeviceMappings:
        - DeviceName: /dev/xvda
          Ebs:
            VolumeType: gp2
            VolumeSize: 10
            DeleteOnTermination: true
      PropagateTagsToVolumeOnCreation: true
      Tags:
        - Key: "karst:pool"
          Value: !Ref PoolId
        - Key: Name
          Value: !Ref "AWS::StackName"
      UserData: !Base64
        Fn::Sub: |
          #!/bin/bash
          set -euo pipefail
          for attempt in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
            dnf install -y docker nftables && break
            sleep 15
          done
          rpm -q docker nftables
          cat > /etc/sysctl.d/90-karst-aven.conf <<'EOF'
          net.ipv4.ip_forward = 1
          net.ipv6.conf.all.forwarding = 1
          net.ipv6.conf.all.disable_ipv6 = 0
          net.ipv6.conf.default.disable_ipv6 = 0
          EOF
          sysctl --system
          mkdir -p /etc/docker /etc/karst-aven
          echo '{"iptables": false, "ip6tables": false}' > /etc/docker/daemon.json
          cat > /etc/karst-aven/metadata.nft <<'EOF'
          add table inet karst_aven_metadata
          flush table inet karst_aven_metadata
          add chain inet karst_aven_metadata forward { type filter hook forward priority -20; policy accept; }
          add rule inet karst_aven_metadata forward ip daddr 169.254.169.254 drop
          add rule inet karst_aven_metadata forward ip6 daddr fd00:ec2::254 drop
          EOF
          cat > /usr/local/sbin/karst-aven-start <<'EOF'
          #!/bin/bash
          set -euo pipefail
          region='${AWS::Region}'
          image='${Image}'
          pull_secret='${PullCredentialsSecretArn}'
          errfile=/run/karst-aven-start.err
          imds() {
            local token
            token=$(curl -fsS -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' http://169.254.169.254/latest/api/token) || return 1
            curl -fsS -H "X-aws-ec2-metadata-token: $token" "http://169.254.169.254/latest/meta-data/$1"
          }
          boot_error() {
            local instance
            instance=$(imds instance-id) || return 0
            aws ec2 create-tags --region "$region" --resources "$instance" \
              --tags "$(python3 -c 'import json, sys; print(json.dumps([{"Key": "karst:boot-error", "Value": sys.argv[1]}]))' "$1")" \
              >/dev/null 2>&1 || true
          }
          report() {
            local reason
            reason=$(printf '%s' "$1" | tr -s '\r\n\t' '   ' | cut -c1-250)
            echo "karst-aven: $reason" >&2
            boot_error "$reason"
            aws logs create-log-stream --region "$region" --log-group-name '${LogGroup}' --log-stream-name 'aven/${PoolId}' >/dev/null 2>&1 || true
            aws logs put-log-events --region "$region" --log-group-name '${LogGroup}' --log-stream-name 'aven/${PoolId}' \
              --log-events "$(python3 -c 'import json, sys, time; print(json.dumps([{"timestamp": int(time.time() * 1000), "message": "karst-aven: " + sys.argv[1]}]))' "$reason")" \
              >/dev/null 2>&1 || true
          }
          last_error() {
            { grep -v '^[[:space:]]*$' "$errfile" | tail -n 1 | sed -e 's/^Error response from daemon: //' -e 's/^An error occurred //'; } || true
          }
          nft -f /etc/karst-aven/metadata.nft
          login_note=""
          if [ -n "$pull_secret" ]; then
            if ! creds=$(aws secretsmanager get-secret-value --region "$region" --secret-id "$pull_secret" --query SecretString --output text 2>"$errfile"); then
              report "could not read the placement's GHCR pull-credentials secret: $(last_error)"
              exit 1
            fi
            user=$(python3 -c 'import json, sys; print(json.load(sys.stdin)["username"])' <<<"$creds")
            if ! python3 -c 'import json, sys; print(json.load(sys.stdin)["password"])' <<<"$creds" \
              | docker login ghcr.io --username "$user" --password-stdin 2>"$errfile"; then
              login_note=" (the GHCR login had failed: $(last_error))"
              echo "karst-aven: GHCR login failed; pulling anonymously" >&2
            fi
          fi
          if ! docker pull "$image" 2>"$errfile"; then
            report "could not pull $image: $(last_error)$login_note"
            exit 1
          fi
          install -d -m 0700 /var/lib/karst-aven
          umask 077
          if ! invitation=$(aws secretsmanager get-secret-value --region "$region" --secret-id '${InvitationSecretArn}' --query SecretString --output text 2>"$errfile"); then
            report "could not read the invitation secret: $(last_error)"
            exit 1
          fi
          boot_error ""
          printf 'KARST_INVITATION=%s\n' "$invitation" > /run/karst-aven.env
          docker rm --force karstd >/dev/null 2>&1 || true
          exec docker run --rm --name karstd --network host \
            --cap-add NET_ADMIN --device /dev/net/tun \
            --volume /var/lib/karst-aven:/data \
            --env KARST_STATE_DIR=/data/karst --env-file /run/karst-aven.env \
            --log-driver awslogs --log-opt awslogs-region="$region" \
            --log-opt awslogs-group='${LogGroup}' --log-opt awslogs-stream='aven/${PoolId}' \
            "$image" --config /data/karst/karstd.toml
          EOF
          chmod 0755 /usr/local/sbin/karst-aven-start
          cat > /etc/systemd/system/karst-aven.service <<'EOF'
          [Unit]
          Description=Karst aven (karstd)
          Wants=network-online.target
          After=network-online.target docker.service
          Requires=docker.service

          [Service]
          ExecStart=/usr/local/sbin/karst-aven-start
          ExecStop=/usr/bin/docker stop karstd
          Restart=always
          RestartSec=15
          TimeoutStartSec=0

          [Install]
          WantedBy=multi-user.target
          EOF
          systemctl daemon-reload
          systemctl enable --now docker.service karst-aven.service

Outputs:
  InstanceId:
    Value: !Ref AvenInstance
`

// LaunchDefaults is the AWS launch shape this driver actuates every Create
// against; infraconnections converts its own Account fields into this
// directly -- every AWS connection's launch defaults, unconditionally.
// Fargate sizes a task by CPU/Memory rather than an instance type, and
// needs a cluster plus a task execution role; there is no AMI id here --
// an allocation's own desired/running image supplies that instead (see
// Create's own req.Image handling).
type LaunchDefaults struct {
	ClusterARN       string
	ExecutionRoleARN string
	CPU              string
	Memory           string
	LogGroup         string
	SubnetID         string
	SecurityGroupIDs []string
	// PullCredentialsSecretARN is optional: an AWS Secrets Manager secret
	// ARN the task execution role may read to pull a private
	// ghcr.io/karst-net/karst-estavelle image -- empty means an
	// anonymous/public pull, unchanged from before this field existed. See
	// estavelle-launch-defaults.yaml's own header comment for how to
	// create the secret and grant the execution role access to it.
	PullCredentialsSecretARN string
	// ComputeType is "fargate" (the default, including the empty string --
	// every connection that predates this field) or "ec2". AWS Fargate is
	// not supported in Local Zones at all; "ec2" actuates against the EC2
	// capacity provider estavelle-launch-defaults.yaml's own ComputeType
	// creates for exactly that case instead. See estavelle-instance.yaml's
	// own header comment for why that path uses bridge networking rather
	// than awsvpc.
	ComputeType string
	// Ec2CapacityProviderName is required when ComputeType is "ec2" --
	// estavelle-launch-defaults.yaml's own Ec2CapacityProviderName output.
	// Meaningless (and left empty) for the default, fargate, path.
	Ec2CapacityProviderName string
}

// computeType defaults an empty LaunchDefaults.ComputeType to "fargate" --
// every connection stored before this field existed has one, and an empty
// column value must keep meaning exactly what it always meant rather than
// becoming a new, third, unintended case.
func (d LaunchDefaults) computeType() string {
	if d.ComputeType == "" {
		return "fargate"
	}
	return d.ComputeType
}

// cfnAPI/ecsAPI are the handful of calls this driver makes, narrowed so
// tests supply fakes instead of real SDK clients -- awsdriver's own ec2API
// doc comment explains the pattern.
type cfnAPI interface {
	CreateStack(ctx context.Context, in *cloudformation.CreateStackInput, optFns ...func(*cloudformation.Options)) (*cloudformation.CreateStackOutput, error)
	DescribeStacks(ctx context.Context, in *cloudformation.DescribeStacksInput, optFns ...func(*cloudformation.Options)) (*cloudformation.DescribeStacksOutput, error)
	DeleteStack(ctx context.Context, in *cloudformation.DeleteStackInput, optFns ...func(*cloudformation.Options)) (*cloudformation.DeleteStackOutput, error)
	DescribeStackEvents(ctx context.Context, in *cloudformation.DescribeStackEventsInput, optFns ...func(*cloudformation.Options)) (*cloudformation.DescribeStackEventsOutput, error)
}

type ecsAPI interface {
	DescribeServices(ctx context.Context, in *ecs.DescribeServicesInput, optFns ...func(*ecs.Options)) (*ecs.DescribeServicesOutput, error)
	UpdateService(ctx context.Context, in *ecs.UpdateServiceInput, optFns ...func(*ecs.Options)) (*ecs.UpdateServiceOutput, error)
}

// secretsAPI holds an aven's invitation for the lifetime of its stack. Only
// aven allocations use it; estavelle stacks never touch Secrets Manager
// beyond the launch defaults' own pull-credentials secret.
type secretsAPI interface {
	CreateSecret(ctx context.Context, in *secretsmanager.CreateSecretInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.CreateSecretOutput, error)
	PutSecretValue(ctx context.Context, in *secretsmanager.PutSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.PutSecretValueOutput, error)
	DeleteSecret(ctx context.Context, in *secretsmanager.DeleteSecretInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.DeleteSecretOutput, error)
}

// Driver implements infraprovision.Driver against one CloudFormation
// client, one ECS client (service lookups/drain only -- it never calls
// CreateService/DeleteService itself; CreateStack/DeleteStack do, as part
// of the stack's own resources), one Secrets Manager client (aven
// invitations only) and one connection's own launch defaults.
type Driver struct {
	cfn      cfnAPI
	ecs      ecsAPI
	secrets  secretsAPI
	ec2      ec2API
	defaults LaunchDefaults
}

// New builds a Driver from ready SDK clients -- infraconnections owns
// building them (region, credentials) from its own decrypted secret. The
// EC2 client is only for avens' Elastic IPs (egress.go).
func New(cfn *cloudformation.Client, ecsClient *ecs.Client, secretsClient *secretsmanager.Client, ec2Client *ec2.Client, defaults LaunchDefaults) *Driver {
	return &Driver{cfn: cfn, ecs: ecsClient, secrets: secretsClient, ec2: ec2Client, defaults: defaults}
}

// avenInvitationSecretName is where createAven stores an aven's invitation:
// under avenStackNamePrefix, so the launch defaults' AllocatorPolicy and
// execution role can scope Secrets Manager access to karst-aven-*.
func avenInvitationSecretName(allocationID string) string {
	return avenStackNamePrefix + allocationID + "-invitation"
}

// putAvenInvitation stores invitation in the allocation's secret and returns
// its ARN. A secret left by an earlier attempt whose CreateStack never
// happened (a crash between the two calls) is overwritten, not reused: the
// invitation it holds names an enroll key that attempt's failure deleted.
func (d *Driver) putAvenInvitation(ctx context.Context, allocationID, invitation string) (string, error) {
	name := avenInvitationSecretName(allocationID)
	created, err := d.secrets.CreateSecret(ctx, &secretsmanager.CreateSecretInput{
		Name:         aws.String(name),
		Description:  aws.String("karst-invite-v1 invitation for aven allocation " + allocationID + " (single-use enroll key; deleted with the allocation)"),
		SecretString: aws.String(invitation),
		Tags:         []smtypes.Tag{{Key: aws.String(poolTagKey), Value: aws.String(allocationID)}},
	})
	if err == nil {
		return aws.ToString(created.ARN), nil
	}
	var exists *smtypes.ResourceExistsException
	if !errors.As(err, &exists) {
		return "", fmt.Errorf("create invitation secret: %w", err)
	}
	put, err := d.secrets.PutSecretValue(ctx, &secretsmanager.PutSecretValueInput{
		SecretId:     aws.String(name),
		SecretString: aws.String(invitation),
	})
	if err != nil {
		return "", fmt.Errorf("update invitation secret: %w", err)
	}
	return aws.ToString(put.ARN), nil
}

// deleteAvenInvitation removes the allocation's invitation secret at once
// (no recovery window: the key inside is single-use and already spent or
// revoked). A secret that never existed or is already gone is success.
func (d *Driver) deleteAvenInvitation(ctx context.Context, allocationID string) error {
	_, err := d.secrets.DeleteSecret(ctx, &secretsmanager.DeleteSecretInput{
		SecretId:                   aws.String(avenInvitationSecretName(allocationID)),
		ForceDeleteWithoutRecovery: aws.Bool(true),
	})
	var missing *smtypes.ResourceNotFoundException
	if err != nil && !errors.As(err, &missing) {
		return fmt.Errorf("delete invitation secret: %w", err)
	}
	return nil
}

var _ infraprovision.Driver = (*Driver)(nil)

// stackNameFor's own service is named identically to the stack itself, so
// resolveInstance never needs a separate tag-scan the way an EC2-based
// driver would need for an instance's own driver-assigned id -- a Fargate
// service's name is deterministic from the allocation id alone.
func stackNameFor(allocationID string) string { return stackNamePrefix + allocationID }

// isFailedStatus reports whether status is a StackStatus CloudFormation
// never recovers from on its own -- anything else (*_IN_PROGRESS or a
// *_COMPLETE that isn't one of these) is either still working or genuinely
// done.
func isFailedStatus(status cftypes.StackStatus) bool {
	switch status {
	case cftypes.StackStatusCreateFailed, cftypes.StackStatusRollbackFailed, cftypes.StackStatusRollbackComplete,
		cftypes.StackStatusDeleteFailed, cftypes.StackStatusUpdateRollbackFailed, cftypes.StackStatusUpdateRollbackComplete:
		return true
	default:
		return false
	}
}

// errStackNotFound is describeStack's own sentinel for "this stack name
// has never existed" -- DescribeStacks has no strongly-typed error for
// this, only a generic validation error whose message names the stack, so
// callers that care (only Create does) match on it via errors.Is.
var errStackNotFound = errors.New("stack not found")

func describeStack(ctx context.Context, client cfnAPI, stackName string) (cftypes.Stack, error) {
	out, err := client.DescribeStacks(ctx, &cloudformation.DescribeStacksInput{StackName: aws.String(stackName)})
	if err != nil {
		if strings.Contains(err.Error(), "does not exist") {
			return cftypes.Stack{}, errStackNotFound
		}
		return cftypes.Stack{}, err
	}
	if len(out.Stacks) == 0 {
		return cftypes.Stack{}, errStackNotFound
	}
	return out.Stacks[0], nil
}

// describeService looks up the stack's own deterministically-named
// service and returns its tls-server-name tag -- "", "", nil when the
// service does not exist yet (CreateService inside the stack hasn't
// completed) or exists but has no tags yet, both of which are
// TLSServerName's existing "not yet" case.
func (d *Driver) describeService(ctx context.Context, stackName string) (serviceArn, tlsServerName string, err error) {
	out, err := d.ecs.DescribeServices(ctx, &ecs.DescribeServicesInput{
		Cluster:  aws.String(d.defaults.ClusterARN),
		Services: []string{stackName},
		Include:  []ecstypes.ServiceField{ecstypes.ServiceFieldTags},
	})
	if err != nil {
		return "", "", fmt.Errorf("describe services: %w", err)
	}
	for _, svc := range out.Services {
		if svc.Status != nil && *svc.Status == "INACTIVE" {
			continue
		}
		for _, tag := range svc.Tags {
			if aws.ToString(tag.Key) == tlsServerNameTagKey {
				return aws.ToString(svc.ServiceArn), aws.ToString(tag.Value), nil
			}
		}
		return aws.ToString(svc.ServiceArn), "", nil
	}
	return "", "", nil
}

// resolveInstance is TLSServerName/Drain/Destroy's shared lookup: the
// stack's own status first (a genuine CloudFormation failure is a real
// error, not a "not yet" retry signal), then the service it created, by
// the stack's own deterministic name. "", "", nil means "stack is still in
// progress, or complete but the service isn't discoverable yet" -- both
// are TLSServerName's existing "not yet" case.
func (d *Driver) resolveInstance(ctx context.Context, stackName string) (serviceArn, tlsServerName string, err error) {
	stack, err := describeStack(ctx, d.cfn, stackName)
	if err != nil {
		if errors.Is(err, errStackNotFound) {
			return "", "", fmt.Errorf("stack %s no longer exists: %w", stackName, errStackNotFound)
		}
		return "", "", err
	}
	if isFailedStatus(stack.StackStatus) {
		return "", "", d.stackFailure(ctx, stack)
	}
	if stack.StackStatus != cftypes.StackStatusCreateComplete && stack.StackStatus != cftypes.StackStatusUpdateComplete {
		return "", "", nil
	}
	if strings.HasPrefix(stackName, avenStackNamePrefix) {
		// An aven is an EC2 instance, not an ECS service (#768), and has no
		// tls-server-name: the stack's own status is all there is to report.
		return "", "", nil
	}
	return d.describeService(ctx, stackName)
}

// stackFailure says why stack failed: the first resource that failed, with
// CloudFormation's reason, which is what an operator needs to fix it (an
// instance profile the placement stack predates, a quota). The stack's own
// status is the fallback when its events cannot be read.
func (d *Driver) stackFailure(ctx context.Context, stack cftypes.Stack) error {
	name := aws.ToString(stack.StackName)
	failure := fmt.Errorf("stack %s is %s", name, stack.StackStatus)
	out, err := d.cfn.DescribeStackEvents(ctx, &cloudformation.DescribeStackEventsInput{StackName: aws.String(name)})
	if err != nil {
		return failure
	}
	// Events come newest first; the earliest failure is the cause, and the
	// ones after it are usually "Resource creation cancelled".
	var cause *cftypes.StackEvent
	for i := range out.StackEvents {
		event := &out.StackEvents[i]
		switch event.ResourceStatus {
		case cftypes.ResourceStatusCreateFailed, cftypes.ResourceStatusUpdateFailed, cftypes.ResourceStatusDeleteFailed:
			if aws.ToString(event.LogicalResourceId) != name {
				cause = event
			}
		}
	}
	if cause == nil {
		return failure
	}
	return fmt.Errorf("%w: %s %s: %s", failure, aws.ToString(cause.LogicalResourceId), cause.ResourceStatus, aws.ToString(cause.ResourceStatusReason))
}

// Create is this driver's CreateStack, called only after confirming no
// stack already exists for allocationID -- CreateStack itself is
// asynchronous, so a stack already CREATE_IN_PROGRESS from a previous tick
// must not be launched a second time. Returns immediately once CreateStack
// is accepted; it does not wait for CREATE_COMPLETE -- TLSServerName's own
// "" retry convention is what the caller already polls for that.
func (d *Driver) Create(ctx context.Context, allocationID string, req infraprovision.CreateRequest) (infraprovision.Instance, error) {
	if req.Workload == infraprovision.WorkloadAven {
		return d.createAven(ctx, allocationID, req)
	}
	stackName := stackNameFor(allocationID)
	stack, err := describeStack(ctx, d.cfn, stackName)
	if err != nil && !errors.Is(err, errStackNotFound) {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	if err == nil {
		if isFailedStatus(stack.StackStatus) {
			return infraprovision.Instance{}, &infraprovision.DriverError{Msg: d.stackFailure(ctx, stack).Error()}
		}
		// Already launched, or launching, on a previous tick -- TLSServerName
		// picks up its completion; don't call CreateStack a second time.
		return infraprovision.Instance{ID: stackName}, nil
	}

	name := infraprovision.TLSServerNameFor(allocationID, req.Token, tlsServerNameSuffix)
	// req.Image is a ghcr.io/karst-net/karst-estavelle:<tag> reference --
	// there is no connection-wide default to fall back to the way an AMI
	// id would be: every allocation names its own image explicitly
	// (console's "Change version" picker, or Create's own initial image).
	if req.Image == "" {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: "an image (ghcr.io/karst-net/karst-estavelle:<tag>) is required"}
	}
	_, err = d.cfn.CreateStack(ctx, &cloudformation.CreateStackInput{
		StackName:    aws.String(stackName),
		TemplateBody: aws.String(instanceTemplate),
		Parameters: []cftypes.Parameter{
			{ParameterKey: aws.String("ClusterArn"), ParameterValue: aws.String(d.defaults.ClusterARN)},
			{ParameterKey: aws.String("ExecutionRoleArn"), ParameterValue: aws.String(d.defaults.ExecutionRoleARN)},
			{ParameterKey: aws.String("Cpu"), ParameterValue: aws.String(d.defaults.CPU)},
			{ParameterKey: aws.String("Memory"), ParameterValue: aws.String(d.defaults.Memory)},
			{ParameterKey: aws.String("LogGroup"), ParameterValue: aws.String(d.defaults.LogGroup)},
			{ParameterKey: aws.String("SubnetId"), ParameterValue: aws.String(d.defaults.SubnetID)},
			{ParameterKey: aws.String("SecurityGroupIds"), ParameterValue: aws.String(strings.Join(d.defaults.SecurityGroupIDs, ","))},
			{ParameterKey: aws.String("Image"), ParameterValue: aws.String(req.Image)},
			{ParameterKey: aws.String("PoolId"), ParameterValue: aws.String(allocationID)},
			{ParameterKey: aws.String("TlsServerName"), ParameterValue: aws.String(name)},
			{ParameterKey: aws.String("ControlApiBase"), ParameterValue: aws.String(req.ControlAPIBase)},
			{ParameterKey: aws.String("EnrollToken"), ParameterValue: aws.String(req.Token)},
			{ParameterKey: aws.String("ControlApiCaPem"), ParameterValue: aws.String(req.ControlAPICACertPEM)},
			{ParameterKey: aws.String("PullCredentialsSecretArn"), ParameterValue: aws.String(d.defaults.PullCredentialsSecretARN)},
			{ParameterKey: aws.String("ComputeType"), ParameterValue: aws.String(d.defaults.computeType())},
			{ParameterKey: aws.String("Ec2CapacityProviderName"), ParameterValue: aws.String(d.defaults.Ec2CapacityProviderName)},
		},
		Tags: []cftypes.Tag{{Key: aws.String(poolTagKey), Value: aws.String(allocationID)}},
	})
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("create stack: %s", err)}
	}
	return infraprovision.Instance{ID: stackName}, nil
}

// createAven launches avenTemplate for an aven allocation (ADR-0071), with
// Create's own look-before-create crash safety: one EC2 instance of its own
// (#768), in the placement's subnet, behind its security groups, with the
// placement stack's aven instance profile. Any placement can take one: the
// instance needs neither the placement's ECS cluster nor its EC2 capacity.
func (d *Driver) createAven(ctx context.Context, allocationID string, req infraprovision.CreateRequest) (infraprovision.Instance, error) {
	if req.Image == "" {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: "an aven needs an image (ghcr.io/karst-net/karstd:<tag>)"}
	}
	if req.Invitation == "" {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: "an aven needs an invitation"}
	}
	if d.defaults.SubnetID == "" || len(d.defaults.SecurityGroupIDs) == 0 {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: "an aven needs the placement's subnet and security groups for its instance -- set subnet_id and security_group_ids in this placement"}
	}
	profile, err := avenInstanceProfile(d.defaults.ExecutionRoleARN)
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error(), Err: infraprovision.ErrRefused}
	}
	stackName := avenStackNamePrefix + allocationID
	stack, err := describeStack(ctx, d.cfn, stackName)
	if err != nil && !errors.Is(err, errStackNotFound) {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	if err == nil {
		if isFailedStatus(stack.StackStatus) {
			return infraprovision.Instance{}, &infraprovision.DriverError{Msg: d.stackFailure(ctx, stack).Error()}
		}
		return infraprovision.Instance{ID: stackName}, nil
	}
	instanceType, err := d.avenInstanceType(ctx)
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	// The invitation cannot be a stack parameter: it carries the control
	// server's ML-KEM-1024 and ML-DSA-87 public keys and is roughly 11 KB
	// encoded, against CloudFormation's 4096-byte parameter limit.
	secretARN, err := d.putAvenInvitation(ctx, allocationID, req.Invitation)
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	_, err = d.cfn.CreateStack(ctx, &cloudformation.CreateStackInput{
		StackName:    aws.String(stackName),
		TemplateBody: aws.String(avenTemplate),
		Parameters: []cftypes.Parameter{
			{ParameterKey: aws.String("Image"), ParameterValue: aws.String(req.Image)},
			{ParameterKey: aws.String("PoolId"), ParameterValue: aws.String(allocationID)},
			{ParameterKey: aws.String("InvitationSecretArn"), ParameterValue: aws.String(secretARN)},
			{ParameterKey: aws.String("PullCredentialsSecretArn"), ParameterValue: aws.String(d.defaults.PullCredentialsSecretARN)},
			{ParameterKey: aws.String("SubnetId"), ParameterValue: aws.String(d.defaults.SubnetID)},
			{ParameterKey: aws.String("SecurityGroupIds"), ParameterValue: aws.String(strings.Join(d.defaults.SecurityGroupIDs, ","))},
			{ParameterKey: aws.String("InstanceType"), ParameterValue: aws.String(instanceType)},
			{ParameterKey: aws.String("InstanceProfileName"), ParameterValue: aws.String(profile)},
			{ParameterKey: aws.String("LogGroup"), ParameterValue: aws.String(d.defaults.LogGroup)},
		},
		Tags: []cftypes.Tag{{Key: aws.String(poolTagKey), Value: aws.String(allocationID)}},
	})
	if err != nil {
		msg := fmt.Sprintf("create stack: %s", err)
		// No stack will ever read the secret; don't leave the invitation
		// (and its now-deleted key) sitting in the account.
		if cleanupErr := d.deleteAvenInvitation(ctx, allocationID); cleanupErr != nil {
			msg += "; " + cleanupErr.Error()
		}
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: msg}
	}
	return infraprovision.Instance{ID: stackName}, nil
}

// executionRolePrefix and avenInstancePrefix name a placement stack's ECS
// execution role and aven instance role and profile, both suffixed with the
// placement stack's name (estavelle-launch-defaults.yaml). A placement
// records only the former, so the latter is found from it.
const (
	executionRolePrefix = "karst-estavelle-execution-"
	avenInstancePrefix  = "karst-aven-instance-"
)

// avenInstanceProfile is the aven instance profile of the placement stack
// whose execution role is executionRoleARN.
func avenInstanceProfile(executionRoleARN string) (string, error) {
	_, role, _ := strings.Cut(executionRoleARN, ":role/")
	role = role[strings.LastIndex(role, "/")+1:]
	placement, ok := strings.CutPrefix(role, executionRolePrefix)
	if !ok || placement == "" {
		return "", fmt.Errorf("an aven runs with its placement stack's %s<stack> instance profile, found from its %s<stack> execution role, and this placement's execution role is %q -- use a placement stack deployed from estavelle-launch-defaults.yaml", avenInstancePrefix, executionRolePrefix, executionRoleARN)
	}
	return avenInstancePrefix + placement, nil
}

// avenInstanceTypes are the instance types an aven runs on, cheapest first.
// A Local Zone offers a far smaller catalog than its region, often nothing
// below t3.medium.
var avenInstanceTypes = []string{"t3.micro", "t3.small", "t3.medium"}

// avenInstanceType is the cheapest of avenInstanceTypes that the placement
// subnet's zone offers.
func (d *Driver) avenInstanceType(ctx context.Context) (string, error) {
	if d.ec2 == nil {
		return "", errors.New("this driver has no EC2 client")
	}
	subnets, err := d.ec2.DescribeSubnets(ctx, &ec2.DescribeSubnetsInput{SubnetIds: []string{d.defaults.SubnetID}})
	if err != nil {
		return "", fmt.Errorf("describe subnet %s: %w", d.defaults.SubnetID, err)
	}
	if len(subnets.Subnets) == 0 {
		return "", fmt.Errorf("subnet %s does not exist", d.defaults.SubnetID)
	}
	zone := aws.ToString(subnets.Subnets[0].AvailabilityZone)
	offered, err := d.ec2.DescribeInstanceTypeOfferings(ctx, &ec2.DescribeInstanceTypeOfferingsInput{
		LocationType: ec2types.LocationTypeAvailabilityZone,
		Filters: []ec2types.Filter{
			{Name: aws.String("location"), Values: []string{zone}},
			{Name: aws.String("instance-type"), Values: avenInstanceTypes},
		},
	})
	if err != nil {
		return "", fmt.Errorf("describe instance types offered in %s: %w", zone, err)
	}
	for _, want := range avenInstanceTypes {
		for _, offering := range offered.InstanceTypeOfferings {
			if string(offering.InstanceType) == want {
				return want, nil
			}
		}
	}
	return "", fmt.Errorf("%s offers none of %s for an aven", zone, strings.Join(avenInstanceTypes, ", "))
}

// Rekey restarts an aven with a new invitation (ADR-0073): the invitation
// goes into the allocation's existing secret, whose ARN the stack already
// passes to the aven, and the aven restarts and reads it. karstd then sees an
// invitation that differs from the one it enrolled from and replaces its
// identity. The stack itself is unchanged.
//
// An aven on its own instance (#768) restarts with a reboot: karst-aven.service
// reads the secret on every start. One from before that, an ECS service,
// restarts with a forced new deployment, as ECS reads secrets when a task
// starts.
func (d *Driver) Rekey(ctx context.Context, stackName, allocationID string, req infraprovision.CreateRequest) (infraprovision.Instance, error) {
	if allocationID == "" || stackName != avenStackNamePrefix+allocationID {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("%s is not allocation %s's aven stack", stackName, allocationID)}
	}
	invitation := req.Invitation
	if invitation == "" {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: "an aven needs an invitation"}
	}
	stack, err := d.completeAvenStack(ctx, stackName)
	if err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
	}
	instanceID := stackOutput(stack, avenInstanceOutput)
	serviceArn := ""
	if instanceID == "" {
		if serviceArn, _, err = d.describeService(ctx, stackName); err != nil {
			return infraprovision.Instance{}, &infraprovision.DriverError{Msg: err.Error()}
		}
		if serviceArn == "" {
			return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("stack %s has no instance or service to restart", stackName)}
		}
	}
	if _, err := d.secrets.PutSecretValue(ctx, &secretsmanager.PutSecretValueInput{
		SecretId:     aws.String(avenInvitationSecretName(allocationID)),
		SecretString: aws.String(invitation),
	}); err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("update invitation secret: %s", err)}
	}
	if instanceID != "" {
		if d.ec2 == nil {
			return infraprovision.Instance{}, &infraprovision.DriverError{Msg: "this driver has no EC2 client"}
		}
		if _, err := d.ec2.RebootInstances(ctx, &ec2.RebootInstancesInput{InstanceIds: []string{instanceID}}); err != nil {
			return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("reboot instance %s: %s", instanceID, err), Err: refusal(err)}
		}
		return infraprovision.Instance{ID: stackName}, nil
	}
	if _, err := d.ecs.UpdateService(ctx, &ecs.UpdateServiceInput{
		Cluster:            aws.String(d.defaults.ClusterARN),
		Service:            aws.String(stackName),
		ForceNewDeployment: true,
	}); err != nil {
		return infraprovision.Instance{}, &infraprovision.DriverError{Msg: fmt.Sprintf("restart service: %s", err)}
	}
	return infraprovision.Instance{ID: stackName}, nil
}

// avenInstanceOutput is avenTemplate's output naming its instance. A stack
// without it is an aven from before #768, an ECS service.
const avenInstanceOutput = "InstanceId"

// completeAvenStack is stackName once it has been created: an error if it is
// gone or failed, and "not yet" as an error too, for callers with nothing to
// wait for.
func (d *Driver) completeAvenStack(ctx context.Context, stackName string) (cftypes.Stack, error) {
	stack, err := describeStack(ctx, d.cfn, stackName)
	if err != nil {
		return cftypes.Stack{}, err
	}
	if isFailedStatus(stack.StackStatus) {
		return cftypes.Stack{}, d.stackFailure(ctx, stack)
	}
	if stack.StackStatus != cftypes.StackStatusCreateComplete && stack.StackStatus != cftypes.StackStatusUpdateComplete {
		return cftypes.Stack{}, fmt.Errorf("stack %s is still %s", stackName, stack.StackStatus)
	}
	return stack, nil
}

func stackOutput(stack cftypes.Stack, key string) string {
	for _, output := range stack.Outputs {
		if aws.ToString(output.OutputKey) == key {
			return aws.ToString(output.OutputValue)
		}
	}
	return ""
}

var _ infraprovision.Rekeyer = (*Driver)(nil)

// bootErrorTagKey is the tag an aven's karst-aven-start sets on its own
// instance when it cannot start karstd (#777): the image will not pull, or a
// secret will not read. It holds one line saying why, and a start that gets
// past those steps empties it. aven-instance.yaml writes the same line to the
// allocation's log stream, aven/<allocation id>, for the operator.
const bootErrorTagKey = "karst:boot-error"

var _ infraprovision.BootReporter = (*Driver)(nil)

// BootFailure is the karst:boot-error tag of stackName's instance: why its
// last start of karstd failed, or "" if it has not failed, the stack has no
// instance yet, or the stack is an estavelle or an aven from before #768,
// none of which set it. The allocator already reads instances
// (DescribeInstances), so this needs no new permission on its side.
func (d *Driver) BootFailure(ctx context.Context, stackName string) (string, error) {
	if !strings.HasPrefix(stackName, avenStackNamePrefix) {
		return "", nil
	}
	stack, err := describeStack(ctx, d.cfn, stackName)
	if err != nil {
		return "", err
	}
	instanceID := stackOutput(stack, avenInstanceOutput)
	if instanceID == "" {
		return "", nil
	}
	if d.ec2 == nil {
		return "", errors.New("this driver has no EC2 client")
	}
	out, err := d.ec2.DescribeInstances(ctx, &ec2.DescribeInstancesInput{InstanceIds: []string{instanceID}})
	if err != nil {
		return "", fmt.Errorf("describe instance %s: %w", instanceID, err)
	}
	for _, reservation := range out.Reservations {
		for _, instance := range reservation.Instances {
			for _, tag := range instance.Tags {
				if aws.ToString(tag.Key) == bootErrorTagKey {
					return strings.TrimSpace(aws.ToString(tag.Value)), nil
				}
			}
		}
	}
	return "", nil
}

// TLSServerName re-reads stackName's own correlation label via
// resolveInstance -- "", nil for "not yet" (stack still in progress, or
// complete but the service's tag isn't discoverable yet), a real error
// only for a genuine CloudFormation failure, exactly as the
// infraprovision.Driver interface's own doc comment requires.
func (d *Driver) TLSServerName(ctx context.Context, stackName string) (string, error) {
	_, name, err := d.resolveInstance(ctx, stackName)
	if err != nil {
		return "", &infraprovision.DriverError{Msg: err.Error()}
	}
	return name, nil
}

// Drain requests DesiredCount=0 on the stack's own service, then polls
// until its running task count reaches zero -- ECS's own graceful stop
// (SIGTERM, then its task definition's stopTimeout before SIGKILL) is the
// Fargate analog of an EC2 instance's guest-level ACPI shutdown signal.
//
// A stack that no longer exists has nothing left to drain -- that is
// success, not failure, exactly as deprovisionStep's own doc comment
// already assumes ("idempotent ... or the Driver reports it already
// gone") and as kubernetesdriver.Drain already treats its own
// not-found case. Without this, a crash or a prior Destroy that
// outran a retry leaves an allocation permanently unable to finish
// deprovisioning: every retry re-resolves the same already-gone stack
// and fails the same way forever.
func (d *Driver) Drain(ctx context.Context, stackName string) error {
	if strings.HasPrefix(stackName, avenStackNamePrefix) {
		// An aven has no new work to stop taking: its clients move when
		// control moves them, never on Drain. Deleting its stack shuts its
		// instance (or, from before #768, its service) down.
		return nil
	}
	serviceArn, _, err := d.resolveInstance(ctx, stackName)
	if err != nil {
		if errors.Is(err, errStackNotFound) {
			return nil
		}
		return &infraprovision.DriverError{Msg: err.Error()}
	}
	if serviceArn == "" {
		// A stack already being deleted (a teardown retried after Destroy's
		// own wait ran out, GitHub issue #611) has nothing left to drain:
		// deleting it stops its service.
		if stack, err := describeStack(ctx, d.cfn, stackName); err == nil && stack.StackStatus == cftypes.StackStatusDeleteInProgress {
			return nil
		}
		return &infraprovision.DriverError{Msg: fmt.Sprintf("stack %s has no service to drain yet", stackName)}
	}
	zero := int32(0)
	if _, err := d.ecs.UpdateService(ctx, &ecs.UpdateServiceInput{
		Cluster:      aws.String(d.defaults.ClusterARN),
		Service:      aws.String(stackName),
		DesiredCount: &zero,
	}); err != nil {
		return &infraprovision.DriverError{Msg: fmt.Sprintf("update service: %s", err)}
	}
	deadline := time.Now().Add(drainTimeout)
	for {
		running, err := d.runningCount(ctx, stackName)
		if err != nil {
			return &infraprovision.DriverError{Msg: err.Error()}
		}
		if running == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return &infraprovision.DriverError{Msg: fmt.Sprintf("service %s did not drain to zero tasks within %s", stackName, drainTimeout)}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(drainPollInterval):
		}
	}
}

func (d *Driver) runningCount(ctx context.Context, stackName string) (int32, error) {
	out, err := d.ecs.DescribeServices(ctx, &ecs.DescribeServicesInput{
		Cluster:  aws.String(d.defaults.ClusterARN),
		Services: []string{stackName},
	})
	if err != nil {
		return 0, fmt.Errorf("describe services: %w", err)
	}
	for _, svc := range out.Services {
		return svc.RunningCount, nil
	}
	return 0, nil
}

// Destroy reads the service's own tls-server-name tag back first (best
// effort: a lookup failure here still proceeds to delete the stack, since
// Destroy must be robust/idempotent for cleanup -- a caller that already
// has no use for the name, e.g. a stack an operator deleted by hand, must
// not get stuck undestroyable), then DeleteStack -- which scales the
// service to zero and deletes it as part of tearing down its own stack,
// not something this driver calls UpdateService/DeleteService for itself.
//
// DeleteStack only starts deletion, so Destroy polls describeStack until
// the stack is actually gone (or genuinely DELETE_FAILED) before
// returning -- the same "block inside the call" shape Drain already uses,
// rather than Create's "fire once, let the caller re-poll across ticks"
// shape, because deprovisionStep has nothing else useful to do in the
// meantime and no caller re-polls a Destroy that already reported success.
func (d *Driver) Destroy(ctx context.Context, stackName string) (string, error) {
	_, tlsServerName, _ := d.resolveInstance(ctx, stackName)
	if _, err := d.cfn.DeleteStack(ctx, &cloudformation.DeleteStackInput{StackName: aws.String(stackName)}); err != nil {
		return "", &infraprovision.DriverError{Msg: fmt.Sprintf("delete stack: %s", err)}
	}
	// An aven's invitation secret outlives nothing but its stack; remove it
	// once the stack is gone (the task that read it has stopped by then).
	gone := func() (string, error) {
		if allocationID, ok := strings.CutPrefix(stackName, avenStackNamePrefix); ok {
			if err := d.deleteAvenInvitation(ctx, allocationID); err != nil {
				return "", &infraprovision.DriverError{Msg: err.Error()}
			}
			// An interim address belongs to this stack alone. The
			// allocation's own outlives it (ReleaseEgressAddress).
			if err := d.releaseInterimAddresses(ctx, stackName); err != nil {
				return "", &infraprovision.DriverError{Msg: err.Error()}
			}
		}
		return tlsServerName, nil
	}
	deadline := time.Now().Add(destroyTimeout)
	for {
		stack, err := describeStack(ctx, d.cfn, stackName)
		if err != nil {
			if errors.Is(err, errStackNotFound) {
				return gone()
			}
			return "", &infraprovision.DriverError{Msg: err.Error()}
		}
		if stack.StackStatus == cftypes.StackStatusDeleteComplete {
			return gone()
		}
		if isFailedStatus(stack.StackStatus) {
			return "", &infraprovision.DriverError{Msg: d.stackFailure(ctx, stack).Error()}
		}
		if time.Now().After(deadline) {
			return tlsServerName, fmt.Errorf("stack %s is %s after %s: %w", stackName, stack.StackStatus, destroyTimeout, infraprovision.ErrStillDeleting)
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(destroyPollInterval):
		}
	}
}
