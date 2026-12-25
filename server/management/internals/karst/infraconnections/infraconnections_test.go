// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraconnections

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/netbirdio/netbird/util/crypt"
)

func newTestEncryptor(t *testing.T) *crypt.FieldEncrypt {
	t.Helper()
	key, err := crypt.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	enc, err := crypt.NewFieldEncrypt(key)
	if err != nil {
		t.Fatalf("new field encrypt: %v", err)
	}
	return enc
}

func newTestDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("db: %v", err)
	}
	return db
}

func newTestStore(t *testing.T, enc *crypt.FieldEncrypt) *Store {
	t.Helper()
	store, err := NewStore(newTestDB(t), enc)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	// Never reach AWS from a test: an unknown subnet, as for a real
	// connection whose lookup fails.
	store.subnetZone = func(context.Context, string, string, string) (string, error) {
		return "", errors.New("no AWS in tests")
	}
	return store
}

func awsRequest(t *testing.T, mode Mode) CreateRequest {
	t.Helper()
	secret, err := json.Marshal(awsSecret{AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "shh"})
	if err != nil {
		t.Fatalf("marshal secret: %v", err)
	}
	return CreateRequest{Type: TypeAWS, Mode: mode, Label: "prod", Secret: secret}
}

func TestCreateRequiresEncryption(t *testing.T) {
	s := newTestStore(t, nil)
	_, err := s.Create(WithAccount(context.Background(), "acct-a"), awsRequest(t, ModeReadOnly))
	if !errors.Is(err, ErrEncryptionRequired) {
		t.Fatalf("got %v, want ErrEncryptionRequired", err)
	}
}

func TestCreateListDeleteRoundTrip(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")

	created, err := s.Create(ctx, awsRequest(t, ModeReadWrite))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if created.Secret == "" || created.Secret == `{"access_key_id":"AKIAEXAMPLE","secret_access_key":"shh"}` {
		t.Fatal("want the stored secret to be encrypted, not plaintext")
	}

	rows, err := s.List(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 1 || rows[0].ID != created.ID {
		t.Fatalf("got %+v, want exactly the created row", rows)
	}
	resp := rows[0].ToResponse()
	if resp.Label != "prod" || resp.Mode != ModeReadWrite {
		t.Fatalf("got %+v, want label=prod mode=read_write", resp)
	}

	if err := s.Delete(ctx, created.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	rows, err = s.List(ctx)
	if err != nil {
		t.Fatalf("list after delete: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("got %d rows, want none after delete", len(rows))
	}
}

func TestResponseNeverIncludesSecret(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	created, err := s.Create(WithAccount(context.Background(), "acct-a"), awsRequest(t, ModeReadOnly))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	encoded, err := json.Marshal(created.ToResponse())
	if err != nil {
		t.Fatalf("marshal response: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatalf("unmarshal response: %v", err)
	}
	if _, present := decoded["secret"]; present {
		t.Fatal("Response must never carry the secret field")
	}
	if _, present := decoded["Secret"]; present {
		t.Fatal("Response must never carry the secret field")
	}
}

func TestDeleteIsAccountScoped(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	created, err := s.Create(WithAccount(context.Background(), "acct-a"), awsRequest(t, ModeReadOnly))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := s.Delete(WithAccount(context.Background(), "acct-b"), created.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound when deleting another account's row", err)
	}
}

func TestListIsAccountScoped(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	if _, err := s.Create(WithAccount(context.Background(), "acct-a"), awsRequest(t, ModeReadOnly)); err != nil {
		t.Fatalf("create: %v", err)
	}
	rows, err := s.List(WithAccount(context.Background(), "acct-b"))
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("got %d rows, want none for a different account", len(rows))
	}
}

func TestCreateValidatesTypeAndMode(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	secret, _ := json.Marshal(awsSecret{AccessKeyID: "a", SecretAccessKey: "b"})

	if _, err := s.Create(ctx, CreateRequest{Type: "not-a-type", Mode: ModeReadOnly, Secret: secret}); err == nil {
		t.Fatal("want an error for an unknown type")
	}
	if _, err := s.Create(ctx, CreateRequest{Type: TypeAWS, Mode: "not-a-mode", Secret: secret}); err == nil {
		t.Fatal("want an error for an unknown mode")
	}
}

func TestCreateValidatesSecretShapePerType(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")

	cases := []struct {
		name   string
		typ    Type
		secret string
	}{
		{"aws missing secret key", TypeAWS, `{"access_key_id":"x"}`},
		{"azure missing fields", TypeAzure, `{"tenant_id":"x"}`},
		{"gcp missing project", TypeGCP, `{"service_account_key":{}}`},
		{"kubernetes missing kubeconfig", TypeKubernetes, `{}`},
		{"nomad missing address", TypeNomad, `{}`},
		{"lxd missing address", TypeLXD, `{}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := s.Create(ctx, CreateRequest{Type: c.typ, Mode: ModeReadOnly, Secret: json.RawMessage(c.secret)})
			if err == nil {
				t.Fatalf("want a validation error for %s", c.name)
			}
		})
	}
}

func TestCreateRequestValidatesDeclaredLocation(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	secret, _ := json.Marshal(kubernetesSecret{Kubeconfig: validTestKubeconfig})
	lat, lon := 51.5, -0.1
	badLat := 500.0

	if _, err := s.Create(ctx, CreateRequest{Type: TypeKubernetes, Mode: ModeReadOnly, Secret: secret, Lat: &lat}); err == nil {
		t.Fatal("want an error when lat is set without lon")
	}
	if _, err := s.Create(ctx, CreateRequest{Type: TypeKubernetes, Mode: ModeReadOnly, Secret: secret, Lat: &badLat, Lon: &lon}); err == nil {
		t.Fatal("want an error for an out-of-range lat")
	}
	created, err := s.Create(ctx, CreateRequest{Type: TypeKubernetes, Mode: ModeReadOnly, Secret: secret, Lat: &lat, Lon: &lon, LocationLabel: "homelab"})
	if err != nil {
		t.Fatalf("create with a valid declared location: %v", err)
	}
	if created.Lat == nil || *created.Lat != lat || created.Lon == nil || *created.Lon != lon || created.LocationLabel != "homelab" {
		t.Fatalf("got %+v, want the declared location persisted", created)
	}
}

func TestLegacyCreateRequestRejectsKubernetes(t *testing.T) {
	secret, _ := json.Marshal(kubernetesSecret{Kubeconfig: validTestKubeconfig})
	if _, err := (LegacyCreateRequest{Provider: TypeKubernetes, Mode: ModeReadOnly, Secret: secret}).toCreateRequest(); err == nil {
		t.Fatal("want an error converting a kubernetes-typed legacy request")
	}
}

func TestDiscoverLegacyRefusesKubernetesRow(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	secret, _ := json.Marshal(kubernetesSecret{Kubeconfig: validTestKubeconfig})
	created, err := s.Create(ctx, CreateRequest{Type: TypeKubernetes, Mode: ModeReadOnly, Secret: secret})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := s.DiscoverLegacy(ctx, created.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound for a kubernetes row via the legacy discover path", err)
	}
}

func TestEnrichFallsBackWhenCatalogHasNoEntry(t *testing.T) {
	got := enrich(TypeAWS, "aws-region-nobody-has-heard-of", "Mystery Region", "region", true, "")
	if got.Lat != nil || got.Lon != nil {
		t.Fatalf("got %+v, want no coordinates for an uncataloged region", got)
	}
	if got.Name != "Mystery Region" {
		t.Fatalf("got name %q, want the fallback name preserved", got.Name)
	}
	if !got.Enabled {
		t.Fatal("want Enabled to pass through even when the catalog has no entry")
	}
}

func TestEnrichUsesCatalogWhenPresent(t *testing.T) {
	got := enrich(TypeAWS, "us-east-1", "fallback", "region", true, "")
	if got.Lat == nil || got.Lon == nil {
		t.Fatal("want coordinates for a cataloged region")
	}
}

func TestEnrichPassesThroughEnabledFalse(t *testing.T) {
	got := enrich(TypeAWS, "us-east-1-bos-1", "Boston Local Zone", "local_zone", false, "")
	if got.Enabled {
		t.Fatal("want Enabled false to survive enrich, not be forced true by a catalog hit")
	}
	if got.Lat == nil {
		t.Fatal("want this cataloged local zone to still get coordinates even though it is not enabled")
	}
}

func TestEnrichUsesCallerParentRegionWhenCatalogHasNoEntry(t *testing.T) {
	// The exact bug a stale catalog produced in practice: a Local Zone AWS
	// actually reports (so the caller knows its real parent region) but the
	// catalog has not been taught about yet must still get a parent region,
	// not silently drop it and block EnableLocalZone.
	got := enrich(TypeAWS, "us-west-2-phx-9", "Phoenix Local Zone", "local_zone", false, "us-west-2")
	if got.ParentRegion != "us-west-2" {
		t.Fatalf("got parent region %q, want the caller-supplied one when the catalog has no entry", got.ParentRegion)
	}
}

func TestEnrichCallerParentRegionWinsOverCatalog(t *testing.T) {
	got := enrich(TypeAWS, "us-east-1-bos-1", "Boston Local Zone", "local_zone", true, "us-east-1")
	if got.ParentRegion != "us-east-1" {
		t.Fatalf("got parent region %q, want the caller-supplied (API-sourced) value to win over the catalog's", got.ParentRegion)
	}
}

// TestMigrationPreservesExistingColumnOnRename guards the one thing a fresh
// AutoMigrate against an empty DB cannot prove: that Account.Type's
// `gorm:"column:provider"` tag really does make AutoMigrate read/write the
// pre-rename "provider" column rather than creating an orphaned new one and
// silently dropping every existing row's type on first read.
func TestMigrationPreservesExistingColumnOnRename(t *testing.T) {
	db := newTestDB(t)
	if err := db.Exec(`CREATE TABLE karst_cloud_accounts (
		id TEXT PRIMARY KEY,
		account_id TEXT,
		provider TEXT,
		mode TEXT,
		label TEXT,
		secret TEXT,
		created_at DATETIME
	)`).Error; err != nil {
		t.Fatalf("create pre-rename table: %v", err)
	}
	if err := db.Exec(`INSERT INTO karst_cloud_accounts (id, account_id, provider, mode, label, secret, created_at)
		VALUES ('pre-rename-id', 'acct-a', 'aws', 'read_only', 'legacy row', 'ciphertext', datetime('now'))`).Error; err != nil {
		t.Fatalf("insert pre-rename row: %v", err)
	}

	store, err := NewStore(db, newTestEncryptor(t))
	if err != nil {
		t.Fatalf("store (post-rename AutoMigrate): %v", err)
	}
	rows, err := store.List(WithAccount(context.Background(), "acct-a"))
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("got %d rows, want the pre-existing row to survive AutoMigrate", len(rows))
	}
	if rows[0].Type != TypeAWS || rows[0].Label != "legacy row" {
		t.Fatalf("got %+v, want Type=aws (round-tripped through the preserved provider column) and the original label", rows[0])
	}
}

// fakeAllocationChecker is a minimal AllocationReferenceChecker for
// exercising Delete's own guard without pulling in package estavellealloc
// (which already imports this package the other way -- a test-only
// import back would recreate the exact cycle SetAllocationReferenceChecker
// exists to avoid).
type fakeAllocationChecker struct {
	inUse map[string]bool
}

func (f fakeAllocationChecker) HasNonTerminalAllocations(_ context.Context, _, connectionID string) (bool, error) {
	return f.inUse[connectionID], nil
}

func TestDeleteRefusesWhileAReferenceCheckerReportsAnAllocationInUse(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	created, err := s.Create(ctx, awsRequest(t, ModeReadWrite))
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	s.SetAllocationReferenceChecker(fakeAllocationChecker{inUse: map[string]bool{created.ID: true}})
	if err := s.Delete(ctx, created.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid while a non-terminal allocation references this connection", err)
	}

	s.SetAllocationReferenceChecker(fakeAllocationChecker{inUse: map[string]bool{}})
	if err := s.Delete(ctx, created.ID); err != nil {
		t.Fatalf("delete once nothing references the connection: %v", err)
	}
}

func TestDeleteWithNoReferenceCheckerWiredBehavesAsBeforeItExisted(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	created, err := s.Create(ctx, awsRequest(t, ModeReadWrite))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := s.Delete(ctx, created.ID); err != nil {
		t.Fatalf("delete with a nil checker: %v", err)
	}
}

func TestUpdateLaunchDefaultsRoundTripsAndRejectsTheWrongTypeOrMode(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	rw, err := s.Create(ctx, awsRequest(t, ModeReadWrite))
	if err != nil {
		t.Fatalf("create read-write: %v", err)
	}

	req := UpdateLaunchDefaultsRequest{Region: "us-east-1", ClusterARN: "arn:aws:ecs:us-east-1:111111111111:cluster/karst", ExecutionRoleARN: "arn:aws:iam::111111111111:role/karst-exec", CPU: "256", Memory: "512", LogGroup: "/karst/estavelle", SubnetID: "subnet-1", SecurityGroupIDs: []string{"sg-1", "sg-2"}, PullCredentialsSecretARN: "arn:aws:secretsmanager:us-east-1:111111111111:secret:karst-estavelle-ghcr-pull", ComputeType: "ec2", EC2CapacityProvider: "karst-estavelle-launch-defaults-asg"}
	updated, err := s.UpdateLaunchDefaults(ctx, rw.ID, req)
	if err != nil {
		t.Fatalf("update launch defaults: %v", err)
	}
	if updated.LaunchClusterARN != req.ClusterARN || updated.LaunchSubnetID != req.SubnetID || len(updated.LaunchSecurityGroupIDs) != 2 || updated.LaunchPullCredentialsSecretARN != req.PullCredentialsSecretARN || updated.LaunchComputeType != req.ComputeType || updated.LaunchEc2CapacityProvider != req.EC2CapacityProvider {
		t.Fatalf("got %+v, want the request's own fields persisted", updated)
	}

	rows, err := s.List(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(rows) != 1 || rows[0].LaunchRegion != "us-east-1" {
		t.Fatalf("got %+v, want launch defaults to survive a reload", rows)
	}

	ro, err := s.Create(ctx, awsRequest(t, ModeReadOnly))
	if err != nil {
		t.Fatalf("create read-only: %v", err)
	}
	if _, err := s.UpdateLaunchDefaults(ctx, ro.ID, req); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid for a read-only connection", err)
	}
}

func TestActuationDriverRequiresCompleteAWSLaunchDefaults(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	rw, err := s.Create(ctx, awsRequest(t, ModeReadWrite))
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	if _, err := s.ActuationDriver(ctx, rw.ID, "us-east-1"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid before any launch defaults are configured", err)
	}

	if _, err := s.UpdateLaunchDefaults(ctx, rw.ID, UpdateLaunchDefaultsRequest{
		Region: "us-east-1", ClusterARN: "arn:aws:ecs:us-east-1:111111111111:cluster/karst", ExecutionRoleARN: "arn:aws:iam::111111111111:role/karst-exec",
		CPU: "256", Memory: "512", LogGroup: "/karst/estavelle", SubnetID: "subnet-1", SecurityGroupIDs: []string{"sg-1"},
	}); err != nil {
		t.Fatalf("update launch defaults: %v", err)
	}
	driver, err := s.ActuationDriver(ctx, rw.ID, "us-east-1")
	if err != nil {
		t.Fatalf("actuation driver: %v", err)
	}
	if driver == nil {
		t.Fatal("got a nil driver once launch defaults are complete")
	}

	ro, err := s.Create(ctx, awsRequest(t, ModeReadOnly))
	if err != nil {
		t.Fatalf("create read-only: %v", err)
	}
	if _, err := s.ActuationDriver(ctx, ro.ID, "us-east-1"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid for a read-only connection even with no launch defaults set", err)
	}
}

func TestActuationDriverRequiresAnEc2CapacityProviderWhenComputeTypeIsEc2(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	rw, err := s.Create(ctx, awsRequest(t, ModeReadWrite))
	if err != nil {
		t.Fatalf("create: %v", err)
	}

	// Every other launch default is complete, but ComputeType=ec2 with no
	// provider name must still be refused here, with a clear reason,
	// rather than surfacing much later as an opaque CloudFormation
	// parameter error.
	if _, err := s.UpdateLaunchDefaults(ctx, rw.ID, UpdateLaunchDefaultsRequest{
		Region: "us-east-1", ClusterARN: "arn:aws:ecs:us-east-1:111111111111:cluster/karst", ExecutionRoleARN: "arn:aws:iam::111111111111:role/karst-exec",
		CPU: "256", Memory: "512", LogGroup: "/karst/estavelle", SubnetID: "subnet-1", SecurityGroupIDs: []string{"sg-1"},
		ComputeType: "ec2",
	}); err != nil {
		t.Fatalf("update launch defaults: %v", err)
	}
	if _, err := s.ActuationDriver(ctx, rw.ID, "us-east-1"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid when compute_type is ec2 with no ec2_capacity_provider", err)
	}

	if _, err := s.UpdateLaunchDefaults(ctx, rw.ID, UpdateLaunchDefaultsRequest{
		Region: "us-east-1", ClusterARN: "arn:aws:ecs:us-east-1:111111111111:cluster/karst", ExecutionRoleARN: "arn:aws:iam::111111111111:role/karst-exec",
		CPU: "256", Memory: "512", LogGroup: "/karst/estavelle", SubnetID: "subnet-1", SecurityGroupIDs: []string{"sg-1"},
		ComputeType: "ec2", EC2CapacityProvider: "karst-estavelle-launch-defaults-asg",
	}); err != nil {
		t.Fatalf("update launch defaults: %v", err)
	}
	if _, err := s.ActuationDriver(ctx, rw.ID, "us-east-1"); err != nil {
		t.Fatalf("actuation driver: %v, want no error once ec2_capacity_provider is set", err)
	}
}

// GitHub issue #631: a Nomad connection needs at least one job ID, and
// aven_capable follows the aven job ID alone.
func TestActuationDriverRequiresANomadJobForSomeWorkload(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	rw, err := s.Create(ctx, CreateRequest{Type: TypeNomad, Mode: ModeReadWrite, Secret: json.RawMessage(`{"address":"https://nomad.internal:4646"}`)})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := s.ActuationDriver(ctx, rw.ID, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid before any job id is configured", err)
	}
	if rw.ToResponse().AvenCapable {
		t.Fatal("aven_capable with no aven job id")
	}

	for _, tc := range []struct {
		name string
		req  UpdateNomadLaunchDefaultsRequest
		aven bool
	}{
		{"estavelle job only", UpdateNomadLaunchDefaultsRequest{JobID: "relay-launch", Datacenter: "dc1"}, false},
		{"aven job only", UpdateNomadLaunchDefaultsRequest{Datacenter: "dc1", AvenJobID: "aven-launch"}, true},
		{"both", UpdateNomadLaunchDefaultsRequest{JobID: "relay-launch", AvenJobID: "aven-launch"}, true},
	} {
		updated, err := s.UpdateNomadLaunchDefaults(ctx, rw.ID, tc.req)
		if err != nil {
			t.Fatalf("%s: update nomad launch defaults: %v", tc.name, err)
		}
		if driver, err := s.ActuationDriver(ctx, rw.ID, ""); err != nil || driver == nil {
			t.Fatalf("%s: actuation driver = %v, %v", tc.name, driver, err)
		}
		if got := updated.ToResponse().AvenCapable; got != tc.aven {
			t.Fatalf("%s: aven_capable = %v, want %v", tc.name, got, tc.aven)
		}
	}
}

// GitHub issue #631: a Kubernetes connection needs only a namespace; the
// estavelle image is the estavelle path's own requirement.
func TestActuationDriverRequiresAKubernetesNamespace(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	secret, _ := json.Marshal(kubernetesSecret{Kubeconfig: validTestKubeconfig})
	rw, err := s.Create(ctx, CreateRequest{Type: TypeKubernetes, Mode: ModeReadWrite, Secret: secret})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := s.ActuationDriver(ctx, rw.ID, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid before a namespace is configured", err)
	}
	if rw.ToResponse().AvenCapable {
		t.Fatal("aven_capable with no namespace")
	}

	updated, err := s.UpdateKubernetesLaunchDefaults(ctx, rw.ID, UpdateKubernetesLaunchDefaultsRequest{Namespace: "karst"})
	if err != nil {
		t.Fatalf("update kubernetes launch defaults: %v", err)
	}
	if driver, err := s.ActuationDriver(ctx, rw.ID, ""); err != nil || driver == nil {
		t.Fatalf("actuation driver with only a namespace = %v, %v", driver, err)
	}
	if !updated.ToResponse().AvenCapable {
		t.Fatal("aven_capable = false with a namespace")
	}

	updated, err = s.UpdateKubernetesLaunchDefaults(ctx, rw.ID, UpdateKubernetesLaunchDefaultsRequest{Namespace: "karst", StorageClass: "fast-ssd", PrivilegedAven: true})
	if err != nil {
		t.Fatalf("update kubernetes launch defaults: %v", err)
	}
	stored, err := s.get(ctx, rw.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if updated.ToResponse().LaunchKubernetesStorageClass != "fast-ssd" || stored.LaunchKubernetesStorageClass != "fast-ssd" {
		t.Fatalf("storage class = %q in the response, %q stored; want fast-ssd", updated.LaunchKubernetesStorageClass, stored.LaunchKubernetesStorageClass)
	}
	if !updated.ToResponse().LaunchKubernetesPrivilegedAven || !stored.LaunchKubernetesPrivilegedAven {
		t.Fatal("privileged_aven was not stored and returned")
	}
}

func TestActuationDriverRejectsAConnectionTypeWithNoDriver(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	lxd, err := s.Create(ctx, CreateRequest{Type: TypeLXD, Mode: ModeReadWrite, Secret: json.RawMessage(`{"address":"https://127.0.0.1:1"}`)})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := s.ActuationDriver(ctx, lxd.ID, "default"); !errors.Is(err, ErrUnsupportedType) {
		t.Fatalf("got %v, want ErrUnsupportedType for an LXD connection", err)
	}
}

func TestGCPLaunchDefaults(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	secret := json.RawMessage(`{"project_id":"proj","service_account_key":{"type":"service_account","client_email":"karst@proj.iam.gserviceaccount.com","private_key":"unused","token_uri":"https://127.0.0.1:1/token"}}`)
	ro, err := s.Create(ctx, CreateRequest{Type: TypeGCP, Mode: ModeReadOnly, Secret: secret})
	if err != nil {
		t.Fatalf("create read-only: %v", err)
	}
	if _, err := s.UpdateGCPLaunchDefaults(ctx, ro.ID, UpdateGCPLaunchDefaultsRequest{Zone: "us-central1-a"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("read-only connection: got %v, want ErrInvalid", err)
	}

	rw, err := s.Create(ctx, CreateRequest{Type: TypeGCP, Mode: ModeReadWrite, Secret: secret})
	if err != nil {
		t.Fatalf("create read-write: %v", err)
	}
	if !rw.ToResponse().SupportsAllocation {
		t.Fatal("a GCP connection should support allocation")
	}
	if rw.ToResponse().AvenCapable {
		t.Fatal("aven_capable with no launch defaults")
	}
	if err := CheckPlacement(s.db, *rw, "us-central1", false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no launch defaults: got %v, want ErrInvalid", err)
	}

	for name, req := range map[string]UpdateGCPLaunchDefaultsRequest{
		"region as zone":   {Zone: "us-central1"},
		"bad machine type": {MachineType: "e2 small"},
		"bad image":        {Image: "ubuntu"},
		"bad network":      {Network: "projects/p/regions/r/subnetworks/s"},
		"bad subnetwork":   {Subnetwork: "projects/p/global/networks/n"},
	} {
		if _, err := s.UpdateGCPLaunchDefaults(ctx, rw.ID, req); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}

	full, err := s.UpdateGCPLaunchDefaults(ctx, rw.ID, UpdateGCPLaunchDefaultsRequest{
		Zone: " US-Central1-A ", MachineType: "e2-small", Subnetwork: "karst",
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if full.LaunchGCPZone != "us-central1-a" {
		t.Fatalf("zone not normalized: %q", full.LaunchGCPZone)
	}
	resp := full.ToResponse()
	if !resp.AvenCapable || resp.LaunchGCPMachineType != "e2-small" || resp.LaunchGCPSubnetwork != "karst" {
		t.Fatalf("response = %+v", resp)
	}
	for _, aven := range []bool{false, true} {
		if err := CheckPlacement(s.db, *full, "us-central1", aven); err != nil {
			t.Fatalf("matching region (aven=%v): %v", aven, err)
		}
		if err := CheckPlacement(s.db, *full, "europe-west4", aven); !errors.Is(err, ErrInvalid) {
			t.Fatalf("other region (aven=%v): got %v, want ErrInvalid", aven, err)
		}
	}
	if driver, err := s.ActuationDriver(ctx, rw.ID, "us-central1"); err != nil || driver == nil {
		t.Fatalf("actuation driver = %v, %v", driver, err)
	}
	stored, err := s.get(ctx, rw.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if stored.LaunchGCPZone != "us-central1-a" || stored.LaunchGCPMachineType != "e2-small" {
		t.Fatalf("launch defaults not persisted: %+v", stored)
	}
}

// validTestKubeconfig is syntactically valid (parses, has a current-context)
// but points nowhere reachable -- it only needs to pass validateKubernetesSecret;
// discoverKubernetes's live cluster calls are not exercised by these tests.
const validTestKubeconfig = `
apiVersion: v1
kind: Config
current-context: test
clusters:
- name: test-cluster
  cluster:
    server: https://127.0.0.1:1
    insecure-skip-tls-verify: true
users:
- name: test-user
  user:
    token: fake-token
contexts:
- name: test
  context:
    cluster: test-cluster
    user: test-user
`

// GitHub issue #527: an Azure connection gets launch defaults, a driver once
// it has a resource group, and offers avens once the defaults are complete.
func TestAzureLaunchDefaults(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	secret := json.RawMessage(`{"tenant_id":"t","client_id":"c","client_secret":"s","subscription_id":"00000000-0000-0000-0000-000000000000"}`)
	ro, err := s.Create(ctx, CreateRequest{Type: TypeAzure, Mode: ModeReadOnly, Secret: secret})
	if err != nil {
		t.Fatalf("create read-only: %v", err)
	}
	if _, err := s.UpdateAzureLaunchDefaults(ctx, ro.ID, UpdateAzureLaunchDefaultsRequest{ResourceGroup: "karst"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("read-only connection: got %v, want ErrInvalid", err)
	}

	rw, err := s.Create(ctx, CreateRequest{Type: TypeAzure, Mode: ModeReadWrite, Secret: secret})
	if err != nil {
		t.Fatalf("create read-write: %v", err)
	}
	if !rw.ToResponse().SupportsAllocation {
		t.Fatal("an Azure connection should support allocation")
	}
	if rw.ToResponse().AvenCapable {
		t.Fatal("aven_capable with no launch defaults")
	}
	if _, err := s.ActuationDriver(ctx, rw.ID, "eastus"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid before a resource group is configured", err)
	}

	for name, req := range map[string]UpdateAzureLaunchDefaultsRequest{
		"display-name location": {Location: "East US"},
		"subnet not an ID":      {SubnetID: "default"},
		"bad image":             {Image: "ubuntu"},
		"multi-line ssh key":    {SSHPublicKey: "ssh-rsa AAA\nssh-rsa BBB"},
	} {
		if _, err := s.UpdateAzureLaunchDefaults(ctx, rw.ID, req); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}

	partial, err := s.UpdateAzureLaunchDefaults(ctx, rw.ID, UpdateAzureLaunchDefaultsRequest{ResourceGroup: "karst"})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if driver, err := s.ActuationDriver(ctx, rw.ID, "eastus"); err != nil || driver == nil {
		t.Fatalf("a resource group alone must be enough to tear down: %v, %v", driver, err)
	}
	if partial.ToResponse().AvenCapable {
		t.Fatal("aven_capable with incomplete launch defaults")
	}
	if err := CheckPlacement(s.db, *partial, "eastus", false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("incomplete launch defaults: got %v, want ErrInvalid", err)
	}

	full, err := s.UpdateAzureLaunchDefaults(ctx, rw.ID, UpdateAzureLaunchDefaultsRequest{
		ResourceGroup: " karst ", Location: "EastUS", VMSize: "Standard_B1s",
		SubnetID: "/subscriptions/s/resourceGroups/karst/providers/Microsoft.Network/virtualNetworks/v/subnets/default",
		Image:    "Canonical:ubuntu-24_04-lts:server:latest",
	})
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if full.LaunchAzureResourceGroup != "karst" || full.LaunchAzureLocation != "eastus" {
		t.Fatalf("not normalized: %q %q", full.LaunchAzureResourceGroup, full.LaunchAzureLocation)
	}
	resp := full.ToResponse()
	if !resp.AvenCapable || resp.LaunchAzureVMSize != "Standard_B1s" {
		t.Fatalf("response = %+v", resp)
	}
	for _, aven := range []bool{false, true} {
		if err := CheckPlacement(s.db, *full, "eastus", aven); err != nil {
			t.Fatalf("matching location (aven=%v): %v", aven, err)
		}
		if err := CheckPlacement(s.db, *full, "westeurope", aven); !errors.Is(err, ErrInvalid) {
			t.Fatalf("other location (aven=%v): got %v, want ErrInvalid", aven, err)
		}
	}
	stored, err := s.get(ctx, rw.ID)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if stored.LaunchAzureSubnetID != full.LaunchAzureSubnetID {
		t.Fatalf("subnet not persisted")
	}
}
