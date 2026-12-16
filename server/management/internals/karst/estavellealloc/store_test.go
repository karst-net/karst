// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package estavellealloc

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/netbirdio/netbird/management/internals/karst/compat"
	"github.com/netbirdio/netbird/management/internals/karst/infraconnections"
	"github.com/netbirdio/netbird/management/internals/karst/locationreg"
	"github.com/netbirdio/netbird/management/server/types"
)

// fakeFleet is RequestReplace's compat.FleetChecker double (issue #562):
// no live DB needed to test the pre-check's own wiring, since the
// counting query itself is already covered by node package's own tests.
type fakeFleet struct {
	estavelleBelow, avenBelow, dnsBelow, exitBelow int64
}

func (f *fakeFleet) CountEstavelleLifecycleBelow(_ context.Context, _ string, _ uint32, _ *gorm.DB) (int64, error) {
	return f.estavelleBelow, nil
}

func (f *fakeFleet) CountAvenIngressBelow(_ context.Context, _ string, _ uint32, _ *gorm.DB) (int64, error) {
	return f.avenBelow, nil
}

func (f *fakeFleet) CountDnsZoneAffinityBelow(_ context.Context, _ string, _ uint32, _ *gorm.DB) (int64, error) {
	return f.dnsBelow, nil
}

func (f *fakeFleet) CountExitAvailabilityBelow(_ context.Context, _ string, _ uint32, _ *gorm.DB) (int64, error) {
	return f.exitBelow, nil
}

// env is the fixture's own handle on everything a test needs: the store
// under test, plus one already-valid infra connection and group id in
// account "a" so draft() always starts from a Create-able allocation.
type env struct {
	store        *Store
	db           *gorm.DB
	connectionID string
	groupID      string
	fleet        *fakeFleet
}

func fixture(t *testing.T) env {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:%s?mode=memory&cache=shared", t.Name())), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, sqlDB.Close()) })
	require.NoError(t, db.AutoMigrate(&infraconnections.Account{}, &infraconnections.Placement{}, &infraconnections.ApprovedImage{}, &types.Group{}))
	fleet := &fakeFleet{}
	store, err := NewStore(db, fleet)
	require.NoError(t, err)
	// Create refuses every request until this is set (ADR-0045 §6 bullet
	// 4's "mandatory configuration, no unlimited value," applied to this
	// actuator by that ADR's 2026-11-04 addendum) -- high enough that no
	// existing test's own handful of allocations trips it.
	store.SetMaxConcurrentAllocations(100)
	connection := infraconnections.Account{ID: "conn-1", AccountID: "a", Type: infraconnections.TypeAWS, Mode: infraconnections.ModeReadWrite, Label: "aws"}
	require.NoError(t, db.Create(&connection).Error)
	require.NoError(t, db.Create(&infraconnections.Placement{ID: "pl-1", AccountID: "a", ConnectionID: "conn-1", Location: "us-west-2", Region: "us-west-2"}).Error)
	group := types.Group{ID: "engineering", AccountID: "a", Name: "Engineering"}
	require.NoError(t, db.Create(&group).Error)
	// draft()'s own "us-west-2" location must already be authorized --
	// requireAuthorizedLocation rejects a Create otherwise. Coordinates
	// match cloudcatalog's own entry for it exactly, the same source
	// requireAuthorizedLocation itself resolves a cloud location through.
	authorized := locationreg.StoredLocation{AccountID: "a", ID: "loc-1", Lat: 45.8696, Lon: -119.6880, Label: "US West (Oregon)"}
	require.NoError(t, db.Create(&authorized).Error)
	// RequestReplace's own placeholder image across this file's tests
	// (issue #561/ADR-0077: CheckApprovedImage rejects anything else on
	// conn-1).
	require.NoError(t, db.Create(&infraconnections.ApprovedImage{ID: "img-1", AccountID: "a", ConnectionID: "conn-1", Image: "ghcr.io/karst-net/karst-estavelle:v2"}).Error)
	return env{store: store, db: db, connectionID: connection.ID, groupID: group.ID, fleet: fleet}
}

func (e env) draft() Allocation {
	return Allocation{
		Name:               "denver",
		InfraConnectionID:  e.connectionID,
		Location:           "us-west-2",
		EstavelleTransport: true,
		PermittedGroups:    []string{e.groupID},
	}
}

func TestCreateValidatesReferencesAndAssignsRequestedState(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	require.NotEmpty(t, created.ID)
	require.Equal(t, "a", created.AccountID)
	require.Equal(t, StateRequested, created.State)
	require.EqualValues(t, 1, created.Revision)

	var historyCount int64
	require.NoError(t, e.db.Model(&AllocationHistory{}).Where("allocation_id = ?", created.ID).Count(&historyCount).Error)
	require.EqualValues(t, 1, historyCount)
}

func TestCreateRequiresAccountScope(t *testing.T) {
	e := fixture(t)
	_, err := e.store.Create(context.Background(), e.draft())
	require.ErrorIs(t, err, ErrNoAccount)
}

func TestCreateRejectsAnUnknownInfraConnectionAndWritesNothing(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	draft := e.draft()
	draft.InfraConnectionID = "missing"
	_, err := e.store.Create(ctx, draft)
	require.ErrorIs(t, err, ErrInvalid)

	var count int64
	require.NoError(t, e.db.Model(&Allocation{}).Count(&count).Error)
	require.Zero(t, count)
	require.NoError(t, e.db.Model(&AllocationHistory{}).Count(&count).Error)
	require.Zero(t, count)
}

func TestCreateRejectsALocationNotInTheAuthorizedLocationsRegistry(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	draft := e.draft()
	// A real AWS region, resolvable via cloudcatalog -- but never added to
	// account "a"'s Authorized Locations registry, unlike draft()'s own
	// "us-west-2" (see fixture()).
	draft.Location = "us-east-1"
	_, err := e.store.Create(ctx, draft)
	require.ErrorIs(t, err, ErrInvalid)
	require.ErrorContains(t, err, "not in the authorized locations registry")

	var count int64
	require.NoError(t, e.db.Model(&Allocation{}).Count(&count).Error)
	require.Zero(t, count)
}

func TestCreateRejectsALocationNotResolvableAtAll(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	draft := e.draft()
	draft.Location = "aws-code-not-in-the-static-catalog"
	_, err := e.store.Create(ctx, draft)
	require.ErrorIs(t, err, ErrInvalid)
	require.ErrorContains(t, err, "no known coordinates")
}

func TestCreateAcceptsAClusterConnectionsDeclaredLocationWhenAuthorized(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	lat, lon := 51.5072, -0.1276
	// TypeNomad, picked arbitrarily among the cluster types with a
	// registered infraprovision.Driver (ADR-0067: Nomad and Kubernetes
	// both do) -- any of them exercises requireAuthorizedLocation's same
	// "cluster connection, declared Lat/Lon" default branch identically.
	// A cluster type with no driver (Azure has none, and is not even a
	// "cluster connection" for this branch's purposes) is rejected before
	// ever reaching this logic -- see TestCreateRejectsAnUnsupportedConnectionType.
	cluster := infraconnections.Account{ID: "conn-nomad", AccountID: "a", Type: infraconnections.TypeNomad, Mode: infraconnections.ModeReadOnly, Label: "nomad", Lat: &lat, Lon: &lon}
	require.NoError(t, e.db.Create(&cluster).Error)
	require.NoError(t, e.db.Create(&locationreg.StoredLocation{AccountID: "a", ID: "loc-london", Lat: lat, Lon: lon, Label: "London cluster"}).Error)
	draft := e.draft()
	draft.InfraConnectionID = cluster.ID
	draft.Location = "default"
	_, err := e.store.Create(ctx, draft)
	require.NoError(t, err)
}

func TestCreateRejectsAClusterConnectionWithNoDeclaredLocation(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	cluster := infraconnections.Account{ID: "conn-nomad", AccountID: "a", Type: infraconnections.TypeNomad, Mode: infraconnections.ModeReadOnly, Label: "nomad"}
	require.NoError(t, e.db.Create(&cluster).Error)
	draft := e.draft()
	draft.InfraConnectionID = cluster.ID
	draft.Location = "default"
	_, err := e.store.Create(ctx, draft)
	require.ErrorIs(t, err, ErrInvalid)
	require.ErrorContains(t, err, "no declared location")
}

func TestCreateRejectsAnUnsupportedConnectionType(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	// LXD: Kubernetes (ADR-0067), Azure (GitHub issue #527) and GCP
	// (#528) gained drivers, so none belongs in this test any more. LXD has
	// no infraprovision.Driver; this check must fail before reaching
	// location logic.
	connection := infraconnections.Account{ID: "conn-lxd", AccountID: "a", Type: infraconnections.TypeLXD, Mode: infraconnections.ModeReadOnly, Label: "lxd"}
	require.NoError(t, e.db.Create(&connection).Error)
	draft := e.draft()
	draft.InfraConnectionID = connection.ID
	draft.Location = "default"

	_, err := e.store.Create(ctx, draft)

	require.ErrorIs(t, err, ErrInvalid)
	require.ErrorContains(t, err, `"lxd"`)
	var count int64
	require.NoError(t, e.db.Model(&Allocation{}).Count(&count).Error)
	require.Zero(t, count, "a connection type with no driver must never reach StateRequested")
}

func TestCreateRejectsAnUnavailableGroupAndWritesNothing(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	draft := e.draft()
	draft.PermittedGroups = []string{"not-a-group"}
	_, err := e.store.Create(ctx, draft)
	require.ErrorIs(t, err, ErrInvalid)

	var count int64
	require.NoError(t, e.db.Model(&Allocation{}).Count(&count).Error)
	require.Zero(t, count)
}

func TestCreateRejectsNoCapabilityAndNoGroup(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")

	noCapability := e.draft()
	noCapability.EstavelleTransport = false
	_, err := e.store.Create(ctx, noCapability)
	require.ErrorIs(t, err, ErrInvalid)

	noGroup := e.draft()
	noGroup.PermittedGroups = nil
	_, err = e.store.Create(ctx, noGroup)
	require.ErrorIs(t, err, ErrInvalid)
}

func TestCreateRejectsEgressUntilGatewayBindingIsDesigned(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")

	v4 := e.draft()
	v4.EgressV4 = true
	_, err := e.store.Create(ctx, v4)
	require.ErrorIs(t, err, ErrInvalid)

	v6 := e.draft()
	v6.EgressV6 = true
	_, err = e.store.Create(ctx, v6)
	require.ErrorIs(t, err, ErrInvalid)

	var count int64
	require.NoError(t, e.db.Model(&Allocation{}).Count(&count).Error)
	require.Zero(t, count)
}

func TestCreateIgnoresCallerSuppliedIdentityFields(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	draft := e.draft()
	draft.ID = "spoofed"
	draft.AccountID = "spoofed-account"
	draft.State = StateReady
	draft.Revision = 99
	created, err := e.store.Create(ctx, draft)
	require.NoError(t, err)
	require.NotEqual(t, "spoofed", created.ID)
	require.Equal(t, "a", created.AccountID)
	require.Equal(t, StateRequested, created.State)
	require.EqualValues(t, 1, created.Revision)
}

func TestCreateSeedsRunningImageFromTheRequestedImageAndTrimsIt(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	draft := e.draft()
	draft.Image = "  v2  "
	created, err := e.store.Create(ctx, draft)
	require.NoError(t, err)
	require.Equal(t, "ghcr.io/karst-net/karst-estavelle:v2", created.RunningImage)

	var stored Allocation
	require.NoError(t, e.db.Where("id = ?", created.ID).First(&stored).Error)
	require.Equal(t, "ghcr.io/karst-net/karst-estavelle:v2", stored.RunningImage)
}

// Issue #598: the console's version picker sends a bare release tag; every
// driver needs a reference naming a repository.
func TestNormalizeImageExpandsOnlyABareTag(t *testing.T) {
	for in, want := range map[string]string{
		"":             "",
		"  ":           "",
		"v0.1.0-rc.63": "ghcr.io/karst-net/karst-estavelle:v0.1.0-rc.63",
		" v1.2.3 ":     "ghcr.io/karst-net/karst-estavelle:v1.2.3",
		":v1.2.3":      "ghcr.io/karst-net/karst-estavelle:v1.2.3",
		"ghcr.io/karst-net/karst-estavelle:v1.2.3": "ghcr.io/karst-net/karst-estavelle:v1.2.3",
		"registry.example/mirror/estavelle:v1":     "registry.example/mirror/estavelle:v1",
		"karst-estavelle@sha256:abc":               "karst-estavelle@sha256:abc",
	} {
		require.Equal(t, want, normalizeImage(in), "normalizeImage(%q)", in)
	}
}

func TestNewStoreExpandsBareTagsStoredBeforeTheFix(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	bare, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	full, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	require.NoError(t, e.db.Model(&Allocation{}).Where("id = ?", bare.ID).
		Updates(map[string]any{"running_image": "v0.1.0-rc.63", "desired_image": "v0.1.0-rc.64"}).Error)
	require.NoError(t, e.db.Model(&Allocation{}).Where("id = ?", full.ID).
		Updates(map[string]any{"running_image": "registry.example/mirror/estavelle:v1"}).Error)

	_, err = NewStore(e.db, nil)
	require.NoError(t, err)

	var got Allocation
	require.NoError(t, e.db.Where("id = ?", bare.ID).First(&got).Error)
	require.Equal(t, "ghcr.io/karst-net/karst-estavelle:v0.1.0-rc.63", got.RunningImage)
	require.Equal(t, "ghcr.io/karst-net/karst-estavelle:v0.1.0-rc.64", got.DesiredImage)
	require.Equal(t, bare.Revision, got.Revision, "a migration is not an administrator's edit")
	var untouched Allocation
	require.NoError(t, e.db.Where("id = ?", full.ID).First(&untouched).Error)
	require.Equal(t, "registry.example/mirror/estavelle:v1", untouched.RunningImage)
	require.Empty(t, untouched.DesiredImage)
}

func TestCreateLeavesRunningImageEmptyWhenNoImageIsRequested(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	require.Empty(t, created.RunningImage)
}

func TestTransitionWalksTheHappyPathToReady(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)

	provisioning, err := e.store.Transition(ctx, created.ID, created.Revision, StateRequested, StateProvisioning, "", "", "")
	require.NoError(t, err)
	require.Equal(t, StateProvisioning, provisioning.State)

	granting, err := e.store.Transition(ctx, created.ID, provisioning.Revision, StateProvisioning, StateGranting, "", "instance-1", "")
	require.NoError(t, err)
	require.Equal(t, StateGranting, granting.State)
	require.Equal(t, "instance-1", granting.InstanceID)

	ready, err := e.store.Transition(ctx, created.ID, granting.Revision, StateGranting, StateReady, "", "", "relay-1")
	require.NoError(t, err)
	require.Equal(t, StateReady, ready.State)
	require.Equal(t, "instance-1", ready.InstanceID)
	require.Equal(t, "relay-1", ready.EstavelleID)

	var historyCount int64
	require.NoError(t, e.db.Model(&AllocationHistory{}).Where("allocation_id = ?", created.ID).Count(&historyCount).Error)
	require.EqualValues(t, 4, historyCount) // requested, provisioning, granting, ready
}

func TestTransitionRejectsAnIllegalEdge(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)

	_, err = e.store.Transition(ctx, created.ID, created.Revision, StateRequested, StateReady, "", "", "")
	require.ErrorIs(t, err, ErrInvalid)

	var current Allocation
	require.NoError(t, e.db.First(&current, "id = ?", created.ID).Error)
	require.Equal(t, StateRequested, current.State)
}

func TestTransitionToFailedRecordsStepAndReason(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	provisioning, err := e.store.Transition(ctx, created.ID, created.Revision, StateRequested, StateProvisioning, "", "", "")
	require.NoError(t, err)

	failed, err := e.store.Transition(ctx, created.ID, provisioning.Revision, StateProvisioning, StateFailed, "quota exceeded", "", "")
	require.NoError(t, err)
	require.Equal(t, StateFailed, failed.State)
	require.Equal(t, StateProvisioning, failed.FailedStep)
	require.Equal(t, "quota exceeded", failed.FailureReason)
}

func TestTransitionIsCompareAndSetAgainstBothRevisionAndState(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)

	_, err = e.store.Transition(ctx, created.ID, created.Revision+1, StateRequested, StateProvisioning, "", "", "")
	require.ErrorIs(t, err, ErrExists)

	first, err := e.store.Transition(ctx, created.ID, created.Revision, StateRequested, StateProvisioning, "", "", "")
	require.NoError(t, err)

	// Reusing the now-stale revision/state pair a second time must fail,
	// not double-apply -- the same race a concurrent admin edit or a
	// re-run reconciliation tick could otherwise hit.
	_, err = e.store.Transition(ctx, created.ID, created.Revision, StateRequested, StateProvisioning, "", "", "")
	require.ErrorIs(t, err, ErrExists)

	var historyCount int64
	require.NoError(t, e.db.Model(&AllocationHistory{}).Where("allocation_id = ?", created.ID).Count(&historyCount).Error)
	require.EqualValues(t, 2, historyCount) // requested, provisioning -- never 3

	require.Equal(t, StateProvisioning, first.State)
}

func TestTransitionRequiresAccountScopeAndRespectsAccountBoundary(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)

	_, err = e.store.Transition(context.Background(), created.ID, created.Revision, StateRequested, StateProvisioning, "", "", "")
	require.ErrorIs(t, err, ErrNoAccount)

	_, err = e.store.Transition(WithAccount(context.Background(), "b"), created.ID, created.Revision, StateRequested, StateProvisioning, "", "", "")
	require.ErrorIs(t, err, ErrNotFound)
}

func TestRequestDeprovisionOnlyFromReadyOrFailed(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)

	// Still requested -- nothing has been provisioned or granted yet.
	_, err = e.store.RequestDeprovision(ctx, created.ID, created.Revision)
	require.ErrorIs(t, err, ErrInvalid)

	provisioning, err := e.store.Transition(ctx, created.ID, created.Revision, StateRequested, StateProvisioning, "", "", "")
	require.NoError(t, err)

	// In flight -- must finish or fail its own step first.
	_, err = e.store.RequestDeprovision(ctx, created.ID, provisioning.Revision)
	require.ErrorIs(t, err, ErrInvalid)

	failed, err := e.store.Transition(ctx, created.ID, provisioning.Revision, StateProvisioning, StateFailed, "boom", "", "")
	require.NoError(t, err)

	revoking, err := e.store.RequestDeprovision(ctx, created.ID, failed.Revision)
	require.NoError(t, err)
	require.Equal(t, StateRevoking, revoking.State)
	require.Empty(t, revoking.FailedStep)
	require.Empty(t, revoking.FailureReason)
}

func TestDeprovisionTeardownPathToDeprovisioned(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	provisioning, err := e.store.Transition(ctx, created.ID, created.Revision, StateRequested, StateProvisioning, "", "instance-1", "")
	require.NoError(t, err)
	granting, err := e.store.Transition(ctx, created.ID, provisioning.Revision, StateProvisioning, StateGranting, "", "", "")
	require.NoError(t, err)
	ready, err := e.store.Transition(ctx, created.ID, granting.Revision, StateGranting, StateReady, "", "", "relay-1")
	require.NoError(t, err)

	revoking, err := e.store.RequestDeprovision(ctx, created.ID, ready.Revision)
	require.NoError(t, err)

	deprovisioning, err := e.store.Transition(ctx, created.ID, revoking.Revision, StateRevoking, StateDeprovisioning, "", "", "")
	require.NoError(t, err)

	deprovisioned, err := e.store.Transition(ctx, created.ID, deprovisioning.Revision, StateDeprovisioning, StateDeprovisioned, "", "", "")
	require.NoError(t, err)
	require.Equal(t, StateDeprovisioned, deprovisioned.State)
	require.Equal(t, "instance-1", deprovisioned.InstanceID)
	require.Equal(t, "relay-1", deprovisioned.EstavelleID)

	require.NoError(t, e.store.Delete(ctx, created.ID, deprovisioned.Revision))

	var count int64
	require.NoError(t, e.db.Model(&Allocation{}).Count(&count).Error)
	require.Zero(t, count)
}

func TestDeleteOnlyFromRequestedOrDeprovisioned(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	provisioning, err := e.store.Transition(ctx, created.ID, created.Revision, StateRequested, StateProvisioning, "", "", "")
	require.NoError(t, err)

	require.ErrorIs(t, e.store.Delete(ctx, created.ID, provisioning.Revision), ErrInvalid)

	other, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	require.NoError(t, e.store.Delete(ctx, other.ID, other.Revision))
}

func TestGetIsAccountScoped(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)

	got, err := e.store.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, *created, *got)

	_, err = e.store.Get(WithAccount(context.Background(), "b"), created.ID)
	require.ErrorIs(t, err, ErrNotFound)

	_, err = e.store.Get(ctx, "missing")
	require.ErrorIs(t, err, ErrNotFound)

	_, err = e.store.Get(context.Background(), created.ID)
	require.ErrorIs(t, err, ErrNoAccount)
}

func TestListIsAccountScoped(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	_, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)

	rows, err := e.store.List(ctx)
	require.NoError(t, err)
	require.Len(t, rows, 1)

	rows, err = e.store.List(WithAccount(context.Background(), "b"))
	require.NoError(t, err)
	require.Empty(t, rows)

	_, err = e.store.List(context.Background())
	require.ErrorIs(t, err, ErrNoAccount)
}

// TestCreateRefusesWhenConcurrencyCeilingNotConfigured is ADR-0045 §6
// bullet 4's "mandatory configuration, no unlimited value" -- a Store
// that never had SetMaxConcurrentAllocations called (not this test's own
// fixture, which does) must fail closed, not silently allow an unbounded
// number of real, billable instances per account.
func TestCreateRefusesWhenConcurrencyCeilingNotConfigured(t *testing.T) {
	e := fixture(t)
	e.store.SetMaxConcurrentAllocations(0)
	ctx := WithAccount(context.Background(), "a")

	_, err := e.store.Create(ctx, e.draft())
	require.ErrorIs(t, err, ErrInvalid)
	require.ErrorContains(t, err, "KARST_ESTAVELLE_ALLOCATE_MAX_CONCURRENT")
}

// TestCreateRefusesOverTheConfiguredConcurrencyCeiling checks the ceiling
// counts every non-deprovisioned allocation (requested through ready/
// failed), not only ones actively being driven, and that it is scoped per
// account -- a second account must never be blocked by the first's count.
func TestCreateRefusesOverTheConfiguredConcurrencyCeiling(t *testing.T) {
	e := fixture(t)
	e.store.SetMaxConcurrentAllocations(2)
	ctx := WithAccount(context.Background(), "a")

	_, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	_, err = e.store.Create(ctx, e.draft())
	require.NoError(t, err)

	_, err = e.store.Create(ctx, e.draft())
	require.ErrorIs(t, err, ErrInvalid)
	require.ErrorContains(t, err, "ceiling")

	// A different account's own ceiling is independent.
	otherAccount := infraconnections.Account{ID: "conn-2", AccountID: "b", Type: infraconnections.TypeAWS, Mode: infraconnections.ModeReadWrite, Label: "aws"}
	require.NoError(t, e.db.Create(&otherAccount).Error)
	require.NoError(t, e.db.Create(&infraconnections.Placement{ID: "pl-b", AccountID: "b", ConnectionID: "conn-2", Location: "us-west-2", Region: "us-west-2"}).Error)
	otherGroup := types.Group{ID: "eng-b", AccountID: "b", Name: "Engineering"}
	require.NoError(t, e.db.Create(&otherGroup).Error)
	otherLocation := locationreg.StoredLocation{AccountID: "b", ID: "loc-b", Lat: 45.8696, Lon: -119.6880, Label: "US West (Oregon)"}
	require.NoError(t, e.db.Create(&otherLocation).Error)
	otherCtx := WithAccount(context.Background(), "b")
	_, err = e.store.Create(otherCtx, Allocation{Name: "denver", InfraConnectionID: otherAccount.ID, Location: "us-west-2", EstavelleTransport: true, PermittedGroups: []string{otherGroup.ID}})
	require.NoError(t, err)
}

// TestHasNonTerminalAllocations backs infraconnections.Store.Delete's own
// reference check (SetAllocationReferenceChecker) -- a deprovisioned
// allocation must never block deleting the connection it used to
// reference, and a different account's allocations must never be
// visible to this check.
func TestHasNonTerminalAllocations(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)

	inUse, err := e.store.HasNonTerminalAllocations(context.Background(), "a", e.connectionID)
	require.NoError(t, err)
	require.True(t, inUse)

	inUse, err = e.store.HasNonTerminalAllocations(context.Background(), "b", e.connectionID)
	require.NoError(t, err)
	require.False(t, inUse, "a different account's connection id must never match")

	provisioning, err := e.store.Transition(ctx, created.ID, created.Revision, StateRequested, StateProvisioning, "", "inst-1", "")
	require.NoError(t, err)
	granting, err := e.store.Transition(ctx, created.ID, provisioning.Revision, StateProvisioning, StateGranting, "", "", "")
	require.NoError(t, err)
	ready, err := e.store.Transition(ctx, created.ID, granting.Revision, StateGranting, StateReady, "", "", "relay-1")
	require.NoError(t, err)
	revoking, err := e.store.RequestDeprovision(ctx, created.ID, ready.Revision)
	require.NoError(t, err)
	deprovisioning, err := e.store.Transition(ctx, created.ID, revoking.Revision, StateRevoking, StateDeprovisioning, "", "", "")
	require.NoError(t, err)
	_, err = e.store.Transition(ctx, created.ID, deprovisioning.Revision, StateDeprovisioning, StateDeprovisioned, "", "", "")
	require.NoError(t, err)

	inUse, err = e.store.HasNonTerminalAllocations(context.Background(), "a", e.connectionID)
	require.NoError(t, err)
	require.False(t, inUse, "a fully deprovisioned allocation must not block deleting its connection")
}

// readyAllocation drives a freshly created allocation straight to
// StateReady with instance-1/relay-1 -- the fixture every replacement test
// below starts from, since RequestReplace only ever applies to a ready
// allocation.
func readyAllocation(t *testing.T, e env, ctx context.Context, created *Allocation) *Allocation {
	t.Helper()
	provisioning, err := e.store.Transition(ctx, created.ID, created.Revision, StateRequested, StateProvisioning, "", "instance-1", "")
	require.NoError(t, err)
	granting, err := e.store.Transition(ctx, created.ID, provisioning.Revision, StateProvisioning, StateGranting, "", "", "")
	require.NoError(t, err)
	ready, err := e.store.Transition(ctx, created.ID, granting.Revision, StateGranting, StateReady, "", "", "relay-1")
	require.NoError(t, err)
	return ready
}

func TestRequestReplaceStartsAFreshReplacement(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)

	replacing, err := e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2")
	require.NoError(t, err)
	require.Equal(t, StateReady, replacing.State, "the main state must never move for a replacement")
	require.Equal(t, "ghcr.io/karst-net/karst-estavelle:v2", replacing.DesiredImage, "a bare tag is expanded")
	require.Equal(t, ReplacementStateProvisioning, replacing.ReplacementState)
	require.Equal(t, "instance-1", replacing.InstanceID, "the old instance stays of record until cutover")
}

func TestRequestReplaceRejectsWhenNotReady(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)

	_, err = e.store.RequestReplace(ctx, created.ID, created.Revision, "v2")
	require.ErrorIs(t, err, ErrInvalid)
}

func TestRequestReplaceRejectsANoopImage(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)

	_, err = e.store.RequestReplace(ctx, created.ID, ready.Revision, ready.RunningImage)
	require.ErrorIs(t, err, ErrInvalid)
}

func TestRequestReplaceRejectsWhileAlreadyInFlight(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)
	replacing, err := e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2")
	require.NoError(t, err)

	_, err = e.store.RequestReplace(ctx, created.ID, replacing.Revision, "v3")
	require.ErrorIs(t, err, ErrInvalid)
}

// The four tests below cover issue #562/ADR-0075's compatibility pre-check:
// RequestReplace must refuse a replacement whose declared requirements the
// account's currently enrolled fleet does not satisfy, before anything is
// provisioned, and must leave every other path (no requirements declared)
// behaving exactly as before.

func TestRequestReplaceWithNoRequirementsIsUnaffected(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)
	e.fleet.estavelleBelow = 99 // would block if any requirement were declared

	replacing, err := e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2")
	require.NoError(t, err)
	require.Equal(t, ReplacementStateProvisioning, replacing.ReplacementState)
}

func TestRequestReplaceSucceedsWhenFleetSatisfiesRequirements(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)

	replacing, err := e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2", compat.Requirement{Capability: compat.CapabilityEstavelleLifecycleSchema, Required: 1})
	require.NoError(t, err)
	require.Equal(t, ReplacementStateProvisioning, replacing.ReplacementState)
}

func TestRequestReplaceRejectsWhenFleetIsIncompatible(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)
	e.fleet.estavelleBelow = 3

	_, err = e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2", compat.Requirement{Capability: compat.CapabilityEstavelleLifecycleSchema, Required: 2})
	require.ErrorIs(t, err, ErrInvalid)
	require.ErrorContains(t, err, "3 enrolled Karst agents")

	// The rejected request must not have changed anything: no replacement
	// in flight, revision unchanged, so a corrected retry still targets the
	// same expectedRevision.
	current, err := e.store.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, ready.Revision, current.Revision)
	require.Empty(t, current.ReplacementState)
}

// The three tests below cover issue #561/ADR-0077's approved-image
// registry gate: Create and RequestReplace must refuse an image the
// allocation's own connection has not approved, before anything is
// provisioned -- fixture()'s own conn-1 has only "v2" approved.

func TestCreateRejectsAnUnapprovedImage(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	draft := e.draft()
	draft.Image = "v9"
	_, err := e.store.Create(ctx, draft)
	require.ErrorIs(t, err, ErrInvalid)
	require.ErrorContains(t, err, "not approved")
}

func TestRequestReplaceRejectsAnUnapprovedImage(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)

	_, err = e.store.RequestReplace(ctx, created.ID, ready.Revision, "v9")
	require.ErrorIs(t, err, ErrInvalid)
	require.ErrorContains(t, err, "not approved")

	// The rejected request must not have changed anything, same as an
	// incompatible-fleet rejection.
	current, err := e.store.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, ready.Revision, current.Revision)
	require.Empty(t, current.ReplacementState)
}

func TestRequestReplaceRetiringAnApprovedImageBlocksFutureUseButNotAlreadyRunning(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)
	require.NoError(t, e.db.Model(&infraconnections.ApprovedImage{}).Where("id = ?", "img-1").
		Update("retired_at", time.Now().UTC()).Error)

	_, err = e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2")
	require.ErrorIs(t, err, ErrInvalid)
	require.ErrorContains(t, err, "not approved")
}

func TestRequestReplaceRejectsWhenNoFleetCheckerIsConfigured(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)
	e.store.fleet = nil

	_, err = e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2", compat.Requirement{Capability: compat.CapabilityEstavelleLifecycleSchema, Required: 1})
	require.ErrorIs(t, err, ErrInvalid)
}

func TestRequestDeprovisionRefusedWhileReplacementInFlight(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)
	replacing, err := e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2")
	require.NoError(t, err)

	_, err = e.store.RequestDeprovision(ctx, created.ID, replacing.Revision)
	require.ErrorIs(t, err, ErrInvalid)
}

func TestTransitionReplacementWalksProvisioningToDestroying(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)
	replacing, err := e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2")
	require.NoError(t, err)

	admitting, err := e.store.TransitionReplacement(ctx, created.ID, replacing.Revision, ReplacementStateProvisioning, ReplacementStateAdmitting, "instance-2")
	require.NoError(t, err)
	require.Equal(t, ReplacementStateAdmitting, admitting.ReplacementState)
	require.Equal(t, "instance-2", admitting.ReplacementInstanceID)
	require.Equal(t, "instance-1", admitting.InstanceID, "cutover has not happened yet")

	current := admitting
	for _, to := range []string{ReplacementStateAdvertising, ReplacementStateConfirming, ReplacementStateRetiring, ReplacementStateDestroying} {
		next, err := e.store.TransitionReplacement(ctx, created.ID, current.Revision, current.ReplacementState, to, "")
		require.NoError(t, err, "%s to %s", current.ReplacementState, to)
		require.Equal(t, to, next.ReplacementState)
		current = next
	}
}

// ADR-0080: nothing goes from admitting straight to stopping the old
// instance any more; a replacement already draining may still finish.
func TestTransitionReplacementNoLongerDrainsStraightAfterAdmitting(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)
	replacing, err := e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2")
	require.NoError(t, err)
	admitting, err := e.store.TransitionReplacement(ctx, created.ID, replacing.Revision, ReplacementStateProvisioning, ReplacementStateAdmitting, "instance-2")
	require.NoError(t, err)

	_, err = e.store.TransitionReplacement(ctx, created.ID, admitting.Revision, ReplacementStateAdmitting, ReplacementStateDraining, "")
	require.ErrorIs(t, err, ErrInvalid)

	require.NoError(t, e.db.Model(&Allocation{}).Where("id = ?", created.ID).Update("replacement_state", ReplacementStateDraining).Error)
	draining, err := e.store.Get(ctx, created.ID)
	require.NoError(t, err)
	destroying, err := e.store.TransitionReplacement(ctx, created.ID, draining.Revision, ReplacementStateDraining, ReplacementStateDestroying, "")
	require.NoError(t, err)
	require.Equal(t, ReplacementStateDestroying, destroying.ReplacementState)
}

// Progress is bookkeeping on the step it was read in: it leaves the revision
// alone, is refused once the replacement has moved on, and is cleared by
// the next replacement.
func TestRecordReplacementProgress(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)
	replacing, err := e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2")
	require.NoError(t, err)

	generation, clients := uint64(7), 4
	require.NoError(t, e.store.RecordReplacementProgress(ctx, created.ID, ReplacementStateProvisioning,
		ReplacementProgress{AdvertGeneration: &generation, ClientsRemaining: &clients}))
	got, err := e.store.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, replacing.Revision, got.Revision)
	require.Equal(t, uint64(7), got.ReplacementAdvertGeneration)
	require.Equal(t, 4, *got.ReplacementClientsRemaining)
	require.Nil(t, got.ReplacementDevicesOnline, "fields left nil are not written")

	require.ErrorIs(t, e.store.RecordReplacementProgress(ctx, created.ID, ReplacementStateConfirming,
		ReplacementProgress{ClientsRemaining: &clients}), ErrExists)

	failed, err := e.store.FailReplacement(ctx, created.ID, got.Revision, ReplacementStateProvisioning, "boom")
	require.NoError(t, err)
	require.NoError(t, e.db.Model(&Allocation{}).Where("id = ?", created.ID).Update("replacement_state", "").Error)
	idle, err := e.store.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Equal(t, failed.Revision, idle.Revision)
	again, err := e.store.RequestReplace(ctx, created.ID, idle.Revision, "v2")
	require.NoError(t, err)
	require.Zero(t, again.ReplacementAdvertGeneration)
	require.Nil(t, again.ReplacementClientsRemaining)
	stored, err := e.store.Get(ctx, created.ID)
	require.NoError(t, err)
	require.Zero(t, stored.ReplacementAdvertGeneration)
	require.Nil(t, stored.ReplacementClientsRemaining)
}

func TestTransitionReplacementRejectsAnIllegalEdge(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)
	replacing, err := e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2")
	require.NoError(t, err)

	_, err = e.store.TransitionReplacement(ctx, created.ID, replacing.Revision, ReplacementStateProvisioning, ReplacementStateDraining, "")
	require.ErrorIs(t, err, ErrInvalid)
}

func TestFailReplacementNeverTouchesTheOldInstance(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)
	replacing, err := e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2")
	require.NoError(t, err)

	failed, err := e.store.FailReplacement(ctx, created.ID, replacing.Revision, ReplacementStateProvisioning, "quota exceeded")
	require.NoError(t, err)
	require.Equal(t, StateReady, failed.State, "the allocation must stay ready; its own grant was never at risk")
	require.Equal(t, "instance-1", failed.InstanceID)
	require.Equal(t, ReplacementStateFailed, failed.ReplacementState)
	require.Equal(t, ReplacementStateProvisioning, failed.ReplacementFailedStep)
	require.Equal(t, "quota exceeded", failed.ReplacementFailureReason)
}

func TestRetryReplacementResumesFromTheFailedStepNotFromScratch(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)
	replacing, err := e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2")
	require.NoError(t, err)
	admitting, err := e.store.TransitionReplacement(ctx, created.ID, replacing.Revision, ReplacementStateProvisioning, ReplacementStateAdmitting, "instance-2")
	require.NoError(t, err)
	failed, err := e.store.FailReplacement(ctx, created.ID, admitting.Revision, ReplacementStateAdmitting, "never admitted")
	require.NoError(t, err)

	retried, err := e.store.RetryReplacement(ctx, created.ID, failed.Revision)
	require.NoError(t, err)
	require.Equal(t, ReplacementStateAdmitting, retried.ReplacementState, "must resume at admitting, never back at provisioning")
	require.Equal(t, "instance-2", retried.ReplacementInstanceID, "the already-created replacement instance must not be forgotten")
	require.Empty(t, retried.ReplacementFailureReason)
}

func TestRetryReplacementOnlyFromFailed(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)
	replacing, err := e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2")
	require.NoError(t, err)

	_, err = e.store.RetryReplacement(ctx, created.ID, replacing.Revision)
	require.ErrorIs(t, err, ErrInvalid)
}

func TestCompleteReplacementCutsOverAndClearsReplacementFields(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)
	replacing, err := e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2")
	require.NoError(t, err)
	admitting, err := e.store.TransitionReplacement(ctx, created.ID, replacing.Revision, ReplacementStateProvisioning, ReplacementStateAdmitting, "instance-2")
	require.NoError(t, err)
	destroying := admitting
	for _, to := range []string{ReplacementStateAdvertising, ReplacementStateConfirming, ReplacementStateRetiring, ReplacementStateDestroying} {
		destroying, err = e.store.TransitionReplacement(ctx, created.ID, destroying.Revision, destroying.ReplacementState, to, "")
		require.NoError(t, err)
	}

	done, err := e.store.CompleteReplacement(ctx, created.ID, destroying.Revision, "instance-2", "relay-2", "v2")
	require.NoError(t, err)
	require.Equal(t, StateReady, done.State)
	require.Equal(t, "instance-2", done.InstanceID)
	require.Equal(t, "relay-2", done.EstavelleID)
	require.Equal(t, "v2", done.RunningImage)
	require.Empty(t, done.ReplacementState)
	require.Empty(t, done.ReplacementInstanceID)

	canDeprovisionAgain, err := e.store.RequestDeprovision(ctx, created.ID, done.Revision)
	require.NoError(t, err)
	require.Equal(t, StateRevoking, canDeprovisionAgain.State)
}

func TestPendingReplacementsAcrossAccountsExcludesFailedAndIdle(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	created, err := e.store.Create(ctx, e.draft())
	require.NoError(t, err)
	ready := readyAllocation(t, e, ctx, created)

	pending, err := e.store.PendingReplacementsAcrossAccounts(context.Background())
	require.NoError(t, err)
	require.Empty(t, pending, "idle (no replacement requested) must not be pending")

	replacing, err := e.store.RequestReplace(ctx, created.ID, ready.Revision, "v2")
	require.NoError(t, err)
	pending, err = e.store.PendingReplacementsAcrossAccounts(context.Background())
	require.NoError(t, err)
	require.Len(t, pending, 1)
	require.Equal(t, created.ID, pending[0].ID)

	failed, err := e.store.FailReplacement(ctx, created.ID, replacing.Revision, ReplacementStateProvisioning, "boom")
	require.NoError(t, err)
	_ = failed
	pending, err = e.store.PendingReplacementsAcrossAccounts(context.Background())
	require.NoError(t, err)
	require.Empty(t, pending, "a failed replacement must never auto-retry")
}

// ADR-0072: an estavelle requested where its AWS connection has no
// placement is refused, not silently placed elsewhere. Fargate is fine for
// an estavelle.
func TestCreateRefusesALocationWithoutAPlacement(t *testing.T) {
	e := fixture(t)
	ctx := WithAccount(context.Background(), "a")
	require.NoError(t, e.db.Model(&infraconnections.Placement{}).Where("id = ?", "pl-1").
		Update("location", "us-east-1").Error)
	_, err := e.store.Create(ctx, e.draft())
	require.ErrorIs(t, err, ErrInvalid)
	require.ErrorContains(t, err, "no placement in us-west-2")

	// The unkeyed placement serves any location.
	require.NoError(t, e.db.Model(&infraconnections.Placement{}).Where("id = ?", "pl-1").
		Update("location", "").Error)
	_, err = e.store.Create(ctx, e.draft())
	require.NoError(t, err)
}
