// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package estavellealloc

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/estavelleservice"
	"github.com/netbirdio/netbird/management/internals/karst/infraconnections"
	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
	"github.com/netbirdio/netbird/management/internals/karst/roster"
)

// fakeDriver is a trivial in-memory infraprovision.Driver -- the ADR-0067
// abstraction is what makes this loop fake-testable at all; before it,
// awsdrive_loop.go called the EC2 SDK by name and had zero direct tests.
type fakeDriver struct {
	instance      infraprovision.Instance
	createErr     error
	tlsServerName string
	drainErr      error
	destroyName   string
	destroyErr    error
	createCalls   int
	drained       bool
	destroyed     bool

	// replacementInstance/replacementTLSServerName let a test give the
	// *second* Create call (the replacement's) a different instance
	// ID/TLS-server-name than the original, since a real replacement
	// always produces a genuinely different instance.
	replacementInstance      infraprovision.Instance
	replacementTLSServerName string
	// createAllocationIDs/createImages record every Create call's own
	// correlation-ID and CreateRequest.Image arguments, in order --
	// issue #560's tests assert the replacement call never reuses the
	// original allocation ID (replacementCorrelationID's own guarantee)
	// and does pass the desired image through.
	createAllocationIDs []string
	createImages        []string
	// drainedInstanceIDs/destroyedInstanceIDs record every instance ID
	// Drain/Destroy was called with, in order -- tests assert *which*
	// instance (old vs. replacement) was touched, not just whether Drain/
	// Destroy was called at all.
	drainedInstanceIDs   []string
	destroyedInstanceIDs []string
	// ops, when set, is a log shared with the other fakes, for tests that
	// assert the order of calls across them.
	ops *[]string
	// live, when set, makes Create look before it creates, as the real
	// drivers do: a correlation ID it has seen before returns the instance
	// created under it, and a new one gets a new instance.
	live map[string]infraprovision.Instance
}

// logOp appends op to a shared operation log, if there is one.
func logOp(ops *[]string, op string) {
	if ops != nil {
		*ops = append(*ops, op)
	}
}

func (f *fakeDriver) Create(_ context.Context, allocationID string, req infraprovision.CreateRequest) (infraprovision.Instance, error) {
	f.createAllocationIDs = append(f.createAllocationIDs, allocationID)
	f.createImages = append(f.createImages, req.Image)
	f.createCalls++
	if f.createErr != nil {
		return infraprovision.Instance{}, f.createErr
	}
	if f.live != nil {
		if instance, ok := f.live[allocationID]; ok {
			return instance, nil
		}
		instance := infraprovision.Instance{ID: fmt.Sprintf("i-%d", len(f.live)+1)}
		f.live[allocationID] = instance
		return instance, nil
	}
	if f.createCalls > 1 && f.replacementInstance.ID != "" {
		return f.replacementInstance, nil
	}
	return f.instance, nil
}

func (f *fakeDriver) TLSServerName(_ context.Context, instanceID string) (string, error) {
	if f.replacementInstance.ID != "" && instanceID == f.replacementInstance.ID {
		return f.replacementTLSServerName, nil
	}
	return f.tlsServerName, nil
}

func (f *fakeDriver) Drain(_ context.Context, instanceID string) error {
	f.drained = true
	f.drainedInstanceIDs = append(f.drainedInstanceIDs, instanceID)
	logOp(f.ops, "drain "+instanceID)
	return f.drainErr
}

func (f *fakeDriver) Destroy(_ context.Context, instanceID string) (string, error) {
	f.destroyed = true
	f.destroyedInstanceIDs = append(f.destroyedInstanceIDs, instanceID)
	// The name rides along with an error, as the real drivers return it
	// alongside infraprovision.ErrStillDeleting.
	return f.destroyName, f.destroyErr
}

type fakeInfraConnections struct {
	driver infraprovision.Driver
	err    error
}

func (f fakeInfraConnections) ActuationDriver(context.Context, string, string) (infraprovision.Driver, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.driver, nil
}

type fakeEnroll struct {
	token string
	err   error
}

func (f fakeEnroll) MintEstavelleEnrollKey(context.Context, string, string, time.Duration) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	return f.token, nil
}

type fakeEstavelles struct {
	relay *estavellereg.StoredEstavelle
	err   error
	// byName, when non-nil, resolves by the queried TLS server name instead
	// of always returning relay -- issue #560's replacement tests need two
	// distinct estavelles (the old instance's and the replacement's) found
	// by two distinct names in the same test.
	byName map[string]*estavellereg.StoredEstavelle
}

func (f fakeEstavelles) FindByTLSServerName(_ context.Context, name string) (*estavellereg.StoredEstavelle, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.byName != nil {
		if relay, ok := f.byName[name]; ok {
			return relay, nil
		}
		return nil, estavellereg.ErrNotFound
	}
	return f.relay, nil
}

type fakeDeenroll struct {
	err     error
	deleted []string
	// deletedIDs records Delete, by registry ID.
	deletedIDs []string
	ops        *[]string
}

func (f *fakeDeenroll) DeleteByTLSServerName(_ context.Context, name string) error {
	f.deleted = append(f.deleted, name)
	return f.err
}

func (f *fakeDeenroll) Delete(_ context.Context, id string) error {
	f.deletedIDs = append(f.deletedIDs, id)
	logOp(f.ops, "deenroll "+id)
	return f.err
}

// fakeRetirer is estavelleRetirer's fake.
type fakeRetirer struct {
	err      error
	retiring map[string]bool
}

func (f *fakeRetirer) SetRetiring(_ context.Context, id string, retiring bool) error {
	if f.err != nil {
		return f.err
	}
	if f.retiring == nil {
		f.retiring = map[string]bool{}
	}
	f.retiring[id] = retiring
	return nil
}

// fakeCutover is cutoverTracker's fake: each bump advances generation, and
// progress reports reached of online, recording what it was asked.
type fakeCutover struct {
	generation      uint64
	bumps           int
	reached, online int
	err             error
	askedHandles    []string
	askedGeneration uint64
}

func (f *fakeCutover) BumpNetmapGeneration(context.Context, string) (uint64, error) {
	f.bumps++
	f.generation++
	return f.generation, nil
}

func (f *fakeCutover) CutoverProgress(_ context.Context, handles []string, generation uint64) (int, int, error) {
	f.askedHandles, f.askedGeneration = handles, generation
	return f.reached, f.online, f.err
}

type fakeGrants struct {
	createErr  error
	deleteErr  error
	created    []estavelleservice.Service
	deletedIDs []string

	retargetErr error
	retargeted  [][3]string
	ops         *[]string
}

func (f *fakeGrants) Create(_ context.Context, s estavelleservice.Service) (*estavelleservice.Service, error) {
	if f.createErr != nil {
		return nil, f.createErr
	}
	f.created = append(f.created, s)
	return &s, nil
}

func (f *fakeGrants) Delete(_ context.Context, id string) error {
	f.deletedIDs = append(f.deletedIDs, id)
	return f.deleteErr
}

func (f *fakeGrants) Retarget(_ context.Context, id, interimID, target string) error {
	f.retargeted = append(f.retargeted, [3]string{id, interimID, target})
	logOp(f.ops, "retarget "+target)
	return f.retargetErr
}

// driveEnv bundles a real Store (via fixture(t), store_test.go) with the
// scoped contexts and deps driveOne needs -- one real allocation per test,
// everything downstream of it faked.
type driveEnv struct {
	env
	ctx     scopedContexts
	deps    AllocateDeps
	driver  *fakeDriver
	grants  *fakeGrants
	deenr   *fakeDeenroll
	retirer *fakeRetirer
	cutover *fakeCutover
	ops     *[]string
}

func newDriveEnv(t *testing.T, driver *fakeDriver, relay *estavellereg.StoredEstavelle) driveEnv {
	t.Helper()
	e := fixture(t)
	grants := &fakeGrants{}
	deenr := &fakeDeenroll{}
	base := context.Background()
	ctx := scopedContexts{
		alloc:     WithAccount(base, "a"),
		infra:     infraconnections.WithAccount(base, "a"),
		estavelle: estavellereg.WithAccount(base, "a"),
		grant:     estavelleservice.WithAccount(estavelleservice.WithActor(base, "test"), "a"),
	}
	deps := AllocateDeps{
		InfraConnections: fakeInfraConnections{driver: driver},
		Enroll:           fakeEnroll{token: "tok"},
		Estavelles:       fakeEstavelles{relay: relay},
		Deenroll:         deenr,
		Grants:           grants,
		ControlAPIBase:   "https://control.example",
	}
	return driveEnv{env: e, ctx: ctx, deps: deps, driver: driver, grants: grants, deenr: deenr}
}

// fakeTelemetry is estavelleTelemetryReader's own fake -- issue #560's
// replacement admitting-check tests control exactly what "the new instance
// has/hasn't self-reported yet" looks like.
type fakeTelemetry struct {
	record *estavellereg.EstavelleTelemetryRecord
	err    error
	// byID, when non-nil, answers by Estavelle ID instead of always with
	// record: a replacement's tests read the new instance's telemetry and
	// the old one's.
	byID map[string]*estavellereg.EstavelleTelemetryRecord
}

func (f fakeTelemetry) LatestTelemetry(_ context.Context, id string) (*estavellereg.EstavelleTelemetryRecord, error) {
	if f.err != nil {
		return nil, f.err
	}
	if f.byID != nil {
		return f.byID[id], nil
	}
	return f.record, nil
}

// newReplacementDriveEnv is newDriveEnv's own replacement-test sibling:
// callers need control over Estavelles (two names, old and new) and
// Telemetry that newDriveEnv's narrower signature does not expose.
// fakeProber records the probe identity's admissions and answers every
// probe with err.
type fakeProber struct {
	err      error
	admitted []string
	revoked  []string
	probed   []string
}

func (f *fakeProber) Admit(_ context.Context, estavelleID string, _ time.Time) error {
	f.admitted = append(f.admitted, estavelleID)
	return nil
}

func (f *fakeProber) Revoke(_ context.Context, estavelleID string) error {
	f.revoked = append(f.revoked, estavelleID)
	return nil
}

func (f *fakeProber) Probe(_ context.Context, e estavellereg.StoredEstavelle) error {
	f.probed = append(f.probed, e.ID)
	return f.err
}

func newReplacementDriveEnv(t *testing.T, driver *fakeDriver, estavelles fakeEstavelles, telemetry fakeTelemetry) driveEnv {
	t.Helper()
	e := fixture(t)
	ops := &[]string{}
	driver.ops = ops
	grants := &fakeGrants{ops: ops}
	deenr := &fakeDeenroll{ops: ops}
	retirer := &fakeRetirer{}
	cutover := &fakeCutover{generation: 40}
	base := context.Background()
	ctx := scopedContexts{
		alloc:     WithAccount(base, "a"),
		infra:     infraconnections.WithAccount(base, "a"),
		estavelle: estavellereg.WithAccount(base, "a"),
		grant:     estavelleservice.WithAccount(estavelleservice.WithActor(base, "test"), "a"),
	}
	deps := AllocateDeps{
		InfraConnections: fakeInfraConnections{driver: driver},
		Enroll:           fakeEnroll{token: "tok"},
		Estavelles:       estavelles,
		Deenroll:         deenr,
		Grants:           grants,
		Telemetry:        telemetry,
		Probe:            &fakeProber{},
		Retiring:         retirer,
		Cutover:          cutover,
		Devices: func(context.Context, string) ([]string, error) {
			return []string{"device-1", "device-2"}, nil
		},
		ControlAPIBase: "https://control.example",
	}
	return driveEnv{env: e, ctx: ctx, deps: deps, driver: driver, grants: grants, deenr: deenr, retirer: retirer, cutover: cutover, ops: ops}
}

func TestProvisionStepMovesRequestedToProvisioning(t *testing.T) {
	driver := &fakeDriver{instance: infraprovision.Instance{ID: "i-1", TLSServerName: "alloc-x-abc.aws.karst.internal"}}
	de := newDriveEnv(t, driver, nil)
	created, err := de.store.Create(de.ctx.alloc, de.draft())
	require.NoError(t, err)

	require.NoError(t, provisionStep(de.ctx, de.store, de.deps, *created))

	got, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.Equal(t, StateProvisioning, got.State)
	require.Equal(t, "i-1", got.InstanceID)
	require.Equal(t, 1, driver.createCalls)
}

func TestProvisionStepPassesTheAllocationsRunningImageThrough(t *testing.T) {
	driver := &fakeDriver{instance: infraprovision.Instance{ID: "i-1", TLSServerName: "alloc-x-abc.aws.karst.internal"}}
	de := newDriveEnv(t, driver, nil)
	draft := de.draft()
	draft.Image = "v2"
	created, err := de.store.Create(de.ctx.alloc, draft)
	require.NoError(t, err)
	require.Equal(t, "ghcr.io/karst-net/karst-estavelle:v2", created.RunningImage, "Create must have already seeded RunningImage from the requested Image, expanded to a pullable reference")

	require.NoError(t, provisionStep(de.ctx, de.store, de.deps, *created))

	require.Equal(t, []string{"ghcr.io/karst-net/karst-estavelle:v2"}, driver.createImages)
}

func TestProvisionStepFailsWhenControlAPIBaseMissing(t *testing.T) {
	driver := &fakeDriver{instance: infraprovision.Instance{ID: "i-1", TLSServerName: "name"}}
	de := newDriveEnv(t, driver, nil)
	de.deps.ControlAPIBase = ""
	created, err := de.store.Create(de.ctx.alloc, de.draft())
	require.NoError(t, err)

	err = provisionStep(de.ctx, de.store, de.deps, *created)
	require.Error(t, err)

	got, getErr := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, getErr)
	require.Equal(t, StateFailed, got.State)
	require.Equal(t, 0, driver.createCalls, "must not mint a token or call Create when control-api-base is unset")
}

func TestGrantStepMovesProvisioningToReadyAndCreatesGrant(t *testing.T) {
	driver := &fakeDriver{instance: infraprovision.Instance{ID: "i-1", TLSServerName: "alloc-x.aws.karst.internal"}, tlsServerName: "alloc-x.aws.karst.internal"}
	relay := &estavellereg.StoredEstavelle{AccountID: "a", ID: "relay-1", TLSServerName: "alloc-x.aws.karst.internal"}
	de := newDriveEnv(t, driver, relay)
	created, err := de.store.Create(de.ctx.alloc, de.draft())
	require.NoError(t, err)
	require.NoError(t, provisionStep(de.ctx, de.store, de.deps, *created))
	provisioning, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)

	require.NoError(t, grantStep(de.ctx, de.store, de.deps, *provisioning))

	got, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.Equal(t, StateReady, got.State)
	require.Equal(t, "relay-1", got.EstavelleID)
	require.Len(t, de.grants.created, 1)
	require.Equal(t, "relay-1", de.grants.created[0].PonorID)
}

func TestGrantStepRetriesWhenTLSServerNameNotYetDiscoverable(t *testing.T) {
	driver := &fakeDriver{instance: infraprovision.Instance{ID: "i-1"}, tlsServerName: ""}
	de := newDriveEnv(t, driver, nil)
	created, err := de.store.Create(de.ctx.alloc, de.draft())
	require.NoError(t, err)
	require.NoError(t, provisionStep(de.ctx, de.store, de.deps, *created))
	provisioning, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)

	require.NoError(t, grantStep(de.ctx, de.store, de.deps, *provisioning))

	got, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.Equal(t, StateProvisioning, got.State, "must stay in provisioning, not fail, while the correlation label isn't discoverable yet")
	require.Empty(t, de.grants.created)
}

func TestRevokeThenDeprovisionTearsDownInReverseOrder(t *testing.T) {
	driver := &fakeDriver{instance: infraprovision.Instance{ID: "i-1", TLSServerName: "alloc-x.aws.karst.internal"}, tlsServerName: "alloc-x.aws.karst.internal", destroyName: "alloc-x.aws.karst.internal"}
	relay := &estavellereg.StoredEstavelle{AccountID: "a", ID: "relay-1", TLSServerName: "alloc-x.aws.karst.internal"}
	de := newDriveEnv(t, driver, relay)
	created, err := de.store.Create(de.ctx.alloc, de.draft())
	require.NoError(t, err)
	require.NoError(t, provisionStep(de.ctx, de.store, de.deps, *created))
	provisioning, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.NoError(t, grantStep(de.ctx, de.store, de.deps, *provisioning))
	ready, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)

	revoking, err := de.store.RequestDeprovision(de.ctx.alloc, ready.ID, ready.Revision)
	require.NoError(t, err)
	require.NoError(t, revokeStep(de.ctx, de.store, de.deps, *revoking))
	require.Len(t, de.grants.deletedIDs, 1, "grant must be revoked before compute is touched")
	require.False(t, driver.drained, "compute must not be touched by revokeStep itself")
	require.False(t, driver.destroyed, "compute must not be touched by revokeStep itself")

	deprovisioning, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.NoError(t, deprovisionStep(de.ctx, de.store, de.deps, *deprovisioning))

	final, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.Equal(t, StateDeprovisioned, final.State)
	require.True(t, driver.drained)
	require.True(t, driver.destroyed)
	require.Equal(t, []string{"alloc-x.aws.karst.internal"}, de.deenr.deleted)
}

// GitHub issue #611: a stack still deleting when the driver's own wait runs
// out keeps the allocation in deprovisioning, not failed. The registry row
// is deenrolled at once, while the driver can still name it: a retry made
// mid-deletion may no longer be able to.
func TestDeprovisionWaitsOutADeletionStillInProgressAndDeenrollsAtOnce(t *testing.T) {
	const name = "alloc-x.aws.karst.internal"
	driver := &fakeDriver{instance: infraprovision.Instance{ID: "i-1", TLSServerName: name}, tlsServerName: name, destroyName: name}
	de := newDriveEnv(t, driver, &estavellereg.StoredEstavelle{AccountID: "a", ID: "relay-1", TLSServerName: name})
	created, err := de.store.Create(de.ctx.alloc, de.draft())
	require.NoError(t, err)
	require.NoError(t, provisionStep(de.ctx, de.store, de.deps, *created))
	provisioning, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.NoError(t, grantStep(de.ctx, de.store, de.deps, *provisioning))
	ready, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	revoking, err := de.store.RequestDeprovision(de.ctx.alloc, ready.ID, ready.Revision)
	require.NoError(t, err)
	require.NoError(t, revokeStep(de.ctx, de.store, de.deps, *revoking))

	driver.destroyErr = fmt.Errorf("stack i-1 is DELETE_IN_PROGRESS after 2m0s: %w", infraprovision.ErrStillDeleting)
	deprovisioning, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.NoError(t, deprovisionStep(de.ctx, de.store, de.deps, *deprovisioning))
	waiting, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.Equal(t, StateDeprovisioning, waiting.State, "still deleting is not a failure: %s", waiting.FailureReason)
	require.Equal(t, []string{name}, de.deenr.deleted, "deenrolled while the name is still readable")

	// The next tick: the stack is gone, and the driver can no longer name it.
	driver.destroyErr, driver.destroyName = nil, ""
	require.NoError(t, deprovisionStep(de.ctx, de.store, de.deps, *waiting))
	final, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.Equal(t, StateDeprovisioned, final.State, final.FailureReason)
	require.Equal(t, []string{name}, de.deenr.deleted)

	// Past DeletionTimeout, the same report fails the allocation instead.
	stuck := *waiting
	stuck.UpdatedAt = time.Now().Add(-infraprovision.DeletionTimeout - time.Minute)
	driver.destroyErr = fmt.Errorf("stack i-1 is DELETE_IN_PROGRESS after 2m0s: %w", infraprovision.ErrStillDeleting)
	require.ErrorIs(t, deprovisionStep(de.ctx, de.store, de.deps, stuck), infraprovision.ErrStillDeleting)
}

func TestDriveOneFailsClosedOnAnUnrecognizedState(t *testing.T) {
	de := newDriveEnv(t, &fakeDriver{}, nil)
	created, err := de.store.Create(de.ctx.alloc, de.draft())
	require.NoError(t, err)
	bogus := *created
	bogus.State = "not-a-real-state"

	require.Error(t, driveOne(de.ctx, de.store, de.deps, bogus))
}

// bringToReadyWithReplacementFixtures drives a freshly created allocation
// to StateReady through the real provisionStep/grantStep (not a shortcut
// Transition call) -- the replacement correlation-ID guarantee below only
// means something if the *original* instance was actually created the
// normal way first.
func bringToReadyWithReplacementFixtures(t *testing.T, de driveEnv) *Allocation {
	t.Helper()
	created, err := de.store.Create(de.ctx.alloc, de.draft())
	require.NoError(t, err)
	require.NoError(t, provisionStep(de.ctx, de.store, de.deps, *created))
	provisioning, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.NoError(t, grantStep(de.ctx, de.store, de.deps, *provisioning))
	ready, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.Equal(t, StateReady, ready.State)
	return ready
}

func replacementFixtureDriver() *fakeDriver {
	return &fakeDriver{
		instance:                 infraprovision.Instance{ID: "i-1", TLSServerName: "old.aws.karst.internal"},
		tlsServerName:            "old.aws.karst.internal",
		replacementInstance:      infraprovision.Instance{ID: "i-2", TLSServerName: "new.aws.karst.internal"},
		replacementTLSServerName: "new.aws.karst.internal",
		destroyName:              "old.aws.karst.internal",
	}
}

func replacementFixtureEstavelles() fakeEstavelles {
	return fakeEstavelles{byName: map[string]*estavellereg.StoredEstavelle{
		"old.aws.karst.internal": {AccountID: "a", ID: "relay-1", TLSServerName: "old.aws.karst.internal"},
		"new.aws.karst.internal": {AccountID: "a", ID: "relay-2", TLSServerName: "new.aws.karst.internal"},
	}}
}

func TestReplaceProvisionStepUsesACorrelationIDDistinctFromTheOriginal(t *testing.T) {
	driver := replacementFixtureDriver()
	de := newReplacementDriveEnv(t, driver, replacementFixtureEstavelles(), fakeTelemetry{})
	ready := bringToReadyWithReplacementFixtures(t, de)

	replacing, err := de.store.RequestReplace(de.ctx.alloc, ready.ID, ready.Revision, "v2")
	require.NoError(t, err)

	require.NoError(t, replaceProvisionStep(de.ctx, de.store, de.deps, *replacing))

	got, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.Equal(t, ReplacementStateAdmitting, got.ReplacementState)
	require.Equal(t, "i-2", got.ReplacementInstanceID)
	require.Equal(t, "i-1", got.InstanceID, "the old instance stays of record until cutover")
	require.Equal(t, ready.ID+"-r"+fmt.Sprint(replacing.Revision), replacing.ReplacementCorrelationID)
	require.Equal(t,
		[]string{ready.ID, replacing.ReplacementCorrelationID},
		driver.createAllocationIDs,
		"the replacement Create must never reuse the original allocation ID -- that would collide with the still-running old instance's own crash-safe dedup lookup",
	)
	require.Equal(t, []string{"", "ghcr.io/karst-net/karst-estavelle:v2"}, driver.createImages)
}

// Issue #724: every replacement is created under an ID of its own that is a
// valid name part for every driver. One shared by every replacement would be
// found on the instance the previous replacement left running, and the
// second replacement would adopt it instead of launching the new version.
func TestEachReplacementLaunchesItsOwnInstance(t *testing.T) {
	driver := &fakeDriver{live: map[string]infraprovision.Instance{}}
	de := newReplacementDriveEnv(t, driver, replacementFixtureEstavelles(), fakeTelemetry{})
	require.NoError(t, de.db.Create(&infraconnections.ApprovedImage{ID: "img-3", AccountID: "a", ConnectionID: "conn-1", Image: "ghcr.io/karst-net/karst-estavelle:v3"}).Error)
	created, err := de.store.Create(de.ctx.alloc, de.draft())
	require.NoError(t, err)
	require.NoError(t, provisionStep(de.ctx, de.store, de.deps, *created))
	ready, err := de.store.Transition(de.ctx.alloc, created.ID, get(t, de, created.ID).Revision, StateProvisioning, StateGranting, "", "", "")
	require.NoError(t, err)
	ready, err = de.store.Transition(de.ctx.alloc, created.ID, ready.Revision, StateGranting, StateReady, "", "", "relay-1")
	require.NoError(t, err)

	current := ready
	for _, image := range []string{"v2", "v3"} {
		replacing, err := de.store.RequestReplace(de.ctx.alloc, created.ID, current.Revision, image)
		require.NoError(t, err)
		require.NoError(t, replaceProvisionStep(de.ctx, de.store, de.deps, *replacing))
		admitting := get(t, de, created.ID)
		require.Equal(t, ReplacementStateAdmitting, admitting.ReplacementState)
		require.NotEqual(t, admitting.InstanceID, admitting.ReplacementInstanceID,
			"replacing to %s must launch a new instance, not adopt the running one", image)

		destroying := admitting
		for _, to := range []string{ReplacementStateAdvertising, ReplacementStateConfirming, ReplacementStateRetiring, ReplacementStateDestroying} {
			destroying, err = de.store.TransitionReplacement(de.ctx.alloc, created.ID, destroying.Revision, destroying.ReplacementState, to, "")
			require.NoError(t, err)
		}
		current, err = de.store.CompleteReplacement(de.ctx.alloc, created.ID, destroying.Revision, admitting.ReplacementInstanceID, "relay-"+image, image)
		require.NoError(t, err)
		require.Empty(t, current.ReplacementCorrelationID)
	}

	require.Len(t, driver.createAllocationIDs, 3)
	require.Len(t, driver.live, 3, "the first instance and one per replacement")
	for _, id := range driver.createAllocationIDs {
		require.Regexp(t, `^[a-z0-9-]+$`, id, "a valid part of a GCP instance, Azure VM or Kubernetes pod name")
	}
}

// A replacement requested before the ID was stored resumes under the ID it
// started with, so a crash-safe Create retry still finds what it created.
func TestAReplacementRequestedBeforeItsIDWasStoredKeepsTheLegacyID(t *testing.T) {
	require.Equal(t, "abc/replace", replacementCorrelation(Allocation{ID: "abc"}))
	require.Equal(t, "abc-r7", replacementCorrelation(Allocation{ID: "abc", ReplacementCorrelationID: "abc-r7"}))
}

func TestReplaceAdmitStepNeverAdvancesWithoutFreshTelemetryAndARosterCycle(t *testing.T) {
	driver := replacementFixtureDriver()
	de := newReplacementDriveEnv(t, driver, replacementFixtureEstavelles(), fakeTelemetry{})
	ready := bringToReadyWithReplacementFixtures(t, de)
	replacing, err := de.store.RequestReplace(de.ctx.alloc, ready.ID, ready.Revision, "v2")
	require.NoError(t, err)
	require.NoError(t, replaceProvisionStep(de.ctx, de.store, de.deps, *replacing))
	afterProvision, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)

	// No telemetry at all yet -- registered is not admitting.
	require.NoError(t, replaceAdmitStep(de.ctx, de.store, de.deps, *afterProvision))
	stillWaiting, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.Equal(t, ReplacementStateAdmitting, stillWaiting.ReplacementState)
	require.False(t, driver.drained, "the old instance must never be touched before the replacement is admitting")

	// Telemetry arrives, but not even one roster.DefaultInterval has
	// elapsed since entering "admitting" -- must still wait.
	de.deps.Telemetry = fakeTelemetry{record: &estavellereg.EstavelleTelemetryRecord{AccountID: "a", ID: "relay-2", ReportedAt: time.Now().UTC()}}
	require.NoError(t, replaceAdmitStep(de.ctx, de.store, de.deps, *stillWaiting))
	stillWaiting2, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.Equal(t, ReplacementStateAdmitting, stillWaiting2.ReplacementState, "must wait at least one roster.DefaultInterval after entering admitting")
	require.False(t, driver.drained)

	// Back-date past roster.DefaultInterval: now it may advance.
	require.NoError(t, de.db.Model(&Allocation{}).Where("id = ?", ready.ID).
		Update("replacement_updated_at", time.Now().UTC().Add(-roster.DefaultInterval-time.Second)).Error)
	backdated, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.NoError(t, replaceAdmitStep(de.ctx, de.store, de.deps, *backdated))

	nowAdvertising, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.Equal(t, ReplacementStateAdvertising, nowAdvertising.ReplacementState)
	require.False(t, driver.drained, "admitting the replacement never stops the old instance")
}

func TestReplaceAdmitStepTimesOutCleansUpReplacementAndNeverTouchesOldInstance(t *testing.T) {
	driver := replacementFixtureDriver()
	// The replacement instance never registers at all in estavellereg --
	// simulates a boot that never enrolls.
	estavelles := fakeEstavelles{byName: map[string]*estavellereg.StoredEstavelle{
		"old.aws.karst.internal": {AccountID: "a", ID: "relay-1", TLSServerName: "old.aws.karst.internal"},
	}}
	de := newReplacementDriveEnv(t, driver, estavelles, fakeTelemetry{})
	ready := bringToReadyWithReplacementFixtures(t, de)
	replacing, err := de.store.RequestReplace(de.ctx.alloc, ready.ID, ready.Revision, "v2")
	require.NoError(t, err)
	require.NoError(t, replaceProvisionStep(de.ctx, de.store, de.deps, *replacing))

	require.NoError(t, de.db.Model(&Allocation{}).Where("id = ?", ready.ID).
		Update("replacement_updated_at", time.Now().UTC().Add(-replaceAdmittingTimeout-time.Second)).Error)
	stuck, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)

	require.Error(t, replaceAdmitStep(de.ctx, de.store, de.deps, *stuck), "a timed-out replacement must report its own failure, mirroring failAllocation's own convention")

	failed, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.Equal(t, ReplacementStateFailed, failed.ReplacementState)
	require.Equal(t, ReplacementStateAdmitting, failed.ReplacementFailedStep)
	require.Equal(t, StateReady, failed.State, "the allocation's own grant must stay untouched")
	require.Equal(t, "i-1", failed.InstanceID, "the old instance is still of record")
	require.Equal(t, []string{"i-2"}, driver.drainedInstanceIDs, "only the half-created replacement is cleaned up")
	require.Equal(t, []string{"i-2"}, driver.destroyedInstanceIDs, "the old instance must never be destroyed by a stuck replacement")
}

// advanceToAdvertising requests a replacement and drives it to advertising:
// the new instance (relay-2) is created, reports, and is admitted.
func advanceToAdvertising(t *testing.T, de *driveEnv) *Allocation {
	t.Helper()
	ready := bringToReadyWithReplacementFixtures(t, *de)
	replacing, err := de.store.RequestReplace(de.ctx.alloc, ready.ID, ready.Revision, "v2")
	require.NoError(t, err)
	require.NoError(t, replaceProvisionStep(de.ctx, de.store, de.deps, *replacing))
	de.deps.Telemetry = fakeTelemetry{byID: map[string]*estavellereg.EstavelleTelemetryRecord{
		"relay-2": {AccountID: "a", ID: "relay-2", ReportedAt: time.Now().UTC()},
	}}
	require.NoError(t, de.db.Model(&Allocation{}).Where("id = ?", ready.ID).
		Update("replacement_updated_at", time.Now().UTC().Add(-roster.DefaultInterval-time.Second)).Error)
	backdated, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.NoError(t, replaceAdmitStep(de.ctx, de.store, de.deps, *backdated))
	advertising, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.Equal(t, ReplacementStateAdvertising, advertising.ReplacementState)
	return advertising
}

// advanceToConfirming is advanceToAdvertising, then the advertising step.
func advanceToConfirming(t *testing.T, de *driveEnv) *Allocation {
	t.Helper()
	advertising := advanceToAdvertising(t, de)
	require.NoError(t, replaceAdvertiseStep(de.ctx, de.store, de.deps, *advertising))
	confirming, err := de.store.Get(de.ctx.alloc, advertising.ID)
	require.NoError(t, err)
	require.Equal(t, ReplacementStateConfirming, confirming.ReplacementState)
	return confirming
}

// reportOldInstance makes relay-1 (the old instance) report clients now.
func reportOldInstance(de *driveEnv, clients int) {
	de.deps.Telemetry.(fakeTelemetry).byID["relay-1"] = &estavellereg.EstavelleTelemetryRecord{
		AccountID: "a", ID: "relay-1", ReportedAt: time.Now().UTC().Add(time.Second), LocalClients: clients,
	}
}

func get(t *testing.T, de driveEnv, id string) *Allocation {
	t.Helper()
	got, err := de.store.Get(de.ctx.alloc, id)
	require.NoError(t, err)
	return got
}

// ADR-0080, #684: the old instance's clients are moved to the new one before
// it stops. It is marked retiring and the move confirmed, and only then is it
// deenrolled, its grant moved, and it stopped, in that order.
func TestReplacementMovesClientsBeforeTheOldInstanceStops(t *testing.T) {
	driver := replacementFixtureDriver()
	de := newReplacementDriveEnv(t, driver, replacementFixtureEstavelles(), fakeTelemetry{})
	advertising := advanceToAdvertising(t, &de)
	require.Empty(t, de.retirer.retiring, "nothing is marked retiring before the replacement is admitting")

	// Advertise: the old Estavelle is marked retiring, and the generation
	// that carries it is recorded.
	require.NoError(t, replaceAdvertiseStep(de.ctx, de.store, de.deps, *advertising))
	require.Equal(t, map[string]bool{"relay-1": true}, de.retirer.retiring)
	confirming := get(t, de, advertising.ID)
	require.Equal(t, ReplacementStateConfirming, confirming.ReplacementState)
	require.Equal(t, uint64(41), confirming.ReplacementAdvertGeneration)
	require.Equal(t, advertising.Revision+1, confirming.Revision, "recording the generation is not a step of its own")
	require.Empty(t, driver.drainedInstanceIDs)

	// Clients still on the old instance: keep waiting, and say how many.
	de.cutover.reached, de.cutover.online = 2, 2
	reportOldInstance(&de, 3)
	require.NoError(t, replaceConfirmStep(de.ctx, de.store, de.deps, *confirming))
	waiting := get(t, de, advertising.ID)
	require.Equal(t, ReplacementStateConfirming, waiting.ReplacementState)
	require.Equal(t, 3, *waiting.ReplacementClientsRemaining)
	require.Equal(t, 2, *waiting.ReplacementDevicesReached)
	require.Equal(t, 2, *waiting.ReplacementDevicesOnline)
	require.Equal(t, confirming.Revision, waiting.Revision, "progress does not make the console's revision stale")
	require.Equal(t, []string{"device-1", "device-2"}, de.cutover.askedHandles)
	require.Equal(t, uint64(41), de.cutover.askedGeneration)
	require.Empty(t, driver.drainedInstanceIDs)

	// All gone, and every online device has the advert: retire it.
	reportOldInstance(&de, 0)
	require.NoError(t, replaceConfirmStep(de.ctx, de.store, de.deps, *waiting))
	retiring := get(t, de, advertising.ID)
	require.Equal(t, ReplacementStateRetiring, retiring.ReplacementState)
	require.Empty(t, driver.drainedInstanceIDs, "confirming never stops anything")

	require.NoError(t, replaceRetireStep(de.ctx, de.store, de.deps, *retiring))
	require.Equal(t, []string{"deenroll relay-1", "retarget relay-2", "drain i-1"}, *de.ops,
		"deenrolled before its grant moves (never registered without one), and both before it stops")
	destroying := get(t, de, advertising.ID)
	require.Equal(t, ReplacementStateDestroying, destroying.ReplacementState)

	// GitHub issue #611: the old stack is still deleting. Keep waiting, and
	// do not cut over yet.
	driver.destroyErr = fmt.Errorf("stack i-1 is DELETE_IN_PROGRESS after 2m0s: %w", infraprovision.ErrStillDeleting)
	require.NoError(t, replaceDestroyStep(de.ctx, de.store, de.deps, *destroying))
	stillDestroying := get(t, de, advertising.ID)
	require.Equal(t, ReplacementStateDestroying, stillDestroying.ReplacementState, stillDestroying.ReplacementFailureReason)
	require.Equal(t, "i-1", stillDestroying.InstanceID, "no cutover while the old instance is still being deleted")

	driver.destroyErr, driver.destroyName = nil, ""
	require.NoError(t, replaceDestroyStep(de.ctx, de.store, de.deps, *stillDestroying))
	require.Equal(t, []string{"i-1", "i-1"}, driver.destroyedInstanceIDs, "only the old instance is destroyed")

	final := get(t, de, advertising.ID)
	require.Empty(t, final.ReplacementState)
	require.Equal(t, "i-2", final.InstanceID, "cutover: the new instance is now of record")
	require.Equal(t, "relay-2", final.EstavelleID)
	require.Equal(t, "ghcr.io/karst-net/karst-estavelle:v2", final.RunningImage)
	require.Nil(t, final.ReplacementClientsRemaining, "a finished replacement leaves no progress behind")
	require.Zero(t, final.ReplacementAdvertGeneration)
}

// A telemetry report from before the old instance was marked retiring says
// nothing about whether its clients have left since.
func TestConfirmingIgnoresAReportFromBeforeTheAdvert(t *testing.T) {
	driver := replacementFixtureDriver()
	de := newReplacementDriveEnv(t, driver, replacementFixtureEstavelles(), fakeTelemetry{})
	confirming := advanceToConfirming(t, &de)
	de.cutover.reached, de.cutover.online = 2, 2
	de.deps.Telemetry.(fakeTelemetry).byID["relay-1"] = &estavellereg.EstavelleTelemetryRecord{
		AccountID: "a", ID: "relay-1", ReportedAt: confirming.ReplacementUpdatedAt.Add(-time.Second), LocalClients: 0,
	}

	require.NoError(t, replaceConfirmStep(de.ctx, de.store, de.deps, *confirming))
	got := get(t, de, confirming.ID)
	require.Equal(t, ReplacementStateConfirming, got.ReplacementState)
	require.Nil(t, got.ReplacementClientsRemaining)
}

// An empty old instance is not enough: a device that has not been sent the
// advert may still pick it as its home.
func TestConfirmingWaitsForTheAdvertToReachOnlineDevices(t *testing.T) {
	driver := replacementFixtureDriver()
	de := newReplacementDriveEnv(t, driver, replacementFixtureEstavelles(), fakeTelemetry{})
	confirming := advanceToConfirming(t, &de)
	reportOldInstance(&de, 0)
	de.cutover.reached, de.cutover.online = 1, 2

	require.NoError(t, replaceConfirmStep(de.ctx, de.store, de.deps, *confirming))
	require.Equal(t, ReplacementStateConfirming, get(t, de, confirming.ID).ReplacementState)

	de.cutover.reached = 2
	require.NoError(t, replaceConfirmStep(de.ctx, de.store, de.deps, *get(t, de, confirming.ID)))
	require.Equal(t, ReplacementStateRetiring, get(t, de, confirming.ID).ReplacementState)
}

// A device that never moves must not hold a replacement open: at the
// deadline the old instance is retired anyway, and who was left is kept.
func TestConfirmingRetiresAtTheDeadlineAndKeepsTheStragglers(t *testing.T) {
	driver := replacementFixtureDriver()
	de := newReplacementDriveEnv(t, driver, replacementFixtureEstavelles(), fakeTelemetry{})
	de.deps.ConfirmDeadline = time.Minute
	confirming := advanceToConfirming(t, &de)
	reportOldInstance(&de, 2)
	de.cutover.reached, de.cutover.online = 3, 5

	require.NoError(t, replaceConfirmStep(de.ctx, de.store, de.deps, *confirming))
	require.Equal(t, ReplacementStateConfirming, get(t, de, confirming.ID).ReplacementState)

	require.NoError(t, de.db.Model(&Allocation{}).Where("id = ?", confirming.ID).
		Update("replacement_updated_at", time.Now().UTC().Add(-2*time.Minute)).Error)
	reportOldInstance(&de, 2)
	require.NoError(t, replaceConfirmStep(de.ctx, de.store, de.deps, *get(t, de, confirming.ID)))
	retiring := get(t, de, confirming.ID)
	require.Equal(t, ReplacementStateRetiring, retiring.ReplacementState)
	require.Equal(t, 2, *retiring.ReplacementClientsRemaining)
	require.Equal(t, 3, *retiring.ReplacementDevicesReached)
	require.Equal(t, 5, *retiring.ReplacementDevicesOnline)
}

// Without a way to mark the old instance retiring its clients cannot be moved
// first, so the replacement stops there, with the old instance untouched.
func TestAdvertisingFailsClosedWithoutARetirer(t *testing.T) {
	driver := replacementFixtureDriver()
	de := newReplacementDriveEnv(t, driver, replacementFixtureEstavelles(), fakeTelemetry{})
	de.deps.Retiring = nil
	advertising := advanceToAdvertising(t, &de)

	require.Error(t, replaceAdvertiseStep(de.ctx, de.store, de.deps, *advertising))
	failed := get(t, de, advertising.ID)
	require.Equal(t, ReplacementStateFailed, failed.ReplacementState)
	require.Equal(t, ReplacementStateAdvertising, failed.ReplacementFailedStep)
	require.Equal(t, "i-1", failed.InstanceID)
	require.Empty(t, driver.drainedInstanceIDs)
	require.Empty(t, de.deenr.deletedIDs)
}

// Retrying a failed retirement resumes it without creating anything again.
func TestRetryReplacementAfterAFailedStopResumesWithoutRecreating(t *testing.T) {
	driver := replacementFixtureDriver()
	driver.drainErr = errors.New("stop instances: throttled")
	de := newReplacementDriveEnv(t, driver, replacementFixtureEstavelles(), fakeTelemetry{})
	de.deps.ConfirmDeadline = time.Nanosecond
	confirming := advanceToConfirming(t, &de)
	require.NoError(t, replaceConfirmStep(de.ctx, de.store, de.deps, *confirming))
	retiring := get(t, de, confirming.ID)
	require.Equal(t, ReplacementStateRetiring, retiring.ReplacementState)
	require.Equal(t, 2, driver.createCalls, "exactly the original create plus the one replacement create so far")

	require.Error(t, replaceRetireStep(de.ctx, de.store, de.deps, *retiring))
	failed := get(t, de, confirming.ID)
	require.Equal(t, ReplacementStateFailed, failed.ReplacementState)
	require.Equal(t, ReplacementStateRetiring, failed.ReplacementFailedStep)
	require.Equal(t, StateReady, failed.State)

	retried, err := de.store.RetryReplacement(de.ctx.alloc, confirming.ID, failed.Revision)
	require.NoError(t, err)
	require.Equal(t, ReplacementStateRetiring, retried.ReplacementState)

	driver.drainErr = nil
	require.NoError(t, replaceRetireStep(de.ctx, de.store, de.deps, *retried))
	require.Equal(t, 2, driver.createCalls, "retrying a failed retirement must never call Create again")
	require.Equal(t, ReplacementStateDestroying, get(t, de, confirming.ID).ReplacementState)
}

// A replacement left at the step before ADR-0080 (draining) still finishes:
// it retires the old instance the new way, then destroys it.
func TestAReplacementLeftDrainingFinishesAsRetiring(t *testing.T) {
	driver := replacementFixtureDriver()
	de := newReplacementDriveEnv(t, driver, replacementFixtureEstavelles(), fakeTelemetry{})
	advertising := advanceToAdvertising(t, &de)
	require.NoError(t, de.db.Model(&Allocation{}).Where("id = ?", advertising.ID).
		Update("replacement_state", ReplacementStateDraining).Error)

	require.NoError(t, driveReplacement(de.ctx, de.store, de.deps, *get(t, de, advertising.ID)))
	require.Equal(t, []string{"deenroll relay-1", "retarget relay-2", "drain i-1"}, *de.ops)
	require.Equal(t, ReplacementStateDestroying, get(t, de, advertising.ID).ReplacementState)
}

func TestDriveReplacementFailsClosedOnAnUnrecognizedReplacementState(t *testing.T) {
	driver := replacementFixtureDriver()
	de := newReplacementDriveEnv(t, driver, replacementFixtureEstavelles(), fakeTelemetry{})
	ready := bringToReadyWithReplacementFixtures(t, de)
	replacing, err := de.store.RequestReplace(de.ctx.alloc, ready.ID, ready.Revision, "v2")
	require.NoError(t, err)
	bogus := *replacing
	bogus.ReplacementState = "not-a-real-step"

	require.Error(t, driveReplacement(de.ctx, de.store, de.deps, bogus))
}

// #686's acceptance case: a replacement that is registered, reporting and
// past a roster cycle, but that no client can actually connect through, is
// never admitted. At the timeout it fails, saying why, with the old
// instance untouched and the probe off the new one's roster.
func TestAReplacementNoClientCanReachFailsWithTheOldInstanceUntouched(t *testing.T) {
	driver := replacementFixtureDriver()
	de := newReplacementDriveEnv(t, driver, replacementFixtureEstavelles(), fakeTelemetry{})
	prober := &fakeProber{err: errors.New("TLS with 198.51.100.7:443: certificate signed by unknown authority")}
	de.deps.Probe = prober
	ready := bringToReadyWithReplacementFixtures(t, de)
	replacing, err := de.store.RequestReplace(de.ctx.alloc, ready.ID, ready.Revision, "v2")
	require.NoError(t, err)
	require.NoError(t, replaceProvisionStep(de.ctx, de.store, de.deps, *replacing))
	de.deps.Telemetry = fakeTelemetry{record: &estavellereg.EstavelleTelemetryRecord{AccountID: "a", ID: "relay-2", ReportedAt: time.Now().UTC()}}

	// Everything #563 checked is satisfied; only the probe fails.
	require.NoError(t, de.db.Model(&Allocation{}).Where("id = ?", ready.ID).
		Update("replacement_updated_at", time.Now().UTC().Add(-roster.DefaultInterval-time.Second)).Error)
	waiting, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.NoError(t, replaceAdmitStep(de.ctx, de.store, de.deps, *waiting))
	still, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.Equal(t, ReplacementStateAdmitting, still.ReplacementState, "a replacement no client reached is not admitted")
	require.Equal(t, []string{"relay-2"}, prober.admitted, "the probe joins only the replacement's roster")
	require.Equal(t, []string{"relay-2"}, prober.probed)

	require.NoError(t, de.db.Model(&Allocation{}).Where("id = ?", ready.ID).
		Update("replacement_updated_at", time.Now().UTC().Add(-replaceAdmittingTimeout-time.Second)).Error)
	stuck, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.Error(t, replaceAdmitStep(de.ctx, de.store, de.deps, *stuck))

	failed, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.Equal(t, ReplacementStateFailed, failed.ReplacementState)
	require.Contains(t, failed.ReplacementFailureReason, "certificate signed by unknown authority")
	require.Equal(t, StateReady, failed.State)
	require.Equal(t, "i-1", failed.InstanceID, "the old instance is still of record")
	require.NotContains(t, driver.drainedInstanceIDs, "i-1")
	require.NotContains(t, driver.destroyedInstanceIDs, "i-1")
	require.Equal(t, []string{"relay-2"}, prober.revoked, "the probe leaves the replacement's roster")
}

// With no prober configured, no replacement is ever admitted.
func TestAReplacementIsNeverAdmittedWithoutAProber(t *testing.T) {
	driver := replacementFixtureDriver()
	de := newReplacementDriveEnv(t, driver, replacementFixtureEstavelles(), fakeTelemetry{})
	de.deps.Probe = nil
	ready := bringToReadyWithReplacementFixtures(t, de)
	replacing, err := de.store.RequestReplace(de.ctx.alloc, ready.ID, ready.Revision, "v2")
	require.NoError(t, err)
	require.NoError(t, replaceProvisionStep(de.ctx, de.store, de.deps, *replacing))
	de.deps.Telemetry = fakeTelemetry{record: &estavellereg.EstavelleTelemetryRecord{AccountID: "a", ID: "relay-2", ReportedAt: time.Now().UTC()}}
	require.NoError(t, de.db.Model(&Allocation{}).Where("id = ?", ready.ID).
		Update("replacement_updated_at", time.Now().UTC().Add(-roster.DefaultInterval-time.Second)).Error)
	waiting, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.NoError(t, replaceAdmitStep(de.ctx, de.store, de.deps, *waiting))
	still, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.Equal(t, ReplacementStateAdmitting, still.ReplacementState)
}

// GitHub issue #771: an allocation whose cloud credentials are gone fails
// every deprovision at the driver. Forget withdraws the grant and deenrolls
// the estavelle by its recorded ID without calling the driver, and leaves
// the row deprovisioned so it can be deleted.
func TestForgetTearsDownControlStateWithoutCallingTheCloud(t *testing.T) {
	const name = "alloc-x.aws.karst.internal"
	driver := &fakeDriver{instance: infraprovision.Instance{ID: "i-1", TLSServerName: name}, tlsServerName: name, destroyName: name}
	de := newDriveEnv(t, driver, &estavellereg.StoredEstavelle{AccountID: "a", ID: "relay-1", TLSServerName: name})
	created, err := de.store.Create(de.ctx.alloc, de.draft())
	require.NoError(t, err)
	require.NoError(t, provisionStep(de.ctx, de.store, de.deps, *created))
	provisioning, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.NoError(t, grantStep(de.ctx, de.store, de.deps, *provisioning))
	ready, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.Equal(t, "relay-1", ready.EstavelleID)

	_, err = de.store.RequestForget(de.ctx.alloc, ready.ID, ready.Revision)
	require.ErrorIs(t, err, ErrInvalid, "a ready allocation is deprovisioned, not forgotten")

	revoking, err := de.store.RequestDeprovision(de.ctx.alloc, ready.ID, ready.Revision)
	require.NoError(t, err)
	require.False(t, revoking.CloudTeardownSkipped)
	require.NoError(t, revokeStep(de.ctx, de.store, de.deps, *revoking))
	driver.drainErr = errors.New("api error InvalidClientTokenId: The security token included in the request is invalid")
	deprovisioning, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.Error(t, deprovisionStep(de.ctx, de.store, de.deps, *deprovisioning))
	failed, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.Equal(t, StateFailed, failed.State)
	driver.drainedInstanceIDs, driver.destroyedInstanceIDs = nil, nil

	revoking, err = de.store.RequestForget(de.ctx.alloc, failed.ID, failed.Revision)
	require.NoError(t, err)
	require.Equal(t, StateRevoking, revoking.State)
	require.True(t, revoking.CloudTeardownSkipped)
	require.NoError(t, revokeStep(de.ctx, de.store, de.deps, *revoking))
	deprovisioning, err = de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.NoError(t, deprovisionStep(de.ctx, de.store, de.deps, *deprovisioning))

	final, err := de.store.Get(de.ctx.alloc, created.ID)
	require.NoError(t, err)
	require.Equal(t, StateDeprovisioned, final.State, final.FailureReason)
	require.True(t, final.CloudTeardownSkipped, "the row records that the cloud half was skipped")
	require.Empty(t, driver.drainedInstanceIDs, "forget never calls the driver")
	require.Empty(t, driver.destroyedInstanceIDs, "forget never calls the driver")
	require.Equal(t, []string{"relay-1"}, de.deenr.deletedIDs, "the estavelle is deenrolled by its recorded ID")
	require.NoError(t, de.store.Delete(de.ctx.alloc, final.ID, final.Revision))
}
