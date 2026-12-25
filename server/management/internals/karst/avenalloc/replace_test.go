// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package avenalloc

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/karst/routetelemetry"
	"github.com/netbirdio/netbird/route"
)

// fakeHealth is routetelemetry's per-Aven reports, set by hand.
type fakeHealth map[string]map[string]routetelemetry.StoredAvenHealth

func (f fakeHealth) LatestByAven(context.Context, string) (map[string]map[string]routetelemetry.StoredAvenHealth, error) {
	return f, nil
}

func (f fakeHealth) report(aven string, routeIDs []string, r routetelemetry.StoredAvenHealth) {
	if f[aven] == nil {
		f[aven] = map[string]routetelemetry.StoredAvenHealth{}
	}
	for _, id := range routeIDs {
		f[aven][id] = r
	}
}

type fakeRetirer struct{ retiring map[string]bool }

func (f *fakeRetirer) SetRetiring(_ context.Context, handle string, retiring bool) error {
	f.retiring[handle] = retiring
	return nil
}

type fakeCutover struct {
	generation      uint64
	reached, online int
}

func (f *fakeCutover) BumpNetmapGeneration(context.Context, string) (uint64, error) {
	f.generation++
	return f.generation, nil
}

func (f *fakeCutover) CutoverProgress(context.Context, []string, uint64) (int, int, error) {
	return f.reached, f.online, nil
}

type replacementRig struct {
	e        env
	accounts *fakeAccounts
	driver   *fakeDriver
	deps     Deps
	health   fakeHealth
	retirer  *fakeRetirer
	cutover  *fakeCutover
	pushed   []string
}

func newReplacementRig(t *testing.T) *replacementRig {
	t.Helper()
	r := &replacementRig{e: fixture(t), accounts: newFakeAccounts(), driver: &fakeDriver{},
		health: fakeHealth{}, retirer: &fakeRetirer{retiring: map[string]bool{}}, cutover: &fakeCutover{online: 2}}
	r.deps = testDeps(r.accounts, r.driver)
	r.deps.Health, r.deps.Retiring, r.deps.Cutover = r.health, r.retirer, r.cutover
	r.deps.Devices = func(context.Context, string) ([]string, error) { return []string{"d1", "d2"}, nil }
	r.deps.Notify = func(account string) { r.pushed = append(r.pushed, account) }
	return r
}

// replacing brings an aven to ready and asks for its replacement.
func (r *replacementRig) replacing(t *testing.T) Allocation {
	t.Helper()
	a, _ := readyAven(t, r.e, r.accounts, r.deps)
	_, err := r.e.store.RequestReplace(scoped(), a.ID, a.Revision, "v2")
	require.NoError(t, err)
	return current(t, r.e, a.ID)
}

func (r *replacementRig) tick(t *testing.T) { t.Helper(); tick(t, r.e, r.deps) }

func (r *replacementRig) held(t *testing.T) map[string]string {
	t.Helper()
	held, err := r.e.store.HeldAvenCandidates(context.Background(), "a")
	require.NoError(t, err)
	return held
}

// #687's acceptance, on the control side: the new Aven is held back until it
// reports forwarding, the old one is advertised retiring, retired only once
// its traffic stops and the advert reached devices, and the allocation ends
// up on the new Aven with the very same routes.
func TestReplace_AnAvenMovesToANewVersionMakeBeforeBreak(t *testing.T) {
	r := newReplacementRig(t)
	a := r.replacing(t)
	oldPeer, oldKey, oldInstance, oldEnrollKey := a.PeerID, a.PeerKey, a.InstanceID, a.EnrollKeyID
	routes := append([]string(nil), a.RouteIDs...)
	require.NotEmpty(t, oldKey, "the peer key is recorded when the aven is bound")
	require.Equal(t, map[string]string{routes[0]: oldKey}, r.held(t), "only the aven of record may be offered from the moment it is requested")

	// Provisioning: a second instance at the desired image, under its own
	// correlation ID, with its own key into the same group.
	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, ReplacementStateEnrolling, a.ReplacementState, a.ReplacementFailureReason)
	require.Equal(t, normalizeImage("v2"), r.driver.requests[len(r.driver.requests)-1].Image)
	require.Equal(t, "karst-aven-"+a.ReplacementCorrelationID, a.ReplacementInstanceID)
	require.True(t, strings.HasPrefix(a.ReplacementCorrelationID, a.ID+"-r"), "a correlation ID every driver can name an instance after: %q", a.ReplacementCorrelationID)
	require.NotEqual(t, oldEnrollKey, a.ReplacementEnrollKeyID)
	require.Equal(t, a.GroupID, r.accounts.keys[a.ReplacementEnrollKeyID])

	r.tick(t) // nothing has enrolled yet
	require.Equal(t, ReplacementStateEnrolling, current(t, r.e, a.ID).ReplacementState)
	newPeer := r.accounts.enroll(a.GroupID)
	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, ReplacementStateAdmitting, a.ReplacementState, a.ReplacementFailureReason)
	require.Equal(t, newPeer, a.ReplacementPeerID)
	newKey, newInstance := a.ReplacementPeerKey, a.ReplacementInstanceID

	// Admitting: held back until it reports forwarding, since it enrolled.
	r.tick(t)
	require.Equal(t, ReplacementStateAdmitting, current(t, r.e, a.ID).ReplacementState)
	require.Equal(t, oldKey, r.held(t)[routes[0]], "an Aven that has reported nothing is still held back")
	r.health.report(newKey, routes, routetelemetry.StoredAvenHealth{ReadinessReported: true, ForwardingActive: true, ReportedAt: a.ReplacementUpdatedAt.Add(-time.Second)})
	r.tick(t)
	require.Equal(t, ReplacementStateAdmitting, current(t, r.e, a.ID).ReplacementState, "a report from before it enrolled does not admit it")
	r.health.report(newKey, routes, routetelemetry.StoredAvenHealth{ReadinessReported: true, ForwardingActive: true, ReportedAt: time.Now()})
	r.tick(t)
	require.Equal(t, ReplacementStateAdvertising, current(t, r.e, a.ID).ReplacementState)
	require.Empty(t, r.held(t), "an admitted Aven is offered to everyone")

	// Advertising: the old Aven is marked retiring and the account pushed.
	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, ReplacementStateConfirming, a.ReplacementState, a.ReplacementFailureReason)
	require.True(t, r.retirer.retiring[oldKey])
	require.False(t, r.retirer.retiring[newKey])
	require.Equal(t, []string{"a"}, r.pushed)
	require.Equal(t, uint64(1), a.ReplacementAdvertGeneration)

	// Confirming: waits for the old Aven to go quiet and the advert to land.
	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, ReplacementStateConfirming, a.ReplacementState)
	require.NotNil(t, a.ReplacementTrafficQuiet)
	require.False(t, *a.ReplacementTrafficQuiet)
	r.health.report(oldKey, routes, routetelemetry.StoredAvenHealth{QuietReports: 2, ReportedAt: time.Now()})
	r.tick(t)
	require.Equal(t, ReplacementStateConfirming, current(t, r.e, a.ID).ReplacementState, "quiet, but no device has the advert yet")
	r.cutover.reached = 2
	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, ReplacementStateRetiring, a.ReplacementState)
	require.Equal(t, 2, *a.ReplacementDevicesReached)

	// Retiring: the old peer leaves the group before its instance stops.
	r.tick(t)
	require.Equal(t, ReplacementStateDestroying, current(t, r.e, a.ID).ReplacementState)
	require.NotContains(t, r.accounts.peers, oldPeer)
	require.Equal(t, []string{newPeer}, r.accounts.groups[a.GroupID].Peers)
	require.Equal(t, []string{oldInstance}, r.driver.drained)
	require.NotContains(t, r.accounts.keys, oldEnrollKey)
	require.Len(t, r.pushed, 2, "removing the old Aven is pushed too")

	// Destroying, then the new Aven is the allocation's own.
	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, []string{oldInstance}, r.driver.destroyed)
	require.Equal(t, "", a.ReplacementState)
	require.Equal(t, StateReady, a.State)
	require.Equal(t, normalizeImage("v2"), a.Image)
	require.Equal(t, newPeer, a.PeerID)
	require.Equal(t, newKey, a.PeerKey)
	require.Equal(t, newInstance, a.InstanceID)
	require.Equal(t, routes, a.RouteIDs, "the routes, and so every client's selection, are the same throughout")
	for _, id := range routes {
		require.Contains(t, r.accounts.routes, route.ID(id))
	}
	require.Empty(t, r.held(t))
}

// An allocation bound before PeerKey was kept learns it before anything is
// launched: without it, the new Aven could not be held back.
func TestReplace_ALegacyAllocationRecordsItsPeerKeyFirst(t *testing.T) {
	r := newReplacementRig(t)
	a := r.replacing(t)
	require.NoError(t, r.e.db.Model(&Allocation{}).Where("id = ?", a.ID).Update("peer_key", "").Error)

	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, ReplacementStateProvisioning, a.ReplacementState)
	require.Equal(t, r.accounts.peers[a.PeerID].Key, a.PeerKey)
	require.Len(t, r.driver.requests, 1, "nothing launched in the same tick as the key was recorded")
	r.tick(t)
	require.Equal(t, ReplacementStateEnrolling, current(t, r.e, a.ID).ReplacementState)
}

// Without the means to admit or cut over, nothing is launched at all.
func TestReplace_FailsClosedWithoutHealthOrRetiring(t *testing.T) {
	r := newReplacementRig(t)
	r.deps.Health = nil
	a := r.replacing(t)
	launched := len(r.driver.requests)

	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, ReplacementStateFailed, a.ReplacementState)
	require.Equal(t, ReplacementStateProvisioning, a.ReplacementFailedStep)
	require.Len(t, r.driver.requests, launched)
	require.Equal(t, StateReady, a.State, "the aven of record keeps serving")
}

// A new Aven that never reports forwarding fails the replacement at
// admitting, still held back; a retry resumes there, launching nothing new.
func TestReplace_ANewAvenThatNeverForwardsIsNeverOffered(t *testing.T) {
	r := newReplacementRig(t)
	a := r.replacing(t)
	r.tick(t)
	r.accounts.enroll(a.GroupID)
	r.tick(t)
	require.NoError(t, r.e.db.Model(&Allocation{}).Where("id = ?", a.ID).
		Update("replacement_updated_at", time.Now().Add(-replaceAdmitTimeout-time.Minute)).Error)

	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, ReplacementStateFailed, a.ReplacementState)
	require.Equal(t, ReplacementStateAdmitting, a.ReplacementFailedStep)
	require.Contains(t, a.ReplacementFailureReason, "did not report forwarding")
	require.Equal(t, a.PeerKey, r.held(t)[a.RouteIDs[0]], "a replacement that failed before admission still holds its new Aven back")

	launched := len(r.driver.requests)
	_, err := r.e.store.RetryReplacement(scoped(), a.ID, a.Revision)
	require.NoError(t, err)
	r.health.report(a.ReplacementPeerKey, a.RouteIDs, routetelemetry.StoredAvenHealth{ReadinessReported: true, ForwardingActive: true, ReportedAt: time.Now().Add(time.Second)})
	r.tick(t)
	require.Equal(t, ReplacementStateAdvertising, current(t, r.e, a.ID).ReplacementState)
	require.Len(t, r.driver.requests, launched, "resuming launched nothing")
}

// #777 on the replace path: a new instance that cannot pull the desired
// image fails the replacement at once, and the Aven of record keeps serving.
func TestReplace_ANewInstanceThatCannotPullFailsTheReplacementAtOnce(t *testing.T) {
	r := newReplacementRig(t)
	a := r.replacing(t)
	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, ReplacementStateEnrolling, a.ReplacementState, a.ReplacementFailureReason)

	r.driver.bootFails(a.ReplacementInstanceID, "could not pull ghcr.io/karst-net/karstd:v2: manifest unknown")
	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, ReplacementStateFailed, a.ReplacementState)
	require.Equal(t, ReplacementStateEnrolling, a.ReplacementFailedStep)
	require.Contains(t, a.ReplacementFailureReason, "the new instance could not start karstd")
	require.Contains(t, a.ReplacementFailureReason, "v2: manifest unknown")
	require.Equal(t, StateReady, a.State, "the Aven of record is untouched")
}

// Past the confirm deadline the old Aven is retired anyway.
func TestReplace_TheConfirmDeadlineRetiresTheOldAvenAnyway(t *testing.T) {
	r := newReplacementRig(t)
	r.deps.ConfirmDeadline = time.Minute
	a := r.replacing(t)
	r.tick(t)
	r.accounts.enroll(a.GroupID)
	r.tick(t)
	a = current(t, r.e, a.ID)
	r.health.report(a.ReplacementPeerKey, a.RouteIDs, routetelemetry.StoredAvenHealth{ReadinessReported: true, ForwardingActive: true, ReportedAt: time.Now().Add(time.Second)})
	r.tick(t)
	r.tick(t)
	require.Equal(t, ReplacementStateConfirming, current(t, r.e, a.ID).ReplacementState)
	r.tick(t)
	require.Equal(t, ReplacementStateConfirming, current(t, r.e, a.ID).ReplacementState)

	require.NoError(t, r.e.db.Model(&Allocation{}).Where("id = ?", a.ID).
		Update("replacement_updated_at", time.Now().Add(-2*time.Minute)).Error)
	r.tick(t)
	require.Equal(t, ReplacementStateRetiring, current(t, r.e, a.ID).ReplacementState)
}

// Deprovisioning mid-replacement removes the new Aven's instance, key and
// peer along with the old one's.
func TestReplace_DeprovisioningMidReplacementRemovesBothAvens(t *testing.T) {
	r := newReplacementRig(t)
	a := r.replacing(t)
	r.tick(t)
	newPeer := r.accounts.enroll(a.GroupID)
	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, ReplacementStateAdmitting, a.ReplacementState)

	_, err := r.e.store.RequestDeprovision(scoped(), a.ID, a.Revision)
	require.NoError(t, err)
	r.tick(t) // revoke
	r.tick(t) // deprovision
	a = current(t, r.e, a.ID)
	require.Equal(t, StateDeprovisioned, a.State, a.FailureReason)
	require.NotContains(t, r.accounts.peers, newPeer)
	require.NotContains(t, r.accounts.keys, a.ReplacementEnrollKeyID)
	require.ElementsMatch(t, []string{a.InstanceID, a.ReplacementInstanceID}, r.driver.destroyed)
}

// A degraded aven with a replacement in existence is never re-keyed: that
// would delete the new Aven's peer and leave its instance running.
func TestReplace_ADegradedAvenWithAFailedReplacementIsNotRekeyed(t *testing.T) {
	r := newReplacementRig(t)
	r.deps.Health = nil
	a := r.replacing(t)
	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, ReplacementStateFailed, a.ReplacementState)
	a = degradeAven(t, r.e, r.deps, a, r.accounts.peers[a.PeerID], rekeyAfter+time.Minute)
	require.True(t, rekeyDue(r.deps, a), "the aven is otherwise due a re-key")

	r.tick(t)
	require.Equal(t, StateDegraded, current(t, r.e, a.ID).State)
	require.Empty(t, r.driver.rekeys)
}

func TestRequestReplace_RefusesWhatItCannotDo(t *testing.T) {
	r := newReplacementRig(t)
	a, _ := readyAven(t, r.e, r.accounts, r.deps)

	_, err := r.e.store.RequestReplace(scoped(), a.ID, a.Revision, a.Image)
	require.ErrorIs(t, err, ErrInvalid, "the image it already runs")
	_, err = r.e.store.RequestReplace(scoped(), a.ID, a.Revision, "")
	require.ErrorIs(t, err, ErrInvalid, "no image")
	_, err = r.e.store.RequestReplace(scoped(), a.ID, a.Revision+1, "v2")
	require.ErrorIs(t, err, ErrExists, "a stale revision")

	started, err := r.e.store.RequestReplace(scoped(), a.ID, a.Revision, "v2")
	require.NoError(t, err)
	_, err = r.e.store.RequestReplace(scoped(), a.ID, started.Revision, "v3")
	require.ErrorIs(t, err, ErrInvalid, "one already in progress")
	_, err = r.e.store.RetryReplacement(scoped(), a.ID, started.Revision)
	require.ErrorIs(t, err, ErrInvalid, "nothing failed to retry")
}

// replaceToCompletion drives a's requested replacement through every step,
// acting out the new Aven's enrollment and reports, and returns the result.
func (r *replacementRig) replaceToCompletion(t *testing.T, a Allocation) Allocation {
	t.Helper()
	r.tick(t)
	r.accounts.enroll(a.GroupID)
	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, ReplacementStateAdmitting, a.ReplacementState, a.ReplacementFailureReason)
	r.health.report(a.ReplacementPeerKey, a.RouteIDs, routetelemetry.StoredAvenHealth{ReadinessReported: true, ForwardingActive: true, ReportedAt: time.Now()})
	r.tick(t)
	r.tick(t)
	r.health.report(a.PeerKey, a.RouteIDs, routetelemetry.StoredAvenHealth{QuietReports: 2, ReportedAt: time.Now()})
	r.cutover.reached = r.cutover.online
	for range 3 {
		r.tick(t)
	}
	a = current(t, r.e, a.ID)
	require.Equal(t, "", a.ReplacementState, a.ReplacementFailureReason)
	return a
}

// A second replacement must launch an instance of its own: under the first
// replacement's correlation ID it would find the instance it is replacing,
// already running, and take it for the new one.
func TestReplace_EachReplacementLaunchesItsOwnInstance(t *testing.T) {
	r := newReplacementRig(t)
	a := r.replaceToCompletion(t, r.replacing(t))
	first := a.InstanceID

	_, err := r.e.store.RequestReplace(scoped(), a.ID, a.Revision, "v3")
	require.NoError(t, err)
	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, ReplacementStateEnrolling, a.ReplacementState, a.ReplacementFailureReason)
	require.NotEqual(t, first, a.ReplacementInstanceID, "the second replacement found the first one's instance")
}

// After a replacement, the instance of record was created under the
// replacement's correlation ID, and a re-key names that one: a driver checks
// the instance it restarts against it.
func TestReplace_ARekeyAfterAReplacementNamesTheNewInstancesCorrelation(t *testing.T) {
	r := newReplacementRig(t)
	a := r.replaceToCompletion(t, r.replacing(t))
	correlation := a.InstanceCorrelationID
	require.True(t, strings.HasPrefix(correlation, a.ID+"-r"), correlation)
	require.Equal(t, "karst-aven-"+correlation, a.InstanceID)

	degradeAven(t, r.e, r.deps, a, r.accounts.peers[a.PeerID], rekeyAfter+time.Minute)
	r.tick(t) // rekeying
	r.tick(t) // relaunch
	require.Len(t, r.driver.rekeys, 1)
	require.Equal(t, a.InstanceID, r.driver.rekeys[0].instanceID)
	require.Equal(t, correlation, r.driver.rekeys[0].allocationID)
}
