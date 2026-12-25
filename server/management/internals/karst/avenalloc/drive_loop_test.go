// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package avenalloc

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
	"github.com/netbirdio/netbird/management/internals/karst/node"
	"github.com/netbirdio/netbird/management/server/activity"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/management/domain"
	"github.com/netbirdio/netbird/shared/management/status"
)

// fakeAccounts is an in-memory account manager: groups with members, peers,
// routes and aven keys, enough to watch the worker create and remove each.
type fakeAccounts struct {
	groups      map[string]*types.Group
	peers       map[string]*nbpeer.Peer
	routes      map[route.ID]*route.Route
	keys        map[string]string // key id -> group id
	nextID      int
	mintErr     error
	createdRtes []*route.Route
	initiators  map[string]bool
}

func newFakeAccounts() *fakeAccounts {
	return &fakeAccounts{groups: map[string]*types.Group{}, peers: map[string]*nbpeer.Peer{}, routes: map[route.ID]*route.Route{}, keys: map[string]string{}, initiators: map[string]bool{}}
}

func (f *fakeAccounts) id(prefix string) string {
	f.nextID++
	return fmt.Sprintf("%s%d", prefix, f.nextID)
}

func (f *fakeAccounts) seen(userID string) { f.initiators[userID] = true }

func (f *fakeAccounts) GetGroup(_ context.Context, _, groupID, userID string) (*types.Group, error) {
	f.seen(userID)
	g, ok := f.groups[groupID]
	if !ok {
		return nil, status.Errorf(status.NotFound, "group not found")
	}
	return g, nil
}

func (f *fakeAccounts) CreateGroup(_ context.Context, _, userID string, g *types.Group) error {
	f.seen(userID)
	f.groups[g.ID] = g
	return nil
}

func (f *fakeAccounts) DeleteGroup(_ context.Context, _, userID, groupID string) error {
	f.seen(userID)
	if _, ok := f.groups[groupID]; !ok {
		return status.Errorf(status.NotFound, "group not found")
	}
	for _, r := range f.routes {
		for _, g := range r.PeerGroups {
			if g == groupID {
				return errors.New("group is linked to a route")
			}
		}
	}
	delete(f.groups, groupID)
	return nil
}

func (f *fakeAccounts) GetPeer(_ context.Context, _, peerID, userID string) (*nbpeer.Peer, error) {
	f.seen(userID)
	p, ok := f.peers[peerID]
	if !ok {
		return nil, status.Errorf(status.NotFound, "peer not found")
	}
	return p, nil
}

func (f *fakeAccounts) DeletePeer(_ context.Context, _, peerID, userID string) error {
	f.seen(userID)
	if _, ok := f.peers[peerID]; !ok {
		return status.Errorf(status.NotFound, "peer not found")
	}
	delete(f.peers, peerID)
	for _, g := range f.groups {
		kept := g.Peers[:0]
		for _, id := range g.Peers {
			if id != peerID {
				kept = append(kept, id)
			}
		}
		g.Peers = kept
	}
	return nil
}

func (f *fakeAccounts) ListRoutes(_ context.Context, _, userID string) ([]*route.Route, error) {
	f.seen(userID)
	var out []*route.Route
	for _, r := range f.routes {
		out = append(out, r)
	}
	return out, nil
}

func (f *fakeAccounts) CreateRoute(_ context.Context, _ string, prefix netip.Prefix, networkType route.NetworkType, _ domain.List, peerID string, peerGroupIDs []string, description string, netID route.NetID, masquerade bool, metric int, groups, acgs []string, enabled bool, userID string, keepRoute bool, skipAutoApply bool, _ string, _ string) (*route.Route, error) {
	f.seen(userID)
	// Hold the allocator to what control's route projection accepts: a CIDR
	// route's NetworkType must name its prefix's address family.
	if !(networkType == route.IPv4Network && prefix.Addr().Is4() || networkType == route.IPv6Network && prefix.Addr().Is6()) {
		return nil, fmt.Errorf("fake: route %s has network type %v", prefix, networkType)
	}
	r := &route.Route{ID: route.ID(f.id("route-")), Network: prefix, NetworkType: networkType, Peer: peerID, PeerGroups: peerGroupIDs, Description: description, NetID: netID, Masquerade: masquerade, Metric: metric, Groups: groups, AccessControlGroups: acgs, Enabled: enabled, KeepRoute: keepRoute, SkipAutoApply: skipAutoApply}
	f.routes[r.ID] = r
	f.createdRtes = append(f.createdRtes, r)
	return r, nil
}

func (f *fakeAccounts) DeleteRoute(_ context.Context, _ string, routeID route.ID, userID string) error {
	f.seen(userID)
	if _, ok := f.routes[routeID]; !ok {
		return status.Errorf(status.NotFound, "route not found")
	}
	delete(f.routes, routeID)
	return nil
}

func (f *fakeAccounts) MintAvenEnrollKey(_ context.Context, _, _, groupID string, _ time.Duration) (string, string, error) {
	if f.mintErr != nil {
		return "", "", f.mintErr
	}
	if _, ok := f.groups[groupID]; !ok {
		return "", "", errors.New("group must exist before its key")
	}
	id := f.id("key-")
	f.keys[id] = groupID
	return "SECRET-" + id, id, nil
}

func (f *fakeAccounts) DeleteAvenEnrollKey(_ context.Context, _, keyID string) error {
	delete(f.keys, keyID)
	return nil
}

// enroll simulates the launched node redeeming its key: one Linux peer joins
// the allocation's group.
func (f *fakeAccounts) enroll(groupID string) string {
	id := f.id("peer-")
	f.peers[id] = &nbpeer.Peer{ID: id, Key: "key-" + id, Meta: nbpeer.PeerSystemMeta{GoOS: "linux"}, CreatedAt: time.Now().UTC(), Status: &nbpeer.PeerStatus{Connected: true, LastSeen: time.Now().UTC()}}
	f.groups[groupID].Peers = append(f.groups[groupID].Peers, id)
	return id
}

// fakeSessions reports Karst control-channel sessions from the fake peers'
// Status, so a test can say "online" or "offline since" in one place. The
// production worker never reads Status itself: karstd never updates it.
type fakeSessions struct{ accounts *fakeAccounts }

func (f fakeSessions) peerByKey(handle string) *nbpeer.Peer {
	for _, p := range f.accounts.peers {
		if p.Key == handle {
			return p
		}
	}
	return nil
}

func (f fakeSessions) ConnectedHandles(handles []string) (map[string]struct{}, error) {
	connected := map[string]struct{}{}
	for _, h := range handles {
		if p := f.peerByKey(h); p != nil && p.Status != nil && p.Status.Connected {
			connected[h] = struct{}{}
		}
	}
	return connected, nil
}

func (f fakeSessions) SessionsForHandles(handles []string, _ int) ([]node.DeviceSession, error) {
	var sessions []node.DeviceSession
	for _, h := range handles {
		if p := f.peerByKey(h); p != nil && p.Status != nil && !p.Status.LastSeen.IsZero() {
			ended := p.Status.LastSeen
			sessions = append(sessions, node.DeviceSession{Handle: h, StartedAt: ended.Add(-time.Hour), LastSeenAt: ended, EndedAt: &ended})
		}
	}
	return sessions, nil
}

type fakeDriver struct {
	createErr  error
	nameErr    error
	requests   []infraprovision.CreateRequest
	drained    []string
	destroyed  []string
	destroyErr error
	instanceID string
	rekeys     []rekeyCall
	rekeyErr   error
	// booted is what each instance reports as the reason its last start
	// of karstd failed (#777), by instance ID; bootErr fails the read.
	booted  map[string]string
	bootErr error
}

func (d *fakeDriver) BootFailure(_ context.Context, instanceID string) (string, error) {
	return d.booted[instanceID], d.bootErr
}

// bootFails has instanceID report reason as why karstd did not start.
func (d *fakeDriver) bootFails(instanceID, reason string) {
	if d.booted == nil {
		d.booted = map[string]string{}
	}
	d.booted[instanceID] = reason
}

type rekeyCall struct {
	instanceID, allocationID string
	req                      infraprovision.CreateRequest
}

func (d *fakeDriver) Rekey(_ context.Context, instanceID, allocationID string, req infraprovision.CreateRequest) (infraprovision.Instance, error) {
	d.rekeys = append(d.rekeys, rekeyCall{instanceID, allocationID, req})
	if d.rekeyErr != nil {
		return infraprovision.Instance{}, d.rekeyErr
	}
	return infraprovision.Instance{ID: instanceID}, nil
}

// plainDriver hides fakeDriver's Rekey: a driver that cannot re-key.
type plainDriver struct{ infraprovision.Driver }

func (d *fakeDriver) Create(_ context.Context, allocationID string, req infraprovision.CreateRequest) (infraprovision.Instance, error) {
	d.requests = append(d.requests, req)
	if d.createErr != nil {
		return infraprovision.Instance{}, d.createErr
	}
	d.instanceID = "karst-aven-" + allocationID
	return infraprovision.Instance{ID: d.instanceID}, nil
}

func (d *fakeDriver) TLSServerName(context.Context, string) (string, error) { return "", d.nameErr }

func (d *fakeDriver) Drain(_ context.Context, id string) error {
	d.drained = append(d.drained, id)
	return nil
}

func (d *fakeDriver) Destroy(_ context.Context, id string) (string, error) {
	d.destroyed = append(d.destroyed, id)
	return "", d.destroyErr
}

type fakeConnections struct{ driver infraprovision.Driver }

func (c fakeConnections) ActuationDriver(context.Context, string, string) (infraprovision.Driver, error) {
	return c.driver, nil
}

func testDeps(accounts *fakeAccounts, driver *fakeDriver) Deps {
	return Deps{
		InfraConnections: fakeConnections{driver: driver},
		Accounts:         accounts,
		Sessions:         fakeSessions{accounts},
		ControlAPIBase:   "https://control.example:33073/api",
		ServerKEMPin:     []byte{0xaa, 0xbb},
		ServerVerifyPin:  []byte{0xcc},
		RelayCAPEM:       "-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n",
	}
}

func current(t *testing.T, e env, id string) Allocation {
	t.Helper()
	a, err := e.store.Get(scoped(), id)
	require.NoError(t, err)
	return *a
}

func tick(t *testing.T, e env, deps Deps) {
	t.Helper()
	require.NoError(t, Tick(context.Background(), e.store, deps))
}

func decodeInvitation(t *testing.T, invitation string) map[string]any {
	t.Helper()
	encoded, ok := strings.CutPrefix(invitation, "karst-invite-v1:")
	require.True(t, ok, "invitation has the karst-invite-v1 prefix")
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	require.NoError(t, err)
	var payload map[string]any
	require.NoError(t, json.Unmarshal(raw, &payload))
	return payload
}

// The whole lifecycle the issue's exit criteria describe: create, enroll,
// offer routes; then destroy, leaving no group, key, peer, route or instance.
func TestLifecycle_ExitAndSubnetAvenComesUpAndTearsDownCleanly(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	draft := e.draft()
	draft.Subnets = []string{"10.20.0.0/16"}
	created, err := e.store.Create(scoped(), draft)
	require.NoError(t, err)

	tick(t, e, deps)
	a := current(t, e, created.ID)
	require.Equal(t, StateProvisioning, a.State, a.FailureReason)
	require.Contains(t, accounts.groups, a.GroupID, "the aven's group exists")
	require.Equal(t, map[string]string{a.EnrollKeyID: a.GroupID}, accounts.keys, "one key, bound to that group")
	require.Equal(t, driver.instanceID, a.InstanceID)
	require.Len(t, driver.requests, 1)
	req := driver.requests[0]
	require.Equal(t, infraprovision.WorkloadAven, req.Workload)
	require.Equal(t, draft.Image, req.Image)
	payload := decodeInvitation(t, req.Invitation)
	require.Equal(t, "https://control.example:33073", payload["server"])
	require.Equal(t, "aabb", payload["server_kem_pin"])
	require.Equal(t, "SECRET-"+a.EnrollKeyID, payload["setup_key"])
	require.Equal(t, deps.RelayCAPEM, payload["relay_ca"])

	tick(t, e, deps)
	require.Equal(t, StateProvisioning, current(t, e, created.ID).State, "nothing enrolled yet: keep waiting")

	peerID := accounts.enroll(a.GroupID)
	tick(t, e, deps)
	a = current(t, e, created.ID)
	require.Equal(t, StateRouting, a.State, a.FailureReason)
	require.Equal(t, peerID, a.PeerID)

	tick(t, e, deps)
	a = current(t, e, created.ID)
	require.Equal(t, StateReady, a.State, a.FailureReason)
	require.Len(t, a.RouteIDs, 2)
	require.Len(t, accounts.createdRtes, 2)
	byPrefix := map[string]*route.Route{}
	for _, r := range accounts.createdRtes {
		byPrefix[r.Network.String()] = r
		require.Equal(t, []string{a.GroupID}, r.PeerGroups)
		require.Equal(t, []string{e.groupID}, r.Groups, "offered to the permitted groups")
		require.Equal(t, []string{e.groupID}, r.AccessControlGroups)
		require.True(t, r.Masquerade)
		require.True(t, r.Enabled)
		require.Equal(t, route.IPv4Network, r.NetworkType)
	}
	require.True(t, byPrefix["0.0.0.0/0"].SkipAutoApply, "an exit always waits for client consent")
	require.False(t, byPrefix["10.20.0.0/16"].SkipAutoApply, "a subnet route applies when offered")

	_, err = e.store.RequestDeprovision(scoped(), a.ID, a.Revision)
	require.NoError(t, err)
	tick(t, e, deps)
	a = current(t, e, created.ID)
	require.Equal(t, StateDeprovisioning, a.State, a.FailureReason)
	require.Empty(t, accounts.routes, "routes are withdrawn first")
	require.Empty(t, accounts.keys)
	require.Empty(t, accounts.peers)
	require.Empty(t, driver.destroyed, "compute is not touched until the routes and peer are gone")

	tick(t, e, deps)
	a = current(t, e, created.ID)
	require.Equal(t, StateDeprovisioned, a.State, a.FailureReason)
	require.Equal(t, []string{driver.instanceID}, driver.drained)
	require.Equal(t, []string{driver.instanceID}, driver.destroyed)
	require.Empty(t, accounts.groups, "nothing left behind")
	require.Equal(t, map[string]bool{activity.SystemInitiator: true}, accounts.initiators, "every call is system-initiated")
}

func TestProvision_ALaunchFailureDeletesTheMintedKey(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{createErr: errors.New("an aven needs EC2 capacity")}
	created, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)

	tick(t, e, testDeps(accounts, driver))
	a := current(t, e, created.ID)
	require.Equal(t, StateFailed, a.State)
	require.Equal(t, StateRequested, a.FailedStep)
	require.Contains(t, a.FailureReason, "EC2 capacity")
	require.Empty(t, accounts.keys, "no live credential outlives a failed launch")

	// Teardown of the failed allocation still removes the group.
	_, err = e.store.RequestDeprovision(scoped(), a.ID, a.Revision)
	require.NoError(t, err)
	tick(t, e, testDeps(accounts, driver))
	tick(t, e, testDeps(accounts, driver))
	require.Equal(t, StateDeprovisioned, current(t, e, created.ID).State)
	require.Empty(t, accounts.groups)
	require.Empty(t, driver.destroyed, "nothing was launched, so nothing is destroyed")
}

func TestProvision_FailsClosedWithoutAControlAPIBase(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	deps.ControlAPIBase = ""
	created, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)

	tick(t, e, deps)
	a := current(t, e, created.ID)
	require.Equal(t, StateFailed, a.State)
	require.Contains(t, a.FailureReason, "CONTROL_API_BASE")
	require.Empty(t, driver.requests, "no instance launched without a server to enroll against")
	require.Empty(t, accounts.keys)
}

func TestEnroll_FailsFastOnADriverReportedLaunchFailure(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	created, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)
	tick(t, e, deps)

	driver.nameErr = errors.New("stack karst-aven-x is ROLLBACK_COMPLETE")
	tick(t, e, deps)
	a := current(t, e, created.ID)
	require.Equal(t, StateFailed, a.State)
	require.Equal(t, StateProvisioning, a.FailedStep)
	require.Contains(t, a.FailureReason, "ROLLBACK_COMPLETE")
}

func TestEnroll_RefusesAGroupWithMoreThanOnePeer(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	created, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)
	tick(t, e, deps)
	a := current(t, e, created.ID)

	accounts.enroll(a.GroupID)
	accounts.enroll(a.GroupID)
	tick(t, e, deps)
	a = current(t, e, created.ID)
	require.Equal(t, StateFailed, a.State)
	require.Contains(t, a.FailureReason, "2 peers")
	require.Empty(t, accounts.createdRtes, "no route is offered through an ambiguous identity")

	// An administrator's own device, added to the group by hand, survives
	// teardown; the instance's enrollments do not.
	adminDevice := "laptop"
	accounts.peers[adminDevice] = &nbpeer.Peer{ID: adminDevice, UserID: "alice", CreatedAt: time.Now().Add(-time.Hour)}
	accounts.groups[a.GroupID].Peers = append(accounts.groups[a.GroupID].Peers, adminDevice)

	_, err = e.store.RequestDeprovision(scoped(), a.ID, a.Revision)
	require.NoError(t, err)
	tick(t, e, deps)
	require.Len(t, accounts.peers, 1)
	require.Contains(t, accounts.peers, adminDevice)
}

func TestEnroll_TimesOutAnInstanceThatNeverEnrolls(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	created, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)
	tick(t, e, deps)

	require.NoError(t, e.db.Model(&Allocation{}).Where("id = ?", created.ID).Update("updated_at", time.Now().Add(-enrollTimeout-time.Minute)).Error)
	tick(t, e, deps)
	a := current(t, e, created.ID)
	require.Equal(t, StateFailed, a.State)
	require.Contains(t, a.FailureReason, "did not enroll")
}

// #777: an instance that cannot pull its image says why, and the allocation
// fails at once with that reason instead of after the enroll window.
func TestEnroll_FailsFastWhenTheInstanceCannotPullItsImage(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	created, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)
	tick(t, e, deps)
	a := current(t, e, created.ID)
	require.Equal(t, StateProvisioning, a.State)

	driver.bootFails(a.InstanceID, "could not pull ghcr.io/karst-net/karstd:v0.0.0-does-not-exist: manifest unknown")
	tick(t, e, deps)
	a = current(t, e, created.ID)
	require.Equal(t, StateFailed, a.State)
	require.Equal(t, StateProvisioning, a.FailedStep)
	require.Contains(t, a.FailureReason, "could not start karstd")
	require.Contains(t, a.FailureReason, "ghcr.io/karst-net/karstd:v0.0.0-does-not-exist: manifest unknown")
	require.NotContains(t, a.FailureReason, "did not enroll")
}

// A failure the instance's own retries may get past, such as a registry
// throttling it, fails nothing early; if the window runs out anyway, the
// timeout says what the instance last reported.
func TestEnroll_WaitsOutAPassingBootFailureAndNamesItOnTimeout(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	created, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)
	tick(t, e, deps)
	a := current(t, e, created.ID)

	reason := "could not pull ghcr.io/karst-net/karstd:v1: toomanyrequests: retry-after: 30s"
	driver.bootFails(a.InstanceID, reason)
	tick(t, e, deps)
	require.Equal(t, StateProvisioning, current(t, e, created.ID).State)

	require.NoError(t, e.db.Model(&Allocation{}).Where("id = ?", created.ID).Update("updated_at", time.Now().Add(-enrollTimeout-time.Minute)).Error)
	tick(t, e, deps)
	a = current(t, e, created.ID)
	require.Equal(t, StateFailed, a.State)
	require.Contains(t, a.FailureReason, "did not enroll")
	require.Contains(t, a.FailureReason, reason)
}

// An instance that started and enrolled is bound as before, and a driver
// whose report cannot be read leaves the enroll window to decide.
func TestEnroll_AnUnreadableBootReportChangesNothing(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{bootErr: errors.New("describe instance: throttled")}
	deps := testDeps(accounts, driver)
	created, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)
	tick(t, e, deps)
	tick(t, e, deps)
	require.Equal(t, StateProvisioning, current(t, e, created.ID).State)
	accounts.enroll(current(t, e, created.ID).GroupID)
	tick(t, e, deps)
	require.Equal(t, StateRouting, current(t, e, created.ID).State)
}

func TestBootFailure_IsEmptyForADriverThatCannotReport(t *testing.T) {
	driver := &fakeDriver{}
	driver.bootFails("i-1", "could not pull x: manifest unknown")
	require.Equal(t, "could not pull x: manifest unknown", bootFailure(context.Background(), driver, "a", "i-1"))
	require.Empty(t, bootFailure(context.Background(), plainDriver{driver}, "a", "i-1"))
	require.Empty(t, bootFailure(context.Background(), driver, "a", ""))
}

// readyThenRevoked drives a fresh allocation to ready, requests its
// deprovisioning and runs the revoke step, leaving it in deprovisioning.
func readyThenRevoked(t *testing.T, e env, accounts *fakeAccounts, deps Deps) Allocation {
	t.Helper()
	created, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)
	tick(t, e, deps)
	accounts.enroll(current(t, e, created.ID).GroupID)
	tick(t, e, deps)
	tick(t, e, deps)
	a := current(t, e, created.ID)
	require.Equal(t, StateReady, a.State, a.FailureReason)
	_, err = e.store.RequestDeprovision(scoped(), a.ID, a.Revision)
	require.NoError(t, err)
	tick(t, e, deps)
	a = current(t, e, created.ID)
	require.Equal(t, StateDeprovisioning, a.State, a.FailureReason)
	return a
}

// GitHub issue #611: a stack still deleting when the driver's own wait runs
// out is waited on, not failed, and the teardown finishes once it is gone.
func TestDeprovision_WaitsOutADeletionStillInProgress(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	a := readyThenRevoked(t, e, accounts, deps)

	driver.destroyErr = fmt.Errorf("stack %s is DELETE_IN_PROGRESS after 2m0s: %w", driver.instanceID, infraprovision.ErrStillDeleting)
	tick(t, e, deps)
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateDeprovisioning, a.State, "still deleting is not a failure: %s", a.FailureReason)
	require.Contains(t, accounts.groups, a.GroupID, "the group goes only once the instance is gone")
	require.Len(t, driver.destroyed, 2, "Destroy is called again on each tick")

	driver.destroyErr = nil
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateDeprovisioned, a.State, a.FailureReason)
	require.Empty(t, accounts.groups)
}

// A deletion that is still in progress long past DeletionTimeout is stuck,
// and fails the allocation with the driver's own reason.
func TestDeprovision_FailsADeletionStuckPastTheTimeout(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	a := readyThenRevoked(t, e, accounts, deps)

	driver.destroyErr = fmt.Errorf("stack %s is DELETE_IN_PROGRESS after 2m0s: %w", driver.instanceID, infraprovision.ErrStillDeleting)
	require.NoError(t, e.db.Model(&Allocation{}).Where("id = ?", a.ID).Update("updated_at", time.Now().Add(-infraprovision.DeletionTimeout-time.Minute)).Error)
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateFailed, a.State)
	require.Contains(t, a.FailureReason, "DELETE_IN_PROGRESS")
}

func TestRoute_IsIdempotentAcrossACrashBeforeTheTransition(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	created, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)
	tick(t, e, deps)
	accounts.enroll(current(t, e, created.ID).GroupID)
	tick(t, e, deps)

	a := current(t, e, created.ID)
	// A previous attempt created the route, then crashed before recording it.
	_, err = accounts.CreateRoute(context.Background(), "a", netip.MustParsePrefix("0.0.0.0/0"), route.IPv4Network, nil, "", []string{a.GroupID}, "", "x", true, routeMetric, nil, nil, true, activity.SystemInitiator, false, true, "", "")
	require.NoError(t, err)
	tick(t, e, deps)
	a = current(t, e, created.ID)
	require.Equal(t, StateReady, a.State)
	require.Len(t, accounts.routes, 1, "the existing route is adopted, not duplicated")
}

func TestNetIDIsBoundedAndClientFriendly(t *testing.T) {
	require.Equal(t, route.NetID("aven-us-west"), netID(Allocation{Name: "US West"}))
	require.Equal(t, route.NetID("aven-denver-co"), netID(Allocation{Name: "Denver / CO!"}))
	long := netID(Allocation{Name: strings.Repeat("x", 80)})
	require.Len(t, string(long), route.MaxNetIDChar)
}

func TestPrefixNetworkType(t *testing.T) {
	for prefix, want := range map[string]route.NetworkType{
		"0.0.0.0/0":    route.IPv4Network,
		"10.20.0.0/16": route.IPv4Network,
		"::/0":         route.IPv6Network,
		"fd00::/8":     route.IPv6Network,
	} {
		require.Equal(t, want, prefixNetworkType(netip.MustParsePrefix(prefix)), prefix)
	}
}

// readyAven brings one allocation to ready and returns it with its peer.
func readyAven(t *testing.T, e env, accounts *fakeAccounts, deps Deps) (Allocation, *nbpeer.Peer) {
	t.Helper()
	created, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)
	tick(t, e, deps)
	peerID := accounts.enroll(current(t, e, created.ID).GroupID)
	tick(t, e, deps)
	tick(t, e, deps)
	a := current(t, e, created.ID)
	require.Equal(t, StateReady, a.State, a.FailureReason)
	return a, accounts.peers[peerID]
}

// GitHub issue #606: an aven whose peer stays away is degraded rather than
// left reporting ready, and recovers to ready when the peer reconnects,
// with its routes untouched throughout.
func TestHealth_AnAvenOfflinePastTheThresholdIsDegradedUntilItReconnects(t *testing.T) {
	e := fixture(t)
	accounts := newFakeAccounts()
	deps := testDeps(accounts, &fakeDriver{})
	a, peer := readyAven(t, e, accounts, deps)

	tick(t, e, deps)
	require.Equal(t, StateReady, current(t, e, a.ID).State, "connected: stays ready")

	peer.Status = &nbpeer.PeerStatus{Connected: false, LastSeen: time.Now().UTC().Add(-offlineThreshold / 2)}
	tick(t, e, deps)
	require.Equal(t, StateReady, current(t, e, a.ID).State, "a short drop is ridden out")

	peer.Status.LastSeen = time.Now().UTC().Add(-offlineThreshold - time.Minute)
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateDegraded, a.State)
	require.Contains(t, a.FailureReason, "offline since", "the console shows why")
	require.Len(t, accounts.routes, 1, "routes stay so a recovered aven carries traffic at once")

	var history []AllocationHistory
	require.NoError(t, e.db.Where("allocation_id = ? AND to_state = ?", a.ID, StateDegraded).Find(&history).Error)
	require.Len(t, history, 1)
	require.Contains(t, history[0].Reason, "offline since")
	require.Contains(t, history[0].Reason, "#606")

	peer.Status.LastSeen = time.Now().UTC()
	tick(t, e, deps)
	require.Equal(t, StateDegraded, current(t, e, a.ID).State, "recently seen is not enough: only a connected peer recovers")

	peer.Status.Connected = true
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateReady, a.State)
	require.Empty(t, a.FailureReason)
}

func TestHealth_AnAvenWhosePeerWasDeletedIsDegraded(t *testing.T) {
	e := fixture(t)
	accounts := newFakeAccounts()
	deps := testDeps(accounts, &fakeDriver{})
	a, peer := readyAven(t, e, accounts, deps)
	delete(accounts.peers, peer.ID)

	tick(t, e, deps)
	require.Equal(t, StateDegraded, current(t, e, a.ID).State)
}

func TestHealth_ADegradedAvenCanBeDeprovisioned(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	a, peer := readyAven(t, e, accounts, deps)
	peer.Status = &nbpeer.PeerStatus{LastSeen: time.Now().UTC().Add(-time.Hour)}
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateDegraded, a.State)

	_, err := e.store.RequestDeprovision(scoped(), a.ID, a.Revision)
	require.NoError(t, err)
	tick(t, e, deps)
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateDeprovisioned, a.State, a.FailureReason)
	require.Empty(t, accounts.peers)
	require.Equal(t, []string{driver.instanceID}, driver.destroyed)
}

// degradeAven takes a ready aven's peer offline past offlineThreshold and
// ticks it into degraded, then backdates its entry into degraded by ago.
func degradeAven(t *testing.T, e env, deps Deps, a Allocation, peer *nbpeer.Peer, ago time.Duration) Allocation {
	t.Helper()
	peer.Status = &nbpeer.PeerStatus{LastSeen: time.Now().UTC().Add(-time.Hour)}
	tick(t, e, deps)
	require.Equal(t, StateDegraded, current(t, e, a.ID).State)
	require.NoError(t, e.db.Model(&Allocation{}).Where("id = ?", a.ID).Update("updated_at", time.Now().UTC().Add(-ago)).Error)
	return current(t, e, a.ID)
}

// ADR-0073: an aven degraded for rekeyAfter is re-keyed in place -- old
// peer and key gone, a fresh key in a new invitation handed to the driver,
// the new peer bound -- with its routes untouched throughout.
func TestRekey_ADegradedAvenIsRekeyedInPlaceAndReturnsToReady(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	a, peer := readyAven(t, e, accounts, deps)
	oldKey, oldRoutes := a.EnrollKeyID, a.RouteIDs

	a = degradeAven(t, e, deps, a, peer, rekeyAfter/2)
	tick(t, e, deps)
	require.Equal(t, StateDegraded, current(t, e, a.ID).State, "not degraded for long enough yet")

	degradeAven(t, e, deps, a, peer, rekeyAfter+time.Minute)
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateRekeying, a.State, a.FailureReason)
	require.Equal(t, 1, a.RekeyAttempts)
	require.Contains(t, a.FailureReason, "attempt 1 of 3")
	require.Empty(t, driver.rekeys, "the attempt starts on the next tick")

	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateRekeying, a.State, a.FailureReason)
	require.NotContains(t, accounts.peers, peer.ID, "the old peer is deleted before the restart")
	require.NotContains(t, accounts.keys, oldKey, "the spent key is deleted")
	require.NotEqual(t, oldKey, a.EnrollKeyID)
	require.Equal(t, map[string]string{a.EnrollKeyID: a.GroupID}, accounts.keys, "one fresh key, bound to the group")
	require.Empty(t, a.PeerID)
	require.NotNil(t, a.RekeyLaunchedAt)
	require.Len(t, driver.rekeys, 1)
	call := driver.rekeys[0]
	require.Equal(t, a.InstanceID, call.instanceID)
	require.Equal(t, a.ID, call.allocationID)
	require.Equal(t, a.Image, call.req.Image)
	require.Equal(t, "SECRET-"+a.EnrollKeyID, decodeInvitation(t, call.req.Invitation)["setup_key"])

	tick(t, e, deps)
	require.Len(t, driver.rekeys, 1, "a launched attempt waits; it is not relaunched")
	require.Equal(t, StateRekeying, current(t, e, a.ID).State)

	newPeer := accounts.enroll(a.GroupID)
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateReady, a.State, a.FailureReason)
	require.Equal(t, newPeer, a.PeerID)
	require.Nil(t, a.RekeyLaunchedAt)
	require.Empty(t, a.FailureReason)
	require.Equal(t, oldRoutes, a.RouteIDs, "the routes, and so every client's exit choice, survive")
	require.Len(t, accounts.routes, 1)
	require.Equal(t, map[string]bool{activity.SystemInitiator: true}, accounts.initiators)

	// Ready for an hour: the attempt count starts over.
	require.NoError(t, e.db.Model(&Allocation{}).Where("id = ?", a.ID).Update("updated_at", time.Now().UTC().Add(-rekeyAttemptsResetAfter-time.Minute)).Error)
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateReady, a.State)
	require.Zero(t, a.RekeyAttempts)
}

func TestRekey_WaitsOutControlsOwnStartup(t *testing.T) {
	e := fixture(t)
	accounts := newFakeAccounts()
	deps := testDeps(accounts, &fakeDriver{})
	a, peer := readyAven(t, e, accounts, deps)
	deps.StartedAt = time.Now()
	degradeAven(t, e, deps, a, peer, rekeyAfter+time.Minute)
	tick(t, e, deps)
	require.Equal(t, StateDegraded, current(t, e, a.ID).State, "every peer looks gone until it reconnects to a new control process")
}

func TestRekey_GivesUpAfterMaxAttempts(t *testing.T) {
	e := fixture(t)
	accounts := newFakeAccounts()
	deps := testDeps(accounts, &fakeDriver{})
	a, peer := readyAven(t, e, accounts, deps)
	require.NoError(t, e.db.Model(&Allocation{}).Where("id = ?", a.ID).Update("rekey_attempts", maxRekeyAttempts).Error)
	degradeAven(t, e, deps, a, peer, rekeyAfter+time.Minute)
	tick(t, e, deps)
	require.Equal(t, StateDegraded, current(t, e, a.ID).State)
}

// An attempt whose instance never enrolls ends back in degraded with no
// peer bound, and that still counts as gone, so the next attempt follows.
func TestRekey_AnAttemptThatNeverEnrollsIsRetried(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	a, peer := readyAven(t, e, accounts, deps)
	degradeAven(t, e, deps, a, peer, rekeyAfter+time.Minute)
	tick(t, e, deps)
	tick(t, e, deps)
	require.NoError(t, e.db.Model(&Allocation{}).Where("id = ?", a.ID).Update("rekey_launched_at", time.Now().UTC().Add(-enrollTimeout-time.Minute)).Error)
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateDegraded, a.State)
	require.Contains(t, a.FailureReason, "attempt 1 of 3 failed")
	require.Contains(t, a.FailureReason, "did not enroll")
	require.Nil(t, a.RekeyLaunchedAt)

	require.NoError(t, e.db.Model(&Allocation{}).Where("id = ?", a.ID).Update("updated_at", time.Now().UTC().Add(-rekeyAfter-time.Minute)).Error)
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateRekeying, a.State, a.FailureReason)
	require.Equal(t, 2, a.RekeyAttempts)
}

// #777 on the re-key path: a reboot whose pull fails for good ends the
// attempt at once, with the reason.
func TestRekey_AnInstanceThatCannotPullEndsTheAttemptAtOnce(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	a, peer := readyAven(t, e, accounts, deps)
	degradeAven(t, e, deps, a, peer, rekeyAfter+time.Minute)
	tick(t, e, deps)
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateRekeying, a.State, a.FailureReason)
	require.NotNil(t, a.RekeyLaunchedAt)

	driver.bootFails(a.InstanceID, "could not pull ghcr.io/karst-net/karstd:v1: unauthorized: authentication required")
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateDegraded, a.State)
	require.Contains(t, a.FailureReason, "attempt 1 of 3 failed")
	require.Contains(t, a.FailureReason, "the re-keyed instance could not start karstd")
	require.Contains(t, a.FailureReason, "unauthorized")
}

func TestRekey_ADriverFailureDeletesTheFreshKey(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	a, peer := readyAven(t, e, accounts, deps)
	driver.rekeyErr = errors.New("service gone")
	degradeAven(t, e, deps, a, peer, rekeyAfter+time.Minute)
	tick(t, e, deps)
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateDegraded, a.State)
	require.Contains(t, a.FailureReason, "service gone")
	require.Empty(t, accounts.keys, "no live credential is left behind")
}

func TestRekey_ADriverThatCannotRekeySaysSoOnce(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	a, peer := readyAven(t, e, accounts, deps)
	deps.InfraConnections = fakeConnections{driver: plainDriver{driver}}
	a = degradeAven(t, e, deps, a, peer, rekeyAfter+time.Minute)
	tick(t, e, deps)
	got := current(t, e, a.ID)
	require.Equal(t, StateDegraded, got.State)
	require.Contains(t, got.FailureReason, infraprovision.ErrRekeyUnsupported.Error())
	require.WithinDuration(t, a.UpdatedAt, got.UpdatedAt, time.Second, "noting the reason does not restart the degraded clock")
	tick(t, e, deps)
	require.Equal(t, got.Revision, current(t, e, a.ID).Revision, "recorded once")
}

func TestRekey_ARekeyingAvenCanBeDeprovisioned(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	a, peer := readyAven(t, e, accounts, deps)
	degradeAven(t, e, deps, a, peer, rekeyAfter+time.Minute)
	tick(t, e, deps)
	tick(t, e, deps)
	accounts.enroll(current(t, e, a.ID).GroupID)
	a = current(t, e, a.ID)
	require.Equal(t, StateRekeying, a.State)
	_, err := e.store.RequestDeprovision(scoped(), a.ID, a.Revision)
	require.NoError(t, err)
	tick(t, e, deps)
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateDeprovisioned, a.State, a.FailureReason)
	require.Empty(t, accounts.peers, "a peer that enrolled mid-attempt is removed too")
	require.Empty(t, accounts.keys)
}

// Found live on rc.69: karstd never touches the peer row's Status, so it
// reads disconnected, last seen at enrollment, for as long as the aven runs.
// Judged by Status, every healthy aven was degraded five minutes after
// enrolling and re-keyed ten minutes later. Its control-channel session is
// what says it is online.
func TestHealth_AnAvenWithALiveControlSessionStaysReadyWhateverItsPeerStatusSays(t *testing.T) {
	e := fixture(t)
	nodes, err := node.NewStore(e.db)
	require.NoError(t, err)
	accounts := newFakeAccounts()
	deps := testDeps(accounts, &fakeDriver{})
	deps.Sessions = nodes
	a, peer := readyAven(t, e, accounts, deps)

	// Exactly what control held for the rc.69 aven.
	enrolledAt := time.Now().UTC().Add(-time.Hour)
	peer.Status = &nbpeer.PeerStatus{Connected: false, LastSeen: enrolledAt}
	session, err := nodes.OpenSession(peer.Key, "203.0.113.7", enrolledAt)
	require.NoError(t, err)
	tick(t, e, deps)
	require.Equal(t, StateReady, current(t, e, a.ID).State, "its session is live")

	// The session ending is what takes it offline, timed from the end.
	require.NoError(t, nodes.CloseSession(session, time.Now().UTC().Add(-offlineThreshold/2)))
	tick(t, e, deps)
	require.Equal(t, StateReady, current(t, e, a.ID).State, "not offline for long enough yet")

	// CloseSession closes once; move the recorded end further back.
	longAgo := time.Now().UTC().Add(-offlineThreshold - time.Minute)
	require.NoError(t, e.db.Model(&node.DeviceSession{}).Where("id = ?", session).Updates(map[string]any{"ended_at": longAgo, "last_seen_at": longAgo}).Error)
	tick(t, e, deps)
	got := current(t, e, a.ID)
	require.Equal(t, StateDegraded, got.State)
	require.Contains(t, got.FailureReason, "offline since")

	// Reconnecting is a new session.
	_, err = nodes.OpenSession(peer.Key, "203.0.113.7", time.Now().UTC())
	require.NoError(t, err)
	tick(t, e, deps)
	require.Equal(t, StateReady, current(t, e, a.ID).State)
}

// Without a session store there is nothing to judge an aven by, and the
// worker must not call a healthy one offline.
func TestHealth_WithoutSessionsAnAvenIsNeverDegraded(t *testing.T) {
	e := fixture(t)
	accounts := newFakeAccounts()
	deps := testDeps(accounts, &fakeDriver{})
	deps.Sessions = nil
	a, peer := readyAven(t, e, accounts, deps)
	peer.Status = &nbpeer.PeerStatus{LastSeen: time.Now().UTC().Add(-time.Hour)}
	tick(t, e, deps)
	require.Equal(t, StateReady, current(t, e, a.ID).State)
}

// GitHub issue #771: once an allocation's cloud credentials are gone, every
// deprovision fails at the driver and the row is stuck in failed. Forget
// removes what control holds -- routes, key, peer, group -- without calling
// the driver, and leaves the row deprovisioned so it can be deleted.
func TestForget_RemovesControlStateWithoutCallingTheCloud(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	a := readyThenRevoked(t, e, accounts, deps)

	driver.destroyErr = errors.New("api error InvalidClientTokenId: The security token included in the request is invalid")
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateFailed, a.State)
	require.Contains(t, a.FailureReason, "InvalidClientTokenId")
	require.Contains(t, accounts.groups, a.GroupID)

	// A plain deprovision only fails again.
	_, err := e.store.RequestDeprovision(scoped(), a.ID, a.Revision)
	require.NoError(t, err)
	tick(t, e, deps)
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateFailed, a.State)
	require.False(t, a.CloudTeardownSkipped)
	calls := len(driver.destroyed)

	forgotten, err := e.store.RequestForget(scoped(), a.ID, a.Revision)
	require.NoError(t, err)
	require.Equal(t, StateRevoking, forgotten.State)
	require.True(t, forgotten.CloudTeardownSkipped)
	tick(t, e, deps)
	tick(t, e, deps)
	a = current(t, e, a.ID)
	require.Equal(t, StateDeprovisioned, a.State, a.FailureReason)
	require.True(t, a.CloudTeardownSkipped, "the row records that the cloud half was skipped")
	require.Len(t, driver.destroyed, calls, "forget never calls the driver")
	require.Empty(t, accounts.routes)
	require.Empty(t, accounts.keys)
	require.Empty(t, accounts.peers)
	require.Empty(t, accounts.groups)

	require.NoError(t, e.store.Delete(scoped(), a.ID, a.Revision))
	has, err := e.store.HasNonTerminalAllocations(context.Background(), a.AccountID, a.InfraConnectionID)
	require.NoError(t, err)
	require.False(t, has, "the connection is free to delete")
}

// Forget is only for an allocation that has already failed; anything else
// goes through deprovision, which tears the cloud down too. A later plain
// deprovision of a forgotten-then-failed row calls the cloud again.
func TestForget_IsRefusedUnlessFailedAndClearedByADeprovision(t *testing.T) {
	e := fixture(t)
	accounts, driver := newFakeAccounts(), &fakeDriver{}
	deps := testDeps(accounts, driver)
	created, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)
	tick(t, e, deps)
	accounts.enroll(current(t, e, created.ID).GroupID)
	tick(t, e, deps)
	tick(t, e, deps)
	a := current(t, e, created.ID)
	require.Equal(t, StateReady, a.State)

	_, err = e.store.RequestForget(scoped(), a.ID, a.Revision)
	require.ErrorIs(t, err, ErrInvalid)
	_, err = e.store.RequestForget(scoped(), a.ID, a.Revision+1)
	require.ErrorIs(t, err, ErrExists)

	// Fail the control-side half of a forget, then deprovision normally.
	revoking, err := e.store.Transition(scoped(), a.ID, a.Revision, StateReady, StateRevoking, Progress{Reason: "test", SkipCloudTeardown: true})
	require.NoError(t, err)
	require.True(t, revoking.CloudTeardownSkipped)
	failed, err := e.store.Transition(scoped(), a.ID, revoking.Revision, StateRevoking, StateFailed, Progress{Reason: "list routes: boom"})
	require.NoError(t, err)
	deprovisioning, err := e.store.RequestDeprovision(scoped(), a.ID, failed.Revision)
	require.NoError(t, err)
	require.False(t, deprovisioning.CloudTeardownSkipped, "a plain deprovision tears the cloud down again")
	tick(t, e, deps)
	tick(t, e, deps)
	require.Equal(t, StateDeprovisioned, current(t, e, a.ID).State)
	require.Equal(t, []string{driver.instanceID}, driver.destroyed)
}
