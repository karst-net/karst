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
	"slices"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/karst/infraconnections"
	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
	"github.com/netbirdio/netbird/management/internals/karst/node"
	"github.com/netbirdio/netbird/management/server/activity"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/management/domain"
	"github.com/netbirdio/netbird/shared/management/status"
)

// Accounts is the slice of *server.DefaultAccountManager the worker drives an
// aven through. Every call is made as activity.SystemInitiator: the
// administrator authorized the allocation when they created it, and each
// step only ever touches the group, key, peer and routes that allocation
// owns.
type Accounts interface {
	GetGroup(ctx context.Context, accountID, groupID, userID string) (*types.Group, error)
	CreateGroup(ctx context.Context, accountID, userID string, newGroup *types.Group) error
	DeleteGroup(ctx context.Context, accountID, userID, groupID string) error
	GetPeer(ctx context.Context, accountID, peerID, userID string) (*nbpeer.Peer, error)
	DeletePeer(ctx context.Context, accountID, peerID, userID string) error
	ListRoutes(ctx context.Context, accountID, userID string) ([]*route.Route, error)
	CreateRoute(ctx context.Context, accountID string, prefix netip.Prefix, networkType route.NetworkType, domains domain.List, peerID string, peerGroupIDs []string, description string, netID route.NetID, masquerade bool, metric int, groups, accessControlGroupIDs []string, enabled bool, userID string, keepRoute bool, skipAutoApply bool, dnsZone string, pinnedEgressIP string) (*route.Route, error)
	DeleteRoute(ctx context.Context, accountID string, routeID route.ID, userID string) error
	MintAvenEnrollKey(ctx context.Context, accountID, allocationID, groupID string, expiresIn time.Duration) (secret, keyID string, err error)
	DeleteAvenEnrollKey(ctx context.Context, accountID, keyID string) error
}

// infraConnections is infraconnections.Store's ActuationDriver.
type infraConnections interface {
	ActuationDriver(ctx context.Context, id, location string) (infraprovision.Driver, error)
}

// enrollKeyExpiry is how long the launched instance has to redeem its key.
const enrollKeyExpiry = 15 * time.Minute

// enrollTimeout bounds the provisioning step: longer than enrollKeyExpiry,
// since an instance that has not enrolled by the time its key expires never
// will, plus slack for a slow image pull to finish failing.
const enrollTimeout = 20 * time.Minute

// offlineThreshold is how long a ready aven's peer may be disconnected before
// the allocation is degraded: long enough to ride out a task restart or a
// brief network drop, short enough that a stranded aven is noticed.
const offlineThreshold = 5 * time.Minute

// ADR-0073's re-key policy. rekeyAfter is how long an allocation stays
// degraded before it is re-keyed (with offlineThreshold, 15 minutes of
// absence); startupGrace keeps a freshly started control server from
// re-keying avens that simply have not reconnected to it yet;
// maxRekeyAttempts bounds attempts until the aven has been ready for
// rekeyAttemptsResetAfter.
const (
	rekeyAfter              = 10 * time.Minute
	startupGrace            = 10 * time.Minute
	maxRekeyAttempts        = 3
	rekeyAttemptsResetAfter = time.Hour
)

// routeMetric is every aven route's metric. A high number, as the demo's
// hand-made exit routes used: an aven's routes never outrank a route an
// administrator made deliberately.
const routeMetric = 9999

// Deps is everything the worker needs, wired once at boot.
type Deps struct {
	InfraConnections infraConnections
	Accounts         Accounts
	// ControlAPIBase is the control server's externally reachable API base
	// (KARST_ESTAVELLE_ALLOCATE_CONTROL_API_BASE, e.g.
	// "https://control.example/api"); the invitation's server is its
	// origin. Empty fails every allocation closed with a clear reason.
	ControlAPIBase string
	// ServerKEMPin/ServerVerifyPin are the control server's public pins,
	// as the console's own invitations carry them.
	ServerKEMPin    []byte
	ServerVerifyPin []byte
	// RelayCAPEM, when set, rides in every invitation as relay_ca so the
	// aven trusts a self-signed estavelle (KARST_ENROLLMENT_RELAY_CA_FILE).
	RelayCAPEM string
	// Sessions is how the worker knows whether an aven is online: Karst's
	// own record of control-channel sessions. Nil leaves every ready aven
	// ready, since there is nothing to judge it by.
	Sessions Sessions
	// StartedAt is when this control process began driving allocations;
	// RunWorker sets it. No aven is re-keyed within startupGrace of it.
	// Zero (tests calling Tick directly) means long ago.
	StartedAt time.Time

	// What a version replacement (#687) needs. Health and Retiring are
	// required: without them a replacement fails at its first step rather
	// than launching an instance it could never admit or cut over to.
	// Cutover and Devices, when set, let the confirm step see the advert
	// reach devices; Notify pushes an account's netmaps (the
	// AccountNotifier) when the old Aven is marked retiring and when it is
	// removed. ConfirmDeadline zero means DefaultReplaceConfirmDeadline.
	Health          avenHealth
	Retiring        avenRetirer
	Cutover         cutoverTracker
	Devices         AccountDevices
	Notify          func(accountID string)
	ConfirmDeadline time.Duration
}

// Sessions is the slice of node.Store the health check reads. karstd talks
// to control over the Karst control channel, never NetBird's gRPC Sync, so
// the peer row's Status (Connected, LastSeen) is set once at enrollment and
// never changes: it says nothing about whether an aven is online. A live
// control-channel session does. Sessions are keyed by the node's handle,
// which is its peer key.
type Sessions interface {
	ConnectedHandles(handles []string) (map[string]struct{}, error)
	SessionsForHandles(handles []string, limit int) ([]node.DeviceSession, error)
}

// RunWorker drives every pending aven allocation, across every account, one
// step per tick. Synchronous for the same reason as estavellealloc's worker:
// a driver call is slow and side-effecting, and two ticks must never overlap.
func RunWorker(ctx context.Context, store *Store, deps Deps, interval time.Duration, onError func(error)) {
	if deps.StartedAt.IsZero() {
		deps.StartedAt = time.Now()
	}
	tick := func() {
		if err := Tick(ctx, store, deps); err != nil {
			onError(err)
		}
	}
	tick()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			tick()
		}
	}
}

// Tick advances every pending allocation by one step.
func Tick(ctx context.Context, store *Store, deps Deps) error {
	pending, err := store.PendingAcrossAccounts(ctx)
	if err != nil {
		return err
	}
	for _, allocation := range pending {
		scoped := scopedContexts{
			alloc: WithAccount(ctx, allocation.AccountID),
			infra: infraconnections.WithAccount(ctx, allocation.AccountID),
			plain: ctx,
		}
		if err := driveOne(scoped, store, deps, allocation); err != nil {
			log.WithError(err).WithField("allocation_id", allocation.ID).Error("karst: aven allocation: drive step failed")
		}
	}
	return nil
}

type scopedContexts struct {
	alloc context.Context
	infra context.Context
	plain context.Context
}

func driveOne(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	switch allocation.State {
	case StateRequested:
		return provisionStep(ctx, store, deps, allocation)
	case StateProvisioning:
		return enrollStep(ctx, store, deps, allocation)
	case StateRouting:
		return routeStep(ctx, store, deps, allocation)
	case StateReady, StateDegraded:
		// A replacement in flight takes the place of the health watch: the
		// health watch could re-key, which deletes every enrolled peer in
		// the group, the new Aven's included.
		if allocation.State == StateReady && allocation.replacementInFlight() {
			return driveReplacement(ctx, store, deps, allocation)
		}
		return healthStep(ctx, store, deps, allocation)
	case StateRekeying:
		return rekeyStep(ctx, store, deps, allocation)
	case StateRevoking:
		return revokeStep(ctx, store, deps, allocation)
	case StateDeprovisioning:
		return deprovisionStep(ctx, store, deps, allocation)
	default:
		return fmt.Errorf("allocation %s: unrecognized state %q", allocation.ID, allocation.State)
	}
}

func isNotFound(err error) bool {
	s, ok := status.FromError(err)
	return ok && s.Type() == status.NotFound
}

// groupName is the aven's system-managed group's display name. It carries
// the allocation ID so two allocations with the same name never collide, and
// says what it is so nobody repurposes it by hand.
func groupName(allocation Allocation) string {
	return fmt.Sprintf("aven: %s (%s)", allocation.Name, allocation.ID)
}

// ensureGroup creates the allocation's group under its pre-assigned ID if it
// does not exist yet -- idempotent across a crash between create and record.
func ensureGroup(ctx context.Context, deps Deps, allocation Allocation) error {
	if _, err := deps.Accounts.GetGroup(ctx, allocation.AccountID, allocation.GroupID, activity.SystemInitiator); err == nil {
		return nil
	} else if !isNotFound(err) {
		return err
	}
	return deps.Accounts.CreateGroup(ctx, allocation.AccountID, activity.SystemInitiator, &types.Group{
		ID:     allocation.GroupID,
		Name:   groupName(allocation),
		Issued: types.GroupIssuedAPI,
	})
}

// Invitation builds the karst-invite-v1 string karstd's enroll_from_env
// redeems -- the same envelope the console's Add Device page builds
// client-side (web/console/src/views/setup.tsx), here built server-side
// because no browser is involved.
func Invitation(deps Deps, setupKey string) (string, error) {
	server := strings.TrimSuffix(strings.TrimRight(deps.ControlAPIBase, "/"), "/api")
	if server == "" {
		return "", errors.New("KARST_ESTAVELLE_ALLOCATE_CONTROL_API_BASE is not configured")
	}
	if len(deps.ServerKEMPin) == 0 || len(deps.ServerVerifyPin) == 0 {
		return "", errors.New("control server pins are not available")
	}
	payload := map[string]any{
		"server":                  server,
		"server_kem_pin":          fmt.Sprintf("%x", deps.ServerKEMPin),
		"server_verify_pin":       fmt.Sprintf("%x", deps.ServerVerifyPin),
		"control_minimum_version": 1,
		"setup_key":               setupKey,
	}
	if deps.RelayCAPEM != "" {
		payload["relay_ca"] = deps.RelayCAPEM
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return "karst-invite-v1:" + base64.RawURLEncoding.EncodeToString(encoded), nil
}

// provisionStep creates the group, mints the key, and launches the instance.
// A key minted on an attempt whose launch then fails is deleted before the
// allocation is failed, so a failure never leaves a live credential behind.
func provisionStep(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
	if err != nil {
		return failAllocation(ctx.alloc, store, allocation, err)
	}
	if err := ensureGroup(ctx.plain, deps, allocation); err != nil {
		return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("create aven group: %w", err))
	}
	secret, keyID, err := deps.Accounts.MintAvenEnrollKey(ctx.plain, allocation.AccountID, allocation.ID, allocation.GroupID, enrollKeyExpiry)
	if err != nil {
		return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("mint aven enroll key: %w", err))
	}
	invitation, err := Invitation(deps, secret)
	if err == nil {
		var instance infraprovision.Instance
		instance, err = driver.Create(ctx.infra, allocation.ID, infraprovision.CreateRequest{
			Workload:   infraprovision.WorkloadAven,
			Invitation: invitation,
			Image:      allocation.Image,
		})
		if err == nil {
			_, err = store.Transition(ctx.alloc, allocation.ID, allocation.Revision, StateRequested, StateProvisioning, Progress{
				Reason: "instance launched", EnrollKeyID: keyID, InstanceID: instance.ID,
			})
			return err
		}
	}
	if derr := deps.Accounts.DeleteAvenEnrollKey(ctx.plain, allocation.AccountID, keyID); derr != nil {
		log.WithError(derr).WithField("allocation_id", allocation.ID).Warn("karst: aven allocation: could not delete the unused enroll key")
	}
	return failAllocation(ctx.alloc, store, allocation, err)
}

// enrollStep waits for the launched node to enroll. The key admits exactly
// one peer into the allocation's group; that peer is bound to the allocation
// by ID, so a peer an administrator later adds to the group by hand is never
// mistaken for the aven.
func enrollStep(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
	if err != nil {
		return failAllocation(ctx.alloc, store, allocation, err)
	}
	// TLSServerName's value means nothing for an aven, but its error is the
	// driver's report that the launch itself failed (a stack in
	// CREATE_FAILED/ROLLBACK_COMPLETE), which must fail the allocation now
	// rather than after enrollTimeout.
	if _, err := driver.TLSServerName(ctx.infra, allocation.InstanceID); err != nil {
		return failAllocation(ctx.alloc, store, allocation, err)
	}
	// An instance that cannot pull its image, or read a secret, says so
	// (#777); when retrying cannot help, fail now with its reason.
	reported := bootFailure(ctx.infra, driver, allocation.ID, allocation.InstanceID)
	if infraprovision.BootFailureIsFinal(reported) {
		return failAllocation(ctx.alloc, store, allocation, bootFailed("the instance", reported))
	}
	// The allocation's egress address goes on the first instance before it
	// enrolls: where the driver keeps one (#688), the instance may have no
	// other way out to control. Until the window runs out a failure is
	// retried; after it, it is the reason the instance never enrolled.
	if _, err := attachEgress(ctx, store, driver, allocation, allocation.InstanceID, infraprovision.AllocationAddress); err != nil {
		// One the provider refused outright (#768) fails now, with its
		// reason, rather than as an enroll timeout 20 minutes later.
		if errors.Is(err, infraprovision.ErrRefused) || time.Since(allocation.UpdatedAt) > enrollTimeout {
			return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("give the instance its egress address: %w", err))
		}
		return err
	}
	group, err := deps.Accounts.GetGroup(ctx.plain, allocation.AccountID, allocation.GroupID, activity.SystemInitiator)
	if err != nil {
		return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("read aven group: %w", err))
	}
	switch len(group.Peers) {
	case 0:
		if time.Since(allocation.UpdatedAt) > enrollTimeout {
			return failAllocation(ctx.alloc, store, allocation, enrollTimedOut("the instance", reported))
		}
		return nil
	case 1:
	default:
		return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("the aven group has %d peers; only the instance's own enrollment may join it", len(group.Peers)))
	}
	peer, err := deps.Accounts.GetPeer(ctx.plain, allocation.AccountID, group.Peers[0], activity.SystemInitiator)
	if err != nil {
		return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("read enrolled peer: %w", err))
	}
	if peer.Meta.GoOS != "" && peer.Meta.GoOS != "linux" {
		return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("the enrolled peer reports %s; an aven must be Linux", peer.Meta.GoOS))
	}
	_, err = store.Transition(ctx.alloc, allocation.ID, allocation.Revision, StateProvisioning, StateRouting, Progress{
		Reason: "instance enrolled as peer " + peer.ID, PeerID: peer.ID, PeerKey: peer.Key,
	})
	return err
}

// bootFailure is what instanceID last reported as the reason it could not
// start karstd (#777), or "" when it reported nothing or its driver cannot
// report. Reading it is best effort: when it fails, the enroll window alone
// decides, as it did before instances could report.
func bootFailure(ctx context.Context, driver infraprovision.Driver, allocationID, instanceID string) string {
	reporter, ok := driver.(infraprovision.BootReporter)
	if !ok || instanceID == "" {
		return ""
	}
	reason, err := reporter.BootFailure(ctx, instanceID)
	if err != nil {
		log.WithError(err).WithField("allocation_id", allocationID).Debug("karst: aven allocation: could not read the instance's boot report")
		return ""
	}
	return reason
}

// bootFailed is the failure of an instance that reported a reason retrying
// cannot fix, such as an image the registry does not have.
func bootFailed(instance, reason string) error {
	return fmt.Errorf("%s could not start karstd: %s", instance, reason)
}

// enrollTimedOut is the failure of an instance that did not enroll within
// enrollTimeout, with the last thing it reported, if anything.
func enrollTimedOut(instance, reported string) error {
	if reported != "" {
		return fmt.Errorf("%s did not enroll within %s; its last start of karstd failed: %s", instance, enrollTimeout, reported)
	}
	return fmt.Errorf("%s did not enroll within %s -- check its logs on the infrastructure connection", instance, enrollTimeout)
}

// avenRoutes returns the account's routes this allocation owns: the ones
// whose peer group is exactly the allocation's own group.
func avenRoutes(ctx context.Context, deps Deps, allocation Allocation) ([]*route.Route, error) {
	all, err := deps.Accounts.ListRoutes(ctx, allocation.AccountID, activity.SystemInitiator)
	if err != nil {
		return nil, err
	}
	var owned []*route.Route
	for _, r := range all {
		if len(r.PeerGroups) == 1 && r.PeerGroups[0] == allocation.GroupID {
			owned = append(owned, r)
		}
	}
	return owned, nil
}

// netID is the route's network identifier, which clients show and select
// exits by: the allocation's name, bounded to route.MaxNetIDChar.
func netID(allocation Allocation) route.NetID {
	var b strings.Builder
	b.WriteString("aven-")
	dash := false
	for _, r := range strings.ToLower(allocation.Name) {
		switch {
		case r >= 'a' && r <= 'z' || r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		case !dash:
			b.WriteByte('-')
			dash = true
		}
	}
	id := strings.TrimRight(b.String(), "-")
	if len(id) > route.MaxNetIDChar {
		id = strings.TrimRight(id[:route.MaxNetIDChar], "-")
	}
	return route.NetID(id)
}

// prefixNetworkType is the route.NetworkType for a CIDR prefix, by address
// family. (route.ToPrefixType is not this: it parses a network type's name,
// such as "IPv4", and returns InvalidNetwork for any CIDR -- a route stored
// that way makes control refuse to project it.)
func prefixNetworkType(prefix netip.Prefix) route.NetworkType {
	if prefix.Addr().Is4() {
		return route.IPv4Network
	}
	return route.IPv6Network
}

// routeStep creates whichever of the allocation's routes do not exist yet,
// then marks it ready. Idempotent: a route created by an attempt that
// crashed before the transition is found again by its peer group and prefix.
func routeStep(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	existing, err := avenRoutes(ctx.plain, deps, allocation)
	if err != nil {
		return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("list routes: %w", err))
	}
	var ids []string
	for _, prefix := range allocation.RoutePrefixes() {
		var found *route.Route
		for _, r := range existing {
			if r.Network == prefix {
				found = r
				break
			}
		}
		if found == nil {
			// An exit is never auto-applied: every client opts in with
			// `karst aven exit use`. A subnet route applies as soon as it
			// is offered, as an administrator's own subnet route does.
			exit := prefix.Bits() == 0
			found, err = deps.Accounts.CreateRoute(ctx.plain, allocation.AccountID, prefix, prefixNetworkType(prefix), nil,
				"", []string{allocation.GroupID}, "Aven "+allocation.Name, netID(allocation), true, routeMetric,
				allocation.PermittedGroups, allocation.PermittedGroups, true, activity.SystemInitiator, false, exit, "", "")
			if err != nil {
				return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("create route %s: %w", prefix, err))
			}
		}
		ids = append(ids, string(found.ID))
	}
	_, err = store.Transition(ctx.alloc, allocation.ID, allocation.Revision, StateRouting, StateReady, Progress{
		Reason: fmt.Sprintf("offering %d route(s)", len(ids)), RouteIDs: ids,
	})
	return err
}

// healthStep watches a ready aven's peer (issue #606). karstd keeps its
// enrolled identity on the instance and its enroll key is single-use, so a
// task replaced without that state can never rejoin by itself, and the
// allocation must not go on reporting ready. A peer that is gone, or has
// been disconnected for longer than offlineThreshold, degrades the
// allocation; only a connected peer brings it back to ready. Nothing on the
// network or the instance changes: the routes stay, so an aven that
// recovers carries traffic again at once. A failed read is retried next
// tick, never recorded as a failure.
//
// A degraded aven is re-keyed (ADR-0073) once it has been degraded for
// rekeyAfter, unless control itself started within startupGrace, its
// attempts are used up, or its driver cannot re-key. A degraded allocation
// with no bound peer -- a re-key attempt that timed out -- counts as gone.
func healthStep(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	connected, problem := false, "no aven peer is bound"
	if allocation.PeerID != "" {
		var err error
		connected, problem, err = peerHealth(ctx.plain, deps, allocation)
		if err != nil {
			return err
		}
	} else if allocation.State == StateReady {
		return nil
	}
	if !connected {
		// A restarted instance can come back without its egress address
		// (an AWS task gets a new network interface), and then cannot reach
		// control to reconnect.
		keepEgressAddresses(ctx, store, deps, allocation)
	}
	var err error
	switch {
	case allocation.State == StateReady && problem != "":
		_, err = store.Transition(ctx.alloc, allocation.ID, allocation.Revision, StateReady, StateDegraded, Progress{Reason: problem})
	case allocation.State == StateReady && allocation.RekeyAttempts > 0 && time.Since(allocation.UpdatedAt) > rekeyAttemptsResetAfter:
		_, err = store.ResetRekeyAttempts(ctx.alloc, allocation.ID, allocation.Revision)
	case allocation.State == StateDegraded && connected:
		_, err = store.Transition(ctx.alloc, allocation.ID, allocation.Revision, StateDegraded, StateReady, Progress{Reason: "aven peer " + allocation.PeerID + " is connected again"})
	case allocation.State == StateDegraded && rekeyDue(deps, allocation) && allocation.ReplacementState == "":
		// Never while a replacement exists, even a failed one: re-keying
		// deletes every enrolled peer in the group, and would leave the new
		// instance running with nothing to show for it. Deprovision, or
		// retry the replacement, instead.
		err = startRekey(ctx, store, deps, allocation, problem)
	}
	return err
}

// rekeyDue reports whether a degraded allocation should be re-keyed now.
func rekeyDue(deps Deps, allocation Allocation) bool {
	return allocation.RekeyAttempts < maxRekeyAttempts &&
		time.Since(allocation.UpdatedAt) >= rekeyAfter &&
		(deps.StartedAt.IsZero() || time.Since(deps.StartedAt) >= startupGrace)
}

// startRekey moves a degraded allocation to rekeying, if its driver can
// re-key at all. A driver that cannot leaves it degraded, saying so.
func startRekey(ctx scopedContexts, store *Store, deps Deps, allocation Allocation, problem string) error {
	driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
	if err != nil {
		return fmt.Errorf("re-key: %w", err)
	}
	if _, ok := driver.(infraprovision.Rekeyer); !ok {
		// Recorded once, so the console says why nothing happens.
		if strings.Contains(allocation.FailureReason, infraprovision.ErrRekeyUnsupported.Error()) {
			return nil
		}
		_, err = store.NoteDegraded(ctx.alloc, allocation.ID, allocation.Revision, problem+"; "+infraprovision.ErrRekeyUnsupported.Error())
		return err
	}
	_, err = store.Transition(ctx.alloc, allocation.ID, allocation.Revision, StateDegraded, StateRekeying, Progress{
		Reason:     fmt.Sprintf("re-keying the aven, attempt %d of %d: %s", allocation.RekeyAttempts+1, maxRekeyAttempts, problem),
		StartRekey: true,
	})
	return err
}

// rekeyStep drives one ADR-0073 re-key attempt. Until the instance has been
// restarted (RekeyLaunchedAt unset), each tick -- including one repeating
// a crashed attempt -- removes every key-enrolled peer in the group,
// replaces the enroll key, and calls the driver's Rekey; all of it is
// idempotent. Afterwards it waits, as enrollStep does, for the one peer the
// new key admits, and binds it. The routes are never touched: they belong
// to the group, so they serve the new peer as soon as it joins.
func rekeyStep(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	if allocation.RekeyLaunchedAt == nil {
		return relaunchForRekey(ctx, store, deps, allocation)
	}
	// The restart may have replaced what held the egress address.
	keepEgressAddresses(ctx, store, deps, allocation)
	group, err := deps.Accounts.GetGroup(ctx.plain, allocation.AccountID, allocation.GroupID, activity.SystemInitiator)
	if err != nil {
		return endRekey(ctx, store, allocation, fmt.Errorf("read aven group: %w", err))
	}
	switch len(group.Peers) {
	case 0:
		reported := ""
		if driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location); err == nil {
			reported = bootFailure(ctx.infra, driver, allocation.ID, allocation.InstanceID)
		}
		if infraprovision.BootFailureIsFinal(reported) {
			return endRekey(ctx, store, allocation, bootFailed("the re-keyed instance", reported))
		}
		if time.Since(*allocation.RekeyLaunchedAt) > enrollTimeout {
			return endRekey(ctx, store, allocation, enrollTimedOut("the re-keyed instance", reported))
		}
		return nil
	case 1:
	default:
		return endRekey(ctx, store, allocation, fmt.Errorf("the aven group has %d peers after re-keying; only the instance's own enrollment may join it", len(group.Peers)))
	}
	peer, err := deps.Accounts.GetPeer(ctx.plain, allocation.AccountID, group.Peers[0], activity.SystemInitiator)
	if err != nil {
		return endRekey(ctx, store, allocation, fmt.Errorf("read enrolled peer: %w", err))
	}
	if peer.Meta.GoOS != "" && peer.Meta.GoOS != "linux" {
		return endRekey(ctx, store, allocation, fmt.Errorf("the enrolled peer reports %s; an aven must be Linux", peer.Meta.GoOS))
	}
	_, err = store.Transition(ctx.alloc, allocation.ID, allocation.Revision, StateRekeying, StateReady, Progress{
		Reason: "re-keyed: the instance enrolled as peer " + peer.ID, PeerID: peer.ID, PeerKey: peer.Key,
	})
	return err
}

// relaunchForRekey is rekeyStep's first half: retire the old identity and
// restart the instance with a fresh key.
func relaunchForRekey(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
	if err != nil {
		return endRekey(ctx, store, allocation, err)
	}
	rekeyer, ok := driver.(infraprovision.Rekeyer)
	if !ok {
		return endRekey(ctx, store, allocation, infraprovision.ErrRekeyUnsupported)
	}
	// Deleting the peers first is what keeps a partitioned old instance
	// from coming back next to its replacement: a deleted peer cannot log
	// in again.
	if err := deleteEnrolledPeers(ctx.plain, deps, allocation); err != nil {
		return endRekey(ctx, store, allocation, err)
	}
	if err := deps.Accounts.DeleteAvenEnrollKey(ctx.plain, allocation.AccountID, allocation.EnrollKeyID); err != nil {
		return endRekey(ctx, store, allocation, fmt.Errorf("delete spent enroll key: %w", err))
	}
	secret, keyID, err := deps.Accounts.MintAvenEnrollKey(ctx.plain, allocation.AccountID, allocation.ID, allocation.GroupID, enrollKeyExpiry)
	if err != nil {
		return endRekey(ctx, store, allocation, fmt.Errorf("mint aven enroll key: %w", err))
	}
	invitation, err := Invitation(deps, secret)
	if err == nil {
		var instance infraprovision.Instance
		// The ID the instance was created under, not the allocation's: after
		// a replacement the two differ, and the driver checks the instance
		// against it.
		instance, err = rekeyer.Rekey(ctx.infra, allocation.InstanceID, allocation.instanceCorrelation(), infraprovision.CreateRequest{
			Workload:   infraprovision.WorkloadAven,
			Invitation: invitation,
			Image:      allocation.Image,
		})
		if err == nil {
			_, err = store.RecordRekey(ctx.alloc, allocation.ID, allocation.Revision, keyID, instance.ID)
			return err
		}
	}
	if derr := deps.Accounts.DeleteAvenEnrollKey(ctx.plain, allocation.AccountID, keyID); derr != nil {
		log.WithError(derr).WithField("allocation_id", allocation.ID).Warn("karst: aven allocation: could not delete the unused enroll key")
	}
	return endRekey(ctx, store, allocation, err)
}

// endRekey ends a failed attempt: back to degraded with the reason, noting
// when no attempts are left.
func endRekey(ctx scopedContexts, store *Store, allocation Allocation, cause error) error {
	reason := fmt.Sprintf("re-key attempt %d of %d failed: %s", allocation.RekeyAttempts, maxRekeyAttempts, cause)
	if allocation.RekeyAttempts >= maxRekeyAttempts {
		reason += "; no attempts left -- deprovision and re-create the aven"
	}
	if _, err := store.Transition(ctx.alloc, allocation.ID, allocation.Revision, StateRekeying, StateDegraded, Progress{Reason: reason}); err != nil {
		log.WithError(err).WithField("allocation_id", allocation.ID).Error("karst: aven allocation: re-key failed, and recording that also failed")
	}
	return cause
}

// deleteEnrolledPeers deletes the bound peer and any other peer in the
// group that looks like an instance's own enrollment -- created after the
// allocation, by a setup key rather than a user -- as revokeStep does, so
// an administrator's device added by hand is never deleted.
func deleteEnrolledPeers(ctx context.Context, deps Deps, allocation Allocation) error {
	peers := []string{}
	if allocation.PeerID != "" {
		peers = append(peers, allocation.PeerID)
	}
	group, err := deps.Accounts.GetGroup(ctx, allocation.AccountID, allocation.GroupID, activity.SystemInitiator)
	if err != nil {
		return fmt.Errorf("read aven group: %w", err)
	}
	for _, id := range group.Peers {
		if slices.Contains(peers, id) {
			continue
		}
		peer, err := deps.Accounts.GetPeer(ctx, allocation.AccountID, id, activity.SystemInitiator)
		if err != nil {
			if isNotFound(err) {
				continue
			}
			return fmt.Errorf("read peer %s: %w", id, err)
		}
		if peer.UserID == "" && !peer.CreatedAt.Before(allocation.CreatedAt) {
			peers = append(peers, id)
		}
	}
	for _, id := range peers {
		if err := deps.Accounts.DeletePeer(ctx, allocation.AccountID, id, activity.SystemInitiator); err != nil && !isNotFound(err) {
			return fmt.Errorf("delete peer %s: %w", id, err)
		}
	}
	return nil
}

// peerHealth reads the aven's peer: whether it is connected now, and why it
// counts as unhealthy ("" while it is connected or disconnected for no
// longer than offlineThreshold).
func peerHealth(ctx context.Context, deps Deps, allocation Allocation) (connected bool, problem string, err error) {
	since := allocation.UpdatedAt
	peer, err := deps.Accounts.GetPeer(ctx, allocation.AccountID, allocation.PeerID, activity.SystemInitiator)
	if err != nil {
		if isNotFound(err) {
			return false, fmt.Sprintf("aven peer %s no longer exists; deprovision and re-create the aven", allocation.PeerID), nil
		}
		return false, "", fmt.Errorf("read aven peer %s: %w", allocation.PeerID, err)
	}
	if deps.Sessions == nil {
		return true, "", nil
	}
	connected, err = aliveSince(deps.Sessions, peer.Key, &since)
	if err != nil {
		return false, "", fmt.Errorf("aven peer %s liveness: %w", allocation.PeerID, err)
	}
	if connected {
		return true, "", nil
	}
	if time.Since(since) <= offlineThreshold {
		return false, "", nil
	}
	return false, fmt.Sprintf("aven peer %s has been offline since %s. If its instance was replaced, it lost its enrolled identity and cannot rejoin until control re-keys it (issue #606)", allocation.PeerID, since.UTC().Format(time.RFC3339)), nil
}

// aliveSince reports whether handle holds a live control-channel session.
// If not, it moves *since to when its last session ended or was last heard
// from; a node with no session at all keeps the caller's time.
func aliveSince(sessions Sessions, handle string, since *time.Time) (bool, error) {
	connected, err := sessions.ConnectedHandles([]string{handle})
	if err != nil {
		return false, err
	}
	if _, ok := connected[handle]; ok {
		return true, nil
	}
	recent, err := sessions.SessionsForHandles([]string{handle}, 5)
	if err != nil {
		return false, err
	}
	var last time.Time
	for _, s := range recent {
		end := s.LastSeenAt
		if s.EndedAt != nil {
			end = *s.EndedAt
		}
		if end.After(last) {
			last = end
		}
	}
	if !last.IsZero() {
		*since = last
	}
	return false, nil
}

// revokeStep withdraws everything that lets the aven carry traffic before
// its compute is touched: its routes (every route on its group, not only the
// recorded ones), its enroll key, and its peer.
func revokeStep(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	owned, err := avenRoutes(ctx.plain, deps, allocation)
	if err != nil {
		return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("list routes: %w", err))
	}
	for _, r := range owned {
		if err := deps.Accounts.DeleteRoute(ctx.plain, allocation.AccountID, r.ID, activity.SystemInitiator); err != nil && !isNotFound(err) {
			return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("delete route %s: %w", r.ID, err))
		}
	}
	if err := deps.Accounts.DeleteAvenEnrollKey(ctx.plain, allocation.AccountID, allocation.EnrollKeyID); err != nil {
		return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("delete enroll key: %w", err))
	}
	if allocation.ReplacementEnrollKeyID != "" {
		if err := deps.Accounts.DeleteAvenEnrollKey(ctx.plain, allocation.AccountID, allocation.ReplacementEnrollKeyID); err != nil {
			return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("delete the replacement's enroll key: %w", err))
		}
	}
	peers := []string{}
	if allocation.PeerID != "" {
		peers = append(peers, allocation.PeerID)
	}
	peers = replacementPeers(allocation, peers)
	// A node that enrolled after the allocation failed waiting for it is
	// still in the group and still a live identity: remove it too. Only a
	// peer that looks like the instance's own enrollment qualifies --
	// created after this allocation, by a setup key rather than a user --
	// so a device an administrator added to the group by hand is never
	// deleted along with the aven.
	if group, err := deps.Accounts.GetGroup(ctx.plain, allocation.AccountID, allocation.GroupID, activity.SystemInitiator); err == nil {
		for _, id := range group.Peers {
			if slices.Contains(peers, id) {
				continue
			}
			peer, err := deps.Accounts.GetPeer(ctx.plain, allocation.AccountID, id, activity.SystemInitiator)
			if err != nil {
				if isNotFound(err) {
					continue
				}
				return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("read peer %s: %w", id, err))
			}
			if peer.UserID == "" && !peer.CreatedAt.Before(allocation.CreatedAt) {
				peers = append(peers, id)
			}
		}
	} else if !isNotFound(err) {
		return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("read aven group: %w", err))
	}
	for _, id := range peers {
		if err := deps.Accounts.DeletePeer(ctx.plain, allocation.AccountID, id, activity.SystemInitiator); err != nil && !isNotFound(err) {
			return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("delete peer %s: %w", id, err))
		}
	}
	_, err = store.Transition(ctx.alloc, allocation.ID, allocation.Revision, StateRevoking, StateDeprovisioning, Progress{Reason: "routes, key and peer removed"})
	return err
}

// deprovisionStep destroys the instance, and a replacement's new instance if
// one was launched, then releases the allocation's egress address, then the
// group. Idempotent: the
// drivers treat an already-gone instance as success, and a missing group is
// success here. A deletion still under way when the driver's own wait runs
// out is waited on across ticks, up to infraprovision.DeletionTimeout
// (GitHub issue #611). An allocation being forgotten (RequestForget, #771)
// skips the driver altogether and removes only the group.
func deprovisionStep(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	if allocation.CloudTeardownSkipped {
		// RequestForget: the cloud is out of reach, so only the group is
		// left to remove (#771).
		if err := deps.Accounts.DeleteGroup(ctx.plain, allocation.AccountID, activity.SystemInitiator, allocation.GroupID); err != nil && !isNotFound(err) {
			return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("delete aven group: %w", err))
		}
		_, err := store.Transition(ctx.alloc, allocation.ID, allocation.Revision, StateDeprovisioning, StateDeprovisioned, Progress{Reason: "group removed; cloud teardown skipped, so any instance or address still in the cloud is untracked"})
		return err
	}
	var instances []string
	for _, id := range []string{allocation.InstanceID, allocation.ReplacementInstanceID} {
		if id != "" && !slices.Contains(instances, id) {
			instances = append(instances, id)
		}
	}
	if len(instances) > 0 {
		driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
		if err != nil {
			return failAllocation(ctx.alloc, store, allocation, err)
		}
		stillDeleting := false
		for _, id := range instances {
			if err := driver.Drain(ctx.infra, id); err != nil {
				return failAllocation(ctx.alloc, store, allocation, err)
			}
			if _, err := driver.Destroy(ctx.infra, id); err != nil {
				if errors.Is(err, infraprovision.ErrStillDeleting) && time.Since(allocation.UpdatedAt) <= infraprovision.DeletionTimeout {
					log.WithField("allocation_id", allocation.ID).Infof("karst: aven allocation: %v; checking again next tick", err)
					stillDeleting = true
					continue
				}
				return failAllocation(ctx.alloc, store, allocation, err)
			}
		}
		if stillDeleting {
			return nil
		}
	}
	if len(instances) > 0 || allocation.EgressAddress != "" {
		driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
		if err != nil {
			return failAllocation(ctx.alloc, store, allocation, err)
		}
		if err := releaseEgress(ctx.infra, driver, allocation.ID); err != nil {
			return failAllocation(ctx.alloc, store, allocation, err)
		}
	}
	if err := deps.Accounts.DeleteGroup(ctx.plain, allocation.AccountID, activity.SystemInitiator, allocation.GroupID); err != nil && !isNotFound(err) {
		return failAllocation(ctx.alloc, store, allocation, fmt.Errorf("delete aven group: %w", err))
	}
	_, err := store.Transition(ctx.alloc, allocation.ID, allocation.Revision, StateDeprovisioning, StateDeprovisioned, Progress{Reason: "instance and group removed"})
	return err
}

// failAllocation records cause on the allocation and returns it.
func failAllocation(ctx context.Context, store *Store, allocation Allocation, cause error) error {
	if _, err := store.Transition(ctx, allocation.ID, allocation.Revision, allocation.State, StateFailed, Progress{Reason: cause.Error()}); err != nil {
		log.WithError(err).WithField("allocation_id", allocation.ID).Error("karst: aven allocation: failed, and recording that failure also failed")
	}
	return cause
}
