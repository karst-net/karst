// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package avenalloc

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
	"github.com/netbirdio/netbird/management/internals/karst/routetelemetry"
	"github.com/netbirdio/netbird/management/server/activity"
)

// avenRetirer marks an Aven retiring, so nodes rank its route candidates
// below every other (#682). node.Store's SetRetiring.
type avenRetirer interface {
	SetRetiring(ctx context.Context, handle string, retiring bool) error
}

// cutoverTracker is node.Store's netmap generation (#683): bumped once the
// old Aven is marked retiring, then used to count online devices whose
// netmap is at least that new.
type cutoverTracker interface {
	BumpNetmapGeneration(ctx context.Context, accountID string) (uint64, error)
	CutoverProgress(ctx context.Context, handles []string, generation uint64) (reached, online int, err error)
}

// avenHealth is routetelemetry.Store's per-Aven reports.
type avenHealth interface {
	LatestByAven(ctx context.Context, accountID string) (map[string]map[string]routetelemetry.StoredAvenHealth, error)
}

// AccountDevices lists the handles of every device in an account.
type AccountDevices func(ctx context.Context, accountID string) ([]string, error)

const (
	// replaceAdmitTimeout bounds how long a new Aven, once enrolled, has to
	// report itself forwarding on every route.
	replaceAdmitTimeout = 15 * time.Minute
	// DefaultReplaceConfirmDeadline bounds the wait for the old Aven's
	// traffic to stop and the advert to reach devices; past it the old Aven
	// is retired anyway, and the stragglers are logged.
	DefaultReplaceConfirmDeadline = 10 * time.Minute
	// quietReportsRequired is how many reports in a row the old Aven must
	// have forwarded next to nothing on every route.
	quietReportsRequired = 2
)

func driveReplacement(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	switch allocation.ReplacementState {
	case ReplacementStateProvisioning, ReplacementStateEnrolling:
		// Nothing launched yet, or the enroll step attaches the new
		// instance's address itself.
	default:
		keepEgressAddresses(ctx, store, deps, allocation)
	}
	switch allocation.ReplacementState {
	case ReplacementStateProvisioning:
		return replaceProvisionStep(ctx, store, deps, allocation)
	case ReplacementStateEnrolling:
		return replaceEnrollStep(ctx, store, deps, allocation)
	case ReplacementStateAdmitting:
		return replaceAdmitStep(ctx, store, deps, allocation)
	case ReplacementStateAdvertising:
		return replaceAdvertiseStep(ctx, store, deps, allocation)
	case ReplacementStateConfirming:
		return replaceConfirmStep(ctx, store, deps, allocation)
	case ReplacementStateRetiring:
		return replaceRetireStep(ctx, store, deps, allocation)
	case ReplacementStateDestroying:
		return replaceDestroyStep(ctx, store, deps, allocation)
	default:
		return fmt.Errorf("allocation %s: unrecognized replacement state %q", allocation.ID, allocation.ReplacementState)
	}
}

// replaceProvisionStep launches the new instance at DesiredImage, with a
// fresh key into the allocation's own group. Before anything is launched it
// makes sure the Aven of record's peer key is known: that is what holds the
// new Aven back from other nodes until it is admitted (HeldAvenCandidates),
// and a replacement that could not hold it back would hand clients an Aven
// nothing has checked. It refuses to start without the means to finish,
// too: a replacement that cannot check health or mark the old Aven retiring
// would stall with two instances running.
func replaceProvisionStep(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	from := ReplacementStateProvisioning
	if deps.Health == nil || deps.Retiring == nil {
		return failReplacement(ctx.alloc, store, allocation, from,
			errors.New("aven health or retiring is not configured, so a replacement could not be checked or cut over"))
	}
	if allocation.PeerKey == "" {
		peer, err := deps.Accounts.GetPeer(ctx.plain, allocation.AccountID, allocation.PeerID, activity.SystemInitiator)
		if err != nil {
			return failReplacement(ctx.alloc, store, allocation, from, fmt.Errorf("read the aven's peer: %w", err))
		}
		_, err = store.RecordPeerKey(ctx.alloc, allocation.ID, allocation.Revision, peer.Key)
		return err // launched next tick, once the key is stored
	}
	driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, from, err)
	}
	secret, keyID, err := deps.Accounts.MintAvenEnrollKey(ctx.plain, allocation.AccountID, allocation.ID, allocation.GroupID, enrollKeyExpiry)
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, from, fmt.Errorf("mint aven enroll key: %w", err))
	}
	invitation, err := Invitation(deps, secret)
	if err == nil {
		var instance infraprovision.Instance
		instance, err = driver.Create(ctx.infra, allocation.replacementCorrelation(), infraprovision.CreateRequest{
			Workload:   infraprovision.WorkloadAven,
			Invitation: invitation,
			Image:      allocation.DesiredImage,
		})
		if err == nil {
			_, err = store.TransitionReplacement(ctx.alloc, allocation.ID, allocation.Revision, from, ReplacementStateEnrolling,
				ReplacementChange{InstanceID: instance.ID, EnrollKeyID: keyID})
			return err
		}
	}
	if derr := deps.Accounts.DeleteAvenEnrollKey(ctx.plain, allocation.AccountID, keyID); derr != nil {
		log.WithError(derr).WithField("allocation_id", allocation.ID).Warn("karst: aven allocation: replacement: could not delete the unused enroll key")
	}
	return failReplacement(ctx.alloc, store, allocation, from, err)
}

// replaceEnrollStep waits for the new instance to enroll into the group,
// next to the Aven of record, and binds it. Only a peer that looks like an
// instance's own enrollment (no user, created after the allocation) counts,
// so a device an administrator added to the group is never mistaken for it.
func replaceEnrollStep(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	from := ReplacementStateEnrolling
	driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, from, err)
	}
	// As in enrollStep: an error here is the driver reporting that the
	// launch itself failed.
	if _, err := driver.TLSServerName(ctx.infra, allocation.ReplacementInstanceID); err != nil {
		return failReplacement(ctx.alloc, store, allocation, from, err)
	}
	// And as there, an instance that reported a failure retrying cannot
	// fix (#777) fails the replacement now; the Aven of record keeps serving.
	reported := bootFailure(ctx.infra, driver, allocation.ID, allocation.ReplacementInstanceID)
	if infraprovision.BootFailureIsFinal(reported) {
		return failReplacement(ctx.alloc, store, allocation, from, bootFailed("the new instance", reported))
	}
	// An address of its own until the allocation's moves to it at cutover
	// (#688): the Aven of record keeps the allocation's, and keeps serving.
	if _, err := attachEgress(ctx, store, driver, allocation, allocation.ReplacementInstanceID, infraprovision.InstanceAddress); err != nil {
		if errors.Is(err, infraprovision.ErrRefused) || time.Since(allocation.ReplacementUpdatedAt) > enrollTimeout {
			return failReplacement(ctx.alloc, store, allocation, from, fmt.Errorf("give the new instance an address: %w", err))
		}
		return err
	}
	group, err := deps.Accounts.GetGroup(ctx.plain, allocation.AccountID, allocation.GroupID, activity.SystemInitiator)
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, from, fmt.Errorf("read aven group: %w", err))
	}
	var enrolled []string
	for _, id := range group.Peers {
		if id == allocation.PeerID {
			continue
		}
		peer, err := deps.Accounts.GetPeer(ctx.plain, allocation.AccountID, id, activity.SystemInitiator)
		if err != nil {
			if isNotFound(err) {
				continue
			}
			return failReplacement(ctx.alloc, store, allocation, from, fmt.Errorf("read peer %s: %w", id, err))
		}
		if peer.UserID == "" && !peer.CreatedAt.Before(allocation.CreatedAt) {
			enrolled = append(enrolled, id)
		}
	}
	switch len(enrolled) {
	case 0:
		if time.Since(allocation.ReplacementUpdatedAt) > enrollTimeout {
			return failReplacement(ctx.alloc, store, allocation, from, enrollTimedOut("the new instance", reported))
		}
		return nil
	case 1:
	default:
		return failReplacement(ctx.alloc, store, allocation, from, fmt.Errorf("%d new peers enrolled into the aven group; only the new instance's own enrollment may join it", len(enrolled)))
	}
	peer, err := deps.Accounts.GetPeer(ctx.plain, allocation.AccountID, enrolled[0], activity.SystemInitiator)
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, from, fmt.Errorf("read the new peer: %w", err))
	}
	if peer.Meta.GoOS != "" && peer.Meta.GoOS != "linux" {
		return failReplacement(ctx.alloc, store, allocation, from, fmt.Errorf("the new peer reports %s; an aven must be Linux", peer.Meta.GoOS))
	}
	_, err = store.TransitionReplacement(ctx.alloc, allocation.ID, allocation.Revision, from, ReplacementStateAdmitting,
		ReplacementChange{PeerID: peer.ID, PeerKey: peer.Key})
	return err
}

// replaceAdmitStep waits until the new Aven reports, since it enrolled,
// that it is ready and forwarding on every one of the allocation's routes.
// Only then is it offered to anyone but itself (HeldAvenCandidates stops
// holding it back once this step is passed).
func replaceAdmitStep(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	from := ReplacementStateAdmitting
	if len(allocation.RouteIDs) == 0 {
		return failReplacement(ctx.alloc, store, allocation, from, errors.New("the allocation has no routes to check the new aven on"))
	}
	reports, err := deps.Health.LatestByAven(ctx.plain, allocation.AccountID)
	if err != nil {
		return err // read again next tick; the timeout still bounds the wait
	}
	var waiting []string
	for _, routeID := range allocation.RouteIDs {
		r, ok := reports[allocation.ReplacementPeerKey][routeID]
		if !ok || !r.ReadinessReported || !r.ForwardingActive || !r.ReportedAt.After(allocation.ReplacementUpdatedAt) {
			waiting = append(waiting, routeID)
		}
	}
	if len(waiting) > 0 {
		if time.Since(allocation.ReplacementUpdatedAt) > replaceAdmitTimeout {
			return failReplacement(ctx.alloc, store, allocation, from, fmt.Errorf("the new aven did not report forwarding on route(s) %s within %s", strings.Join(waiting, ", "), replaceAdmitTimeout))
		}
		return nil
	}
	_, err = store.TransitionReplacement(ctx.alloc, allocation.ID, allocation.Revision, from, ReplacementStateAdvertising, ReplacementChange{})
	return err
}

// replaceAdvertiseStep marks the old Aven retiring and pushes the account,
// so clients rank the new Aven first on the same routes, and records the
// netmap generation that says so. The generation is bumped after the flag
// is set: a device at least this new was sent a netmap built after it.
//
// Between marking and pushing, the allocation's egress address moves to the
// new Aven (#688), so the clients the push moves leave from the same address
// as before. The old Aven loses its way out at that moment, not when its
// clients have left it: a flow still on it is dropped rather than sent from
// another address, which an allowlist keyed on the exit IP would refuse
// anyway. Where the driver cannot move it, the new Aven keeps the address it
// has and the exit's egress IP changes.
func replaceAdvertiseStep(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	from := ReplacementStateAdvertising
	if deps.Retiring == nil {
		return failReplacement(ctx.alloc, store, allocation, from, errors.New("no way to mark the previous aven retiring is configured, so its clients cannot be moved first"))
	}
	if err := deps.Retiring.SetRetiring(ctx.plain, allocation.PeerKey, true); err != nil {
		return failReplacement(ctx.alloc, store, allocation, from, fmt.Errorf("mark the previous aven retiring: %w", err))
	}
	var generation uint64
	if deps.Cutover != nil {
		var err error
		generation, err = deps.Cutover.BumpNetmapGeneration(ctx.plain, allocation.AccountID)
		if err != nil {
			return failReplacement(ctx.alloc, store, allocation, from, err)
		}
	}
	if err := store.RecordReplacementProgress(ctx.alloc, allocation.ID, from, ReplacementProgress{AdvertGeneration: &generation}); err != nil {
		return err
	}
	driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, from, err)
	}
	attached, err := attachEgress(ctx, store, driver, allocation, allocation.ReplacementInstanceID, infraprovision.AllocationAddress)
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, from, fmt.Errorf("move the egress address to the new aven: %w", err))
	}
	if !attached {
		// The new Aven's task is restarting; its clients have not been
		// pushed to it yet, so waiting costs nothing but time.
		if time.Since(allocation.ReplacementUpdatedAt) > replaceAdmitTimeout {
			return failReplacement(ctx.alloc, store, allocation, from, fmt.Errorf("the new aven had nothing running to move the egress address to within %s", replaceAdmitTimeout))
		}
		return nil
	}
	if deps.Notify != nil {
		deps.Notify(allocation.AccountID)
	}
	_, err = store.TransitionReplacement(ctx.alloc, allocation.ID, allocation.Revision, from, ReplacementStateConfirming, ReplacementChange{})
	return err
}

// replaceConfirmStep waits until the old Aven has forwarded next to nothing
// for quietReportsRequired reports in a row on every route, in reports made
// since the advert, and every online device has been sent the advert; or
// until the confirm deadline. Either way it then retires the old Aven: a
// straggler is recorded and logged, never waited on without end. A reading
// that fails is not a failure; the deadline still bounds the wait.
func replaceConfirmStep(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	from := ReplacementStateConfirming
	started := allocation.ReplacementUpdatedAt
	var progress ReplacementProgress
	quiet := false
	if reports, err := deps.Health.LatestByAven(ctx.plain, allocation.AccountID); err != nil {
		log.WithError(err).WithField("allocation_id", allocation.ID).Warn("karst: aven allocation: replacement: reading the previous aven's traffic failed")
	} else {
		quiet = len(allocation.RouteIDs) > 0
		for _, routeID := range allocation.RouteIDs {
			r, ok := reports[allocation.PeerKey][routeID]
			if !ok || !r.ReportedAt.After(started) || r.QuietReports < quietReportsRequired {
				quiet = false
			}
		}
		progress.TrafficQuiet = &quiet
	}
	if reports, err := deps.Health.LatestByAven(ctx.plain, allocation.AccountID); err == nil {
		warnIfEgressChanged(allocation, reports)
	}
	reached, online := 0, -1 // online < 0: not yet known
	if deps.Cutover != nil && deps.Devices != nil {
		handles, err := deps.Devices(ctx.plain, allocation.AccountID)
		if err == nil {
			reached, online, err = deps.Cutover.CutoverProgress(ctx.plain, handles, allocation.ReplacementAdvertGeneration)
		}
		if err != nil {
			online = -1
			log.WithError(err).WithField("allocation_id", allocation.ID).Warn("karst: aven allocation: replacement: counting devices with the advert failed")
		} else {
			progress.DevicesReached, progress.DevicesOnline = &reached, &online
		}
	}
	if err := store.RecordReplacementProgress(ctx.alloc, allocation.ID, from, progress); err != nil {
		return err
	}
	if !(quiet && online >= 0 && reached >= online) {
		deadline := deps.ConfirmDeadline
		if deadline <= 0 {
			deadline = DefaultReplaceConfirmDeadline
		}
		if time.Since(started) <= deadline {
			return nil
		}
		log.WithFields(log.Fields{
			"allocation_id":   allocation.ID,
			"traffic_quiet":   quiet,
			"devices_reached": reached,
			"devices_online":  online,
		}).Warnf("karst: aven allocation: replacement: the previous aven's clients did not all move within %s; retiring it anyway", deadline)
	}
	_, err := store.TransitionReplacement(ctx.alloc, allocation.ID, allocation.Revision, from, ReplacementStateRetiring, ReplacementChange{})
	return err
}

// replaceRetireStep takes the old Aven out of the routes before its
// instance stops: its peer is deleted, which removes it from the group and
// so from every route's candidates, and the account is pushed; then the
// instance is drained and its spent key deleted. The routes themselves are
// never touched, so no client's exit goes dormant. Resumable: a deleted
// peer, a drained instance and a deleted key all succeed again.
func replaceRetireStep(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	from := ReplacementStateRetiring
	driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, from, err)
	}
	if allocation.ReplacementPeerID == "" || allocation.ReplacementPeerID == allocation.PeerID {
		return failReplacement(ctx.alloc, store, allocation, from, errors.New("the replacement has no new aven to hand the routes to"))
	}
	if err := deps.Accounts.DeletePeer(ctx.plain, allocation.AccountID, allocation.PeerID, activity.SystemInitiator); err != nil && !isNotFound(err) {
		return failReplacement(ctx.alloc, store, allocation, from, fmt.Errorf("delete the previous aven's peer: %w", err))
	}
	if deps.Notify != nil {
		deps.Notify(allocation.AccountID)
	}
	if allocation.InstanceID != "" {
		if err := driver.Drain(ctx.infra, allocation.InstanceID); err != nil {
			return failReplacement(ctx.alloc, store, allocation, from, err)
		}
	}
	if allocation.EnrollKeyID != "" {
		if err := deps.Accounts.DeleteAvenEnrollKey(ctx.plain, allocation.AccountID, allocation.EnrollKeyID); err != nil {
			return failReplacement(ctx.alloc, store, allocation, from, fmt.Errorf("delete the previous aven's enroll key: %w", err))
		}
	}
	_, err = store.TransitionReplacement(ctx.alloc, allocation.ID, allocation.Revision, from, ReplacementStateDestroying, ReplacementChange{})
	return err
}

// replaceDestroyStep destroys the old instance, waiting across ticks for a
// deletion still under way, then makes the new Aven the allocation's own.
func replaceDestroyStep(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) error {
	from := ReplacementStateDestroying
	if allocation.InstanceID != "" {
		driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
		if err != nil {
			return failReplacement(ctx.alloc, store, allocation, from, err)
		}
		if _, err := driver.Destroy(ctx.infra, allocation.InstanceID); err != nil {
			if errors.Is(err, infraprovision.ErrStillDeleting) && time.Since(allocation.ReplacementUpdatedAt) <= infraprovision.DeletionTimeout {
				log.WithField("allocation_id", allocation.ID).Infof("karst: aven allocation: replacement: %v; checking again next tick", err)
				return nil
			}
			return failReplacement(ctx.alloc, store, allocation, from, err)
		}
	}
	_, err := store.CompleteReplacement(ctx.alloc, allocation.ID, allocation.Revision)
	return err
}

// warnIfEgressChanged logs the acceptance check of #688 failing: the new
// Aven, since it took over the allocation's egress address, reports leaving
// from some other address. Only routes with a pinned_egress_ip carry an
// observed address at all.
func warnIfEgressChanged(allocation Allocation, reports map[string]map[string]routetelemetry.StoredAvenHealth) {
	current := allocation.EgressAddress
	if current == "" {
		return
	}
	for _, routeID := range allocation.RouteIDs {
		r, ok := reports[allocation.ReplacementPeerKey][routeID]
		if !ok || r.ObservedEgressIP == "" || !r.ReportedAt.After(allocation.ReplacementUpdatedAt) || r.ObservedEgressIP == current {
			continue
		}
		log.WithFields(log.Fields{
			"allocation_id":  allocation.ID,
			"route_id":       routeID,
			"egress_address": current,
			"observed":       r.ObservedEgressIP,
		}).Warn("karst: aven allocation: replacement: the new aven reports a different egress IP from the allocation's address")
	}
}

// failReplacement records that the replacement stopped at from, leaving the
// Aven of record serving, and returns cause.
func failReplacement(ctx context.Context, store *Store, allocation Allocation, from string, cause error) error {
	if _, err := store.FailReplacement(ctx, allocation.ID, allocation.Revision, from, cause.Error()); err != nil {
		log.WithError(err).WithField("allocation_id", allocation.ID).Error("karst: aven allocation: replacement failed, and recording that failure also failed")
	}
	return cause
}

// replacementPeers is the new Aven's peer, for teardown of an allocation
// deprovisioned mid-replacement.
func replacementPeers(allocation Allocation, peers []string) []string {
	if allocation.ReplacementPeerID != "" && !slices.Contains(peers, allocation.ReplacementPeerID) {
		peers = append(peers, allocation.ReplacementPeerID)
	}
	return peers
}
