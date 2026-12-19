// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package avenalloc

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
	"github.com/netbirdio/netbird/management/internals/karst/routetelemetry"
)

// addressingDriver is fakeDriver with movable egress addresses, as a cloud
// with allocation-owned addresses (an AWS Elastic IP) has them: one address
// per allocation, moved between instances, and interim ones per instance.
type addressingDriver struct {
	*fakeDriver
	allocationAddress map[string]string // allocation -> its address
	holds             map[string]string // instance -> the address it egresses from
	notRunning        map[string]bool   // instances with nothing to attach to
	attachErr         error
	released          []string
	nextInterim       int
	events            *[]string
}

func newAddressingDriver(events *[]string) *addressingDriver {
	return &addressingDriver{
		fakeDriver:        &fakeDriver{},
		allocationAddress: map[string]string{},
		holds:             map[string]string{},
		notRunning:        map[string]bool{},
		events:            events,
	}
}

func (d *addressingDriver) AttachEgressAddress(_ context.Context, allocationID, instanceID string, owner infraprovision.EgressAddressOwner) (string, error) {
	if d.attachErr != nil {
		return "", d.attachErr
	}
	if d.notRunning[instanceID] {
		return "", nil
	}
	if owner == infraprovision.InstanceAddress {
		if held, ok := d.holds[instanceID]; ok {
			return held, nil
		}
		d.nextInterim++
		d.holds[instanceID] = fmt.Sprintf("198.51.100.%d", d.nextInterim)
		return d.holds[instanceID], nil
	}
	address, ok := d.allocationAddress[allocationID]
	if !ok {
		address = "203.0.113.7"
		d.allocationAddress[allocationID] = address
	}
	if d.holds[instanceID] != address {
		for other, held := range d.holds {
			if held == address {
				delete(d.holds, other)
			}
		}
		d.holds[instanceID] = address
		if d.events != nil {
			*d.events = append(*d.events, "move egress to "+instanceID)
		}
	}
	return address, nil
}

func (d *addressingDriver) ReleaseEgressAddress(_ context.Context, allocationID string) error {
	d.released = append(d.released, allocationID)
	delete(d.allocationAddress, allocationID)
	return nil
}

// orderedRetirer records when the old Aven is marked retiring.
type orderedRetirer struct {
	fakeRetirer
	events *[]string
}

func (f *orderedRetirer) SetRetiring(ctx context.Context, handle string, retiring bool) error {
	*f.events = append(*f.events, "retiring")
	return f.fakeRetirer.SetRetiring(ctx, handle, retiring)
}

// newAddressingRig is a replacementRig whose driver keeps egress addresses,
// recording in order the old Aven being marked retiring, the address moving
// and the push.
func newAddressingRig(t *testing.T) (*replacementRig, *addressingDriver, *[]string) {
	t.Helper()
	events := &[]string{}
	r := newReplacementRig(t)
	driver := newAddressingDriver(events)
	r.driver = driver.fakeDriver
	r.deps.InfraConnections = fakeConnections{driver: driver}
	retirer := &orderedRetirer{fakeRetirer: fakeRetirer{retiring: map[string]bool{}}, events: events}
	r.retirer = &retirer.fakeRetirer
	r.deps.Retiring = retirer
	r.deps.Notify = func(account string) {
		r.pushed = append(r.pushed, account)
		*events = append(*events, "push")
	}
	return r, driver, events
}

// The first instance is given the allocation's address before it enrolls,
// and the allocation records it; deprovisioning releases it once every
// instance is gone.
func TestEgress_TheFirstAvenTakesTheAllocationsAddressAndTeardownReleasesIt(t *testing.T) {
	r, driver, _ := newAddressingRig(t)
	a, _ := readyAven(t, r.e, r.accounts, r.deps)
	require.Equal(t, "203.0.113.7", a.EgressAddress)
	require.Equal(t, "203.0.113.7", driver.holds[a.InstanceID])

	_, err := r.e.store.RequestDeprovision(scoped(), a.ID, a.Revision)
	require.NoError(t, err)
	r.tick(t)
	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, StateDeprovisioned, a.State, a.FailureReason)
	require.Equal(t, []string{a.ID}, driver.released)
	require.Equal(t, []string{a.InstanceID}, driver.destroyed, "released only after the instance is destroyed")
}

// An instance that is not running yet has nothing to take the address: the
// enroll step waits, and gives it the address once it runs.
func TestEgress_EnrollWaitsForSomethingToAttachTheAddressTo(t *testing.T) {
	r, driver, _ := newAddressingRig(t)
	created, err := r.e.store.Create(scoped(), r.e.draft())
	require.NoError(t, err)
	r.tick(t)
	a := current(t, r.e, created.ID)
	driver.notRunning[a.InstanceID] = true
	r.tick(t)
	a = current(t, r.e, created.ID)
	require.Equal(t, StateProvisioning, a.State, a.FailureReason)
	require.Empty(t, a.EgressAddress)

	delete(driver.notRunning, a.InstanceID)
	r.tick(t)
	require.Equal(t, "203.0.113.7", current(t, r.e, created.ID).EgressAddress)
}

// A driver that keeps failing to attach the address fails the allocation
// with that reason once the enroll window runs out, not with "did not
// enroll".
func TestEgress_AnAttachFailurePastTheEnrollWindowIsTheReasonGiven(t *testing.T) {
	r, driver, _ := newAddressingRig(t)
	created, err := r.e.store.Create(scoped(), r.e.draft())
	require.NoError(t, err)
	r.tick(t)
	driver.attachErr = errors.New("UnauthorizedOperation: ec2:AssociateAddress")
	require.NoError(t, r.e.db.Model(&Allocation{}).Where("id = ?", created.ID).Update("updated_at", time.Now().Add(-enrollTimeout-time.Minute)).Error)
	r.tick(t)
	a := current(t, r.e, created.ID)
	require.Equal(t, StateFailed, a.State)
	require.Contains(t, a.FailureReason, "ec2:AssociateAddress")
}

// #768: an attach the provider refused outright fails the allocation at
// once, with the provider's reason, instead of after the enroll window (#763
// failed every aven only after 20 minutes). A failure that is not marked
// refused is still retried within the window.
func TestEgress_ARefusedAttachFailsTheAllocationAtOnce(t *testing.T) {
	r, driver, _ := newAddressingRig(t)
	created, err := r.e.store.Create(scoped(), r.e.draft())
	require.NoError(t, err)
	r.tick(t)
	driver.attachErr = errors.New("RequestLimitExceeded")
	r.tick(t)
	require.Equal(t, StateProvisioning, current(t, r.e, created.ID).State, "a retryable failure waits")

	driver.attachErr = &infraprovision.DriverError{Msg: "associate 203.0.113.7 with eni-1: AuthFailure", Err: infraprovision.ErrRefused}
	r.tick(t)
	a := current(t, r.e, created.ID)
	require.Equal(t, StateFailed, a.State)
	require.Contains(t, a.FailureReason, "AuthFailure")
}

// #688's acceptance on the control side: the new Aven runs on an interim
// address while the old one keeps the allocation's; the allocation's moves
// to the new one after the old is marked retiring and before clients are
// pushed to it; and the exit egresses from the same address after the
// replacement as before.
func TestEgress_AReplacementKeepsTheExitsEgressAddress(t *testing.T) {
	r, driver, events := newAddressingRig(t)
	a := r.replacing(t)
	before := a.EgressAddress
	require.NotEmpty(t, before)
	oldInstance := a.InstanceID

	r.tick(t) // provisioning
	r.tick(t) // enrolling: the new instance gets an interim address
	a = current(t, r.e, a.ID)
	newInstance := a.ReplacementInstanceID
	interim := driver.holds[newInstance]
	require.NotEmpty(t, interim)
	require.NotEqual(t, before, interim)
	require.Equal(t, before, driver.holds[oldInstance], "the old Aven keeps serving from the allocation's address")

	r.accounts.enroll(a.GroupID)
	r.tick(t)
	a = current(t, r.e, a.ID)
	require.Equal(t, ReplacementStateAdmitting, a.ReplacementState, a.ReplacementFailureReason)
	r.health.report(a.ReplacementPeerKey, a.RouteIDs, routetelemetry.StoredAvenHealth{ReadinessReported: true, ForwardingActive: true, ReportedAt: time.Now()})
	r.tick(t)
	require.Equal(t, before, driver.holds[oldInstance], "nothing moves before the new Aven is admitted")

	*events = nil
	r.tick(t) // advertising
	a = current(t, r.e, a.ID)
	require.Equal(t, ReplacementStateConfirming, a.ReplacementState, a.ReplacementFailureReason)
	require.Equal(t, []string{"retiring", "move egress to " + newInstance, "push"}, *events)
	require.Equal(t, before, driver.holds[newInstance])
	require.NotContains(t, driver.holds, oldInstance)

	r.health.report(a.PeerKey, a.RouteIDs, routetelemetry.StoredAvenHealth{QuietReports: 2, ReportedAt: time.Now()})
	r.cutover.reached = r.cutover.online
	for range 3 {
		r.tick(t)
	}
	a = current(t, r.e, a.ID)
	require.Equal(t, "", a.ReplacementState, a.ReplacementFailureReason)
	require.Equal(t, newInstance, a.InstanceID)
	require.Equal(t, before, a.EgressAddress, "the exit's egress address is the same after the replacement")
	require.Equal(t, before, driver.holds[a.InstanceID])
	require.Empty(t, driver.released, "the allocation's address outlives the instance it started on")
}

// Advertising does not push clients to a new Aven that has nothing running
// to take the address: it waits, and pushes once the address has moved.
func TestEgress_AdvertisingWaitsUntilTheAddressHasMoved(t *testing.T) {
	r, driver, _ := newAddressingRig(t)
	a := r.replacing(t)
	r.tick(t)
	r.accounts.enroll(a.GroupID)
	r.tick(t)
	r.tick(t)
	a = current(t, r.e, a.ID)
	r.health.report(a.ReplacementPeerKey, a.RouteIDs, routetelemetry.StoredAvenHealth{ReadinessReported: true, ForwardingActive: true, ReportedAt: time.Now()})
	r.tick(t)
	require.Equal(t, ReplacementStateAdvertising, current(t, r.e, a.ID).ReplacementState)

	driver.notRunning[a.ReplacementInstanceID] = true
	r.tick(t)
	require.Equal(t, ReplacementStateAdvertising, current(t, r.e, a.ID).ReplacementState)
	require.Empty(t, r.pushed, "no client is pushed to an Aven without the address")

	delete(driver.notRunning, a.ReplacementInstanceID)
	r.tick(t)
	require.Equal(t, ReplacementStateConfirming, current(t, r.e, a.ID).ReplacementState)
	require.Equal(t, []string{"a"}, r.pushed)
}

// A ready Aven that drops offline is given the address again: a restarted
// AWS task comes back on a new network interface without it, and could not
// reach control to reconnect.
func TestEgress_AnOfflineAvenIsGivenItsAddressAgain(t *testing.T) {
	r, driver, _ := newAddressingRig(t)
	a, peer := readyAven(t, r.e, r.accounts, r.deps)
	delete(driver.holds, a.InstanceID) // the task restarted

	degradeAven(t, r.e, r.deps, a, peer, time.Minute)
	require.Equal(t, a.EgressAddress, driver.holds[a.InstanceID])
}

// A driver without movable addresses leaves EgressAddress empty, which is
// what tells the console a replacement will change the exit's egress IP.
func TestEgress_ADriverWithoutMovableAddressesRecordsNone(t *testing.T) {
	r := newReplacementRig(t)
	a := r.replaceToCompletion(t, r.replacing(t))
	require.Empty(t, a.EgressAddress)
}
