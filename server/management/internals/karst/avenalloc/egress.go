// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package avenalloc

import (
	"context"
	"errors"
	"fmt"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
)

// An allocation's egress address (#688, ADR-0080). Where the driver is an
// infraprovision.EgressAddresser, the allocation owns one public address
// that its Aven of record egresses from, and a replacement takes it over at
// cutover, so the exit's egress IP stays the same across an upgrade:
//
//   - The first instance is given the allocation's address before it enrolls.
//   - A replacement's new instance is given an address of its own, so it can
//     enroll and pass its health checks while the old Aven keeps the
//     allocation's address and keeps serving.
//   - Advertising moves the allocation's address to the new instance, once
//     the old Aven is marked retiring and just before clients are pushed
//     onto the new one. The driver releases the new instance's own address.
//   - Deprovisioning releases the allocation's address after every instance
//     is gone.
//
// An instance can lose its address without control doing anything: on AWS
// a restarted task comes back on a new network interface. Every place that
// waits for an Aven to come online therefore attaches the address again.

// egressHolder is the instance that should hold the allocation's own address
// now, or "" while advertising, the step that moves it.
func (a Allocation) egressHolder() string {
	switch a.replacementStep() {
	case ReplacementStateAdvertising:
		return ""
	case ReplacementStateConfirming, ReplacementStateRetiring, ReplacementStateDestroying:
		return a.ReplacementInstanceID
	default:
		return a.InstanceID
	}
}

// interimAddressHolder is the replacement instance that needs an address of
// its own until the allocation's moves to it, or "" if none does.
func (a Allocation) interimAddressHolder() string {
	switch a.replacementStep() {
	case ReplacementStateEnrolling, ReplacementStateAdmitting, ReplacementStateAdvertising:
		return a.ReplacementInstanceID
	default:
		return ""
	}
}

// replacementStep is the step a replacement is at, or failed at.
func (a Allocation) replacementStep() string {
	if a.ReplacementState == ReplacementStateFailed {
		return a.ReplacementFailedStep
	}
	return a.ReplacementState
}

// attachEgress gives instanceID an address of owner's, if driver can.
// attached is false only while the driver reports nothing to attach it to
// yet. A driver that cannot (not an EgressAddresser, or an instance from
// before it could) counts as attached: the instance has whatever address
// the driver gave it. The allocation's address is recorded the first time
// it is attached, and whenever the driver reports a different one.
func attachEgress(ctx scopedContexts, store *Store, driver infraprovision.Driver, allocation Allocation, instanceID string, owner infraprovision.EgressAddressOwner) (attached bool, err error) {
	addresser, ok := driver.(infraprovision.EgressAddresser)
	if !ok || instanceID == "" {
		return true, nil
	}
	address, err := addresser.AttachEgressAddress(ctx.infra, allocation.ID, instanceID, owner)
	if errors.Is(err, infraprovision.ErrEgressAddressUnsupported) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	if address == "" {
		return false, nil
	}
	if owner == infraprovision.AllocationAddress && address != allocation.EgressAddress {
		if err := store.RecordEgressAddress(ctx.alloc, allocation.ID, address); err != nil {
			return true, err
		}
		log.WithFields(log.Fields{"allocation_id": allocation.ID, "egress_address": address, "instance_id": instanceID}).
			Info("karst: aven allocation: egress address attached")
	}
	return true, nil
}

// keepEgressAddresses attaches every address the allocation's instances
// should hold now, in case an instance has restarted without one. Failures
// are logged, not returned: whatever is waiting for the Aven bounds the wait.
func keepEgressAddresses(ctx scopedContexts, store *Store, deps Deps, allocation Allocation) {
	if allocation.egressHolder() == "" && allocation.interimAddressHolder() == "" {
		return
	}
	driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
	if err != nil {
		return
	}
	if _, ok := driver.(infraprovision.EgressAddresser); !ok {
		return
	}
	if holder := allocation.egressHolder(); holder != "" {
		if _, err := attachEgress(ctx, store, driver, allocation, holder, infraprovision.AllocationAddress); err != nil {
			log.WithError(err).WithField("allocation_id", allocation.ID).Warn("karst: aven allocation: attaching the egress address failed; trying again next tick")
		}
	}
	if interim := allocation.interimAddressHolder(); interim != "" {
		if _, err := attachEgress(ctx, store, driver, allocation, interim, infraprovision.InstanceAddress); err != nil {
			log.WithError(err).WithField("allocation_id", allocation.ID).Warn("karst: aven allocation: attaching the new instance's interim address failed; trying again next tick")
		}
	}
}

// releaseEgress releases the allocation's own address, once every instance
// is destroyed.
func releaseEgress(ctx context.Context, driver infraprovision.Driver, allocationID string) error {
	addresser, ok := driver.(infraprovision.EgressAddresser)
	if !ok {
		return nil
	}
	if err := addresser.ReleaseEgressAddress(ctx, allocationID); err != nil {
		return fmt.Errorf("release the egress address: %w", err)
	}
	return nil
}
