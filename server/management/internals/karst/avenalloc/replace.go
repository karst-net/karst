// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package avenalloc

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"
)

// replacementColumns is every column a replacement write may change.
var replacementColumns = []string{
	"Revision", "Image", "EnrollKeyID", "InstanceID", "InstanceCorrelationID", "PeerID", "PeerKey",
	"DesiredImage", "ReplacementState", "ReplacementInstanceID", "ReplacementCorrelationID", "ReplacementEnrollKeyID",
	"ReplacementPeerID", "ReplacementPeerKey", "ReplacementFailedStep", "ReplacementFailureReason",
	"ReplacementUpdatedAt", "ReplacementAdvertGeneration", "ReplacementTrafficQuiet",
	"ReplacementDevicesReached", "ReplacementDevicesOnline",
}

// validReplacementTransition is TransitionReplacement's allow-list. Failure
// is never a `to` here: FailReplacement is the only way in.
func validReplacementTransition(from, to string) bool {
	switch from {
	case ReplacementStateProvisioning:
		return to == ReplacementStateEnrolling
	case ReplacementStateEnrolling:
		return to == ReplacementStateAdmitting
	case ReplacementStateAdmitting:
		return to == ReplacementStateAdvertising
	case ReplacementStateAdvertising:
		return to == ReplacementStateConfirming
	case ReplacementStateConfirming:
		return to == ReplacementStateRetiring
	case ReplacementStateRetiring:
		return to == ReplacementStateDestroying
	default:
		return false
	}
}

// instanceCorrelation is the ID InstanceID was created under at the driver,
// which a driver's Rekey checks the instance against.
func (a Allocation) instanceCorrelation() string {
	if a.InstanceCorrelationID != "" {
		return a.InstanceCorrelationID
	}
	return a.ID
}

// replacementCorrelation is the ID the new instance is created under at the
// driver. It differs from the ID the Aven of record was created under, so
// the driver's look-before-create never mistakes the running instance for
// the new one, and it is a valid name part for every driver (a stack, VM or
// job name). A replacement requested before the ID was stored keeps the one
// it started with.
func (a Allocation) replacementCorrelation() string {
	if a.ReplacementCorrelationID != "" {
		return a.ReplacementCorrelationID
	}
	return a.ID + "/replace"
}

// replacementInFlight reports whether a replacement is being driven: one
// that has started and has not failed.
func (a Allocation) replacementInFlight() bool {
	return a.ReplacementState != "" && a.ReplacementState != ReplacementStateFailed
}

// holdsNewAvenBack reports whether this allocation's new Aven, if it has
// one, must not yet be offered to other nodes: until it has reported itself
// forwarding (admitting has passed), only the Aven of record is. A
// replacement that failed before then holds it back too.
func (a Allocation) holdsNewAvenBack() bool {
	step := a.ReplacementState
	if step == ReplacementStateFailed {
		step = a.ReplacementFailedStep
	}
	switch step {
	case ReplacementStateProvisioning, ReplacementStateEnrolling, ReplacementStateAdmitting:
		return true
	default:
		return false
	}
}

func (a *Allocation) clearReplacementProgress() {
	a.ReplacementAdvertGeneration = 0
	a.ReplacementTrafficQuiet = nil
	a.ReplacementDevicesReached = nil
	a.ReplacementDevicesOnline = nil
}

// replace is the compare-and-set every replacement write goes through: the
// revision must match and check must pass; change is applied, the revision
// bumped, and a history entry written without changing State. It leaves
// UpdatedAt alone, as update does: that clock belongs to the main machine.
func (s *Store) replace(ctx context.Context, id string, expectedRevision uint64, reason string, check func(Allocation) error, change func(*Allocation)) (*Allocation, error) {
	account, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	var current Allocation
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("account_id = ? AND id = ?", account, id).First(&current).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrNotFound
			}
			return err
		}
		if current.Revision != expectedRevision {
			return ErrExists
		}
		if err := check(current); err != nil {
			return err
		}
		change(&current)
		current.Revision++
		result := tx.Model(&Allocation{}).Where("account_id = ? AND id = ? AND revision = ?", account, id, expectedRevision).
			Select(replacementColumns).UpdateColumns(&current)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrExists
		}
		return tx.Create(&AllocationHistory{AccountID: account, AllocationID: id, FromState: current.State, ToState: current.State, Reason: reason, CreatedAt: now}).Error
	})
	if err != nil {
		return nil, err
	}
	return &current, nil
}

// RequestReplace starts moving a ready Aven to desiredImage with
// make-before-break (#687). Only from idle: a failed replacement is resumed
// with RetryReplacement, never restarted, so a second new instance is never
// launched next to one that already exists.
func (s *Store) RequestReplace(ctx context.Context, id string, expectedRevision uint64, desiredImage string) (*Allocation, error) {
	desiredImage = strings.TrimSpace(desiredImage)
	if desiredImage == "" || strings.ContainsAny(desiredImage, " \t\n") {
		return nil, fmt.Errorf("%w: desired image is required (ghcr.io/karst-net/karstd:<tag>)", ErrInvalid)
	}
	desiredImage = normalizeImage(desiredImage)
	now := time.Now().UTC()
	return s.replace(ctx, id, expectedRevision, fmt.Sprintf("replacement requested: desired image %q", desiredImage),
		func(current Allocation) error {
			switch {
			case current.State != StateReady:
				return fmt.Errorf("%w: the aven must be ready before its version is replaced", ErrInvalid)
			case current.ReplacementState != "":
				return fmt.Errorf("%w: a version replacement is already in progress", ErrInvalid)
			case current.PeerID == "":
				return fmt.Errorf("%w: the aven has no enrolled peer to replace", ErrInvalid)
			case desiredImage == current.Image:
				return fmt.Errorf("%w: the aven already runs %s", ErrInvalid, desiredImage)
			}
			return nil
		},
		func(a *Allocation) {
			a.DesiredImage = desiredImage
			a.ReplacementState = ReplacementStateProvisioning
			// The revision this write gives the row: never used by an
			// earlier replacement of this allocation, whose own request
			// had an older one.
			a.ReplacementCorrelationID = fmt.Sprintf("%s-r%d", a.ID, a.Revision+1)
			a.ReplacementInstanceID, a.ReplacementEnrollKeyID = "", ""
			a.ReplacementPeerID, a.ReplacementPeerKey = "", ""
			a.ReplacementFailedStep, a.ReplacementFailureReason = "", ""
			a.ReplacementUpdatedAt = now
			a.clearReplacementProgress()
		})
}

// RetryReplacement resumes a failed replacement at the step it failed at.
// Every step is idempotent, so resuming never launches a second instance.
func (s *Store) RetryReplacement(ctx context.Context, id string, expectedRevision uint64) (*Allocation, error) {
	now := time.Now().UTC()
	var resumeAt string
	return s.replace(ctx, id, expectedRevision, "replacement retried",
		func(current Allocation) error {
			if current.ReplacementState != ReplacementStateFailed {
				return fmt.Errorf("%w: no failed replacement to retry", ErrInvalid)
			}
			if current.State != StateReady {
				return fmt.Errorf("%w: the aven must be ready to resume its replacement", ErrInvalid)
			}
			resumeAt = current.ReplacementFailedStep
			return nil
		},
		func(a *Allocation) {
			a.ReplacementState = resumeAt
			a.ReplacementFailedStep, a.ReplacementFailureReason = "", ""
			a.ReplacementUpdatedAt = now
		})
}

// ReplacementChange is what a replacement step records as it moves on.
// Empty fields leave the row's value unchanged.
type ReplacementChange struct {
	InstanceID  string
	EnrollKeyID string
	PeerID      string
	PeerKey     string
}

// TransitionReplacement moves a replacement from one step to the next,
// recording change. The revision and the step must both match.
func (s *Store) TransitionReplacement(ctx context.Context, id string, expectedRevision uint64, from, to string, change ReplacementChange) (*Allocation, error) {
	if !validReplacementTransition(from, to) {
		return nil, fmt.Errorf("%w: replacement %s to %s is not a valid transition", ErrInvalid, from, to)
	}
	now := time.Now().UTC()
	return s.replace(ctx, id, expectedRevision, fmt.Sprintf("replacement: %s -> %s", from, to),
		func(current Allocation) error {
			if current.ReplacementState != from {
				return ErrExists
			}
			return nil
		},
		func(a *Allocation) {
			a.ReplacementState = to
			a.ReplacementUpdatedAt = now
			if change.InstanceID != "" {
				a.ReplacementInstanceID = change.InstanceID
			}
			if change.EnrollKeyID != "" {
				a.ReplacementEnrollKeyID = change.EnrollKeyID
			}
			if change.PeerID != "" {
				a.ReplacementPeerID = change.PeerID
			}
			if change.PeerKey != "" {
				a.ReplacementPeerKey = change.PeerKey
			}
		})
}

// FailReplacement records that the replacement stopped at from, leaving the
// Aven of record serving and the allocation's State untouched.
func (s *Store) FailReplacement(ctx context.Context, id string, expectedRevision uint64, from, reason string) (*Allocation, error) {
	return s.replace(ctx, id, expectedRevision, fmt.Sprintf("replacement failed at %s: %s", from, reason),
		func(current Allocation) error {
			if current.ReplacementState != from {
				return ErrExists
			}
			return nil
		},
		func(a *Allocation) {
			a.ReplacementState = ReplacementStateFailed
			a.ReplacementFailedStep, a.ReplacementFailureReason = from, reason
		})
}

// RecordPeerKey fills in the Aven of record's peer key, for an allocation
// bound before PeerKey was kept. Only while a replacement is provisioning:
// that step cannot hold the new Aven back without it.
func (s *Store) RecordPeerKey(ctx context.Context, id string, expectedRevision uint64, peerKey string) (*Allocation, error) {
	return s.replace(ctx, id, expectedRevision, "recorded the aven's peer key",
		func(current Allocation) error {
			if current.ReplacementState != ReplacementStateProvisioning {
				return ErrExists
			}
			return nil
		},
		func(a *Allocation) { a.PeerKey = peerKey })
}

// ReplacementProgress is what RecordReplacementProgress writes. Nil fields
// leave the stored value unchanged.
type ReplacementProgress struct {
	AdvertGeneration *uint64
	TrafficQuiet     *bool
	DevicesReached   *int
	DevicesOnline    *int
}

// RecordReplacementProgress stores a step's reading without bumping the
// revision, so the console's view of the allocation is not invalidated every
// tick. It fails with ErrExists once the replacement has left expectedState.
func (s *Store) RecordReplacementProgress(ctx context.Context, id, expectedState string, progress ReplacementProgress) error {
	account, err := accountFromContext(ctx)
	if err != nil {
		return err
	}
	updates := map[string]any{}
	if progress.AdvertGeneration != nil {
		updates["replacement_advert_generation"] = *progress.AdvertGeneration
	}
	if progress.TrafficQuiet != nil {
		updates["replacement_traffic_quiet"] = *progress.TrafficQuiet
	}
	if progress.DevicesReached != nil {
		updates["replacement_devices_reached"] = *progress.DevicesReached
	}
	if progress.DevicesOnline != nil {
		updates["replacement_devices_online"] = *progress.DevicesOnline
	}
	if len(updates) == 0 {
		return nil
	}
	result := s.db.WithContext(ctx).Model(&Allocation{}).
		Where("account_id = ? AND id = ? AND replacement_state = ?", account, id, expectedState).
		UpdateColumns(updates)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrExists
	}
	return nil
}

// RecordEgressAddress stores the allocation's own egress address, in any
// state and without bumping the revision: it is the driver's report of what
// already happened, and must not invalidate the console's view.
func (s *Store) RecordEgressAddress(ctx context.Context, id, address string) error {
	account, err := accountFromContext(ctx)
	if err != nil {
		return err
	}
	result := s.db.WithContext(ctx).Model(&Allocation{}).
		Where("account_id = ? AND id = ?", account, id).
		UpdateColumn("egress_address", address)
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected != 1 {
		return ErrNotFound
	}
	return nil
}

// CompleteReplacement makes the new Aven the allocation's own: its
// instance, key, peer and image become the allocation's, and the
// replacement ends. The old instance must already be gone.
func (s *Store) CompleteReplacement(ctx context.Context, id string, expectedRevision uint64) (*Allocation, error) {
	return s.replace(ctx, id, expectedRevision, "replacement complete",
		func(current Allocation) error {
			if current.ReplacementState != ReplacementStateDestroying {
				return ErrExists
			}
			if current.ReplacementInstanceID == "" || current.ReplacementPeerID == "" {
				return fmt.Errorf("%w: the replacement has no instance or peer to cut over to", ErrInvalid)
			}
			return nil
		},
		func(a *Allocation) {
			a.Image = a.DesiredImage
			a.InstanceID, a.EnrollKeyID = a.ReplacementInstanceID, a.ReplacementEnrollKeyID
			a.InstanceCorrelationID = a.replacementCorrelation()
			a.ReplacementCorrelationID = ""
			a.PeerID, a.PeerKey = a.ReplacementPeerID, a.ReplacementPeerKey
			a.DesiredImage, a.ReplacementState = "", ""
			a.ReplacementInstanceID, a.ReplacementEnrollKeyID = "", ""
			a.ReplacementPeerID, a.ReplacementPeerKey = "", ""
			a.ReplacementFailedStep, a.ReplacementFailureReason = "", ""
			a.clearReplacementProgress()
		})
}

// HeldAvenCandidates is what the netmap handler needs to keep a new Aven out
// of other nodes' offers until it is admitted: for every route of an
// accountID allocation whose replacement holds its new Aven back, the one
// handle that may be offered for it, the Aven of record's. Route IDs are the
// routes' own, before any per-peer suffix.
//
// An allocation whose Aven of record's key is not known yet holds nothing
// back: the provisioning step records the key before it launches anything,
// so no new Aven exists while it is missing.
func (s *Store) HeldAvenCandidates(ctx context.Context, accountID string) (map[string]string, error) {
	var rows []Allocation
	err := s.db.WithContext(ctx).
		Where("account_id = ? AND replacement_state != ?", accountID, "").
		Find(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("aven allocation: held candidates: %w", err)
	}
	var held map[string]string
	for _, a := range rows {
		if !a.holdsNewAvenBack() || a.PeerKey == "" {
			continue
		}
		for _, routeID := range a.RouteIDs {
			if held == nil {
				held = make(map[string]string)
			}
			held[routeID] = a.PeerKey
		}
	}
	return held, nil
}
