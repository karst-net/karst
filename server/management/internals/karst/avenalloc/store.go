// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package avenalloc stores an administrator's request for an aven -- an
// exit or subnet node -- on an infrastructure connection (ADR-0071, issue
// #592), and drives it through a durable state machine:
//
//	requested -> provisioning -> routing -> ready
//	ready <-> degraded -> rekeying -> ready (or back to degraded)
//	ready/degraded/rekeying/failed -> revoking -> deprovisioning -> deprovisioned
//	failed -> revoking (forget: cloud teardown skipped) -> ... -> deprovisioned
//	any in-flight step -> failed
//
// requested: control creates the aven's own system-managed group, mints a
// single-use aven-enroll key bound to it, and launches karstd through the
// connection's infraprovision.Driver with that key in an invitation.
// provisioning: waiting for the launched node to enroll -- the one peer the
// key admits lands in the group, and is bound to the allocation by ID.
// routing: control creates the allocation's routes (0.0.0.0/0, ::/0, and/or
// subnets) with the group as their peer group, offered to the permitted
// groups. ready: the worker keeps watching the aven's peer; one offline for
// longer than offlineThreshold, or gone, is degraded until it reconnects
// (issue #606). rekeying: an aven degraded for long enough is given a fresh
// identity on its existing instance -- old peer deleted, a new single-use
// key minted, the instance restarted with it -- keeping its group and
// routes (ADR-0073). Teardown withdraws the routes, deletes the key and the peer, then
// destroys the instance and the group -- so nothing is left offering a route
// through compute the system believes torn down.
//
// It is a sibling of estavellealloc rather than an extension of it: an
// estavelle allocation's granting step is estavelleservice access, an aven's
// is routes and a peer identity, and the two share only the driver and the
// location rule (estavellealloc.RequireAuthorizedLocation).
package avenalloc

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/rs/xid"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/karst/estavellealloc"
	"github.com/netbirdio/netbird/management/internals/karst/infraconnections"
	"github.com/netbirdio/netbird/management/internals/karst/locationreg"
	"github.com/netbirdio/netbird/management/server/types"
)

var (
	ErrNoAccount = errors.New("aven allocation: account scope missing")
	ErrInvalid   = errors.New("aven allocation: invalid allocation")
	ErrExists    = errors.New("aven allocation: allocation changed; reload before saving")
	ErrNotFound  = errors.New("aven allocation: allocation not found")
)

const (
	StateRequested      = "requested"
	StateProvisioning   = "provisioning"
	StateRouting        = "routing"
	StateReady          = "ready"
	StateDegraded       = "degraded"
	StateRekeying       = "rekeying"
	StateRevoking       = "revoking"
	StateDeprovisioning = "deprovisioning"
	StateDeprovisioned  = "deprovisioned"
	StateFailed         = "failed"
)

// ReplacementState is an Aven version replacement in flight (#687,
// ADR-0080), a side-channel on top of StateReady as estavellealloc's is: the
// allocation's group, routes and State never change, so a client's selected
// exit is the same route throughout. Empty means none is in flight.
//
// The new instance enrolls into the allocation's own group and so becomes a
// candidate of its routes at once; until it has passed admitting no other
// node is offered it (HeldAvenCandidates). Once it reports itself forwarding, the
// old Aven is marked retiring and the change pushed (advertising); the loop
// waits for the old one's traffic to stop and the advert to reach online
// devices, or a deadline (confirming); then deletes the old peer and stops
// its instance (retiring, destroying). A failed replacement keeps the step
// it failed at and resumes there (RetryReplacement).
const (
	ReplacementStateProvisioning = "provisioning"
	ReplacementStateEnrolling    = "enrolling"
	ReplacementStateAdmitting    = "admitting"
	ReplacementStateAdvertising  = "advertising"
	ReplacementStateConfirming   = "confirming"
	ReplacementStateRetiring     = "retiring"
	ReplacementStateDestroying   = "destroying"
	ReplacementStateFailed       = "failed"
)

// maxSubnets bounds one allocation's subnet routes -- each is a route row
// and a netmap entry for every permitted peer.
const maxSubnets = 16

type accountKey struct{}

func WithAccount(ctx context.Context, account string) context.Context {
	return context.WithValue(ctx, accountKey{}, account)
}

func accountFromContext(ctx context.Context) (string, error) {
	account, _ := ctx.Value(accountKey{}).(string)
	if strings.TrimSpace(account) == "" {
		return "", ErrNoAccount
	}
	return account, nil
}

// Allocation is one aven request and everything control created for it.
// GroupID is assigned at Create, before anything exists, so every step can
// find or create the group idempotently; EnrollKeyID, InstanceID, PeerID and
// RouteIDs are recorded as the steps that create them land, so teardown
// removes exactly what was made.
type Allocation struct {
	AccountID         string   `gorm:"primaryKey;size:64" json:"-"`
	ID                string   `gorm:"primaryKey;size:64" json:"id"`
	Name              string   `gorm:"not null" json:"name"`
	InfraConnectionID string   `gorm:"not null" json:"infra_connection_id"`
	Location          string   `gorm:"not null" json:"location"`
	ExitV4            bool     `json:"exit_v4,omitempty"`
	ExitV6            bool     `json:"exit_v6,omitempty"`
	Subnets           []string `gorm:"serializer:json" json:"subnets,omitempty"`
	PermittedGroups   []string `gorm:"serializer:json" json:"permitted_groups,omitempty"`
	Image             string   `gorm:"not null" json:"image"`
	State             string   `gorm:"not null;index" json:"state"`
	FailedStep        string   `json:"failed_step,omitempty"`
	FailureReason     string   `json:"failure_reason,omitempty"`
	GroupID           string   `json:"group_id,omitempty"`
	EnrollKeyID       string   `json:"enroll_key_id,omitempty"`
	InstanceID        string   `json:"instance_id,omitempty"`
	PeerID            string   `json:"peer_id,omitempty"`
	// PeerKey is PeerID's peer key, the handle route candidates are known
	// by. Recorded when the peer is bound; an allocation from before it
	// existed has it filled in when a replacement starts.
	PeerKey  string   `json:"-"`
	RouteIDs []string `gorm:"serializer:json" json:"route_ids,omitempty"`
	// InstanceCorrelationID is what InstanceID was created under at the
	// driver: empty for the allocation's first instance, which used ID;
	// a replacement's own ID once CompleteReplacement has made it the
	// allocation's. See Allocation.instanceCorrelation.
	InstanceCorrelationID string `json:"-"`
	// EgressAddress is the allocation's own public egress address, where
	// its driver keeps one across instances (infraprovision.EgressAddresser,
	// #688): recorded once it is first attached, and the same after every
	// replacement. Empty where the driver gives each instance its own, so a
	// replacement changes the exit's egress IP.
	EgressAddress string `json:"egress_address,omitempty"`
	// RekeyAttempts counts ADR-0073 re-keys since the aven was last ready
	// for rekeyAttemptsResetAfter; RekeyLaunchedAt is set once the current
	// attempt has restarted the instance, and cleared on leaving rekeying.
	RekeyAttempts   int        `gorm:"not null;default:0" json:"rekey_attempts,omitempty"`
	RekeyLaunchedAt *time.Time `json:"-"`
	// CloudTeardownSkipped marks a teardown an administrator started with
	// RequestForget (#771): the worker withdraws the aven's routes, key,
	// peer and group as usual, but never calls the infrastructure
	// connection, so nothing still running in the cloud is destroyed or
	// tracked. Set on entering revoking, and kept once deprovisioned as the
	// record that the cloud half was skipped.
	CloudTeardownSkipped bool `gorm:"not null;default:false" json:"cloud_teardown_skipped,omitempty"`
	// DesiredImage and the Replacement fields track one version replacement
	// (see ReplacementState). The Replacement instance, key and peer are the
	// new Aven's until CompleteReplacement makes them the allocation's own.
	DesiredImage          string `json:"desired_image,omitempty"`
	ReplacementState      string `json:"replacement_state,omitempty"`
	ReplacementInstanceID string `json:"replacement_instance_id,omitempty"`
	// ReplacementCorrelationID is what the new instance is created under at
	// the driver: unique to this replacement, set when it is requested. See
	// Allocation.replacementCorrelation.
	ReplacementCorrelationID string    `json:"-"`
	ReplacementEnrollKeyID   string    `json:"-"`
	ReplacementPeerID        string    `json:"replacement_peer_id,omitempty"`
	ReplacementPeerKey       string    `json:"-"`
	ReplacementFailedStep    string    `json:"replacement_failed_step,omitempty"`
	ReplacementFailureReason string    `json:"replacement_failure_reason,omitempty"`
	ReplacementUpdatedAt     time.Time `json:"-"`
	// ReplacementAdvertGeneration is the account's netmap generation once
	// the old Aven was marked retiring: a device whose netmap is at least
	// this new has been told.
	ReplacementAdvertGeneration uint64 `gorm:"not null;default:0" json:"-"`
	// ReplacementTrafficQuiet, ReplacementDevicesReached and
	// ReplacementDevicesOnline are the confirming step's last reading: whether
	// the old Aven has gone quiet on every route, and how many online
	// devices have the advert. Nil until read.
	ReplacementTrafficQuiet   *bool     `json:"replacement_traffic_quiet,omitempty"`
	ReplacementDevicesReached *int      `json:"replacement_devices_reached,omitempty"`
	ReplacementDevicesOnline  *int      `json:"replacement_devices_online,omitempty"`
	Revision                  uint64    `gorm:"not null;default:0" json:"revision"`
	CreatedAt                 time.Time `json:"created_at"`
	UpdatedAt                 time.Time `json:"updated_at"`
}

func (Allocation) TableName() string { return "karst_aven_allocations" }

// AllocationHistory is the append-only transition audit trail, as
// estavellealloc keeps one.
type AllocationHistory struct {
	ID           uint   `gorm:"primaryKey"`
	AccountID    string `gorm:"index"`
	AllocationID string `gorm:"index"`
	FromState    string
	ToState      string
	Reason       string
	CreatedAt    time.Time `gorm:"index"`
}

func (AllocationHistory) TableName() string { return "karst_aven_allocation_history" }

type Store struct {
	db *gorm.DB
	// maxConcurrentAllocations is ADR-0045 §6's mandatory ceiling, as for
	// estavelle allocations: zero (unset) refuses every request rather than
	// allowing unbounded billable instances.
	maxConcurrentAllocations int
}

func NewStore(db *gorm.DB) (*Store, error) {
	if db == nil {
		return nil, fmt.Errorf("aven allocation: nil database")
	}
	if err := db.AutoMigrate(&Allocation{}, &AllocationHistory{}, &locationreg.StoredLocation{}); err != nil {
		return nil, err
	}
	return &Store{db: db}, nil
}

// SetMaxConcurrentAllocations wires the per-account ceiling once, at boot.
func (s *Store) SetMaxConcurrentAllocations(n int) { s.maxConcurrentAllocations = n }

func validTransition(from, to string) bool {
	switch from {
	case StateRequested:
		return to == StateProvisioning || to == StateFailed
	case StateProvisioning:
		return to == StateRouting || to == StateFailed
	case StateRouting:
		return to == StateReady || to == StateFailed
	case StateReady:
		return to == StateDegraded || to == StateRevoking
	case StateDegraded:
		return to == StateReady || to == StateRekeying || to == StateRevoking
	case StateRekeying:
		return to == StateReady || to == StateDegraded || to == StateRevoking
	case StateFailed:
		return to == StateRevoking
	case StateRevoking:
		return to == StateDeprovisioning || to == StateFailed
	case StateDeprovisioning:
		return to == StateDeprovisioned || to == StateFailed
	default:
		return false
	}
}

// RoutePrefixes is every prefix this allocation offers: the default routes
// its exit flags ask for, then its subnets.
func (a Allocation) RoutePrefixes() []netip.Prefix {
	var out []netip.Prefix
	if a.ExitV4 {
		out = append(out, netip.MustParsePrefix("0.0.0.0/0"))
	}
	if a.ExitV6 {
		out = append(out, netip.MustParsePrefix("::/0"))
	}
	for _, s := range a.Subnets {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// normalizeSubnets parses, canonicalizes and de-duplicates subnets. A default
// route is refused here: that is what the exit flags are for, and they carry
// the exit semantics (client consent) a plain subnet route does not.
func normalizeSubnets(raw []string) ([]string, error) {
	if len(raw) > maxSubnets {
		return nil, fmt.Errorf("%w: at most %d subnets", ErrInvalid, maxSubnets)
	}
	seen := map[netip.Prefix]bool{}
	out := make([]string, 0, len(raw))
	for _, s := range raw {
		p, err := netip.ParsePrefix(strings.TrimSpace(s))
		if err != nil {
			return nil, fmt.Errorf("%w: subnet %q is not a CIDR", ErrInvalid, s)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("%w: %s is a default route -- use the internet exit options instead", ErrInvalid, p)
		}
		if p != p.Masked() {
			return nil, fmt.Errorf("%w: subnet %s has host bits set (did you mean %s?)", ErrInvalid, p, p.Masked())
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p.String())
		}
	}
	return out, nil
}

// karstdImageRepository is where every release publishes karstd's image
// (.github/workflows/deliverables.yml).
const karstdImageRepository = "ghcr.io/karst-net/karstd"

// normalizeImage expands a bare release tag -- what the console's version
// picker offers -- to the karstd image reference a driver can pull. Anything
// already naming a repository is kept as given.
func normalizeImage(image string) string {
	if strings.ContainsAny(image, "/@") {
		return image
	}
	return karstdImageRepository + ":" + strings.TrimPrefix(image, ":")
}

func validateDraft(draft Allocation) (Allocation, error) {
	draft.Name = strings.TrimSpace(draft.Name)
	draft.Image = strings.TrimSpace(draft.Image)
	if draft.Name == "" {
		return draft, fmt.Errorf("%w: name is required", ErrInvalid)
	}
	if len(draft.Name) > 64 {
		return draft, fmt.Errorf("%w: name is at most 64 characters", ErrInvalid)
	}
	if strings.TrimSpace(draft.InfraConnectionID) == "" {
		return draft, fmt.Errorf("%w: infra_connection_id is required", ErrInvalid)
	}
	if strings.TrimSpace(draft.Location) == "" {
		return draft, fmt.Errorf("%w: location is required", ErrInvalid)
	}
	if draft.Image == "" || strings.ContainsAny(draft.Image, " \t\n") {
		return draft, fmt.Errorf("%w: image is required (ghcr.io/karst-net/karstd:<tag>)", ErrInvalid)
	}
	draft.Image = normalizeImage(draft.Image)
	subnets, err := normalizeSubnets(draft.Subnets)
	if err != nil {
		return draft, err
	}
	draft.Subnets = subnets
	if !draft.ExitV4 && !draft.ExitV6 && len(draft.Subnets) == 0 {
		return draft, fmt.Errorf("%w: choose internet exit, at least one subnet, or both", ErrInvalid)
	}
	if len(draft.PermittedGroups) == 0 {
		return draft, fmt.Errorf("%w: choose at least one permitted group -- default is no access", ErrInvalid)
	}
	return draft, nil
}

// Create validates the request in the caller's account and persists it as
// StateRequested in one transaction, with no provider call inside it.
func (s *Store) Create(ctx context.Context, draft Allocation) (*Allocation, error) {
	account, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	draft, err = validateDraft(draft)
	if err != nil {
		return nil, err
	}
	if s.maxConcurrentAllocations <= 0 {
		return nil, fmt.Errorf("%w: KARST_ESTAVELLE_ALLOCATE_MAX_CONCURRENT is not configured -- set a per-account concurrency ceiling before allocating an aven (ADR-0045 §6)", ErrInvalid)
	}
	now := time.Now().UTC()
	allocation := Allocation{
		AccountID:         account,
		ID:                xid.New().String(),
		Name:              draft.Name,
		InfraConnectionID: draft.InfraConnectionID,
		Location:          draft.Location,
		ExitV4:            draft.ExitV4,
		ExitV6:            draft.ExitV6,
		Subnets:           draft.Subnets,
		PermittedGroups:   draft.PermittedGroups,
		Image:             draft.Image,
		State:             StateRequested,
		GroupID:           xid.New().String(),
		Revision:          1,
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var connection infraconnections.Account
		if err := tx.Where("account_id = ? AND id = ?", account, allocation.InfraConnectionID).First(&connection).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return fmt.Errorf("%w: infra_connection_id is not registered in this account", ErrInvalid)
			}
			return err
		}
		if !connection.Type.SupportsActuation() {
			return fmt.Errorf("%w: connection type %q does not support aven allocation yet", ErrInvalid, connection.Type)
		}
		if err := estavellealloc.RequireAuthorizedLocation(tx, account, connection, allocation.Location); err != nil {
			return fmt.Errorf("%w: %s", ErrInvalid, strings.TrimPrefix(err.Error(), estavellealloc.ErrInvalid.Error()+": "))
		}
		if err := infraconnections.CheckPlacement(tx, connection, allocation.Location, true); err != nil {
			return fmt.Errorf("%w: %s", ErrInvalid, strings.TrimPrefix(err.Error(), infraconnections.ErrInvalid.Error()+": "))
		}
		var nonTerminal int64
		if err := tx.Model(&Allocation{}).Where("account_id = ? AND state != ?", account, StateDeprovisioned).Count(&nonTerminal).Error; err != nil {
			return err
		}
		if nonTerminal >= int64(s.maxConcurrentAllocations) {
			return fmt.Errorf("%w: this account already has %d non-terminal aven allocation(s), at or above the configured ceiling of %d", ErrInvalid, nonTerminal, s.maxConcurrentAllocations)
		}
		for _, id := range allocation.PermittedGroups {
			var count int64
			if err := tx.Model(&types.Group{}).Where("account_id = ? AND id = ?", account, id).Count(&count).Error; err != nil {
				return err
			}
			if count != 1 {
				return fmt.Errorf("%w: selected group is unavailable in this account", ErrInvalid)
			}
		}
		if err := tx.Create(&allocation).Error; err != nil {
			return err
		}
		return tx.Create(&AllocationHistory{AccountID: account, AllocationID: allocation.ID, ToState: StateRequested, Reason: "allocation requested", CreatedAt: now}).Error
	})
	if err != nil {
		return nil, err
	}
	return &allocation, nil
}

func (s *Store) Get(ctx context.Context, id string) (*Allocation, error) {
	account, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	var current Allocation
	if err := s.db.WithContext(ctx).Where("account_id = ? AND id = ?", account, id).First(&current).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &current, nil
}

func (s *Store) List(ctx context.Context) ([]Allocation, error) {
	account, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	rows := make([]Allocation, 0)
	if err := s.db.WithContext(ctx).Where("account_id = ?", account).Order("created_at, id").Find(&rows).Error; err != nil {
		return nil, err
	}
	return rows, nil
}

// Progress is what a transition records besides the state itself; empty
// fields leave the row's value unchanged.
type Progress struct {
	Reason      string
	EnrollKeyID string
	InstanceID  string
	PeerID      string
	PeerKey     string
	RouteIDs    []string
	// StartRekey counts one more ADR-0073 re-key attempt.
	StartRekey bool
	// SkipCloudTeardown is recorded on entering StateRevoking, as
	// Allocation.CloudTeardownSkipped: RequestForget sets it, and every
	// other way into teardown clears it.
	SkipCloudTeardown bool
}

// Transition is one compare-and-set state change: both expectedRevision and
// expectedState must match, so a step can never skip past a concurrent
// writer. A transition to StateFailed records expectedState as FailedStep
// and Reason as FailureReason; one to StateDegraded records Reason as
// FailureReason, so the console can say why; any other transition clears
// both.
func (s *Store) Transition(ctx context.Context, id string, expectedRevision uint64, expectedState, to string, progress Progress) (*Allocation, error) {
	account, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if !validTransition(expectedState, to) {
		return nil, fmt.Errorf("%w: %s to %s is not a valid transition", ErrInvalid, expectedState, to)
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
		if current.Revision != expectedRevision || current.State != expectedState {
			return ErrExists
		}
		current.State = to
		current.Revision++
		current.UpdatedAt = now
		switch to {
		case StateFailed:
			current.FailedStep, current.FailureReason = expectedState, progress.Reason
		case StateDegraded, StateRekeying:
			current.FailedStep, current.FailureReason = "", progress.Reason
		default:
			current.FailedStep, current.FailureReason = "", ""
		}
		if progress.EnrollKeyID != "" {
			current.EnrollKeyID = progress.EnrollKeyID
		}
		if progress.InstanceID != "" {
			current.InstanceID = progress.InstanceID
		}
		if progress.PeerID != "" {
			current.PeerID = progress.PeerID
		}
		if progress.PeerKey != "" {
			current.PeerKey = progress.PeerKey
		}
		if progress.RouteIDs != nil {
			current.RouteIDs = progress.RouteIDs
		}
		if progress.StartRekey {
			current.RekeyAttempts++
		}
		if to != StateRekeying {
			current.RekeyLaunchedAt = nil
		}
		if to == StateRevoking {
			current.CloudTeardownSkipped = progress.SkipCloudTeardown
		}
		result := tx.Model(&Allocation{}).Where("account_id = ? AND id = ? AND revision = ?", account, id, expectedRevision).
			Select("State", "Revision", "UpdatedAt", "FailedStep", "FailureReason", "EnrollKeyID", "InstanceID", "PeerID", "PeerKey", "RouteIDs", "RekeyAttempts", "RekeyLaunchedAt", "CloudTeardownSkipped").
			Updates(&current)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrExists
		}
		return tx.Create(&AllocationHistory{AccountID: account, AllocationID: id, FromState: expectedState, ToState: to, Reason: progress.Reason, CreatedAt: now}).Error
	})
	if err != nil {
		return nil, err
	}
	return &current, nil
}

// RequestDeprovision is the console's entry into teardown: a ready, degraded,
// rekeying or failed allocation moves to StateRevoking, and the worker takes it from there.
func (s *Store) RequestDeprovision(ctx context.Context, id string, expectedRevision uint64) (*Allocation, error) {
	current, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if current.Revision != expectedRevision {
		return nil, ErrExists
	}
	if current.State != StateReady && current.State != StateDegraded && current.State != StateRekeying && current.State != StateFailed {
		return nil, fmt.Errorf("%w: allocation is still in progress", ErrInvalid)
	}
	return s.Transition(ctx, id, expectedRevision, current.State, StateRevoking, Progress{Reason: "deprovision requested"})
}

// RequestForget is teardown for a failed allocation whose cloud can no
// longer be reached -- its credentials revoked or its account closed, so
// every deprovision fails at the driver (#771). It runs the control-side
// half exactly as RequestDeprovision does (routes, enroll key, peer, group)
// and skips the instance and egress address, recording that it did. The
// allocation ends deprovisioned and can then be deleted, which frees its
// infrastructure connection. Anything still running in the cloud is no
// longer tracked by Karst: the API makes the administrator acknowledge that.
func (s *Store) RequestForget(ctx context.Context, id string, expectedRevision uint64) (*Allocation, error) {
	current, err := s.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	if current.Revision != expectedRevision {
		return nil, ErrExists
	}
	if current.State != StateFailed {
		return nil, fmt.Errorf("%w: only a failed allocation can be forgotten; deprovision it instead", ErrInvalid)
	}
	return s.Transition(ctx, id, expectedRevision, StateFailed, StateRevoking, Progress{Reason: "forget requested: cloud teardown skipped", SkipCloudTeardown: true})
}

// RecordRekey records that the current re-key attempt restarted the aven
// with a fresh key (ADR-0073): the new key and instance, no bound peer (the
// old one was deleted), and when the attempt's enrollment wait began.
func (s *Store) RecordRekey(ctx context.Context, id string, expectedRevision uint64, keyID, instanceID string) (*Allocation, error) {
	now := time.Now().UTC()
	return s.update(ctx, id, expectedRevision, StateRekeying, "instance restarted with a fresh key; waiting for it to enroll", func(a *Allocation) {
		a.EnrollKeyID, a.InstanceID, a.PeerID, a.PeerKey, a.RekeyLaunchedAt = keyID, instanceID, "", "", &now
	})
}

// NoteDegraded replaces a degraded allocation's reason without changing its
// state.
func (s *Store) NoteDegraded(ctx context.Context, id string, expectedRevision uint64, reason string) (*Allocation, error) {
	return s.update(ctx, id, expectedRevision, StateDegraded, reason, func(a *Allocation) {
		a.FailureReason = reason
	})
}

// ResetRekeyAttempts clears the attempt count of an aven that has stayed
// ready for rekeyAttemptsResetAfter.
func (s *Store) ResetRekeyAttempts(ctx context.Context, id string, expectedRevision uint64) (*Allocation, error) {
	return s.update(ctx, id, expectedRevision, StateReady, "ready long enough: re-key attempts reset", func(a *Allocation) {
		a.RekeyAttempts = 0
	})
}

// update is a compare-and-set change that keeps the state: like
// Transition, it bumps the revision and records a history entry. It leaves
// UpdatedAt alone, which marks when the allocation entered its state --
// the clock rekeyAfter and rekeyAttemptsResetAfter run on.
func (s *Store) update(ctx context.Context, id string, expectedRevision uint64, state, reason string, change func(*Allocation)) (*Allocation, error) {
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
		if current.Revision != expectedRevision || current.State != state {
			return ErrExists
		}
		change(&current)
		current.Revision++
		result := tx.Model(&Allocation{}).Where("account_id = ? AND id = ? AND revision = ?", account, id, expectedRevision).
			Select("Revision", "FailureReason", "EnrollKeyID", "InstanceID", "PeerID", "PeerKey", "RekeyAttempts", "RekeyLaunchedAt").
			UpdateColumns(&current) // UpdateColumns: GORM must not bump updated_at
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrExists
		}
		return tx.Create(&AllocationHistory{AccountID: account, AllocationID: id, FromState: state, ToState: state, Reason: reason, CreatedAt: now}).Error
	})
	if err != nil {
		return nil, err
	}
	return &current, nil
}

// Delete removes a row that holds nothing: never started (requested) or
// fully torn down (deprovisioned).
func (s *Store) Delete(ctx context.Context, id string, expectedRevision uint64) error {
	account, err := accountFromContext(ctx)
	if err != nil {
		return err
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var current Allocation
		if err := tx.Where("account_id = ? AND id = ?", account, id).First(&current).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrNotFound
			}
			return err
		}
		if current.Revision != expectedRevision {
			return ErrExists
		}
		if current.State != StateRequested && current.State != StateDeprovisioned {
			return fmt.Errorf("%w: allocation must be deprovisioned before deletion", ErrInvalid)
		}
		result := tx.Where("account_id = ? AND id = ? AND revision = ?", account, id, expectedRevision).Delete(&Allocation{})
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrExists
		}
		return nil
	})
}

// PendingAcrossAccounts lists every allocation the worker still has to move,
// plus the ready and degraded ones whose peer it watches (healthStep).
func (s *Store) PendingAcrossAccounts(ctx context.Context) ([]Allocation, error) {
	rows := make([]Allocation, 0)
	err := s.db.WithContext(ctx).
		Where("state IN ?", []string{StateRequested, StateProvisioning, StateRouting, StateReady, StateDegraded, StateRekeying, StateRevoking, StateDeprovisioning}).
		Order("created_at, id").
		Find(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("aven allocation: list pending across accounts: %w", err)
	}
	return rows, nil
}

// HasNonTerminalAllocations backs infraconnections' delete guard, as
// estavellealloc.Store's does: a connection still backing an aven cannot be
// removed out from under it.
func (s *Store) HasNonTerminalAllocations(ctx context.Context, accountID, infraConnectionID string) (bool, error) {
	var count int64
	err := s.db.WithContext(ctx).Model(&Allocation{}).
		Where("account_id = ? AND infra_connection_id = ? AND state != ?", accountID, infraConnectionID, StateDeprovisioned).
		Count(&count).Error
	return count > 0, err
}

// HasNonTerminalAllocationsAt is HasNonTerminalAllocations for one
// location of the connection: infraconnections.PlacementReferenceChecker.
func (s *Store) HasNonTerminalAllocationsAt(ctx context.Context, accountID, infraConnectionID, location string) (bool, error) {
	var count int64
	err := s.db.WithContext(ctx).Model(&Allocation{}).
		Where("account_id = ? AND infra_connection_id = ? AND location = ? AND state != ?", accountID, infraConnectionID, location, StateDeprovisioned).
		Count(&count).Error
	return count > 0, err
}
