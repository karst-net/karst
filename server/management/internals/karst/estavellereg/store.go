// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package estavellereg

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/management/internals/karst/channel"
	"github.com/netbirdio/netbird/management/server/migration"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/shared/management/proto"
)

var (
	ErrNotFound = errors.New("relay registry: relay not found")
	ErrExists   = errors.New("relay registry: relay already exists")
)

var ErrNoAccount = errors.New("relay registry: account scope missing")

type accountContextKey struct{}

func WithAccount(ctx context.Context, accountID string) context.Context {
	return context.WithValue(ctx, accountContextKey{}, accountID)
}
func accountFromContext(ctx context.Context) (string, error) {
	accountID, _ := ctx.Value(accountContextKey{}).(string)
	if accountID == "" {
		return "", ErrNoAccount
	}
	return accountID, nil
}

// StoredEstavelle is the database form of a validated registry entry. The ID is
// derived from the pinned identity key and is never accepted independently.
type StoredEstavelle struct {
	AccountID     string `gorm:"primaryKey;size:64" json:"-"`
	ID            string `gorm:"primaryKey" json:"id"`
	Address       string `gorm:"not null" json:"address"`
	TLSServerName string `gorm:"not null" json:"tls_server_name"`
	IdentityKey   string `gorm:"not null" json:"identity_key"`
	Region        string `gorm:"not null" json:"region"`

	// LocationLat/LocationLon/LocationLabel are the operator-declared NOC-map
	// position (ADR-0046 §1), flat nullable columns rather than an embedded
	// struct to match gorm's column-per-field convention elsewhere in this
	// file. LocationLat is nil exactly when no location was declared; Lon and
	// Label are only meaningful when it isn't.
	LocationLat   *float64 `json:"-"`
	LocationLon   *float64 `json:"-"`
	LocationLabel string   `json:"-"`

	// Retiring marks an Estavelle that still serves but that nodes should
	// move off now: ADR-0080's make-before-break replacement (#682). It
	// stays registered, and stays the home of any node with nowhere else to
	// go, until it is deenrolled.
	Retiring bool `gorm:"not null;default:false" json:"retiring,omitempty"`
}

func (StoredEstavelle) TableName() string { return "karst_estavelles" }

// Telemetry is what a relay reports about itself — ADR-0021. Aggregate only,
// mirroring bins/karst-relay/src/metrics.rs's own disclosure posture: no
// per-node field belongs here, ever.
type Telemetry struct {
	LocalClients  int
	MeshPeers     int
	RemoteClients int
	BytesTotal    int64
	UptimeSecs    int64
	// DetectedLat/DetectedLon are the relay's self-reported position
	// (ADR-0048), detected via cloud instance metadata -- nil when the
	// relay didn't detect one (not running on a supported cloud, detection
	// disabled, or the probe failed/timed out). Never a default coordinate.
	DetectedLat *float64
	DetectedLon *float64
	// RTTUnder20ms/RTT20To50ms/RTT50To100ms/RTTOver100ms are ADR-0045 §4a's
	// demand-attribution signal: how many of this relay's currently
	// connected clients last measured RTT in each bucket. Aggregate counts
	// only, never a per-client value -- the same discipline every other
	// field here already follows.
	RTTUnder20ms int64
	RTT20To50ms  int64
	RTT50To100ms int64
	RTTOver100ms int64
	// CPUPercent/MemPercent are ADR-0078's addition: the relay's own
	// process CPU and resident-memory percentage at report time. Nil for
	// a report through ADR-0021's legacy HTTP path, which never carries
	// them, and for any platform the reporting agent's sampler does not
	// support — never a default of zero, which would read as "idle"
	// rather than "unknown".
	CPUPercent *float64
	MemPercent *float64
}

// EstavelleTelemetryRecord is the latest self-reported report a relay has pushed
// to the control plane, and the point of ADR-0021: deliberately its own
// table, not columns on StoredEstavelle. Registry data is operator-asserted
// configuration; this is relay-asserted, signature-authenticated
// observation, and a caller reading one must never be able to mistake it for
// the other.
type EstavelleTelemetryRecord struct {
	AccountID     string `gorm:"primaryKey;size:64"`
	ID            string `gorm:"primaryKey"`
	ReportedAt    time.Time
	LocalClients  int
	MeshPeers     int
	RemoteClients int
	BytesTotal    int64
	UptimeSecs    int64
	// DetectedLat/DetectedLon -- see Telemetry.DetectedLat/DetectedLon.
	DetectedLat *float64
	DetectedLon *float64
	// RTTUnder20ms/RTT20To50ms/RTT50To100ms/RTTOver100ms -- see
	// Telemetry's own fields of the same name.
	RTTUnder20ms int64
	RTT20To50ms  int64
	RTT50To100ms int64
	RTTOver100ms int64
	// CPUPercent/MemPercent — see Telemetry.CPUPercent/MemPercent.
	CPUPercent *float64
	MemPercent *float64
}

func (EstavelleTelemetryRecord) TableName() string { return "karst_estavelle_telemetry" }

type Store struct {
	db             *gorm.DB
	compiledMu     sync.RWMutex
	compiledNetmap map[string]*proto.KarstEstavelle
	// Metrics is optional (nil is a valid, no-op value) and drives
	// management.karst.relay.registry.size.
	Metrics *telemetry.KarstMetrics
	// OnChange is optional and is called with the account after a registry
	// entry is created or deleted, so its nodes can be told to re-fetch the
	// netmap that lists it (GitHub issue #681). It must not block.
	OnChange func(accountID string)
}

func (s *Store) changed(accountID string) {
	if s.OnChange != nil {
		s.OnChange(accountID)
	}
}

func NewStore(db *gorm.DB) (*Store, error) {
	if db == nil {
		return nil, fmt.Errorf("relay registry: nil database")
	}
	ctx := context.Background()
	// ADR-0069's clean-break Relay->Estavelle rename: these tables were
	// karst_relays/karst_relay_telemetry before. RenameTable is idempotent,
	// so this is a no-op once the rename has happened.
	if err := migration.RenameTable[StoredEstavelle](ctx, db, "karst_relays"); err != nil {
		return nil, fmt.Errorf("relay registry: migrate: %w", err)
	}
	if err := migration.RenameTable[EstavelleTelemetryRecord](ctx, db, "karst_relay_telemetry"); err != nil {
		return nil, fmt.Errorf("relay registry: migrate: %w", err)
	}
	if err := db.AutoMigrate(&StoredEstavelle{}, &EstavelleTelemetryRecord{}, &RegionDemandSample{}); err != nil {
		return nil, fmt.Errorf("relay registry: migrate: %w", err)
	}
	return &Store{db: db, compiledNetmap: make(map[string]*proto.KarstEstavelle)}, nil
}

func (s *Store) Create(ctx context.Context, entry Entry) (*StoredEstavelle, error) {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	relay, err := Compile(entry)
	if err != nil {
		return nil, err
	}
	record := &StoredEstavelle{AccountID: accountID, ID: base64.RawURLEncoding.EncodeToString(relay.EstavelleId), Address: relay.Address, TLSServerName: relay.TlsServerName, IdentityKey: entry.IdentityKey, Region: relay.Region}
	if relay.Location != nil {
		lat, lon := relay.Location.Lat, relay.Location.Lon
		record.LocationLat, record.LocationLon, record.LocationLabel = &lat, &lon, relay.Location.Label
	}
	var existing StoredEstavelle
	if err := s.db.Where("account_id = ? AND id = ?", accountID, record.ID).First(&existing).Error; err == nil {
		return nil, ErrExists
	} else if !errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, fmt.Errorf("relay registry: lookup: %w", err)
	}
	// The preflight gives a clear response in the ordinary case; the conflict
	// clause handles two simultaneous creates without exposing a driver-specific
	// unique-constraint message to either caller.
	result := s.db.Clauses(clause.OnConflict{DoNothing: true}).Create(record)
	if result.Error != nil {
		return nil, fmt.Errorf("relay registry: create: %w", result.Error)
	}
	if result.RowsAffected == 0 {
		return nil, ErrExists
	}
	s.invalidateCompiled(accountID, record.ID)
	s.recordSize(accountID)
	s.changed(accountID)
	return record, nil
}

func (s *Store) List(ctx context.Context) ([]StoredEstavelle, error) {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	var records []StoredEstavelle
	if err := s.db.Where("account_id = ?", accountID).Order("id").Find(&records).Error; err != nil {
		return nil, err
	}
	return records, nil
}

func (s *Store) Delete(ctx context.Context, id string) error {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return err
	}
	result := s.db.Where("account_id = ? AND id = ?", accountID, id).Delete(&StoredEstavelle{})
	if result.Error != nil {
		return result.Error
	}
	if result.RowsAffected == 0 {
		return ErrNotFound
	}
	s.invalidateCompiled(accountID, id)
	s.recordSize(accountID)
	s.changed(accountID)
	return nil
}

// SetRetiring marks an Estavelle retiring, or no longer retiring (#682,
// ADR-0080): nodes move their homes off a retiring one, keeping it only
// when there is nowhere else to go. The change is pushed to the account's
// nodes at once.
func (s *Store) SetRetiring(ctx context.Context, id string, retiring bool) error {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return err
	}
	var existing StoredEstavelle
	if err := s.db.Where("account_id = ? AND id = ?", accountID, id).First(&existing).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}
		return fmt.Errorf("relay registry: lookup: %w", err)
	}
	if existing.Retiring == retiring {
		return nil
	}
	if err := s.db.Model(&StoredEstavelle{}).Where("account_id = ? AND id = ?", accountID, id).
		Update("retiring", retiring).Error; err != nil {
		return fmt.Errorf("relay registry: set retiring: %w", err)
	}
	s.invalidateCompiled(accountID, id)
	s.changed(accountID)
	return nil
}

// DeleteByAddress removes the registry entry whose Address matches exactly,
// byte for byte — issue #319, for a Kubernetes-driven relay's own
// destroy(): the driver computes a to-be-destroyed instance's address
// deterministically (karst-scaler-k8s's own bundle.rs/driver.rs) but never
// learns its registry id, which is derived from the relay's own identity
// key (EstavelleID), generated at the relay's own boot, not from its address.
//
// The id here cannot be derived from the input directly — a relay's id and
// its address are independent values. So this looks the row up by address
// first, then deletes by the id it finds, reusing Delete for the
// invalidation/metrics side effects that method already has right.
func (s *Store) DeleteByAddress(ctx context.Context, address string) error {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return err
	}
	var existing StoredEstavelle
	if err := s.db.Where("account_id = ? AND address = ?", accountID, address).First(&existing).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}
		return fmt.Errorf("relay registry: lookup by address: %w", err)
	}
	return s.Delete(ctx, existing.ID)
}

// DeleteByTLSServerName removes the registry entry whose TLSServerName
// matches exactly — issue #329, the AWS driver's own counterpart to
// DeleteByAddress (#319). An EC2 instance's own registered Address is
// resolved by the relay itself via IMDS after boot, never known to (or
// learnable by) the driver; its TLSServerName, by contrast, is derived
// from the enrollment token and knowable before the instance even exists
// (bundle::tls_server_name in bins/karst-scaler-aws), so this is the key
// that driver's own destroy() can actually supply. Same two-step
// lookup-then-Delete shape as DeleteByAddress, for the same reason: a
// relay's registry id is derived from its identity key, independent of
// either Address or TLSServerName.
func (s *Store) DeleteByTLSServerName(ctx context.Context, tlsServerName string) error {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return err
	}
	var existing StoredEstavelle
	if err := s.db.Where("account_id = ? AND tls_server_name = ?", accountID, tlsServerName).First(&existing).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}
		return fmt.Errorf("relay registry: lookup by tls_server_name: %w", err)
	}
	return s.Delete(ctx, existing.ID)
}

// FindByTLSServerName looks up the registry entry whose TLSServerName
// matches exactly, scoped to the caller's account -- the read-side
// counterpart to DeleteByTLSServerName (#329), for ADR-0063's "wait for
// the relay to register" step: the tls_server_name a Driver computes
// before an instance even exists (bundle::tls_server_name in
// bins/karst-scaler-aws) is the one identifier the allocation
// reconciliation loop can correlate against without yet knowing the
// relay's own identity-derived id.
func (s *Store) FindByTLSServerName(ctx context.Context, tlsServerName string) (*StoredEstavelle, error) {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	var existing StoredEstavelle
	if err := s.db.Where("account_id = ? AND tls_server_name = ?", accountID, tlsServerName).First(&existing).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("relay registry: find by tls_server_name: %w", err)
	}
	return &existing, nil
}

// FindByID looks up every registered relay with this id, across every
// account — ADR-0021. Unlike every other method here, deliberately not
// account-scoped: a relay authenticates a telemetry report by proving
// control of the key its own registry entry names, not by presenting an
// account context the way a user session does, so the lookup has to start
// from the id alone. Ordinarily returns at most one row; more than one means
// the same identity key was registered under two accounts, and both should
// see the report confirmed rather than this method guessing which one is
// "right".
// LookupFunc adapts this store to channel.IdentityLookup — ADR-0078. An
// estavelle opens a KARST-CONTROL-v1 channel presenting its own
// `estavelle_id` as `node_id`; this is tried as a fallback once
// node.Store's own LookupFunc has already missed (bootstrap.go composes the
// two), so an estavelle_id colliding with a real node_id is not a concern
// this needs to handle — an id is SHA-256(identity_pk), so the two
// namespaces only actually overlap at negligible, cryptographic-collision
// probability.
//
// Like node.Store.LookupFunc, nil on anything unresolved, including a
// database error: the caller is mid-handshake with an unauthenticated
// peer, and nil safely falls through to "verify against the presented key
// or reject".
//
// id is ordinarily unambiguous: FindByID can return more than one row only
// when the same identity key was registered under two accounts, and both
// rows carry that one key by construction (the id IS SHA-256 of it), so the
// first candidate's key is what every other candidate would answer too.
func (s *Store) LookupFunc() channel.IdentityLookup {
	return func(nodeID []byte) []byte {
		if len(nodeID) == 0 {
			return nil
		}
		candidates, err := s.FindByID(context.Background(), base64.RawURLEncoding.EncodeToString(nodeID))
		if err != nil || len(candidates) == 0 {
			return nil
		}
		key, err := base64.StdEncoding.DecodeString(candidates[0].IdentityKey)
		if err != nil {
			return nil
		}
		return key
	}
}

func (s *Store) FindByID(_ context.Context, id string) ([]StoredEstavelle, error) {
	var records []StoredEstavelle
	if err := s.db.Where("id = ?", id).Find(&records).Error; err != nil {
		return nil, fmt.Errorf("relay registry: find by id: %w", err)
	}
	return records, nil
}

// RecordTelemetry stores the latest self-reported report for one relay under
// one account — ADR-0021. An upsert: a relay reports on an interval, so the
// common case after the first report is always "replace what's there".
func (s *Store) RecordTelemetry(_ context.Context, accountID, id string, t Telemetry) error {
	record := &EstavelleTelemetryRecord{
		AccountID:     accountID,
		ID:            id,
		ReportedAt:    time.Now(),
		LocalClients:  t.LocalClients,
		MeshPeers:     t.MeshPeers,
		RemoteClients: t.RemoteClients,
		BytesTotal:    t.BytesTotal,
		UptimeSecs:    t.UptimeSecs,
		DetectedLat:   t.DetectedLat,
		DetectedLon:   t.DetectedLon,
		RTTUnder20ms:  t.RTTUnder20ms,
		RTT20To50ms:   t.RTT20To50ms,
		RTT50To100ms:  t.RTT50To100ms,
		RTTOver100ms:  t.RTTOver100ms,
		CPUPercent:    t.CPUPercent,
		MemPercent:    t.MemPercent,
	}
	err := s.db.Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "account_id"}, {Name: "id"}},
		UpdateAll: true,
	}).Create(record).Error
	if err != nil {
		return fmt.Errorf("relay registry: record telemetry: %w", err)
	}
	return nil
}

// LatestTelemetry returns the most recent report for a relay, or nil if none
// has ever arrived — ADR-0021.
func (s *Store) LatestTelemetry(ctx context.Context, id string) (*EstavelleTelemetryRecord, error) {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	var record EstavelleTelemetryRecord
	err = s.db.Where("account_id = ? AND id = ?", accountID, id).First(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("relay registry: latest telemetry: %w", err)
	}
	return &record, nil
}

// RegionDemand is one (region, account)'s aggregated RTT histogram —
// ADR-0045 §4a's per-(region, aquifer) demand signal, summed across every
// relay in that region this account has registered. AccountID is the
// aquifer modulo the deployment-wide prefix (ADR-0033).
type RegionDemand struct {
	Region       string
	AccountID    string
	RTTUnder20ms int64
	RTT20To50ms  int64
	RTT50To100ms int64
	RTTOver100ms int64
}

// DemandByRegion aggregates every account's latest relay telemetry RTT
// buckets, grouped by (region, account) — ADR-0045 §7 Phase 1's whole
// demand-side input. Region lives on karst_relays; karst_relay_telemetry
// carries no region column of its own, so this correlates the two in Go by
// (account_id, id) rather than a SQL join — there is no precedent anywhere
// in this package for a GROUP BY query, and matching one up by hand in Go
// avoids betting this on gorm's generated column spelling for a
// multi-acronym field name (RTTUnder20ms) that nothing here has ever had to
// reference from raw SQL before.
//
// Unlike every other method on this Store — and like FindByID above, for a
// related reason — this is deliberately NOT scoped by WithAccount: a
// deployment-wide Advisor needs the full per-(region,aquifer) picture, not
// one account's slice of it. Every row still carries its own AccountID, so
// nothing here hides which aquifer a number belongs to; it is the *caller*
// of this method that must be trusted with cross-account visibility, which
// is why its only caller (the new /karst/v1/demand/regions endpoint) is
// gated behind its own dedicated role rather than the ordinary per-account
// KarstControl grant every other estavellereg-backed endpoint uses.
func (s *Store) DemandByRegion(ctx context.Context) ([]RegionDemand, error) {
	var relays []StoredEstavelle
	if err := s.db.WithContext(ctx).Select("account_id", "id", "region").Find(&relays).Error; err != nil {
		return nil, fmt.Errorf("relay registry: demand by region: list relays: %w", err)
	}
	regionOf := make(map[string]string, len(relays))
	for _, r := range relays {
		regionOf[r.AccountID+"\x00"+r.ID] = r.Region
	}

	var reports []EstavelleTelemetryRecord
	if err := s.db.WithContext(ctx).Find(&reports).Error; err != nil {
		return nil, fmt.Errorf("relay registry: demand by region: list telemetry: %w", err)
	}

	type key struct{ region, accountID string }
	totals := make(map[key]*RegionDemand)
	for _, report := range reports {
		region, ok := regionOf[report.AccountID+"\x00"+report.ID]
		if !ok {
			// A telemetry row for a relay no longer in the registry (deleted
			// since its last report) names no region to attribute it to —
			// skipped rather than guessed, the same "simply unmeasured"
			// posture the rest of ADR-0045 takes for data it cannot place.
			continue
		}
		k := key{region, report.AccountID}
		d, ok := totals[k]
		if !ok {
			d = &RegionDemand{Region: region, AccountID: report.AccountID}
			totals[k] = d
		}
		d.RTTUnder20ms += report.RTTUnder20ms
		d.RTT20To50ms += report.RTT20To50ms
		d.RTT50To100ms += report.RTT50To100ms
		d.RTTOver100ms += report.RTTOver100ms
	}

	result := make([]RegionDemand, 0, len(totals))
	for _, d := range totals {
		result = append(result, *d)
	}
	// Deterministic order: callers (the HTTP handler, its tests, and any
	// future consumer) must not depend on Go's randomized map iteration.
	sort.Slice(result, func(i, j int) bool {
		if result[i].Region != result[j].Region {
			return result[i].Region < result[j].Region
		}
		return result[i].AccountID < result[j].AccountID
	})
	return result, nil
}

// RegionDemandSample is one retained snapshot of RegionDemand — ADR-0045
// §8's own prerequisite for Phase 3 ("Phase 0-1 must record the history it
// will need... because a forecaster has no data on day one"), which Phases
// 0-1 did not actually build (checked, not assumed: Position discards
// history every period, and RecordTelemetry below is an upsert). Stores the
// same raw RTT buckets DemandByRegion already aggregates, not a resolved
// node count — `advise_loop.rs`'s own conversion from histogram to node
// count is "a deliberately crude stand-in," and permanently retaining
// history under today's placeholder formula would bake in a decision
// nobody has actually made yet. No denormalized calendar columns either
// (day-of-week, hour-of-day): §8 wants "the calendar context to explain
// it," but that is derivable from SampledAt at query time, and a column
// that can only ever drift from its own source is worse than deriving it.
type RegionDemandSample struct {
	ID           uint      `gorm:"primaryKey;autoIncrement"`
	Region       string    `gorm:"index:idx_demand_history_region_account_time"`
	AccountID    string    `gorm:"index:idx_demand_history_region_account_time"`
	SampledAt    time.Time `gorm:"index:idx_demand_history_region_account_time"`
	RTTUnder20ms int64
	RTT20To50ms  int64
	RTT50To100ms int64
	RTTOver100ms int64
}

func (RegionDemandSample) TableName() string { return "karst_region_demand_history" }

// RecordDemandSample snapshots DemandByRegion's current output into the
// retained history, one row per (region, account) currently reporting any
// demand. Called on an interval by StartDemandHistoryWorker; exported
// separately so a test (or an operator-triggered one-off backfill) can call
// it without waiting for a tick.
func (s *Store) RecordDemandSample(ctx context.Context) error {
	rows, err := s.DemandByRegion(ctx)
	if err != nil {
		return fmt.Errorf("relay registry: record demand sample: %w", err)
	}
	if len(rows) == 0 {
		return nil
	}
	now := time.Now().UTC()
	samples := make([]RegionDemandSample, 0, len(rows))
	for _, row := range rows {
		samples = append(samples, RegionDemandSample{
			Region:       row.Region,
			AccountID:    row.AccountID,
			SampledAt:    now,
			RTTUnder20ms: row.RTTUnder20ms,
			RTT20To50ms:  row.RTT20To50ms,
			RTT50To100ms: row.RTT50To100ms,
			RTTOver100ms: row.RTTOver100ms,
		})
	}
	if err := s.db.WithContext(ctx).Create(&samples).Error; err != nil {
		return fmt.Errorf("relay registry: record demand sample: %w", err)
	}
	return nil
}

// DemandHistory returns every retained sample with SampledAt in
// [since, until), ordered by SampledAt then Region then AccountID — the
// read path a forecaster or the NOC view's own time-series panels would
// both use. Deliberately cross-account, the same posture DemandByRegion
// itself already has and for the same reason (ADR-0045 §4a).
func (s *Store) DemandHistory(ctx context.Context, since, until time.Time) ([]RegionDemandSample, error) {
	var samples []RegionDemandSample
	err := s.db.WithContext(ctx).
		Where("sampled_at >= ? AND sampled_at < ?", since, until).
		Order("sampled_at, region, account_id").
		Find(&samples).Error
	if err != nil {
		return nil, fmt.Errorf("relay registry: demand history: %w", err)
	}
	return samples, nil
}

// PruneDemandHistory deletes every retained sample older than cutoff.
func (s *Store) PruneDemandHistory(ctx context.Context, cutoff time.Time) error {
	err := s.db.WithContext(ctx).
		Where("sampled_at < ?", cutoff).
		Delete(&RegionDemandSample{}).Error
	if err != nil {
		return fmt.Errorf("relay registry: prune demand history: %w", err)
	}
	return nil
}

// StartDemandHistoryWorker samples and prunes demand history on interval,
// forever, until ctx is canceled — same shape as audit.Log's own
// StartDeliveryWorker: one immediate pass at startup (a restart should not
// wait a full interval for the first sample), then a ticker loop.
func (s *Store) StartDemandHistoryWorker(ctx context.Context, interval, retention time.Duration) {
	tick := func() {
		if err := s.RecordDemandSample(ctx); err != nil && ctx.Err() == nil {
			log.WithContext(ctx).Errorf("record demand history sample: %v", err)
		}
		if err := s.PruneDemandHistory(ctx, time.Now().UTC().Add(-retention)); err != nil && ctx.Err() == nil {
			log.WithContext(ctx).Errorf("prune demand history: %v", err)
		}
	}
	go func() {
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
	}()
}

// recordSize refreshes the cached registry-size gauge for accountID after a
// mutation. One extra indexed count query per Create/Delete, not a
// background poll — Store.Create already does a comparable round trip for
// its own preflight existence check, so this does not introduce a new class
// of cost to the write path, and it stays correct across restarts and
// multiple server processes in a way a purely in-memory increment/decrement
// would not.
func (s *Store) recordSize(accountID string) {
	if s.Metrics == nil {
		return
	}
	var n int64
	if err := s.db.Model(&StoredEstavelle{}).Where("account_id = ?", accountID).Count(&n).Error; err != nil {
		return
	}
	s.Metrics.SetRelayRegistrySize(accountID, int(n))
}

func (s *Store) NetmapRelays(ctx context.Context) ([]*proto.KarstEstavelle, error) {
	records, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	relays := make([]*proto.KarstEstavelle, 0, len(records))
	for _, record := range records {
		relay, err := s.compiledRelay(record)
		if err != nil {
			return nil, fmt.Errorf("relay registry: stored %s: %w", record.ID, err)
		}
		relays = append(relays, relay)
	}
	return relays, nil
}

func (s *Store) compiledRelay(record StoredEstavelle) (*proto.KarstEstavelle, error) {
	key := record.AccountID + "\x00" + record.ID
	s.compiledMu.RLock()
	cached := s.compiledNetmap[key]
	s.compiledMu.RUnlock()
	if cached != nil {
		return cloneRelay(cached), nil
	}
	relay, err := record.ToProto()
	if err != nil {
		return nil, err
	}
	s.compiledMu.Lock()
	if existing := s.compiledNetmap[key]; existing != nil {
		s.compiledMu.Unlock()
		return cloneRelay(existing), nil
	}
	s.compiledNetmap[key] = relay
	s.compiledMu.Unlock()
	return cloneRelay(relay), nil
}

func (s *Store) invalidateCompiled(accountID, id string) {
	s.compiledMu.Lock()
	delete(s.compiledNetmap, accountID+"\x00"+id)
	s.compiledMu.Unlock()
}

func cloneRelay(relay *proto.KarstEstavelle) *proto.KarstEstavelle {
	cloned := &proto.KarstEstavelle{
		Address:       relay.Address,
		EstavelleId:   append([]byte(nil), relay.EstavelleId...),
		IdentityKey:   append([]byte(nil), relay.IdentityKey...),
		Region:        relay.Region,
		TlsServerName: relay.TlsServerName,
		Retiring:      relay.Retiring,
	}
	if relay.Location != nil {
		cloned.Location = &proto.EstavelleLocation{Lat: relay.Location.Lat, Lon: relay.Location.Lon, Label: relay.Location.Label}
	}
	return cloned
}

func (r StoredEstavelle) ToProto() (*proto.KarstEstavelle, error) {
	entry := Entry{Address: r.Address, TLSServerName: r.TLSServerName, IdentityKey: r.IdentityKey, Region: r.Region}
	if r.LocationLat != nil {
		entry.Location = &Location{Lat: *r.LocationLat, Lon: *r.LocationLon, Label: r.LocationLabel}
	}
	relay, err := Compile(entry)
	if err != nil {
		return nil, err
	}
	relay.Retiring = r.Retiring
	return relay, nil
}
