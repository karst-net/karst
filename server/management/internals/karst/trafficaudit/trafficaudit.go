// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package trafficaudit stores who used an administrator's own Karst
// infrastructure, how much and when (ADR-0082).
//
// It is separate from the billing ledger (ADR-0050) and from the hash-chained
// audit log (ADR-0035): rows are high-volume, expire, and are never billed.
// Only reads of this data are recorded in the audit log.
//
// Reporters name nodes, never accounts. A row whose account cannot be
// established is kept but quarantined, and no account can read it.
package trafficaudit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/management/internals/karst/usage"
	"github.com/netbirdio/netbird/shared/management/proto"
)

const (
	DefaultRetention = 90 * 24 * time.Hour
	MaxRetention     = 365 * 24 * time.Hour

	// MaxRows bounds one batch; a reporter splits a larger window.
	MaxRows = 4096

	// mappingDeployment keeps these mappings apart from the billing meter's,
	// which an operator must authorize one by one.
	mappingDeployment = "karst-traffic-audit"

	insertChunk = 200
)

// KindEstavelleUsage is one node's bytes through one Estavelle.
const KindEstavelleUsage = "estavelle_usage"

// Why a row belongs to no account.
const (
	quarantineUnresolved = "unresolved_mapping"
	quarantineNotServed  = "account_not_served"
	quarantineConflict   = "account_conflict"
)

var (
	// ErrInvalid is a batch that can never be accepted.
	ErrInvalid = errors.New("traffic audit: invalid batch")
	// ErrConflict is a batch identity reused for different content.
	ErrConflict = errors.New("traffic audit: batch identity reused with different content")
	// ErrQuery is a query outside the supported bounds.
	ErrQuery = errors.New("traffic audit: invalid query")
)

// Sample is one stored row.
type Sample struct {
	ID           uint64    `gorm:"primaryKey"`
	AccountID    string    `gorm:"size:128;not null;index:idx_karst_traffic_audit_account,priority:1"`
	ReceivedAt   time.Time `gorm:"not null;index:idx_karst_traffic_audit_account,priority:2;index"`
	Quarantine   string    `gorm:"size:32;not null"`
	Kind         string    `gorm:"size:32;not null"`
	ReporterID   string    `gorm:"size:64;not null"`
	SourceNodeID string    `gorm:"size:64;not null"`
	BytesIn      int64     `gorm:"not null"`
	BytesOut     int64     `gorm:"not null"`
	WindowStart  time.Time `gorm:"not null"`
	WindowEnd    time.Time `gorm:"not null"`
}

func (Sample) TableName() string { return "karst_traffic_audit_samples" }

type batch struct {
	ReporterID  string    `gorm:"primaryKey;size:64"`
	Epoch       string    `gorm:"primaryKey;size:32"`
	Sequence    int64     `gorm:"primaryKey;autoIncrement:false"`
	Digest      []byte    `gorm:"not null"`
	ReceivedAt  time.Time `gorm:"not null;index"`
	WindowStart time.Time `gorm:"not null"`
	WindowEnd   time.Time `gorm:"not null"`
	Gaps        string    `gorm:"size:255;not null"`
}

func (batch) TableName() string { return "karst_traffic_audit_batches" }

// Accounts says which account a live node belongs to (node.Store).
type Accounts interface {
	AccountsByHandle(handles []string) (map[string]string, error)
}

// Relays says whether an Estavelle carries an account's traffic
// (estavelleservice.Store).
type Relays interface {
	ServesAccount(ctx context.Context, estavelleID, account string) (bool, error)
}

type Store struct {
	db        *gorm.DB
	accounts  Accounts
	relays    Relays
	retention time.Duration
	now       func() time.Time
	// mappings caches published versions: a mapping is immutable, and rosters
	// are rendered for every Estavelle every few seconds.
	mappings sync.Map
}

func NewStore(db *gorm.DB, accounts Accounts, relays Relays, retention time.Duration) (*Store, error) {
	if db == nil || accounts == nil || relays == nil {
		return nil, errors.New("traffic audit: missing dependency")
	}
	if retention <= 0 || retention > MaxRetention {
		return nil, fmt.Errorf("traffic audit: retention must be positive and at most %s", MaxRetention)
	}
	if err := db.AutoMigrate(&Sample{}, &batch{}, &usage.EstavelleMapping{}); err != nil {
		return nil, fmt.Errorf("traffic audit: migrate: %w", err)
	}
	return &Store{db: db, accounts: accounts, relays: relays, retention: retention, now: time.Now}, nil
}

// MappingVersions returns the opaque reference a roster publishes for each
// account, storing it first so that a reporter can never hold one the server
// does not know.
func (s *Store) MappingVersions(ctx context.Context, accounts []string) (map[string]string, error) {
	out := make(map[string]string, len(accounts))
	for _, account := range accounts {
		if _, done := out[account]; done || account == "" {
			continue
		}
		if version, ok := s.mappings.Load(account); ok {
			out[account] = version.(string)
			continue
		}
		mapping, err := usage.PersistEstavelleMapping(ctx, s.db, mappingDeployment, account, account)
		if err != nil {
			return nil, fmt.Errorf("traffic audit: publish mapping: %w", err)
		}
		s.mappings.Store(account, mapping.Version)
		out[account] = mapping.Version
	}
	return out, nil
}

// Ingest stores one batch from an authenticated reporter. digest is over the
// bytes as received. Redelivering a stored batch succeeds and adds nothing.
// Any error other than ErrInvalid and ErrConflict is worth retrying.
func (s *Store) Ingest(ctx context.Context, reporterID string, digest [sha256.Size]byte, in *proto.KarstTrafficAuditBatch) error {
	if err := validate(in); err != nil {
		return err
	}
	// Milliseconds are what every supported database keeps, and the listing
	// cursor compares receipt times for equality.
	now := s.now().UTC().Truncate(time.Millisecond)
	record := batch{
		ReporterID:  reporterID,
		Epoch:       base64.RawURLEncoding.EncodeToString(in.GetEpoch()),
		Sequence:    int64(in.GetSequence()),
		Digest:      digest[:],
		ReceivedAt:  now,
		WindowStart: time.UnixMicro(in.GetWindowStartUs()).UTC(),
		WindowEnd:   time.UnixMicro(in.GetWindowEndUs()).UTC(),
		Gaps:        gapNames(in.GetGaps()),
	}
	// Checked before attribution as well as inside the transaction: a resend
	// is common after a lost acknowledgment and needs none of that work.
	if stored, err := s.alreadyStored(s.db.WithContext(ctx), record); stored || err != nil {
		return err
	}
	samples, err := s.attribute(ctx, record, in.GetRows())
	if err != nil {
		return err
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&record)
		if result.Error != nil {
			return fmt.Errorf("traffic audit: store batch: %w", result.Error)
		}
		if result.RowsAffected == 0 {
			_, err := s.alreadyStored(tx, record)
			return err
		}
		if len(samples) == 0 {
			return nil
		}
		if err := tx.CreateInBatches(samples, insertChunk).Error; err != nil {
			return fmt.Errorf("traffic audit: store samples: %w", err)
		}
		return nil
	})
}

func (s *Store) alreadyStored(db *gorm.DB, want batch) (bool, error) {
	var got batch
	err := db.Where("reporter_id = ? AND epoch = ? AND sequence = ?", want.ReporterID, want.Epoch, want.Sequence).Take(&got).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("traffic audit: read batch: %w", err)
	}
	if !bytes.Equal(got.Digest, want.Digest) {
		return false, ErrConflict
	}
	return true, nil
}

func validate(in *proto.KarstTrafficAuditBatch) error {
	// The window bounds are the reporter's claim and only displayed, but they
	// must at least be representable in every supported database.
	latest := time.Date(9000, 1, 1, 0, 0, 0, 0, time.UTC).UnixMicro()
	switch {
	case len(in.GetEpoch()) != 16:
		return fmt.Errorf("%w: epoch is not 16 bytes", ErrInvalid)
	case in.GetSequence() > math.MaxInt64:
		return fmt.Errorf("%w: sequence out of range", ErrInvalid)
	case in.GetWindowStartUs() <= 0 || in.GetWindowEndUs() <= in.GetWindowStartUs() || in.GetWindowEndUs() > latest:
		return fmt.Errorf("%w: window bounds", ErrInvalid)
	case len(in.GetRows()) > MaxRows:
		return fmt.Errorf("%w: more than %d rows", ErrInvalid, MaxRows)
	}
	for _, row := range in.GetRows() {
		switch {
		case row.GetKind() != proto.KarstTrafficAuditKind_KARST_TRAFFIC_AUDIT_KIND_ESTAVELLE_USAGE:
			return fmt.Errorf("%w: unsupported row kind %d", ErrInvalid, row.GetKind())
		case len(row.GetSourceNodeId()) != sha256.Size:
			return fmt.Errorf("%w: source node is not 32 bytes", ErrInvalid)
		case row.GetBytesIn() > math.MaxInt64 || row.GetBytesOut() > math.MaxInt64:
			return fmt.Errorf("%w: byte count out of range", ErrInvalid)
		}
	}
	return nil
}

func gapNames(gaps []proto.KarstTrafficAuditGap) string {
	seen := make(map[string]struct{}, len(gaps))
	for _, gap := range gaps {
		name := "unknown"
		switch gap {
		case proto.KarstTrafficAuditGap_KARST_TRAFFIC_AUDIT_GAP_UNCLEAN_RESTART:
			name = "unclean_restart"
		case proto.KarstTrafficAuditGap_KARST_TRAFFIC_AUDIT_GAP_CLOCK:
			name = "clock"
		case proto.KarstTrafficAuditGap_KARST_TRAFFIC_AUDIT_GAP_REJECTED_BATCH:
			name = "rejected_batch"
		}
		seen[name] = struct{}{}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

// attribute resolves each row's account from the mapping its reporter was
// given, which still names the right account after the node is deleted. Two
// checks keep a reporter from writing into an account it has no part in: it
// must carry that account's traffic, and a node that is live now must not
// belong to another account.
func (s *Store) attribute(ctx context.Context, record batch, rows []*proto.KarstTrafficAuditRow) ([]Sample, error) {
	handles := make([]string, len(rows))
	for i, row := range rows {
		handles[i] = base64.StdEncoding.EncodeToString(row.GetSourceNodeId())
	}
	live := make(map[string]string, len(rows))
	for start := 0; start < len(handles); start += insertChunk {
		part, err := s.accounts.AccountsByHandle(handles[start:min(start+insertChunk, len(handles))])
		if err != nil {
			return nil, fmt.Errorf("traffic audit: resolve nodes: %w", err)
		}
		for handle, account := range part {
			live[handle] = account
		}
	}

	type owner struct{ account, quarantine string }
	owners := make(map[string]owner)
	samples := make([]Sample, len(rows))
	for i, row := range rows {
		version := row.GetAccountMapping()
		own, ok := owners[version]
		if !ok {
			mapping, err := usage.ResolveEstavelleMapping(ctx, s.db, mappingDeployment, version)
			switch {
			case errors.Is(err, usage.ErrMapping):
				own.quarantine = quarantineUnresolved
			case err != nil:
				return nil, fmt.Errorf("traffic audit: resolve mapping: %w", err)
			default:
				serves, err := s.relays.ServesAccount(ctx, record.ReporterID, mapping.AccountID)
				if err != nil {
					return nil, fmt.Errorf("traffic audit: check relay: %w", err)
				}
				if serves {
					own.account = mapping.AccountID
				} else {
					own.quarantine = quarantineNotServed
				}
			}
			owners[version] = own
		}
		if account, ok := live[handles[i]]; ok && own.account != "" && account != own.account {
			own = owner{quarantine: quarantineConflict}
		}
		samples[i] = Sample{
			AccountID: own.account, Quarantine: own.quarantine, ReceivedAt: record.ReceivedAt,
			Kind: KindEstavelleUsage, ReporterID: record.ReporterID, SourceNodeID: handles[i],
			BytesIn: int64(row.GetBytesIn()), BytesOut: int64(row.GetBytesOut()),
			WindowStart: record.WindowStart, WindowEnd: record.WindowEnd,
		}
	}
	return samples, nil
}

// Prune deletes everything received longer ago than the retention period.
func (s *Store) Prune(ctx context.Context) error {
	cutoff := s.now().UTC().Add(-s.retention)
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("received_at < ?", cutoff).Delete(&Sample{}).Error; err != nil {
			return fmt.Errorf("traffic audit: prune samples: %w", err)
		}
		if err := tx.Where("received_at < ?", cutoff).Delete(&batch{}).Error; err != nil {
			return fmt.Errorf("traffic audit: prune batches: %w", err)
		}
		return nil
	})
}

// StartRetentionWorker prunes now and then hourly, so that data also expires
// when no reporter is sending any more.
func (s *Store) StartRetentionWorker(ctx context.Context, onError func(error)) {
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			if err := s.Prune(ctx); err != nil && ctx.Err() == nil {
				onError(err)
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
}
