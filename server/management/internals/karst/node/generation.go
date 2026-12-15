// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package node

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// NetmapGeneration is an account's netmap generation (#683, ADR-0080): a
// counter bumped after every change to what the account's netmaps carry.
//
// A netmap's version is a content hash, which cannot be ordered: knowing a
// device holds version V says nothing about whether V is older or newer than
// a change. The generation can be. A device recorded at generation G was
// sent a netmap built after every change that bumped the counter to G or
// below, because the netmap handler reads the generation before it reads
// anything the netmap carries.
type NetmapGeneration struct {
	AccountID  string `gorm:"primaryKey;size:64"`
	Generation uint64 `gorm:"not null;default:0"`
}

func (NetmapGeneration) TableName() string { return "karst_netmap_generations" }

// BumpNetmapGeneration advances accountID's generation and returns the new
// value. Call it after a change has committed, never before: a bump that
// lands first would let a device be counted as having a change it was never
// sent.
func (s *Store) BumpNetmapGeneration(ctx context.Context, accountID string) (uint64, error) {
	if accountID == "" {
		return 0, errors.New("node: netmap generation requires an account")
	}
	var generation uint64
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		row := NetmapGeneration{AccountID: accountID, Generation: 1}
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "account_id"}},
			DoUpdates: clause.Assignments(map[string]any{"generation": gorm.Expr("karst_netmap_generations.generation + 1")}),
		}).Create(&row).Error; err != nil {
			return err
		}
		return tx.Model(&NetmapGeneration{}).Where("account_id = ?", accountID).Pluck("generation", &generation).Error
	})
	if err != nil {
		return 0, fmt.Errorf("node: bump netmap generation: %w", err)
	}
	return generation, nil
}

// CurrentNetmapGeneration is accountID's generation now: 0 for an account
// that has never changed.
func (s *Store) CurrentNetmapGeneration(ctx context.Context, accountID string) (uint64, error) {
	var generations []uint64
	if err := s.db.WithContext(ctx).Model(&NetmapGeneration{}).Where("account_id = ?", accountID).
		Pluck("generation", &generations).Error; err != nil {
		return 0, fmt.Errorf("node: netmap generation: %w", err)
	}
	if len(generations) == 0 {
		return 0, nil
	}
	return generations[0], nil
}

// RecordNetmapDelivery records that handle was sent a netmap built at
// generation. It only ever moves a device's record forward, so a slow
// response built from an older generation cannot undo a newer one.
func (s *Store) RecordNetmapDelivery(ctx context.Context, handle string, generation uint64, at time.Time) error {
	at = at.UTC()
	err := s.db.WithContext(ctx).Model(&Identity{}).
		Where("handle = ? AND netmap_generation < ?", handle, generation).
		Updates(map[string]any{"netmap_generation": generation, "netmap_delivered_at": at}).Error
	if err != nil {
		return fmt.Errorf("node: record netmap delivery: %w", err)
	}
	return nil
}

// CutoverProgress reports, of the given devices, how many are online (a live
// session, or one that ended within ConnectedGracePeriod) and how many of
// those have been sent a netmap at generation or later. The caller chooses
// the devices: an account's, for a change to its Estavelles, or a route's
// recipients, for a change to its candidates. Nothing about any device's
// own choices is read.
func (s *Store) CutoverProgress(ctx context.Context, handles []string, generation uint64) (reached, online int, err error) {
	connected, err := s.ConnectedHandles(handles)
	if err != nil {
		return 0, 0, err
	}
	if len(connected) == 0 {
		return 0, 0, nil
	}
	live := make([]string, 0, len(connected))
	for h := range connected {
		live = append(live, h)
	}
	var count int64
	if err := s.db.WithContext(ctx).Model(&Identity{}).
		Where("handle IN ? AND netmap_generation >= ?", live, generation).
		Count(&count).Error; err != nil {
		return 0, 0, fmt.Errorf("node: cutover progress: %w", err)
	}
	return int(count), len(live), nil
}
