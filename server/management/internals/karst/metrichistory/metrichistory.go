// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package metrichistory keeps the last day of each component's CPU, memory
// and network-rate samples, so the NOC view can show min/max/mean trends over
// 5 minutes, 30 minutes, 4 hours and 1 day instead of only the latest
// snapshot (ADR-0079, which narrows ADR-0047's "history belongs in an
// operator's Prometheus" for these few headline gauges).
//
// It is deliberately small: one row per report per component, pruned past
// [Retention], so the table stays at a few thousand rows per component and
// needs no downsampling. A sample is stamped with the server's receipt time,
// never a time the reporter claims, so a reporter with a skewed clock cannot
// place points in the past or future of a window.
package metrichistory

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"gorm.io/gorm"
)

// Retention is how long a sample is kept: the longest window shown.
const Retention = 24 * time.Hour

// pruneEvery bounds how often Record also deletes expired rows.
const pruneEvery = 5 * time.Minute

// Window is one trend interval, ending now.
type Window struct {
	Name string
	Span time.Duration
}

// Windows are the intervals the NOC view reports, shortest first.
var Windows = []Window{
	{"5m", 5 * time.Minute},
	{"30m", 30 * time.Minute},
	{"4h", 4 * time.Hour},
	{"1d", 24 * time.Hour},
}

// GlobalAccount is the account id of a deployment-wide series (the control
// plane's own process), visible to every account's NOC view.
const GlobalAccount = ""

// Sample is one stored point. CPU, Mem and NetBps are nil where the reporter
// had nothing -- never zero standing in for "unknown".
type Sample struct {
	AccountID string    `gorm:"primaryKey;size:64"`
	Kind      string    `gorm:"primaryKey;size:32"`
	ID        string    `gorm:"primaryKey;size:128"`
	At        time.Time `gorm:"primaryKey"`
	CPU       *float64
	Mem       *float64
	// Bytes is the reporter's cumulative counter, kept only so the next
	// sample can derive NetBps from the difference.
	Bytes  *int64
	NetBps *float64
}

func (Sample) TableName() string { return "karst_metric_samples" }

// Observation is what a reporter hands to [Store.Record].
type Observation struct {
	AccountID string
	Kind      string
	ID        string
	CPU, Mem  *float64
	// Bytes is the cumulative byte counter; the network rate is derived.
	Bytes *int64
}

// Store persists samples.
type Store struct {
	db        *gorm.DB
	now       func() time.Time
	mu        sync.Mutex
	lastPrune time.Time
}

// NewStore migrates the table.
func NewStore(db *gorm.DB) (*Store, error) {
	if db == nil {
		return nil, fmt.Errorf("metric history: nil database")
	}
	if err := db.AutoMigrate(&Sample{}); err != nil {
		return nil, fmt.Errorf("metric history: migrate: %w", err)
	}
	return &Store{db: db, now: time.Now}, nil
}

// Record stores one sample stamped now. An observation with nothing in it is
// dropped. The network rate is bytes/second since the series' previous
// sample, and is left nil on the first sample, on a counter that went
// backwards (a restart), or when no time passed.
func (s *Store) Record(ctx context.Context, o Observation) error {
	if o.CPU == nil && o.Mem == nil && o.Bytes == nil {
		return nil
	}
	now := s.now().UTC()
	sample := Sample{AccountID: o.AccountID, Kind: o.Kind, ID: o.ID, At: now, CPU: o.CPU, Mem: o.Mem, Bytes: o.Bytes}
	if o.Bytes != nil {
		var prev Sample
		err := s.db.WithContext(ctx).
			Where("account_id = ? AND kind = ? AND id = ? AND bytes IS NOT NULL AND at < ?", o.AccountID, o.Kind, o.ID, now).
			Order("at DESC").Limit(1).Take(&prev).Error
		if err == nil && prev.Bytes != nil && *o.Bytes >= *prev.Bytes {
			if seconds := now.Sub(prev.At).Seconds(); seconds > 0 {
				rate := float64(*o.Bytes-*prev.Bytes) / seconds
				sample.NetBps = &rate
			}
		}
	}
	if err := s.db.WithContext(ctx).Create(&sample).Error; err != nil {
		return fmt.Errorf("metric history: record: %w", err)
	}
	s.maybePrune(ctx, now)
	return nil
}

func (s *Store) maybePrune(ctx context.Context, now time.Time) {
	s.mu.Lock()
	due := now.Sub(s.lastPrune) >= pruneEvery
	if due {
		s.lastPrune = now
	}
	s.mu.Unlock()
	if due {
		// Best effort: a failed prune only leaves rows for the next one.
		_ = s.db.WithContext(ctx).Where("at < ?", now.Add(-Retention)).Delete(&Sample{}).Error
	}
}

// Stat is min/max/mean over the samples in a window that had the metric.
type Stat struct {
	Min  float64 `json:"min"`
	Max  float64 `json:"max"`
	Mean float64 `json:"mean"`
	// N is how many samples it covers, so a window that has barely filled
	// (a freshly restarted reporter) can be told from a full one.
	N int `json:"n"`
}

// Trend is one window's stats; a metric with no sample in the window is nil.
type Trend struct {
	CPU *Stat `json:"cpu,omitempty"`
	Mem *Stat `json:"mem,omitempty"`
	// Net is the derived network rate in bytes per second.
	Net *Stat `json:"net,omitempty"`
}

// Series identifies one component.
type Series struct{ Kind, ID string }

// Trends returns, for every series that has samples for accountID (plus the
// deployment-wide ones), its [Trend] per window name.
func (s *Store) Trends(ctx context.Context, accountID string) (map[Series]map[string]Trend, error) {
	now := s.now().UTC()
	var rows []Sample
	if err := s.db.WithContext(ctx).
		Where("account_id IN ? AND at >= ?", []string{accountID, GlobalAccount}, now.Add(-Retention)).
		Order("at ASC").Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("metric history: trends: %w", err)
	}
	return summarize(rows, now), nil
}

type acc struct {
	min, max, sum float64
	n             int
}

func (a *acc) add(v float64) {
	if a.n == 0 || v < a.min {
		a.min = v
	}
	if a.n == 0 || v > a.max {
		a.max = v
	}
	a.sum += v
	a.n++
}

func (a *acc) stat() *Stat {
	if a.n == 0 {
		return nil
	}
	return &Stat{Min: a.min, Max: a.max, Mean: a.sum / float64(a.n), N: a.n}
}

func summarize(rows []Sample, now time.Time) map[Series]map[string]Trend {
	type cell struct{ cpu, mem, net acc }
	cells := map[Series][]cell{}
	for _, row := range rows {
		key := Series{row.Kind, row.ID}
		if cells[key] == nil {
			cells[key] = make([]cell, len(Windows))
		}
		for i, w := range Windows {
			if row.At.Before(now.Add(-w.Span)) {
				continue
			}
			c := &cells[key][i]
			if row.CPU != nil {
				c.cpu.add(*row.CPU)
			}
			if row.Mem != nil {
				c.mem.add(*row.Mem)
			}
			if row.NetBps != nil {
				c.net.add(*row.NetBps)
			}
		}
	}
	out := make(map[Series]map[string]Trend, len(cells))
	keys := make([]Series, 0, len(cells))
	for k := range cells {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].ID < keys[j].ID })
	for _, key := range keys {
		trends := make(map[string]Trend, len(Windows))
		for i, w := range Windows {
			c := cells[key][i]
			t := Trend{CPU: c.cpu.stat(), Mem: c.mem.stat(), Net: c.net.stat()}
			if t.CPU != nil || t.Mem != nil || t.Net != nil {
				trends[w.Name] = t
			}
		}
		if len(trends) > 0 {
			out[key] = trends
		}
	}
	return out
}
