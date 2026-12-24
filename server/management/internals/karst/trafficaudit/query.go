// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package trafficaudit

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxQuerySpan bounds one request; a longer history is read in pieces.
	MaxQuerySpan = 31 * 24 * time.Hour
	MaxPageSize  = 1000

	maxGaps = 500
	// holeTolerance absorbs scheduling delay between consecutive windows.
	holeTolerance = 5 * time.Second
)

// Query selects one account's samples by when the server received them.
type Query struct {
	AccountID  string
	Start, End time.Time
	// NodeID and ReporterID are optional exact filters.
	NodeID, ReporterID string
	// Cursor continues a listing; it is the value List returned.
	Cursor string
	Limit  int
}

// Normalize checks a query's period and clamps it to what is retained.
func (s *Store) Normalize(q Query) (Query, error) {
	if q.AccountID == "" || !q.End.After(q.Start) || q.End.Sub(q.Start) > MaxQuerySpan {
		return q, ErrQuery
	}
	q.Start, q.End = q.Start.UTC(), q.End.UTC()
	// Expired rows may not have been pruned yet; they are gone either way.
	if oldest := s.now().UTC().Add(-s.retention); q.Start.Before(oldest) {
		q.Start = oldest
		if q.End.Before(oldest) {
			q.End = oldest
		}
	}
	return q, nil
}

// List returns matching samples, newest first, and the cursor for the next
// page, empty on the last one.
//
// The cursor is a receipt time and how many rows of that time were already
// returned. It is not the row ID: IDs are shared by all accounts, so the
// distance between two would show how active the others are.
func (s *Store) List(ctx context.Context, q Query) ([]Sample, string, error) {
	q, err := s.Normalize(q)
	if err != nil {
		return nil, "", err
	}
	if q.Limit <= 0 || q.Limit > MaxPageSize {
		return nil, "", ErrQuery
	}
	var at time.Time
	skip := 0
	if q.Cursor != "" {
		if at, skip, err = parseCursor(q.Cursor); err != nil {
			return nil, "", err
		}
	}
	db := s.db.WithContext(ctx).Where("account_id = ? AND received_at >= ? AND received_at < ?", q.AccountID, q.Start, q.End)
	if q.NodeID != "" {
		db = db.Where("source_node_id = ?", q.NodeID)
	}
	if q.ReporterID != "" {
		db = db.Where("reporter_id = ?", q.ReporterID)
	}
	if q.Cursor != "" {
		db = db.Where("received_at <= ?", at).Offset(skip)
	}
	var samples []Sample
	if err := db.Order("received_at DESC, id DESC").Limit(q.Limit + 1).Find(&samples).Error; err != nil {
		return nil, "", fmt.Errorf("traffic audit: list: %w", err)
	}
	if len(samples) <= q.Limit {
		return samples, "", nil
	}
	samples = samples[:q.Limit]
	last := samples[len(samples)-1].ReceivedAt
	if !last.Equal(at) {
		skip = 0
	}
	for i := len(samples) - 1; i >= 0 && samples[i].ReceivedAt.Equal(last); i-- {
		skip++
	}
	return samples, fmt.Sprintf("%d.%d", last.UnixMilli(), skip), nil
}

func parseCursor(cursor string) (time.Time, int, error) {
	millis, count, _ := strings.Cut(cursor, ".")
	at, err := strconv.ParseInt(millis, 10, 64)
	if err != nil || at <= 0 || at > math.MaxInt64/int64(time.Millisecond) {
		return time.Time{}, 0, ErrQuery
	}
	skip, err := strconv.ParseInt(count, 10, 31)
	if err != nil || skip <= 0 {
		return time.Time{}, 0, ErrQuery
	}
	return time.UnixMilli(at).UTC(), int(skip), nil
}

// Gap is a period in which a reporter's data is or may be incomplete.
type Gap struct {
	Start, End time.Time
	Reasons    []string
}

// Reporter describes what one Estavelle delivered in the queried period, so
// that missing data cannot be mistaken for no traffic.
type Reporter struct {
	ID string
	// FirstWindowStart and LastWindowEnd are nil when nothing was received.
	FirstWindowStart, LastWindowEnd *time.Time
	Gaps                            []Gap
	// GapsTruncated means there are more gaps than are listed.
	GapsTruncated bool
}

// Coverage reports on every Estavelle that delivered samples for the account
// in the period, plus the given ones the account has registered. It exposes
// no batch or row counts: an Estavelle can be shared, and those would tell
// one account about another's use of it.
func (s *Store) Coverage(ctx context.Context, q Query, registered []string) ([]Reporter, error) {
	q, err := s.Normalize(q)
	if err != nil {
		return nil, err
	}
	var active []string
	if err := s.db.WithContext(ctx).Model(&Sample{}).
		Where("account_id = ? AND received_at >= ? AND received_at < ?", q.AccountID, q.Start, q.End).
		Distinct().Order("reporter_id").Pluck("reporter_id", &active).Error; err != nil {
		return nil, fmt.Errorf("traffic audit: reporters: %w", err)
	}
	reporters := []Reporter{}
	seen := make(map[string]struct{})
	for _, id := range append(active, registered...) {
		if _, dup := seen[id]; dup || (q.ReporterID != "" && id != q.ReporterID) {
			continue
		}
		seen[id] = struct{}{}
		reporter, err := s.reporterCoverage(ctx, q, id)
		if err != nil {
			return nil, err
		}
		reporters = append(reporters, reporter)
	}
	return reporters, nil
}

func (s *Store) reporterCoverage(ctx context.Context, q Query, id string) (Reporter, error) {
	out := Reporter{ID: id, Gaps: []Gap{}}
	rows, err := s.db.WithContext(ctx).Model(&batch{}).Select("window_start, window_end, gaps").
		Where("reporter_id = ? AND received_at >= ? AND received_at < ?", id, q.Start, q.End).
		Order("window_start, window_end").Rows()
	if err != nil {
		return out, fmt.Errorf("traffic audit: coverage: %w", err)
	}
	defer rows.Close()
	add := func(gap Gap) {
		if len(out.Gaps) == maxGaps {
			out.GapsTruncated = true
			return
		}
		out.Gaps = append(out.Gaps, gap)
	}
	for rows.Next() {
		var window batch
		if err := s.db.ScanRows(rows, &window); err != nil {
			return out, fmt.Errorf("traffic audit: coverage: %w", err)
		}
		start, end := window.WindowStart.UTC(), window.WindowEnd.UTC()
		if out.FirstWindowStart == nil {
			out.FirstWindowStart = &start
		} else if start.Sub(*out.LastWindowEnd) > holeTolerance {
			add(Gap{Start: *out.LastWindowEnd, End: start, Reasons: []string{"not_received"}})
		}
		if out.LastWindowEnd == nil || end.After(*out.LastWindowEnd) {
			out.LastWindowEnd = &end
		}
		if window.Gaps != "" {
			add(Gap{Start: start, End: end, Reasons: strings.Split(window.Gaps, ",")})
		}
	}
	if err := rows.Err(); err != nil {
		return out, fmt.Errorf("traffic audit: coverage: %w", err)
	}
	return out, nil
}
