// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package metrichistory

import (
	"context"
	"testing"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func newTestStore(t *testing.T) (*Store, *time.Time) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 12, 12, 12, 0, 0, 0, time.UTC)
	s.now = func() time.Time { return clock }
	return s, &clock
}

func f(v float64) *float64 { return &v }
func i(v int64) *int64     { return &v }

func TestTrendsAreMinMaxMeanPerWindow(t *testing.T) {
	s, clock := newTestStore(t)
	ctx := context.Background()
	// 10 samples a minute apart, cpu 10..100, ending now.
	start := *clock
	for n := 0; n < 10; n++ {
		*clock = start.Add(time.Duration(n) * time.Minute)
		if err := s.Record(ctx, Observation{AccountID: "a", Kind: "estavelle", ID: "x", CPU: f(float64(10 * (n + 1)))}); err != nil {
			t.Fatal(err)
		}
	}
	// One old sample, 3h before the last, outside the 30m window but inside 4h.
	*clock = start.Add(-3 * time.Hour)
	if err := s.Record(ctx, Observation{AccountID: "a", Kind: "estavelle", ID: "x", CPU: f(1)}); err != nil {
		t.Fatal(err)
	}
	*clock = start.Add(9 * time.Minute)

	got, err := s.Trends(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	trend := got[Series{"estavelle", "x"}]
	// 5m window ending at +9m covers samples at +4..+9 minutes: 50..100.
	c5 := trend["5m"].CPU
	if c5 == nil || c5.Min != 50 || c5.Max != 100 || c5.Mean != 75 || c5.N != 6 {
		t.Fatalf("5m cpu = %+v", c5)
	}
	if c := trend["30m"].CPU; c == nil || c.Min != 10 || c.N != 10 {
		t.Fatalf("30m cpu = %+v", c)
	}
	if c := trend["4h"].CPU; c == nil || c.Min != 1 || c.N != 11 {
		t.Fatalf("4h cpu = %+v", c)
	}
	if trend["5m"].Mem != nil {
		t.Fatal("a metric nobody reported must stay nil, not zero")
	}
}

func TestNetworkRateIsDerivedFromTheCounterAndSkipsResets(t *testing.T) {
	s, clock := newTestStore(t)
	ctx := context.Background()
	start := *clock
	steps := []struct {
		at    time.Duration
		bytes int64
	}{{0, 1000}, {10 * time.Second, 2000}, {20 * time.Second, 5000}, {30 * time.Second, 100}}
	for _, step := range steps {
		*clock = start.Add(step.at)
		if err := s.Record(ctx, Observation{AccountID: "a", Kind: "estavelle", ID: "x", Bytes: i(step.bytes)}); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := s.Trends(ctx, "a")
	net := got[Series{"estavelle", "x"}]["5m"].Net
	// 100 B/s then 300 B/s; the first sample has no previous and the counter
	// reset at the end is skipped rather than reported as a negative rate.
	if net == nil || net.N != 2 || net.Min != 100 || net.Max != 300 || net.Mean != 200 {
		t.Fatalf("net = %+v", net)
	}
}

func TestEmptyObservationIsDroppedAndAccountsAreIsolated(t *testing.T) {
	s, _ := newTestStore(t)
	ctx := context.Background()
	if err := s.Record(ctx, Observation{AccountID: "a", Kind: "k", ID: "x"}); err != nil {
		t.Fatal(err)
	}
	_ = s.Record(ctx, Observation{AccountID: "a", Kind: "k", ID: "x", CPU: f(5)})
	_ = s.Record(ctx, Observation{AccountID: "b", Kind: "k", ID: "y", CPU: f(9)})
	_ = s.Record(ctx, Observation{AccountID: GlobalAccount, Kind: "control_plane", ID: "cp", CPU: f(1)})
	got, _ := s.Trends(ctx, "a")
	if _, ok := got[Series{"k", "y"}]; ok {
		t.Fatal("account a must not see account b's series")
	}
	if _, ok := got[Series{"control_plane", "cp"}]; !ok {
		t.Fatal("deployment-wide series must be visible to every account")
	}
	if len(got[Series{"k", "x"}]) == 0 {
		t.Fatal("recorded series missing")
	}
}

func TestExpiredRowsArePruned(t *testing.T) {
	s, clock := newTestStore(t)
	ctx := context.Background()
	_ = s.Record(ctx, Observation{AccountID: "a", Kind: "k", ID: "x", CPU: f(1)})
	*clock = clock.Add(Retention + 10*time.Minute)
	_ = s.Record(ctx, Observation{AccountID: "a", Kind: "k", ID: "x", CPU: f(2)})
	var n int64
	s.db.Model(&Sample{}).Count(&n)
	if n != 1 {
		t.Fatalf("rows after prune = %d, want 1", n)
	}
}

func TestParseCPUTicksHandlesParenthesesInTheCommandName(t *testing.T) {
	// utime=700 stime=300; the command name itself contains ") (".
	line := []byte("42 (karst) (control) S 1 42 42 0 -1 4194560 100 0 0 0 700 300 0 0 20 0 8 0 1000 1 2 3")
	ticks, ok := parseCPUTicks(line)
	if !ok || ticks != 1000 {
		t.Fatalf("ticks = %v ok=%v", ticks, ok)
	}
	if _, ok := parseCPUTicks([]byte("garbage")); ok {
		t.Fatal("garbage must not parse")
	}
}

func TestKBField(t *testing.T) {
	text := []byte("Name:\tx\nVmRSS:\t  2048 kB\nMemTotal:  8192 kB\n")
	if v, ok := kbField(text, "VmRSS:"); !ok || v != 2048 {
		t.Fatalf("VmRSS = %v %v", v, ok)
	}
	if _, ok := kbField(text, "Absent:"); ok {
		t.Fatal("absent field must not parse")
	}
}

func TestSelfSamplerReportsNothingForCPUUntilItHasTwoPoints(t *testing.T) {
	var s SelfSampler
	cpu, _ := s.Sample(time.Now())
	if cpu != nil {
		t.Fatal("the first sample has nothing to difference against")
	}
}
