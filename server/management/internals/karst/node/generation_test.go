// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package node_test

import (
	"context"
	"testing"
	"time"
)

func TestNetmapGenerationsAdvancePerAccount(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	// The in-memory database is shared across this package's tests: names
	// of its own keep this test's accounts apart from any other's.
	a, b := t.Name()+"-a", t.Name()+"-b"
	if g, err := s.CurrentNetmapGeneration(ctx, a); err != nil || g != 0 {
		t.Fatalf("an account that never changed: %d, %v", g, err)
	}
	for want := uint64(1); want <= 3; want++ {
		g, err := s.BumpNetmapGeneration(ctx, a)
		if err != nil || g != want {
			t.Fatalf("bump: %d, %v; want %d", g, err, want)
		}
	}
	if g, _ := s.BumpNetmapGeneration(ctx, b); g != 1 {
		t.Fatalf("another account's generation: %d, want 1", g)
	}
	if g, _ := s.CurrentNetmapGeneration(ctx, a); g != 3 {
		t.Fatalf("current: %d, want 3", g)
	}
	if _, err := s.BumpNetmapGeneration(ctx, ""); err == nil {
		t.Fatal("bumped a generation with no account")
	}
}

// Only online devices count, and a device's record only moves forward.
func TestCutoverProgressCountsOnlineDevicesAtOrPastTheGeneration(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	var handles []string
	for i := 0; i < 3; i++ {
		h, err := s.Register(newIdentity(t).Public(), testKeys())
		if err != nil {
			t.Fatalf("register: %v", err)
		}
		handles = append(handles, h)
	}
	online, offline := handles[:2], handles[2]
	for _, h := range online {
		if _, err := s.OpenSession(h, "203.0.113.7:1", time.Now()); err != nil {
			t.Fatalf("open: %v", err)
		}
	}
	progress := func(g uint64) (int, int) {
		t.Helper()
		reached, total, err := s.CutoverProgress(ctx, handles, g)
		if err != nil {
			t.Fatalf("progress: %v", err)
		}
		return reached, total
	}
	if r, n := progress(5); r != 0 || n != 2 {
		t.Fatalf("before any delivery: %d/%d, want 0/2", r, n)
	}

	now := time.Now()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.RecordNetmapDelivery(ctx, online[0], 5, now))
	must(s.RecordNetmapDelivery(ctx, offline, 9, now))
	if r, n := progress(5); r != 1 || n != 2 {
		t.Fatalf("one online device delivered: %d/%d, want 1/2", r, n)
	}
	must(s.RecordNetmapDelivery(ctx, online[1], 6, now))
	// A slow response built at an older generation does not undo a newer one.
	must(s.RecordNetmapDelivery(ctx, online[1], 4, now))
	if r, n := progress(5); r != 2 || n != 2 {
		t.Fatalf("both online devices delivered: %d/%d, want 2/2", r, n)
	}
	if r, _ := progress(6); r != 1 {
		t.Fatalf("at generation 6: %d reached, want 1", r)
	}
}
