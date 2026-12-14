// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package estavellereg

import (
	"context"
	"errors"
	"testing"
)

// #682: a retiring Estavelle stays in the netmap, flagged, and the change is
// pushed; marking it again is not a change.
func TestARetiringEstavelleStaysInTheNetmapFlagged(t *testing.T) {
	s := newTestStore(t)
	var changed int
	s.OnChange = func(string) { changed++ }
	relay := mustCreateInRegion(t, s, "a", "us-west-2", 1)
	ctx := WithAccount(context.Background(), "a")
	changed = 0

	retiring := func() bool {
		t.Helper()
		relays, err := s.NetmapRelays(ctx)
		if err != nil {
			t.Fatalf("netmap relays: %v", err)
		}
		if len(relays) != 1 {
			t.Fatalf("got %d relays, want the one still serving", len(relays))
		}
		return relays[0].GetRetiring()
	}
	if retiring() {
		t.Fatal("a new Estavelle is retiring")
	}

	if err := s.SetRetiring(ctx, relay.ID, true); err != nil {
		t.Fatalf("set retiring: %v", err)
	}
	if !retiring() {
		t.Fatal("a retiring Estavelle is not flagged in the netmap")
	}
	if err := s.SetRetiring(ctx, relay.ID, true); err != nil {
		t.Fatalf("set retiring again: %v", err)
	}
	if changed != 1 {
		t.Fatalf("OnChange calls = %d, want 1", changed)
	}

	if err := s.SetRetiring(ctx, relay.ID, false); err != nil {
		t.Fatalf("clear retiring: %v", err)
	}
	if retiring() {
		t.Fatal("a cleared Estavelle is still flagged")
	}
	if changed != 2 {
		t.Fatalf("OnChange calls = %d, want 2", changed)
	}
}

func TestRetiringIsScopedToTheAskingAccount(t *testing.T) {
	s := newTestStore(t)
	relay := mustCreateInRegion(t, s, "a", "us-west-2", 1)
	err := s.SetRetiring(WithAccount(context.Background(), "b"), relay.ID, true)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("another account's Estavelle: %v, want ErrNotFound", err)
	}
}
