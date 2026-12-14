// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package node_test

import (
	"context"
	"testing"
)

// #682: an Aven marked retiring is reported as such until it is cleared,
// and nothing else is.
func TestRetiringHandlesReportsOnlyAvensMarkedRetiring(t *testing.T) {
	s := newStore(t)
	retiring, err := s.Register(newIdentity(t).Public(), testKeys())
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	serving, err := s.Register(newIdentity(t).Public(), testKeys())
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	ctx := context.Background()
	if err := s.SetRetiring(ctx, retiring, true); err != nil {
		t.Fatalf("set retiring: %v", err)
	}

	got, err := s.RetiringHandles([]string{retiring, serving, "never-enrolled"})
	if err != nil {
		t.Fatalf("retiring handles: %v", err)
	}
	if _, ok := got[retiring]; !ok || len(got) != 1 {
		t.Fatalf("retiring = %v, want only %s", got, retiring)
	}

	if err := s.SetRetiring(ctx, retiring, false); err != nil {
		t.Fatalf("clear retiring: %v", err)
	}
	got, err = s.RetiringHandles([]string{retiring, serving})
	if err != nil {
		t.Fatalf("retiring handles: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("retiring = %v after clearing, want none", got)
	}
}

func TestSetRetiringOnAnUnknownDeviceFails(t *testing.T) {
	s := newStore(t)
	if err := s.SetRetiring(context.Background(), "never-enrolled", true); err == nil {
		t.Fatal("marked a device that was never enrolled")
	}
}
