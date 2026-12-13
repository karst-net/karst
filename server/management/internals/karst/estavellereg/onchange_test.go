// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package estavellereg

import (
	"context"
	"testing"
)

// GitHub issue #681: every committed registry change reports its account,
// and a refused one reports nothing.
func TestOnChangeReportsEachCommittedRegistryChange(t *testing.T) {
	s := newTestStore(t)
	var changed []string
	s.OnChange = func(accountID string) { changed = append(changed, accountID) }

	relay := mustCreateInRegion(t, s, "a", "us-west-2", 1)
	if _, err := s.Create(WithAccount(context.Background(), "a"), Entry{
		Address: "203.0.113.7:443", TLSServerName: "relay.example.com", IdentityKey: testKey(1),
	}); err != ErrExists {
		t.Fatalf("duplicate create: %v", err)
	}
	if err := s.Delete(WithAccount(context.Background(), "a"), relay.ID); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if err := s.Delete(WithAccount(context.Background(), "a"), relay.ID); err != ErrNotFound {
		t.Fatalf("second delete: %v", err)
	}
	other := mustCreateInRegion(t, s, "b", "us-east-1", 2)
	if err := s.DeleteByTLSServerName(WithAccount(context.Background(), "b"), other.TLSServerName); err != nil {
		t.Fatalf("delete by name: %v", err)
	}

	want := []string{"a", "a", "b", "b"}
	if len(changed) != len(want) {
		t.Fatalf("OnChange calls = %v, want %v", changed, want)
	}
	for i := range want {
		if changed[i] != want[i] {
			t.Fatalf("OnChange calls = %v, want %v", changed, want)
		}
	}
}
