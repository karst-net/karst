// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package main

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/netbirdio/netbird/shared/management/proto"
)

// The registry a replacement row drives: it starts as the `--relay` list, a
// new relay can be added, the old one marked retiring and then removed.
func TestRelayRegistryActsOutAReplacement(t *testing.T) {
	old := relayRow("51.75.10.10:8443", []byte{1, 2, 3})
	registry := newRelayRegistry(newMemoryAccount(), []*proto.KarstEstavelle{old})
	addresses := func() []string {
		t.Helper()
		relays, err := registry.NetmapRelays(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, r := range relays {
			mark := ""
			if r.Retiring {
				mark = " retiring"
			}
			out = append(out, r.Address+mark)
		}
		return out
	}
	post := func(body string) int {
		t.Helper()
		w := httptest.NewRecorder()
		registry.serve(w, httptest.NewRequest(http.MethodPost, "/relays", strings.NewReader(body)))
		return w.Code
	}

	if got := strings.Join(addresses(), ","); got != "51.75.10.10:8443" {
		t.Fatalf("initial = %q", got)
	}
	if code := post(`{"address":"51.75.10.10:8444"}`); code != http.StatusBadRequest {
		t.Fatalf("a new relay without its key: %d, want 400", code)
	}
	if code := post(`{"address":"51.75.10.10:8444","identity_key_hex":"` + hex.EncodeToString([]byte{4, 5, 6}) + `"}`); code != http.StatusOK {
		t.Fatalf("add: %d", code)
	}
	if code := post(`{"address":"51.75.10.10:8443","retiring":true}`); code != http.StatusOK {
		t.Fatalf("retire: %d", code)
	}
	if got := strings.Join(addresses(), ","); got != "51.75.10.10:8443 retiring,51.75.10.10:8444" {
		t.Fatalf("after advertising = %q", got)
	}

	w := httptest.NewRecorder()
	registry.serve(w, httptest.NewRequest(http.MethodDelete, "/relays?address=51.75.10.10:8443", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("remove: %d", w.Code)
	}
	if got := strings.Join(addresses(), ","); got != "51.75.10.10:8444" {
		t.Fatalf("after removal = %q", got)
	}
	w = httptest.NewRecorder()
	registry.serve(w, httptest.NewRequest(http.MethodDelete, "/relays?address=51.75.10.10:8443", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("removing it again: %d, want 404", w.Code)
	}
}
