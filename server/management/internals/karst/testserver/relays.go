// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"

	pb "google.golang.org/protobuf/proto"

	"github.com/netbirdio/netbird/shared/management/proto"
)

// relayRegistry is the fixture's Estavelle registry once a test needs to
// change it while nodes run: an end-to-end replacement (#684, ADR-0080)
// adds the new relay, marks the old one retiring and then removes it, each
// pushed to every node as production's estavellereg.Store.OnChange does.
//
// It starts as the `--relay` list, so a row that never calls `/relays` gets
// exactly the netmap it always had.
type relayRegistry struct {
	mu      sync.Mutex
	relays  []*proto.KarstEstavelle
	account *memoryAccount
}

func newRelayRegistry(account *memoryAccount, initial []*proto.KarstEstavelle) *relayRegistry {
	return &relayRegistry{relays: initial, account: account}
}

// NetmapRelays is control.NetmapHandler's RelayStore. Copies, so that a
// change made while a netmap is being built never reaches into it.
func (r *relayRegistry) NetmapRelays(context.Context) ([]*proto.KarstEstavelle, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*proto.KarstEstavelle, 0, len(r.relays))
	for _, relay := range r.relays {
		out = append(out, pb.Clone(relay).(*proto.KarstEstavelle))
	}
	return out, nil
}

// relayRequest is `POST /relays`: register a relay by address, or update the
// one already there.
type relayRequest struct {
	Address string `json:"address"`
	// IdentityKeyHex is the relay's ML-DSA-65 public key, as `--relay` takes
	// it. Required to register a new relay; ignored for an existing one.
	IdentityKeyHex string `json:"identity_key_hex"`
	Retiring       bool   `json:"retiring"`
}

func (r *relayRegistry) upsert(req relayRequest) error {
	if req.Address == "" {
		return fmt.Errorf("address is required")
	}
	r.mu.Lock()
	var found *proto.KarstEstavelle
	for _, relay := range r.relays {
		if relay.Address == req.Address {
			found = relay
		}
	}
	if found == nil {
		key, err := hex.DecodeString(req.IdentityKeyHex)
		if err != nil || len(key) == 0 {
			r.mu.Unlock()
			return fmt.Errorf("identity_key_hex is required to register %s", req.Address)
		}
		found = relayRow(req.Address, key)
		r.relays = append(r.relays, found)
	}
	found.Retiring = req.Retiring
	r.mu.Unlock()
	r.account.notify(r.account.allPeerIDs())
	return nil
}

// remove deregisters the relay at address, reporting whether it was there.
func (r *relayRegistry) remove(address string) bool {
	r.mu.Lock()
	kept := r.relays[:0:0]
	for _, relay := range r.relays {
		if relay.Address != address {
			kept = append(kept, relay)
		}
	}
	removed := len(kept) != len(r.relays)
	r.relays = kept
	r.mu.Unlock()
	if removed {
		r.account.notify(r.account.allPeerIDs())
	}
	return removed
}

// serve is `/relays`: POST a relayRequest, or DELETE ?address=<addr>.
func (r *relayRegistry) serve(w http.ResponseWriter, req *http.Request) {
	switch req.Method {
	case http.MethodPost:
		var body relayRequest
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, fmt.Sprintf("decode: %v", err), http.StatusBadRequest)
			return
		}
		if err := r.upsert(body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		fmt.Fprintln(w, "ok")
	case http.MethodDelete:
		address := req.URL.Query().Get("address")
		if address == "" {
			http.Error(w, "address is required", http.StatusBadRequest)
			return
		}
		if !r.remove(address) {
			http.Error(w, "no such relay", http.StatusNotFound)
			return
		}
		fmt.Fprintln(w, "removed")
	default:
		http.Error(w, "POST or DELETE only", http.StatusMethodNotAllowed)
	}
}
