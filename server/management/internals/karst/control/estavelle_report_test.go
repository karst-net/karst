// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"

	pb "google.golang.org/protobuf/proto"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/shared/management/proto"
)

func newEstavelleReportTestStore(t *testing.T) *estavellereg.Store {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("db: %v", err)
	}
	store, err := estavellereg.NewStore(db)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	return store
}

func mustCreateEstavelle(t *testing.T, s *estavellereg.Store, accountID string, seed byte) *estavellereg.StoredEstavelle {
	t.Helper()
	relay, err := s.Create(estavellereg.WithAccount(context.Background(), accountID), estavellereg.Entry{
		Address:       "203.0.113.7:443",
		TLSServerName: "relay.example.com",
		IdentityKey:   base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{seed}, estavellereg.IdentityKeySize)),
		Region:        "eu",
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return relay
}

// The handler is the server's side of ADR-0078: identityLookup (tested
// separately against estavellereg.Store.LookupFunc) is what gates ever
// reaching Handle with a given nodeID at all, so this exercises what Handle
// itself is responsible for once that has already happened.
func TestEstavelleReportHandlerRecordsAgainstEveryAccountSharingTheID(t *testing.T) {
	store := newEstavelleReportTestStore(t)
	a := mustCreateEstavelle(t, store, "acct-a", 0x33)
	mustCreateEstavelle(t, store, "acct-b", 0x33) // same key, different account

	h := &EstavelleReportHandler{Relays: store}
	nodeID, err := base64.RawURLEncoding.DecodeString(a.ID)
	if err != nil {
		t.Fatalf("decode id: %v", err)
	}
	cpu, mem := 42.5, 60.0
	req := &proto.KarstEstavelleReport{
		LocalClients: 3, BytesTotal: 900,
		ResourceObservation: &proto.KarstResourceObservation{CpuPercent: cpu, MemPercent: mem},
	}
	payload, err := pb.Marshal(req)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	reply, err := h.Handle(context.Background(), nodeID, nil, payload)
	if err != nil {
		t.Fatalf("handle: %v", err)
	}
	// A nil reply is a one-way message the session never answers, leaving
	// the estavelle's request waiting until it times out.
	if len(reply) == 0 {
		t.Fatal("a report must be acknowledged, or the estavelle's request times out")
	}

	for _, acct := range []string{"acct-a", "acct-b"} {
		record, err := store.LatestTelemetry(estavellereg.WithAccount(context.Background(), acct), a.ID)
		if err != nil {
			t.Fatalf("latest telemetry (%s): %v", acct, err)
		}
		if record == nil {
			t.Fatalf("no telemetry recorded for %s", acct)
		}
		if record.LocalClients != 3 || record.BytesTotal != 900 {
			t.Fatalf("%s: got %+v, want local_clients=3 bytes_total=900", acct, record)
		}
		if record.CPUPercent == nil || *record.CPUPercent != cpu {
			t.Fatalf("%s: got cpu_percent=%v, want %v", acct, record.CPUPercent, cpu)
		}
		if record.MemPercent == nil || *record.MemPercent != mem {
			t.Fatalf("%s: got mem_percent=%v, want %v", acct, record.MemPercent, mem)
		}
	}
}

// An id with no registered relay at all must not record anything, the same
// "advisory, never fatal" posture every other report on this channel
// already takes — Handle returns no error because tearing down the stream
// over a stale/raced id would turn monitoring pressure into connectivity
// loss, the same reasoning recordRouteObservations' own doc comment gives.
func TestEstavelleReportHandlerIgnoresAnUnregisteredID(t *testing.T) {
	store := newEstavelleReportTestStore(t)
	h := &EstavelleReportHandler{Relays: store}
	nodeID := bytes.Repeat([]byte{0x99}, 32)
	payload, err := pb.Marshal(&proto.KarstEstavelleReport{LocalClients: 1})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if _, err := h.Handle(context.Background(), nodeID, nil, payload); err != nil {
		t.Fatalf("handle: %v", err)
	}
}

// identityLookup composition — ADR-0078's server-side wiring: an
// estavelle_id must resolve through the registry fallback, and a
// completely unknown id must resolve through neither.
func TestEstavelleRegistryLookupFuncResolvesARegisteredEstavelle(t *testing.T) {
	store := newEstavelleReportTestStore(t)
	relay := mustCreateEstavelle(t, store, "acct-a", 0x44)
	nodeID, err := base64.RawURLEncoding.DecodeString(relay.ID)
	if err != nil {
		t.Fatalf("decode id: %v", err)
	}

	lookup := store.LookupFunc()
	key := lookup(nodeID)
	want, err := base64.StdEncoding.DecodeString(relay.IdentityKey)
	if err != nil {
		t.Fatalf("decode key: %v", err)
	}
	if !bytes.Equal(key, want) {
		t.Fatalf("got %x, want %x", key, want)
	}

	if lookup(bytes.Repeat([]byte{0xAA}, 32)) != nil {
		t.Fatal("unregistered id resolved to a key")
	}
}
