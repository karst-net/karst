// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control_test

import (
	"bytes"
	"context"
	"testing"

	pb "google.golang.org/protobuf/proto"

	"github.com/netbirdio/netbird/shared/management/proto"
)

func requestNetmapWithRetiringSchema(t *testing.T, f *netFixture, schema uint32) *proto.KarstNetmapResponse {
	t.Helper()
	payload, err := pb.Marshal(&proto.KarstNetmapRequest{RetiringSchema: schema})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	raw, err := f.handler.Handle(context.Background(), nil, f.self.Public(), payload)
	if err != nil {
		t.Fatalf("netmap: %v", err)
	}
	resp := &proto.KarstNetmapResponse{}
	if err := pb.Unmarshal(raw, resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	return resp
}

// #682, through the handler: a node declaring retiring_schema 1 is told an
// Estavelle is retiring; one that does not is sent exactly the netmap, and
// the version, it would get if nothing were retiring.
func TestTheHandlerTellsOnlyANodeThatDeclaredRetiringSchema(t *testing.T) {
	f := newNetmapFixture(t, 1)
	relay := func(retiring bool) []*proto.KarstEstavelle {
		return []*proto.KarstEstavelle{{
			Address:       "127.0.0.1:443",
			TlsServerName: "relay.test",
			EstavelleId:   bytes.Repeat([]byte{0x91}, 32),
			IdentityKey:   bytes.Repeat([]byte{0x92}, 2592),
			Region:        "test",
			Retiring:      retiring,
		}}
	}
	f.handler.Estavelles = relay(false)
	ordinary := requestNetmapWithRetiringSchema(t, f, 0).GetVersion()

	f.handler.Estavelles = relay(true)
	older := requestNetmapWithRetiringSchema(t, f, 0)
	if older.GetEstavelles()[0].GetRetiring() {
		t.Fatal("a node below retiring_schema 1 was sent a retiring Estavelle")
	}
	if older.GetVersion() != ordinary {
		t.Fatal("a retiring Estavelle moved the version for a node never told about it")
	}
	if !f.handler.Estavelles[0].GetRetiring() {
		t.Fatal("gating changed the handler's own registry")
	}

	newer := requestNetmapWithRetiringSchema(t, f, 1)
	if !newer.GetEstavelles()[0].GetRetiring() {
		t.Fatal("a node declaring retiring_schema 1 was not told")
	}
	if newer.GetVersion() == ordinary {
		t.Fatal("a retiring Estavelle did not move the version for a node told about it")
	}
}
