// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	pb "google.golang.org/protobuf/proto"

	"github.com/netbirdio/netbird/shared/management/proto"
)

// #683's acceptance case: after a change, the cutover query reports none of
// the account's N online devices as having it, then each one as it fetches
// the netmap carrying it, until all N have.
func TestCutoverProgressFollowsDevicesFetchingTheChange(t *testing.T) {
	f := newNetmapFixture(t, 3)
	ctx := context.Background()
	for _, h := range f.peerH {
		if _, err := f.nodes.OpenSession(h, "203.0.113.7:1", time.Now()); err != nil {
			t.Fatalf("open: %v", err)
		}
	}
	progress := func(g uint64) (int, int) {
		t.Helper()
		reached, online, err := f.nodes.CutoverProgress(ctx, f.peerH, g)
		if err != nil {
			t.Fatalf("progress: %v", err)
		}
		return reached, online
	}

	// Every device is up to date with the account as it was.
	fetch := func(i int) {
		t.Helper()
		payload, err := pb.Marshal(&proto.KarstNetmapRequest{})
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if _, err := f.handler.Handle(ctx, nil, f.peerK[i].Public(), payload); err != nil {
			t.Fatalf("netmap for device %d: %v", i, err)
		}
	}
	for i := range f.peerH {
		fetch(i)
	}

	// The change, then the generation that covers it, in that order.
	f.handler.Estavelles = []*proto.KarstEstavelle{{
		Address:       "127.0.0.1:443",
		TlsServerName: "relay.test",
		EstavelleId:   bytes.Repeat([]byte{0x91}, 32),
		IdentityKey:   bytes.Repeat([]byte{0x92}, 2592),
		Region:        "test",
	}}
	g, err := f.nodes.BumpNetmapGeneration(ctx, "acct")
	if err != nil {
		t.Fatalf("bump: %v", err)
	}

	n := len(f.peerH)
	if r, o := progress(g); r != 0 || o != n {
		t.Fatalf("before any device fetched: %d/%d, want 0/%d", r, o, n)
	}
	for i := range f.peerH {
		fetch(i)
		if r, o := progress(g); r != i+1 || o != n {
			t.Fatalf("after %d fetched: %d/%d, want %d/%d", i+1, r, o, i+1, n)
		}
	}
}
