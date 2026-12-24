// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	pb "google.golang.org/protobuf/proto"

	"github.com/netbirdio/netbird/management/internals/karst/trafficaudit"
	"github.com/netbirdio/netbird/shared/management/proto"
)

type fakeTrafficAudit struct {
	reporter string
	err      error
}

func (f *fakeTrafficAudit) Ingest(_ context.Context, reporter string, _ [sha256.Size]byte, _ *proto.KarstTrafficAuditBatch) error {
	f.reporter = reporter
	return f.err
}

func TestTrafficAuditHandlerAcknowledgesOnlyWhatIsSettled(t *testing.T) {
	registry := newEstavelleReportTestStore(t)
	relay := mustCreateEstavelle(t, registry, "acct-a", 0x44)
	nodeID, err := base64.RawURLEncoding.DecodeString(relay.ID)
	require.NoError(t, err)
	body, err := pb.Marshal(&proto.KarstTrafficAuditBatch{Epoch: bytes.Repeat([]byte{1}, 16)})
	require.NoError(t, err)
	digest := sha256.Sum256(body)

	store := &fakeTrafficAudit{}
	h := &TrafficAuditHandler{Store: store, Relays: registry}
	ack := func(payload []byte) *proto.KarstTrafficAuditAck {
		t.Helper()
		reply, err := h.Handle(context.Background(), nodeID, nil, payload)
		require.NoError(t, err)
		out := &proto.KarstTrafficAuditAck{}
		require.NoError(t, pb.Unmarshal(reply, out))
		return out
	}

	got := ack(body)
	require.Equal(t, proto.KarstTrafficAuditAck_STORED, got.GetStatus())
	require.Equal(t, digest[:], got.GetDigest())
	require.Equal(t, relay.ID, store.reporter)

	for _, permanent := range []error{trafficaudit.ErrInvalid, trafficaudit.ErrConflict} {
		store.err = permanent
		got = ack(body)
		require.Equal(t, proto.KarstTrafficAuditAck_REJECTED, got.GetStatus())
		require.Equal(t, digest[:], got.GetDigest())
	}
	store.err = nil
	require.Equal(t, proto.KarstTrafficAuditAck_REJECTED, ack([]byte{0xff}).GetStatus())
	require.Equal(t, proto.KarstTrafficAuditAck_REJECTED, ack(make([]byte, maxTrafficAuditBytes+1)).GetStatus())

	store.err = errors.New("database is down")
	_, err = h.Handle(context.Background(), nodeID, nil, body)
	require.Error(t, err, "an acknowledgment here would delete the only copy")
}

func TestTrafficAuditHandlerRefusesAnythingButARegisteredEstavelle(t *testing.T) {
	store := &fakeTrafficAudit{}
	h := &TrafficAuditHandler{Store: store, Relays: newEstavelleReportTestStore(t)}
	for _, id := range [][]byte{nil, bytes.Repeat([]byte{9}, 32)} {
		_, err := h.Handle(context.Background(), id, nil, nil)
		require.Error(t, err)
	}
	require.Empty(t, store.reporter)
}
