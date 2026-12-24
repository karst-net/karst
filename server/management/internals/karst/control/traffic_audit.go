// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"

	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	pb "google.golang.org/protobuf/proto"

	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/node"
	"github.com/netbirdio/netbird/management/internals/karst/trafficaudit"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// KindTrafficAudit carries one KarstTrafficAuditBatch (ADR-0082 §5).
const KindTrafficAudit byte = 8

// maxTrafficAuditBytes is well above trafficaudit.MaxRows rows.
const maxTrafficAuditBytes = 2 << 20

type trafficAuditStore interface {
	IsAven(ctx context.Context, nodeID string) (bool, error)
	Ingest(ctx context.Context, from trafficaudit.Reporter, digest [sha256.Size]byte, batch *proto.KarstTrafficAuditBatch) error
}

type trafficAuditRelays interface {
	FindByID(ctx context.Context, id string) ([]estavellereg.StoredEstavelle, error)
}

// TrafficAuditHandler stores usage batches from registered Estavelles and from
// Avens.
//
// An acknowledgment tells the reporter to delete its only copy, so a batch is
// acknowledged only once stored, or when it can never be. Every other failure
// is returned as an error: the reporter keeps the batch and tries again.
type TrafficAuditHandler struct {
	Store  trafficAuditStore
	Relays trafficAuditRelays
}

// reporter identifies the sender. An Estavelle authenticates with its 32-byte
// registry ID, a node with its handle. Every node shares this channel, so one
// that has been neither is refused.
func (h *TrafficAuditHandler) reporter(ctx context.Context, nodeID, identity []byte) (trafficaudit.Reporter, error) {
	from := trafficaudit.Reporter{Type: trafficaudit.Aven, ID: node.Handle(identity)}
	var known bool
	var err error
	if len(nodeID) == sha256.Size {
		from = trafficaudit.Reporter{Type: trafficaudit.Estavelle, ID: base64.RawURLEncoding.EncodeToString(nodeID)}
		var relays []estavellereg.StoredEstavelle
		relays, err = h.Relays.FindByID(ctx, from.ID)
		known = len(relays) > 0
	} else if len(identity) > 0 {
		known, err = h.Store.IsAven(ctx, from.ID)
	}
	if err != nil {
		return from, status.Error(codes.Internal, "traffic audit reporter lookup failed")
	}
	if !known {
		return from, status.Error(codes.PermissionDenied, "traffic audit batches are accepted only from a registered estavelle or an aven")
	}
	return from, nil
}

// Handle implements Handler. nodeID and identity are the reporter's own, as
// the channel authenticated them.
func (h *TrafficAuditHandler) Handle(ctx context.Context, nodeID, identity, payload []byte) ([]byte, error) {
	from, err := h.reporter(ctx, nodeID, identity)
	if err != nil {
		return nil, err
	}

	digest := sha256.Sum256(payload)
	batch := &proto.KarstTrafficAuditBatch{}
	switch {
	case len(payload) > maxTrafficAuditBytes:
		err = trafficaudit.ErrInvalid
	case pb.Unmarshal(payload, batch) != nil:
		err = trafficaudit.ErrInvalid
	default:
		err = h.Store.Ingest(ctx, from, digest, batch)
	}

	ack := &proto.KarstTrafficAuditAck{Status: proto.KarstTrafficAuditAck_STORED, Digest: digest[:]}
	if errors.Is(err, trafficaudit.ErrInvalid) || errors.Is(err, trafficaudit.ErrConflict) {
		log.WithContext(ctx).WithError(err).Warnf("karst: rejected a traffic audit batch from %s %s", from.Type, from.ID)
		ack.Status, ack.Reason = proto.KarstTrafficAuditAck_REJECTED, err.Error()
	} else if err != nil {
		log.WithContext(ctx).WithError(err).Errorf("karst: storing a traffic audit batch from %s %s", from.Type, from.ID)
		return nil, status.Error(codes.Unavailable, "traffic audit storage failed")
	}
	return pb.Marshal(ack)
}
