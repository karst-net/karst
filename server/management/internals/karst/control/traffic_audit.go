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
	"github.com/netbirdio/netbird/management/internals/karst/trafficaudit"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// KindTrafficAudit carries one KarstTrafficAuditBatch (ADR-0082 §5).
const KindTrafficAudit byte = 8

// maxTrafficAuditBytes is well above trafficaudit.MaxRows rows.
const maxTrafficAuditBytes = 2 << 20

type trafficAuditStore interface {
	Ingest(ctx context.Context, reporterID string, digest [sha256.Size]byte, batch *proto.KarstTrafficAuditBatch) error
}

type trafficAuditRelays interface {
	FindByID(ctx context.Context, id string) ([]estavellereg.StoredEstavelle, error)
}

// TrafficAuditHandler stores usage batches from registered Estavelles.
//
// An acknowledgment tells the reporter to delete its only copy, so a batch is
// acknowledged only once stored, or when it can never be. Every other failure
// is returned as an error: the reporter keeps the batch and tries again.
type TrafficAuditHandler struct {
	Store  trafficAuditStore
	Relays trafficAuditRelays
}

// Handle implements Handler. nodeID is the reporter's authenticated identity.
func (h *TrafficAuditHandler) Handle(ctx context.Context, nodeID, _, payload []byte) ([]byte, error) {
	if len(nodeID) != sha256.Size {
		return nil, status.Error(codes.InvalidArgument, "traffic audit batch from an unrecognized identity")
	}
	reporterID := base64.RawURLEncoding.EncodeToString(nodeID)
	relays, err := h.Relays.FindByID(ctx, reporterID)
	if err != nil {
		return nil, status.Error(codes.Internal, "relay registry lookup failed")
	}
	if len(relays) == 0 {
		// An ordinary node reaches this handler too, since both share the
		// channel; only an Estavelle may report.
		return nil, status.Error(codes.PermissionDenied, "traffic audit batches are accepted only from a registered estavelle")
	}

	digest := sha256.Sum256(payload)
	batch := &proto.KarstTrafficAuditBatch{}
	switch {
	case len(payload) > maxTrafficAuditBytes:
		err = trafficaudit.ErrInvalid
	case pb.Unmarshal(payload, batch) != nil:
		err = trafficaudit.ErrInvalid
	default:
		err = h.Store.Ingest(ctx, reporterID, digest, batch)
	}

	ack := &proto.KarstTrafficAuditAck{Status: proto.KarstTrafficAuditAck_STORED, Digest: digest[:]}
	if errors.Is(err, trafficaudit.ErrInvalid) || errors.Is(err, trafficaudit.ErrConflict) {
		log.WithContext(ctx).WithError(err).Warnf("karst: rejected a traffic audit batch from estavelle %s", reporterID)
		ack.Status, ack.Reason = proto.KarstTrafficAuditAck_REJECTED, err.Error()
	} else if err != nil {
		log.WithContext(ctx).WithError(err).Errorf("karst: storing a traffic audit batch from estavelle %s", reporterID)
		return nil, status.Error(codes.Unavailable, "traffic audit storage failed")
	}
	return pb.Marshal(ack)
}
