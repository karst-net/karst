// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control

import (
	"context"
	"encoding/base64"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	pb "google.golang.org/protobuf/proto"

	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/metrichistory"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// KindEstavelleReport is ADR-0078's channel-carried replacement for
// ADR-0021's HTTP telemetry POST. nodeID, for this kind, is the reporting
// estavelle's own estavelle_id -- not an ordinary peer handle -- because
// identityLookup (bootstrap.go) resolved it against estavellereg, not the
// node store, to get here at all.
const KindEstavelleReport byte = 7

// estavelleReportAck is the one-byte reply every report gets. The session
// loop treats a nil reply as a one-way message and sends nothing, but the
// estavelle's client (karst-control-client's Connection.request) waits for a
// response, so a silent server made every report time out on the estavelle
// even though it was recorded. The body is not interpreted by the client.
var estavelleReportAck = []byte{KindEstavelleReport}

// estavelleTelemetryStore is the narrow slice of estavellereg.Store this
// handler needs -- mirrors estavelletelemetry.store (the ADR-0021 HTTP
// handler's own narrow interface) exactly, since this replaces its
// transport, not its storage contract.
type estavelleTelemetryStore interface {
	FindByID(ctx context.Context, id string) ([]estavellereg.StoredEstavelle, error)
	RecordTelemetry(ctx context.Context, accountID, id string, t estavellereg.Telemetry) error
}

// EstavelleReportHandler records a resource/health report an estavelle
// pushed over its own KARST-CONTROL-v1 channel session -- ADR-0078.
//
// Unlike ADR-0021's HTTP handler, this carries no second, bespoke
// signature to check: the channel's own ML-DSA-65-authenticated handshake
// (checked in channel.Accept, before Service ever calls Handle) already
// proved possession of the identity key identityLookup resolved nodeID to.
// What remains here is exactly what the HTTP handler's FindByID/
// RecordTelemetry loop already does once a report is authenticated: fan
// out to every account row that happens to share this id (an id is
// SHA-256(identity_pk), so every such row necessarily shares the key that
// was just verified).
type EstavelleReportHandler struct {
	Relays estavelleTelemetryStore
	// History, when set, also keeps each report's CPU, memory and byte
	// counter as a time series (ADR-0079).
	History HistoryRecorder
}

// Handle implements Handler. nodeID is the estavelle_id (raw bytes);
// identity (the verified ML-DSA-87 public key) is not needed here --
// FindByID re-derives the account scoping from nodeID alone, the same way
// ADR-0021's HTTP path re-derives it from the URL id rather than trusting
// a caller-supplied account.
func (h *EstavelleReportHandler) Handle(ctx context.Context, nodeID, _, payload []byte) ([]byte, error) {
	if h.Relays == nil {
		return nil, status.Error(codes.Unimplemented, "estavelle telemetry is unavailable")
	}
	if len(nodeID) != 32 {
		return nil, status.Error(codes.InvalidArgument, "estavelle report from an unrecognized identity")
	}
	req := &proto.KarstEstavelleReport{}
	if err := pb.Unmarshal(payload, req); err != nil {
		return nil, status.Error(codes.InvalidArgument, "malformed estavelle report")
	}

	estavelleID := base64.RawURLEncoding.EncodeToString(nodeID)
	candidates, err := h.Relays.FindByID(ctx, estavelleID)
	if err != nil {
		return nil, status.Error(codes.Internal, "relay registry lookup failed")
	}
	if len(candidates) == 0 {
		// identityLookup only reached this handler by resolving nodeID
		// against estavellereg in the first place, so this should not
		// happen outside a race with the entry being deleted mid-report --
		// treated as advisory-telemetry best-effort, like every other
		// report on this channel, not a reason to tear down the stream.
		return estavelleReportAck, nil
	}

	t := estavellereg.Telemetry{
		LocalClients:  int(req.GetLocalClients()),
		MeshPeers:     int(req.GetMeshPeers()),
		RemoteClients: int(req.GetRemoteClients()),
		BytesTotal:    int64(req.GetBytesTotal()),
		UptimeSecs:    int64(req.GetUptimeSecs()),
		RTTUnder20ms:  int64(req.GetRttUnder_20Ms()),
		RTT20To50ms:   int64(req.GetRtt_20To_50Ms()),
		RTT50To100ms:  int64(req.GetRtt_50To_100Ms()),
		RTTOver100ms:  int64(req.GetRttOver_100Ms()),
	}
	if req.GetHasLocation() {
		lat, lon := float64(req.GetLatE7())/1e7, float64(req.GetLonE7())/1e7
		if err := estavellereg.ValidLocation(lat, lon); err == nil {
			t.DetectedLat, t.DetectedLon = &lat, &lon
		}
	}
	if resource := req.GetResourceObservation(); resource != nil {
		cpu, mem := resource.GetCpuPercent(), resource.GetMemPercent()
		t.CPUPercent, t.MemPercent = &cpu, &mem
	}

	for _, candidate := range candidates {
		if h.History != nil {
			bytesTotal := t.BytesTotal
			// Advisory like the telemetry itself: history must never cost the
			// estavelle its report.
			_ = h.History.Record(ctx, metrichistory.Observation{AccountID: candidate.AccountID, Kind: "estavelle", ID: candidate.ID, CPU: t.CPUPercent, Mem: t.MemPercent, Bytes: &bytesTotal})
		}
		if err := h.Relays.RecordTelemetry(ctx, candidate.AccountID, candidate.ID, t); err != nil {
			// Advisory, the same posture every other report on this
			// channel already takes (session/route/anchor-RTT
			// observations): a storage failure must not tear down the
			// stream the estavelle is reporting over.
			continue
		}
	}
	return estavelleReportAck, nil
}
