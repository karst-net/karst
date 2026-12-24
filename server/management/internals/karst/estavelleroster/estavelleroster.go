// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package estavelleroster serves the one endpoint a non-co-located
// estavelle calls to pull its own current admission roster.
//
// roster.Refresher already keeps a co-located relay's roster file fresh by
// rewriting it on disk every roster.DefaultInterval — but that assumes a
// shared filesystem with karst-control, which a scaler-provisioned
// estavelle (ECS, Kubernetes, ...) does not have. This package is the
// remote equivalent: the estavelle signs a request with its own identity
// key and pulls the same rendered roster bytes over HTTPS instead, which it
// then writes to its own local file for the unchanged
// FileRoster/roster_loop machinery to pick up.
//
// Deliberately its own package, not part of api, for the same reason
// estavelletelemetry is: a relay authenticates itself by an ML-DSA-87
// signature over its own id, not a user session, so this cannot ride
// api's "the router's existing authentication middleware already covers
// every handler" assumption — ADR-0021.
package estavelleroster

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/gorilla/mux"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/identity"
	"github.com/netbirdio/netbird/management/internals/karst/roster"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

// maxBodyBytes mirrors estavelletelemetry's own bound and its own reasoning
// — this request carries nothing bigger than one ML-DSA-87 signature, so a
// body past this size is refused before decoding rather than after.
const maxBodyBytes = 8192

// freshnessWindow mirrors estavelletelemetry's own — generous relative to
// this package's own pull interval (25s, matching roster.DefaultInterval),
// tight enough that a captured request is useless within minutes.
const freshnessWindow = 5 * time.Minute

// RetiringHeader tells the pulling Estavelle that control has marked it
// retiring (ADR-0080, #684), as "1"; it is absent otherwise. The Estavelle
// then reports telemetry more often, so a replacement sees its clients
// leave, and treats an ordinary stop as a retirement, since most drivers
// can only stop it with SIGTERM. A header rather than a roster field, so
// the roster's format, and every older Estavelle reading it, stay as they
// were.
const RetiringHeader = "Karst-Estavelle-Retiring"

// signedMessageLen is estavelle_id (32 bytes) plus one big-endian 8-byte
// timestamp — far simpler than estavelletelemetry's own layout because this
// request carries no payload of its own; the roster it gets back is never
// signed by the caller, only requested by it.
const signedMessageLen = 32 + 8

// relays is the narrow slice of estavellereg.Store this package needs —
// identical in shape to estavelletelemetry's own store interface, and for
// the same reason: a relay proves itself by a signature over its own id,
// never an account-scoped lookup.
type relays interface {
	FindByID(ctx context.Context, id string) ([]estavellereg.StoredEstavelle, error)
}

// admissionStore is roster.AdmissionStore plus the one write this package
// needs beyond it — the proof-of-life *estavelleservice.Store already
// implements all three for, exactly as the co-located writer's own
// AfterWrite call already relies on.
type admissionStore interface {
	roster.AdmissionStore
	RefreshAdmissionLease(estavelleID string) error
}

// RegisterEndpoints wires the roster-pull route directly on the server's
// outer router, bypassing the `/karst/v1` subrouter's blanket user
// authorization the same way estavelletelemetry's own route already does
// — ADR-0021. Call this beside estavelletelemetry.RegisterEndpoints, on
// the same router, passing roster.NodeSource{Nodes: nodes} as source.
//
// probes, when not nil, adds control's external probe identity to the
// roster of an Estavelle whose replacement admission is being probed
// (ADR-0080, #686); see estavelleprobe.
//
// audit, when not nil, adds the account references an Estavelle quotes in its
// traffic audit reports (ADR-0082).
func RegisterEndpoints(router *mux.Router, source roster.Source, services admissionStore, estavelles relays, probes ProbeRoster, audit roster.AuditMapper) {
	h := &handler{source: source, services: services, relays: estavelles, probes: probes, audit: audit}
	router.HandleFunc("/karst/v1/estavelles/{estavelleId}/roster", h.pull).Methods(http.MethodPost)
}

type handler struct {
	source   roster.Source
	services admissionStore
	relays   relays
	probes   ProbeRoster
	audit    roster.AuditMapper
}

// ProbeRoster is what an external probe adds to one Estavelle's roster:
// nothing, except while that Estavelle is being probed. Its entries bypass
// account access scoping, which is about devices; the probe is not one, and
// sits in an aquifer of its own that reaches none.
type ProbeRoster interface {
	RosterEntries(estavelleID string) ([]roster.Entry, error)
}

// request is the body's shape — estavelle_id and timestamp together are
// the signed message; see signingInput.
type request struct {
	EstavelleID string `json:"estavelle_id"`
	Timestamp   int64  `json:"timestamp"`
	Signature   string `json:"signature"`
}

func (h *handler) pull(w http.ResponseWriter, r *http.Request) {
	urlEstavelleID := mux.Vars(r)["estavelleId"]

	var req request
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBodyBytes)).Decode(&req); err != nil {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "malformed roster request"), w)
		return
	}
	if req.EstavelleID != urlEstavelleID {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "estavelle_id does not match the URL"), w)
		return
	}
	estavelleID, err := base64.RawURLEncoding.DecodeString(req.EstavelleID)
	if err != nil || len(estavelleID) != 32 {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "estavelle_id is not a 32-byte id"), w)
		return
	}
	if age := time.Since(time.Unix(req.Timestamp, 0)); age > freshnessWindow || age < -freshnessWindow {
		// Uniform with the signature-rejection path below — estavelletelemetry's
		// own comment applies unchanged: a caller probing for "is this id
		// registered" or "is this timestamp stale" learns nothing more from
		// one failure mode than the other.
		util.WriteError(r.Context(), status.Errorf(status.PermissionDenied, "roster request rejected"), w)
		return
	}
	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "signature is not base64"), w)
		return
	}

	candidates, err := h.relays.FindByID(r.Context(), req.EstavelleID)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	msg := signingInput(estavelleID, req.Timestamp)
	var verified *estavellereg.StoredEstavelle
	for i, candidate := range candidates {
		key, err := base64.StdEncoding.DecodeString(candidate.IdentityKey)
		if err != nil {
			continue
		}
		if identity.Verify(key, []byte(identity.EstavelleRosterContext), msg, sig) {
			verified = &candidates[i]
			break
		}
	}
	if verified == nil {
		// Whether the id is unknown or the signature is simply wrong looks
		// identical here, for the same reason estavelletelemetry's own
		// handler keeps its two failure modes uniform.
		util.WriteError(r.Context(), status.Errorf(status.PermissionDenied, "roster request rejected"), w)
		return
	}

	source := roster.ScopedSource{
		Source:      h.source,
		Store:       h.services,
		EstavelleID: verified.ID,
		// Matches this deployment's own existing default for the
		// co-located writer (KARST_ESTAVELLE_REQUIRE_MANAGED is unset) --
		// not a second operator-facing toggle to keep in sync with it.
		RequireManaged: false,
	}
	entries, err := source.All()
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	// Resolved before the probe joins: it belongs to no account.
	audit, err := roster.AuditMappings(r.Context(), h.audit, entries)
	if err != nil {
		log.WithContext(r.Context()).WithError(err).Warn("karst: roster served without traffic audit references")
	}
	if h.probes != nil {
		probe, err := h.probes.RosterEntries(verified.ID)
		if err != nil {
			util.WriteError(r.Context(), err, w)
			return
		}
		entries = append(entries, probe...)
	}
	if err := h.services.RefreshAdmissionLease(verified.ID); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}

	body := roster.RenderWithAudit(entries, "", audit)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	// Explicit, never left to net/http: past its small write buffer it
	// switches to chunked encoding, and an Estavelle that read only a
	// Content-Length then took any roster with a few nodes in it as empty
	// and admitted nobody.
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	if verified.Retiring {
		w.Header().Set(RetiringHeader, "1")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

// signingInput builds the fixed 40-byte signed message: estavelle_id
// followed by one big-endian 8-byte timestamp. Never the JSON body — JSON
// has no canonical encoding, and a signature must cover bytes both sides
// construct identically without needing to agree on field order or
// whitespace (estavelletelemetry's own signingInput, same reasoning).
func signingInput(estavelleID []byte, timestamp int64) []byte {
	buf := make([]byte, 0, signedMessageLen)
	buf = append(buf, estavelleID...)
	buf = binary.BigEndian.AppendUint64(buf, uint64(timestamp))
	return buf
}
