// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package estavelleroster

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/identity"
	"github.com/netbirdio/netbird/management/internals/karst/node"
	"github.com/netbirdio/netbird/management/internals/karst/roster"
)

// fakeRelays is an in-memory stand-in for estavellereg.Store's FindByID,
// mirroring estavelletelemetry's own fakeStore — these tests exercise the
// handler's own logic (parsing, signature verification, freshness, access
// scoping) without a database.
type fakeRelays struct {
	byID     map[string][]estavellereg.StoredEstavelle
	failList bool
}

func (f *fakeRelays) FindByID(_ context.Context, id string) ([]estavellereg.StoredEstavelle, error) {
	if f.failList {
		return nil, errFake
	}
	return f.byID[id], nil
}

// fakeSource is a fixed roster.Source, the same shape as the roster
// package's own "fixed" test fixture.
type fakeSource struct{ rows []roster.Entry }

func (f fakeSource) All() ([]roster.Entry, error) { return f.rows, nil }

// fakeAdmission is a fixed roster.AdmissionStore plus RefreshAdmissionLease,
// recording every refresh so a test can confirm the lease was actually
// written on a successful pull.
type fakeAdmission struct {
	allow        map[string]bool // handle -> allowed
	refreshed    []string
	failList     bool
	refreshFails bool
}

func (f *fakeAdmission) AllowedOnRelay(_ context.Context, _, _, handle string) (bool, error) {
	if f.failList {
		return false, errFake
	}
	return f.allow[handle], nil
}

func (f *fakeAdmission) AllowedOnManagedRelay(ctx context.Context, estavelleID, accountID, handle string) (bool, error) {
	return f.AllowedOnRelay(ctx, estavelleID, accountID, handle)
}

func (f *fakeAdmission) RefreshAdmissionLease(estavelleID string) error {
	if f.refreshFails {
		return errFake
	}
	f.refreshed = append(f.refreshed, estavelleID)
	return nil
}

var errFake = &fakeError{}

type fakeError struct{}

func (*fakeError) Error() string { return "fake store error" }

// testEstavelle is one estavelle identity plus the registry row a store
// would hold for it, so a test can sign a request the same way a real
// karst-estavelle would.
type testEstavelle struct {
	key *identity.Key
	id  string // base64.RawURLEncoding, matching estavellereg.StoredEstavelle.ID
}

func newTestEstavelle(t *testing.T) testEstavelle {
	t.Helper()
	key, err := identity.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	rawID := estavellereg.EstavelleID(key.Public())
	return testEstavelle{key: key, id: base64.RawURLEncoding.EncodeToString(rawID)}
}

func (e testEstavelle) storedEstavelle() estavellereg.StoredEstavelle {
	return estavellereg.StoredEstavelle{
		ID:          e.id,
		IdentityKey: base64.StdEncoding.EncodeToString(e.key.Public()),
	}
}

func (e testEstavelle) sign(t *testing.T, at time.Time) request {
	t.Helper()
	rawID, err := base64.RawURLEncoding.DecodeString(e.id)
	if err != nil {
		t.Fatalf("decode id: %v", err)
	}
	ts := at.Unix()
	sig, err := e.key.Sign([]byte(identity.EstavelleRosterContext), signingInput(rawID, ts))
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return request{EstavelleID: e.id, Timestamp: ts, Signature: base64.StdEncoding.EncodeToString(sig)}
}

func post(t *testing.T, h http.Handler, estavelleID string, req request) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/karst/v1/estavelles/"+estavelleID+"/roster", bytes.NewReader(body))
	r = mux.SetURLVars(r, map[string]string{"estavelleId": estavelleID})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func newHandler(source roster.Source, services admissionStore, relays relays) http.Handler {
	return newHandlerWithProbes(source, services, relays, nil)
}

func newHandlerWithProbes(source roster.Source, services admissionStore, relays relays, probes ProbeRoster) http.Handler {
	router := mux.NewRouter()
	RegisterEndpoints(router, source, services, relays, probes, nil)
	return router
}

type fakeProbes map[string][]roster.Entry

func (f fakeProbes) RosterEntries(estavelleID string) ([]roster.Entry, error) {
	return f[estavelleID], nil
}

// #686: the probe identity is on the roster of the Estavelle being probed,
// and on no other.
func TestTheProbeIdentityJoinsOnlyTheProbedEstavellesRoster(t *testing.T) {
	probed, other := newTestEstavelle(t), newTestEstavelle(t)
	relays := &fakeRelays{byID: map[string][]estavellereg.StoredEstavelle{
		probed.id: {probed.storedEstavelle()},
		other.id:  {other.storedEstavelle()},
	}}
	probe := roster.Entry{Identity: node.Identity{Handle: "probe", PublicKey: []byte("probe-pk")}, AccountID: "karst:estavelle-probe"}
	h := newHandlerWithProbes(fakeSource{}, &fakeAdmission{}, relays, fakeProbes{probed.id: {probe}})

	w := post(t, h, probed.id, probed.sign(t, time.Now()))
	if w.Code != http.StatusOK || w.Body.String() != string(roster.Render([]roster.Entry{probe}, "")) {
		t.Fatalf("probed roster: %d %q", w.Code, w.Body.String())
	}
	w = post(t, h, other.id, other.sign(t, time.Now()))
	if w.Code != http.StatusOK || w.Body.String() != string(roster.Render(nil, "")) {
		t.Fatalf("another Estavelle's roster: %d %q", w.Code, w.Body.String())
	}
}

func TestAValidRequestReturnsTheScopedRosterAndRefreshesTheLease(t *testing.T) {
	estavelle := newTestEstavelle(t)
	relays := &fakeRelays{byID: map[string][]estavellereg.StoredEstavelle{estavelle.id: {estavelle.storedEstavelle()}}}
	source := fakeSource{rows: []roster.Entry{
		{Identity: node.Identity{Handle: "allowed", PublicKey: []byte("pk-1")}, AccountID: "acct-a"},
		{Identity: node.Identity{Handle: "denied", PublicKey: []byte("pk-2")}, AccountID: "acct-a"},
	}}
	admission := &fakeAdmission{allow: map[string]bool{"allowed": true}}
	req := estavelle.sign(t, time.Now())

	w := post(t, newHandler(source, admission, relays), estavelle.id, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	want := roster.Render([]roster.Entry{source.rows[0]}, "")
	if w.Body.String() != string(want) {
		t.Fatalf("body = %q, want %q", w.Body.String(), want)
	}
	if len(admission.refreshed) != 1 || admission.refreshed[0] != estavelle.id {
		t.Fatalf("refreshed = %v, want exactly [%s]", admission.refreshed, estavelle.id)
	}
}

// ADR-0080, #684: a retiring Estavelle is told so on its pull, and one that
// is not retiring is told nothing.
func TestARetiringEstavelleIsToldOnItsPull(t *testing.T) {
	for _, retiring := range []bool{false, true} {
		estavelle := newTestEstavelle(t)
		stored := estavelle.storedEstavelle()
		stored.Retiring = retiring
		relays := &fakeRelays{byID: map[string][]estavellereg.StoredEstavelle{estavelle.id: {stored}}}

		w := post(t, newHandler(fakeSource{}, &fakeAdmission{}, relays), estavelle.id, estavelle.sign(t, time.Now()))

		if w.Code != http.StatusOK {
			t.Fatalf("retiring=%v: status = %d, body = %s", retiring, w.Code, w.Body.String())
		}
		want := ""
		if retiring {
			want = "1"
		}
		if got := w.Header().Get(RetiringHeader); got != want {
			t.Fatalf("retiring=%v: %s = %q, want %q", retiring, RetiringHeader, got, want)
		}
	}
}

func TestAWrongSignatureIsRejected(t *testing.T) {
	estavelle := newTestEstavelle(t)
	impostor := newTestEstavelle(t)
	relays := &fakeRelays{byID: map[string][]estavellereg.StoredEstavelle{estavelle.id: {estavelle.storedEstavelle()}}}
	admission := &fakeAdmission{}

	req := impostor.sign(t, time.Now())
	req.EstavelleID = estavelle.id // claims to be estavelle, signed by impostor

	w := post(t, newHandler(fakeSource{}, admission, relays), estavelle.id, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body = %s", w.Code, w.Body.String())
	}
	if len(admission.refreshed) != 0 {
		t.Fatalf("got %d lease refreshes, want 0 — an unverified request must never touch the lease", len(admission.refreshed))
	}
}

func TestAStaleTimestampIsRejected(t *testing.T) {
	estavelle := newTestEstavelle(t)
	relays := &fakeRelays{byID: map[string][]estavellereg.StoredEstavelle{estavelle.id: {estavelle.storedEstavelle()}}}
	req := estavelle.sign(t, time.Now().Add(-2*freshnessWindow))

	w := post(t, newHandler(fakeSource{}, &fakeAdmission{}, relays), estavelle.id, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403; body = %s", w.Code, w.Body.String())
	}
}

func TestAFutureTimestampIsRejected(t *testing.T) {
	estavelle := newTestEstavelle(t)
	relays := &fakeRelays{byID: map[string][]estavellereg.StoredEstavelle{estavelle.id: {estavelle.storedEstavelle()}}}
	req := estavelle.sign(t, time.Now().Add(2*freshnessWindow))

	w := post(t, newHandler(fakeSource{}, &fakeAdmission{}, relays), estavelle.id, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 — a request from the future is exactly as suspicious as a stale one; body = %s", w.Code, w.Body.String())
	}
}

func TestAnUnregisteredEstavelleIDIsRejected(t *testing.T) {
	estavelle := newTestEstavelle(t)
	relays := &fakeRelays{} // empty registry
	req := estavelle.sign(t, time.Now())

	w := post(t, newHandler(fakeSource{}, &fakeAdmission{}, relays), estavelle.id, req)

	if w.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 — unknown id and bad signature must look identical; body = %s", w.Code, w.Body.String())
	}
}

func TestABodyEstavelleIDThatDoesNotMatchTheURLIsRejected(t *testing.T) {
	estavelle := newTestEstavelle(t)
	other := newTestEstavelle(t)
	relays := &fakeRelays{byID: map[string][]estavellereg.StoredEstavelle{estavelle.id: {estavelle.storedEstavelle()}}}
	req := estavelle.sign(t, time.Now())

	w := post(t, newHandler(fakeSource{}, &fakeAdmission{}, relays), other.id, req)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422; body = %s", w.Code, w.Body.String())
	}
}

func TestMalformedJSONIsRejected(t *testing.T) {
	relays := &fakeRelays{}
	r := httptest.NewRequest(http.MethodPost, "/karst/v1/estavelles/x/roster", bytes.NewReader([]byte("not json")))
	r = mux.SetURLVars(r, map[string]string{"estavelleId": "x"})
	w := httptest.NewRecorder()
	newHandler(fakeSource{}, &fakeAdmission{}, relays).ServeHTTP(w, r)

	if w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status = %d, want 422; body = %s", w.Code, w.Body.String())
	}
}

// TestALeaseRefreshFailureIsPropagated covers configureAccess's own
// requirement from the other direction: if RefreshAdmissionLease itself
// fails, the caller must see an error, not a silently stale lease behind a
// 200.
func TestALeaseRefreshFailureIsPropagated(t *testing.T) {
	estavelle := newTestEstavelle(t)
	relays := &fakeRelays{byID: map[string][]estavellereg.StoredEstavelle{estavelle.id: {estavelle.storedEstavelle()}}}
	admission := &fakeAdmission{refreshFails: true}
	req := estavelle.sign(t, time.Now())

	w := post(t, newHandler(fakeSource{}, admission, relays), estavelle.id, req)

	if w.Code == http.StatusOK {
		t.Fatalf("status = %d, want a failure status when the lease refresh itself fails; body = %s", w.Code, w.Body.String())
	}
}

// A roster with a few real-sized nodes in it outgrows net/http's write
// buffer, which then switches to chunked encoding unless the handler names
// a Content-Length. An Estavelle that read only Content-Length took such a
// roster as empty and admitted nobody, so it must always be explicit.
func TestALargeRosterIsSentWithAContentLengthNotChunked(t *testing.T) {
	estavelle := newTestEstavelle(t)
	relays := &fakeRelays{byID: map[string][]estavellereg.StoredEstavelle{estavelle.id: {estavelle.storedEstavelle()}}}
	allow := map[string]bool{}
	var rows []roster.Entry
	for _, handle := range []string{"node-a", "node-b", "node-c"} {
		// An ML-DSA-87 public key is 2,592 bytes.
		rows = append(rows, roster.Entry{Identity: node.Identity{Handle: handle, PublicKey: bytes.Repeat([]byte{7}, 2592)}, AccountID: "acct-a"})
		allow[handle] = true
	}
	want := roster.Render(rows, "")
	server := httptest.NewServer(newHandler(fakeSource{rows: rows}, &fakeAdmission{allow: allow}, relays))
	defer server.Close()

	body, err := json.Marshal(estavelle.sign(t, time.Now()))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	resp, err := server.Client().Post(server.URL+"/karst/v1/estavelles/"+estavelle.id+"/roster", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("post: %v", err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, got)
	}
	if len(resp.TransferEncoding) != 0 {
		t.Fatalf("transfer encoding = %v, want none", resp.TransferEncoding)
	}
	if resp.ContentLength != int64(len(want)) {
		t.Fatalf("content length = %d, want %d", resp.ContentLength, len(want))
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("body differs from the rendered roster (%d vs %d bytes)", len(got), len(want))
	}
}
