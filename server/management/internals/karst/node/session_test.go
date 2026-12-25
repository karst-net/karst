// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package node_test

import (
	"testing"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/netbirdio/netbird/management/internals/karst/node"
)

// newSessionStore is newStore plus a clean session table. The shared in-memory
// DSN is per-process, so without the drop these tests see each other's rows.
func newSessionStore(t *testing.T) *node.Store {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := db.Exec("DROP TABLE IF EXISTS karst_device_sessions").Error; err != nil {
		t.Fatalf("reset: %v", err)
	}
	s, err := node.NewStore(db)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	return s
}

func TestALiveSessionHasNoEndAndKeepsItsAddress(t *testing.T) {
	s := newSessionStore(t)
	start := time.Now().Add(-time.Hour)
	if _, err := s.OpenSession("laptop", "203.0.113.7:44321", start); err != nil {
		t.Fatalf("open: %v", err)
	}
	sessions, err := s.SessionsForHandles([]string{"laptop"}, 0)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(sessions) != 1 {
		t.Fatalf("expected one session, got %d", len(sessions))
	}
	if sessions[0].EndedAt != nil {
		t.Errorf("a live session has an end time: %v", sessions[0].EndedAt)
	}
	// The port is the ephemeral source of one TCP connection and identifies
	// nothing; the address is the whole point of the field.
	if sessions[0].ClientAddr != "203.0.113.7" {
		t.Errorf("address = %q, want 203.0.113.7", sessions[0].ClientAddr)
	}
}

func TestAnIPv6AddressKeepsAllOfItself(t *testing.T) {
	s := newSessionStore(t)
	// The regression a split on the last colon produces: "2001:db8::1" becomes
	// "2001:db8:" and the user is shown an address that does not exist.
	if _, err := s.OpenSession("laptop", "[2001:db8::1]:44321", time.Now()); err != nil {
		t.Fatalf("open: %v", err)
	}
	sessions, _ := s.SessionsForHandles([]string{"laptop"}, 0)
	if len(sessions) != 1 || sessions[0].ClientAddr != "2001:db8::1" {
		t.Fatalf("address = %q, want 2001:db8::1", sessions[0].ClientAddr)
	}
}

func TestClosingASessionRecordsWhenItEnded(t *testing.T) {
	s := newSessionStore(t)
	id, err := s.OpenSession("laptop", "203.0.113.7:1", time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	end := time.Now().Truncate(time.Second)
	if err := s.CloseSession(id, end); err != nil {
		t.Fatalf("close: %v", err)
	}
	sessions, _ := s.SessionsForHandles([]string{"laptop"}, 0)
	if sessions[0].EndedAt == nil {
		t.Fatal("a closed session still has no end time")
	}
	if got := sessions[0].EndedAt.Truncate(time.Second); !got.Equal(end.UTC()) {
		t.Errorf("ended at %v, want %v", got, end.UTC())
	}
}

// The deferred close runs on every exit path including a client hangup, and it
// can race a revocation that closed the same row. Neither must be an error.
func TestClosingTwiceIsNotAnError(t *testing.T) {
	s := newSessionStore(t)
	id, _ := s.OpenSession("laptop", "203.0.113.7:1", time.Now())
	first := time.Now()
	if err := s.CloseSession(id, first); err != nil {
		t.Fatalf("first close: %v", err)
	}
	if err := s.CloseSession(id, first.Add(time.Hour)); err != nil {
		t.Fatalf("second close: %v", err)
	}
	sessions, _ := s.SessionsForHandles([]string{"laptop"}, 0)
	// And the second close must not move the end time: the session ended when
	// it ended.
	if sessions[0].EndedAt.After(first.UTC().Add(time.Minute)) {
		t.Errorf("the second close moved the end time to %v", sessions[0].EndedAt)
	}
}

func TestClosingAnUnknownSessionIsNotAnError(t *testing.T) {
	s := newSessionStore(t)
	if err := s.CloseSession(0, time.Now()); err != nil {
		t.Errorf("close(0): %v", err)
	}
	if err := s.CloseSession(999, time.Now()); err != nil {
		t.Errorf("close(999): %v", err)
	}
}

// The case the LastSeenAt field exists for. A killed server runs no deferred
// closes, so the rows it was serving stay open; closing them at restart time
// would report a session that ended on Friday as having ended on Monday.
func TestRecoveryClosesADanglingSessionAtItsLastRequestNotAtRestart(t *testing.T) {
	s := newSessionStore(t)
	start := time.Now().Add(-72 * time.Hour)
	id, err := s.OpenSession("laptop", "203.0.113.7:1", start)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	lastSeen := start.Add(30 * time.Minute)
	if err := s.TouchSession(id, lastSeen); err != nil {
		t.Fatalf("touch: %v", err)
	}

	recovered, _, err := s.RecoverSessions(time.Now())
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if recovered != 1 {
		t.Fatalf("recovered %d sessions, want 1", recovered)
	}
	sessions, _ := s.SessionsForHandles([]string{"laptop"}, 0)
	if sessions[0].EndedAt == nil {
		t.Fatal("recovery left the session open")
	}
	if got := sessions[0].EndedAt.Truncate(time.Second); !got.Equal(lastSeen.UTC().Truncate(time.Second)) {
		t.Errorf("ended at %v, want the last-seen time %v", got, lastSeen.UTC())
	}
}

func TestRecoveryDropsHistoryPastRetention(t *testing.T) {
	s := newSessionStore(t)
	old, _ := s.OpenSession("laptop", "203.0.113.7:1", time.Now().Add(-2*node.SessionRetention))
	if err := s.CloseSession(old, time.Now().Add(-2*node.SessionRetention)); err != nil {
		t.Fatalf("close: %v", err)
	}
	recent, _ := s.OpenSession("laptop", "203.0.113.7:1", time.Now().Add(-time.Hour))
	if err := s.CloseSession(recent, time.Now()); err != nil {
		t.Fatalf("close: %v", err)
	}

	_, pruned, err := s.RecoverSessions(time.Now())
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if pruned != 1 {
		t.Errorf("pruned %d, want 1", pruned)
	}
	sessions, _ := s.SessionsForHandles([]string{"laptop"}, 0)
	if len(sessions) != 1 {
		t.Errorf("expected the recent session to survive, got %d rows", len(sessions))
	}
}

// Revocation. The stream teardown normally records the end itself, but a user
// who has just revoked a stolen laptop must not be shown it as still connected
// because the two raced.
func TestRevokingADeviceClosesItsLiveSessions(t *testing.T) {
	s := newSessionStore(t)
	if _, err := s.OpenSession("stolen", "203.0.113.7:1", time.Now().Add(-time.Hour)); err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := s.OpenSession("kept", "203.0.113.8:1", time.Now().Add(-time.Hour)); err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := s.CloseSessionsForHandle("stolen", time.Now()); err != nil {
		t.Fatalf("close for handle: %v", err)
	}
	stolen, _ := s.SessionsForHandles([]string{"stolen"}, 0)
	if stolen[0].EndedAt == nil {
		t.Error("the revoked device's session is still open")
	}
	kept, _ := s.SessionsForHandles([]string{"kept"}, 0)
	if kept[0].EndedAt != nil {
		t.Error("revoking one device ended another device's session")
	}
}

// Pins the contract that a caller with no devices gets no rows.
//
// It does **not** demonstrate the explicit guard in SessionsForHandles: with
// that guard deleted this test still passes, because gorm renders an empty
// `IN ?` as a condition matching nothing on SQLite. The guard stays as defense
// in depth — what an empty IN does is a property of the driver, not of this
// package — and this comment says so rather than letting the test read as
// proof of something it does not show.
//
// The property that actually matters is enforced a layer up and tested there:
// api.TestMemberSessionHistoryCarriesRealEndTimesAndAddresses drives the
// endpoint with two users' devices in the table, and fails when a handle the
// caller does not own reaches the store.
func TestNoHandlesReturnsNoSessionsRatherThanAll(t *testing.T) {
	s := newSessionStore(t)
	if _, err := s.OpenSession("someone-elses-laptop", "203.0.113.7:1", time.Now()); err != nil {
		t.Fatalf("open: %v", err)
	}
	sessions, err := s.SessionsForHandles(nil, 0)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("a caller with no devices was shown %d sessions", len(sessions))
	}
}

func TestSessionsAreNewestFirstAndBounded(t *testing.T) {
	s := newSessionStore(t)
	base := time.Now().Add(-24 * time.Hour)
	for i := range 5 {
		if _, err := s.OpenSession("laptop", "203.0.113.7:1", base.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatalf("open: %v", err)
		}
	}
	sessions, err := s.SessionsForHandles([]string{"laptop"}, 3)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(sessions) != 3 {
		t.Fatalf("limit ignored: got %d rows", len(sessions))
	}
	for i := 1; i < len(sessions); i++ {
		if sessions[i].StartedAt.After(sessions[i-1].StartedAt) {
			t.Fatalf("sessions are not newest-first at %d", i)
		}
	}
}

func TestConnectedHandlesReportsOnlyLiveSessions(t *testing.T) {
	s := newSessionStore(t)
	id, err := s.OpenSession("gw-primary", "203.0.113.7:1", time.Now())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := s.OpenSession("gw-standby", "203.0.113.8:1", time.Now()); err != nil {
		t.Fatalf("open: %v", err)
	}

	connected, err := s.ConnectedHandles([]string{"gw-primary", "gw-standby", "never-enrolled"})
	if err != nil {
		t.Fatalf("connected: %v", err)
	}
	if _, ok := connected["gw-primary"]; !ok {
		t.Fatal("gw-primary has a live session and must be reported connected")
	}
	if _, ok := connected["gw-standby"]; !ok {
		t.Fatal("gw-standby has a live session and must be reported connected")
	}
	if _, ok := connected["never-enrolled"]; ok {
		t.Fatal("a handle with no session at all must not be reported connected")
	}

	// Closed *just now*: still within node.ConnectedGracePeriod, so still
	// reported connected — see ConnectedHandles's own doc comment on why a
	// bare "is there an open row" check is wrong (a routine supersede-on-
	// reconnect close, not a real disconnect, and nothing else retries the
	// check once the real session lands a moment later).
	if err := s.CloseSession(id, time.Now()); err != nil {
		t.Fatalf("close: %v", err)
	}
	connected, err = s.ConnectedHandles([]string{"gw-primary", "gw-standby"})
	if err != nil {
		t.Fatalf("connected: %v", err)
	}
	if _, ok := connected["gw-primary"]; !ok {
		t.Fatal("gw-primary's session just closed and must still be reported connected within the grace period")
	}
	if _, ok := connected["gw-standby"]; !ok {
		t.Fatal("gw-standby's session is still open")
	}

	// A *different* session, explicitly closed well before the grace
	// period's start, must not be reported connected — the grace period
	// forgives a recent close, not an old one.
	longAgo := time.Now().Add(-node.ConnectedGracePeriod - time.Hour)
	staleID, err := s.OpenSession("gw-old", "203.0.113.9:1", longAgo)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := s.CloseSession(staleID, longAgo.Add(time.Second)); err != nil {
		t.Fatalf("close: %v", err)
	}
	connected, err = s.ConnectedHandles([]string{"gw-old"})
	if err != nil {
		t.Fatalf("connected: %v", err)
	}
	if _, ok := connected["gw-old"]; ok {
		t.Fatal("gw-old's session closed well past the grace period and must no longer be reported connected")
	}
}

// A device that vanishes behind a reverse proxy leaves its session open.
func TestRespondingHandlesLeavesOutASilentDevice(t *testing.T) {
	s := newSessionStore(t)
	longAgo := time.Now().Add(-time.Hour)
	ids := map[string]uint64{}
	for _, handle := range []string{"silent", "talking", "left"} {
		id, err := s.OpenSession(handle, "203.0.113.7:1", longAgo)
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		ids[handle] = id
	}
	if err := s.TouchSession(ids["silent"], time.Now().Add(-node.ResponsiveWithin-time.Second)); err != nil {
		t.Fatalf("touch: %v", err)
	}
	if err := s.TouchSession(ids["talking"], time.Now().Add(-time.Minute)); err != nil {
		t.Fatalf("touch: %v", err)
	}
	if err := s.CloseSession(ids["left"], time.Now().Add(-node.ConnectedGracePeriod-time.Second)); err != nil {
		t.Fatalf("close: %v", err)
	}

	got, err := s.RespondingHandles([]string{"silent", "talking", "left", "never-enrolled"})
	if err != nil {
		t.Fatalf("responding: %v", err)
	}
	if _, ok := got["talking"]; !ok || len(got) != 1 {
		t.Fatalf("got %v, want only the device that is still talking", got)
	}
}

func TestConnectedHandlesWithNoHandlesQueriesNothing(t *testing.T) {
	s := newSessionStore(t)
	connected, err := s.ConnectedHandles(nil)
	if err != nil {
		t.Fatalf("connected: %v", err)
	}
	if len(connected) != 0 {
		t.Fatalf("got %d, want none", len(connected))
	}
}

// #832: "Last seen" is the last request the device made on its control
// channel, not the time it enrolled.
func TestLastSeenIsTheNewestRequestAcrossSessions(t *testing.T) {
	s := newSessionStore(t)
	if seen, err := s.LastSeen("never-connected"); err != nil || seen != nil {
		t.Fatalf("a device with no session reported last seen %v (err %v), want nil", seen, err)
	}

	earlier, _ := s.OpenSession("laptop", "203.0.113.7:1", time.Now().Add(-48*time.Hour))
	if err := s.CloseSession(earlier, time.Now().Add(-47*time.Hour)); err != nil {
		t.Fatalf("close: %v", err)
	}
	start := time.Now().Add(-2 * time.Hour)
	live, _ := s.OpenSession("laptop", "203.0.113.7:2", start)
	request := start.Add(90 * time.Minute)
	if err := s.TouchSession(live, request); err != nil {
		t.Fatalf("touch: %v", err)
	}

	seen, err := s.LastSeen("laptop")
	if err != nil {
		t.Fatalf("last seen: %v", err)
	}
	if seen == nil || !seen.Truncate(time.Second).Equal(request.UTC().Truncate(time.Second)) {
		t.Fatalf("last seen %v, want the live session's last request %v", seen, request.UTC())
	}
}

// #832: closed sessions are deleted after SessionRetention, and a device that
// has been away for longer than that is exactly the one an administrator is
// looking for. Pruning its history must not make it look never seen.
func TestLastSeenSurvivesTheRetentionPrune(t *testing.T) {
	s := newSessionStore(t)
	handle, err := s.Register(newIdentity(t).Public(), testKeys())
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	gone := time.Now().Add(-2 * node.SessionRetention)
	older, _ := s.OpenSession(handle, "203.0.113.7:1", gone.Add(-24*time.Hour))
	if err := s.CloseSession(older, gone.Add(-23*time.Hour)); err != nil {
		t.Fatalf("close: %v", err)
	}
	last, _ := s.OpenSession(handle, "203.0.113.7:2", gone.Add(-time.Hour))
	if err := s.CloseSession(last, gone); err != nil {
		t.Fatalf("close: %v", err)
	}

	_, pruned, err := s.RecoverSessions(time.Now())
	if err != nil {
		t.Fatalf("recover: %v", err)
	}
	if pruned != 2 {
		t.Fatalf("pruned %d sessions, want 2", pruned)
	}
	if rows, _ := s.SessionsForHandles([]string{handle}, 0); len(rows) != 0 {
		t.Fatalf("expected the device's history to be gone, got %d rows", len(rows))
	}
	seen, err := s.LastSeen(handle)
	if err != nil {
		t.Fatalf("last seen: %v", err)
	}
	if seen == nil || !seen.Truncate(time.Second).Equal(gone.UTC().Truncate(time.Second)) {
		t.Fatalf("last seen %v after the prune, want the newest pruned session's %v", seen, gone.UTC())
	}

	// The device comes back: its new session is newer than what was kept.
	back := time.Now().Add(-time.Minute)
	if _, err := s.OpenSession(handle, "203.0.113.7:3", back); err != nil {
		t.Fatalf("open: %v", err)
	}
	seen, err = s.LastSeen(handle)
	if err != nil {
		t.Fatalf("last seen: %v", err)
	}
	if seen == nil || !seen.Truncate(time.Second).Equal(back.UTC().Truncate(time.Second)) {
		t.Fatalf("last seen %v after returning, want the new session's %v", seen, back.UTC())
	}

	// A later prune of rows older than the kept value does not move it back.
	stale, _ := s.OpenSession(handle, "203.0.113.7:4", gone.Add(-72*time.Hour))
	if err := s.CloseSession(stale, gone.Add(-71*time.Hour)); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, _, err := s.RecoverSessions(time.Now()); err != nil {
		t.Fatalf("recover: %v", err)
	}
	identity, err := s.Get(handle)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if identity.SessionsLastSeenAt == nil || !identity.SessionsLastSeenAt.Truncate(time.Second).Equal(gone.UTC().Truncate(time.Second)) {
		t.Fatalf("kept last seen %v, want it to stay at %v", identity.SessionsLastSeenAt, gone.UTC())
	}
}
