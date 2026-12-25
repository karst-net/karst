// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/netbirdio/netbird/management/internals/karst/control"
	"github.com/netbirdio/netbird/management/internals/karst/identity"
)

// recordingSpy stands in for the node store. It records the calls rather than
// the rows, because what is under test here is the service's lifecycle — that
// something is opened once the node is authenticated, advanced as it works,
// and closed however the stream ends.
type recordingSpy struct {
	mu      sync.Mutex
	opened  []string
	addrs   []string
	touches int
	closed  []uint64
	nextID  uint64
}

func (s *recordingSpy) Opened(_ context.Context, handle, addr string) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	s.opened = append(s.opened, handle)
	s.addrs = append(s.addrs, addr)
	return s.nextID, nil
}

func (s *recordingSpy) Touched(_ context.Context, _ uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.touches++
	return nil
}

func (s *recordingSpy) Closed(_ context.Context, id uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = append(s.closed, id)
	return nil
}

func (s *recordingSpy) snapshot() ([]string, []string, int, []uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.opened...), append([]string(nil), s.addrs...), s.touches, append([]uint64(nil), s.closed...)
}

func TestAnAuthenticatedStreamOpensAndClosesASession(t *testing.T) {
	f := newEnrolledFixture(t, "node-1")
	defer f.cleanup()
	spy := &recordingSpy{}
	f.svc.RecordSessionsWith(spy)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := f.client.Session(ctx)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	cl, err := control.Dial(stream, f.svc.Pins(), identity.ControlVerifier{}, []byte("node-1"),
		identity.ControlSigner{Key: f.nodeKey}, true)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if _, err := cl.Request([]byte("hello")); err != nil {
		t.Fatalf("request: %v", err)
	}

	opened, addrs, touches, _ := spy.snapshot()
	if len(opened) != 1 {
		t.Fatalf("opened %d sessions, want 1", len(opened))
	}
	if touches == 0 {
		t.Error("no request advanced the session's last-seen time")
	}
	// bufconn reports an address; what matters is that the service asked the
	// transport for one rather than recording an empty string.
	if len(addrs) != 1 {
		t.Fatalf("addresses recorded: %d", len(addrs))
	}

	// The close is deferred, so it lands when the stream goes away — which is
	// the case that matters, because a node disconnecting is not a tidy
	// server-side return.
	if err := cl.CloseSend(); err != nil {
		t.Fatalf("close: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, _, _, closed := spy.snapshot(); len(closed) == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	_, _, _, closed := spy.snapshot()
	t.Fatalf("the stream ended and the session was not closed: %v", closed)
}

// The node here vanishes behind a proxy: its stream never ends by itself.
func TestASilentNodesSessionIsClosed(t *testing.T) {
	const maxSilence = 300 * time.Millisecond
	f := newEnrolledFixture(t, "node-1")
	defer f.cleanup()
	spy, changes := f.recordSessionChanges()
	f.svc.CloseSilentSessionsAfter(maxSilence)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	stream, err := f.client.Session(ctx)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	cl, err := control.Dial(stream, f.svc.Pins(), identity.ControlVerifier{}, []byte("node-1"),
		identity.ControlSigner{Key: f.nodeKey}, true)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	// Each request buys more time: together these outlast the limit twice.
	for start := time.Now(); time.Since(start) < 2*maxSilence; time.Sleep(maxSilence / 10) {
		if _, err := cl.Request([]byte("hello")); err != nil {
			t.Fatalf("a node that makes requests lost its session: %v", err)
		}
	}
	if _, _, _, closed := spy.snapshot(); len(closed) != 0 {
		t.Fatal("a node that makes requests had its session closed")
	}

	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if got := changes(); len(got) == 2 {
			if got[1] != (sessionChange{"node-1", false}) {
				t.Fatalf("announced %v, want node-1 disconnecting", got[1])
			}
			return
		}
	}
	t.Fatalf("the session of a silent node was not closed: %v", changes())
}

// A connection that never authenticates is not a session. Recording one would
// let an unauthenticated caller append rows by connecting, and would show a
// user attempts that were never their device.
func TestARejectedHandshakeRecordsNothing(t *testing.T) {
	enrolled, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	// The node presents f.nodeKey; the server expects `enrolled`. Accept fails
	// and the stream ends before any session exists.
	f := newFixture(t, func([]byte) []byte { return enrolled.Public() }, nil)
	defer f.cleanup()
	spy := &recordingSpy{}
	f.svc.RecordSessionsWith(spy)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := f.client.Session(ctx)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	if _, err := control.Dial(stream, f.svc.Pins(), identity.ControlVerifier{}, []byte("node-1"),
		identity.ControlSigner{Key: f.nodeKey}, false); err == nil {
		// Dial only sends; the rejection surfaces on the next receive.
		if _, err := stream.Recv(); err == nil {
			t.Fatal("a wrongly-signed handshake was accepted")
		}
	}
	if opened, _, _, _ := spy.snapshot(); len(opened) != 0 {
		t.Errorf("a rejected handshake recorded %d session(s)", len(opened))
	}
}

// newEnrolledFixture is a fixture whose node is enrolled as handle, with the
// fixture's own node key.
func newEnrolledFixture(t *testing.T, handle string) *fixture {
	t.Helper()
	var f *fixture
	f = newFixture(t, func(nodeID []byte) []byte {
		if string(nodeID) == handle {
			return f.nodeKey.Public()
		}
		return nil
	}, nil)
	return f
}

type sessionChange struct {
	handle    string
	connected bool
}

func (f *fixture) recordSessionChanges() (*recordingSpy, func() []sessionChange) {
	spy := &recordingSpy{}
	f.svc.RecordSessionsWith(spy)
	var mu sync.Mutex
	var changes []sessionChange
	f.svc.NotifySessionChangesWith(func(handle string, connected bool) {
		mu.Lock()
		defer mu.Unlock()
		changes = append(changes, sessionChange{handle, connected})
	})
	return spy, func() []sessionChange {
		mu.Lock()
		defer mu.Unlock()
		return append([]sessionChange(nil), changes...)
	}
}

// A node that registers on a connection has no handle when it handshakes; it
// adopts the one its login response assigns and keeps the connection (spec
// §5.3). Its session is recorded, and announced, under that handle, once it
// is in use: under the empty handshake handle, the hook could not tell a
// route gateway enrolled this way from any other node, and its going offline
// was never pushed (#681).
func TestARegisteringNodesSessionIsRecordedUnderTheHandleItAdopts(t *testing.T) {
	f := newEnrolledFixture(t, "node-1")
	defer f.cleanup()
	spy, changes := f.recordSessionChanges()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := f.client.Session(ctx)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	cl, err := control.Dial(stream, f.svc.Pins(), identity.ControlVerifier{}, nil,
		identity.ControlSigner{Key: f.nodeKey}, true)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if _, err := cl.Request([]byte("login")); err != nil {
		t.Fatalf("login: %v", err)
	}
	if opened, _, _, _ := spy.snapshot(); len(opened) != 0 {
		t.Fatalf("recorded %q before the node had a handle", opened)
	}

	cl.SetNodeID([]byte("node-1"))
	if _, err := cl.Request([]byte("sync")); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if opened, _, _, _ := spy.snapshot(); len(opened) != 1 || opened[0] != "node-1" {
		t.Fatalf("sessions opened: %q, want exactly [node-1]", opened)
	}
	if _, err := cl.Request([]byte("sync again")); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if opened, _, _, _ := spy.snapshot(); len(opened) != 1 {
		t.Fatalf("the session was opened again: %q", opened)
	}

	if err := cl.CloseSend(); err != nil {
		t.Fatalf("close: %v", err)
	}
	want := []sessionChange{{"node-1", true}, {"node-1", false}}
	deadline := time.Now().Add(5 * time.Second)
	for len(changes()) < len(want) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	got := changes()
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("session changes: %+v, want %+v", got, want)
	}
}

// An envelope's node ID is the client's to choose. A session must not be
// recorded, or announced, under a handle enrolled to another identity: that
// would let any authenticated node mark someone else's gateway connected.
func TestASessionIsNeverRecordedUnderAnotherIdentitysHandle(t *testing.T) {
	other, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	f := newFixture(t, func(nodeID []byte) []byte {
		if string(nodeID) == "someone-else" {
			return other.Public()
		}
		return nil
	}, nil)
	defer f.cleanup()
	spy, changes := f.recordSessionChanges()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stream, err := f.client.Session(ctx)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	cl, err := control.Dial(stream, f.svc.Pins(), identity.ControlVerifier{}, nil,
		identity.ControlSigner{Key: f.nodeKey}, true)
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	cl.SetNodeID([]byte("someone-else"))
	if _, err := cl.Request([]byte("sync")); err != nil {
		t.Fatalf("sync: %v", err)
	}
	if opened, _, _, _ := spy.snapshot(); len(opened) != 0 {
		t.Fatalf("recorded a session under another identity's handle: %q", opened)
	}
	if got := changes(); len(got) != 0 {
		t.Fatalf("announced a session under another identity's handle: %+v", got)
	}
}
