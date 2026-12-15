// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package node_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"slices"
	"testing"
	"time"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/netbirdio/netbird/management/internals/karst/identity"
	"github.com/netbirdio/netbird/management/internals/karst/node"
)

func newStore(t *testing.T) *node.Store {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{
		Logger: logger.Discard,
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	// Each test gets a clean table: the shared in-memory DSN is per-process.
	if err := db.Exec("DROP TABLE IF EXISTS karst_node_identities").Error; err != nil {
		t.Fatalf("reset: %v", err)
	}
	s, err := node.NewStore(db)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	return s
}

// A node registers its PHREATIC keys alongside its identity; peers cannot
// handshake without them.
func testKeys() node.DataPlaneKeys {
	return node.DataPlaneKeys{
		KemPublicKey: bytes.Repeat([]byte{0xAB}, 1568),
	}
}

func newIdentity(t *testing.T) *identity.Key {
	t.Helper()
	k, err := identity.Generate()
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	return k
}

// The handle must occupy the same 44 characters a WireGuard key does, or it
// does not fit the forked schema's column and unique index.
func TestHandleIsWireGuardKeyShaped(t *testing.T) {
	k := newIdentity(t)
	h := node.Handle(k.Public())
	if len(h) != node.HandleLength {
		t.Fatalf("handle length: got %d want %d", len(h), node.HandleLength)
	}
}

func TestHandleIsStableAndDistinct(t *testing.T) {
	a, b := newIdentity(t), newIdentity(t)
	first, second := node.Handle(a.Public()), node.Handle(a.Public())
	if first != second {
		t.Fatal("handle is not stable for one identity")
	}
	if node.Handle(a.Public()) == node.Handle(b.Public()) {
		t.Fatal("two identities produced the same handle")
	}
}

func TestRegisterThenLookup(t *testing.T) {
	s := newStore(t)
	k := newIdentity(t)

	handle, err := s.Register(k.Public(), testKeys())
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if handle != node.Handle(k.Public()) {
		t.Fatal("register returned a handle that does not match Handle()")
	}

	got, err := s.Lookup(handle)
	if err != nil {
		t.Fatalf("lookup: %v", err)
	}
	if !bytes.Equal(got, k.Public()) {
		t.Fatal("lookup returned a different key than was registered")
	}
}

// A node re-running enrollment after losing local state must not be an error.
func TestRegisterIsIdempotent(t *testing.T) {
	s := newStore(t)
	k := newIdentity(t)

	first, err := s.Register(k.Public(), testKeys())
	if err != nil {
		t.Fatalf("first register: %v", err)
	}
	second, err := s.Register(k.Public(), testKeys())
	if err != nil {
		t.Fatalf("second register: %v", err)
	}
	if first != second {
		t.Fatal("re-registration produced a different handle")
	}
}

func TestLookupUnknownHandle(t *testing.T) {
	s := newStore(t)
	if _, err := s.Lookup("not-a-real-handle"); err != node.ErrUnknownNode {
		t.Fatalf("got %v want %v", err, node.ErrUnknownNode)
	}
}

func TestRegisterRejectsMalformedKey(t *testing.T) {
	s := newStore(t)
	for _, n := range []int{0, 1, identity.PublicKeySize - 1, identity.PublicKeySize + 1} {
		if _, err := s.Register(bytes.Repeat([]byte{1}, n), testKeys()); err == nil {
			t.Fatalf("a %d-byte public key was accepted", n)
		}
	}
}

// A node with no usable data-plane keys would be silently skipped by every
// other node's netmap, presenting as "the peer never appears" rather than as a
// registration failure. Refuse it at the door instead.
func TestRegisterRejectsMalformedDataPlaneKeys(t *testing.T) {
	s := newStore(t)
	k := newIdentity(t)
	cases := []struct {
		name string
		keys node.DataPlaneKeys
	}{
		{"no keys at all", node.DataPlaneKeys{}},
		{"missing kem", node.DataPlaneKeys{}},
		{"short kem", node.DataPlaneKeys{KemPublicKey: bytes.Repeat([]byte{1}, 1567)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.Register(k.Public(), tc.keys); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

// Data-plane keys rotate independently of the identity: a node that
// regenerates them re-registers under the same handle and the new keys must
// take effect, or peers keep handshaking against keys it no longer holds.
func TestDataPlaneKeysCanRotate(t *testing.T) {
	s := newStore(t)
	k := newIdentity(t)

	handle, err := s.Register(k.Public(), testKeys())
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	rotated := node.DataPlaneKeys{
		KemPublicKey: bytes.Repeat([]byte{0x11}, 1568),
	}
	again, err := s.Register(k.Public(), rotated)
	if err != nil {
		t.Fatalf("re-register: %v", err)
	}
	if again != handle {
		t.Fatal("rotating data-plane keys changed the handle")
	}

	rec, err := s.Get(handle)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !bytes.Equal(rec.KemPublicKey, rotated.KemPublicKey) {
		t.Fatal("rotated keys were not persisted")
	}
	if !bytes.Equal(rec.PublicKey, k.Public()) {
		t.Fatal("the identity key moved during a data-plane rotation")
	}
}

// §9.1's report round-trips, and an update replaces rather than accumulates.
func TestHomeRelayIsStoredAndReplaced(t *testing.T) {
	s := newStore(t)
	k := newIdentity(t)
	h, err := s.Register(k.Public(), testKeys())
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	first := bytes.Repeat([]byte{0x11}, 32)
	if err := s.SetHomeEstavelle(h, first); err != nil {
		t.Fatalf("set: %v", err)
	}
	rec, err := s.Get(h)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !bytes.Equal(rec.HomeEstavelle, first) {
		t.Fatalf("stored %x, want %x", rec.HomeEstavelle, first)
	}

	// Reporting the same home again is not a move; a different one is (#684).
	if moved, err := s.RecordHomeEstavelle(h, first); err != nil || moved {
		t.Fatalf("the same home again: moved=%v err=%v, want no move", moved, err)
	}
	second := bytes.Repeat([]byte{0x22}, 32)
	if moved, err := s.RecordHomeEstavelle(h, second); err != nil || !moved {
		t.Fatalf("a new home: moved=%v err=%v, want a move", moved, err)
	}
	rec, err = s.Get(h)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !bytes.Equal(rec.HomeEstavelle, second) {
		t.Fatalf("a move left %x, want %x", rec.HomeEstavelle, second)
	}

	// And a node that has lost its relay clears it. Keeping the last known
	// value would send every peer to a relay this node is no longer on.
	if err := s.SetHomeEstavelle(h, nil); err != nil {
		t.Fatalf("clear: %v", err)
	}
	rec, err = s.Get(h)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if len(rec.HomeEstavelle) != 0 {
		t.Fatalf("a withdrawal left %x", rec.HomeEstavelle)
	}
}

func TestDeleteRemovesIdentityAndRelatedObservations(t *testing.T) {
	s := newStore(t)
	first, second := newIdentity(t), newIdentity(t)
	firstHandle, err := s.Register(first.Public(), testKeys())
	if err != nil {
		t.Fatalf("register first: %v", err)
	}
	secondHandle, err := s.Register(second.Public(), testKeys())
	if err != nil {
		t.Fatalf("register second: %v", err)
	}
	if err := s.ReplaceSessionObservations(firstHandle, []node.SessionObservation{{PeerHandle: secondHandle, Path: "direct"}}); err != nil {
		t.Fatalf("record first observation: %v", err)
	}
	if err := s.ReplaceSessionObservations(secondHandle, []node.SessionObservation{{PeerHandle: firstHandle, Path: "relay"}}); err != nil {
		t.Fatalf("record second observation: %v", err)
	}

	if err := s.Delete(firstHandle); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := s.Get(firstHandle); !errors.Is(err, node.ErrUnknownNode) {
		t.Fatalf("deleted identity: got %v, want ErrUnknownNode", err)
	}
	if _, err := s.Get(secondHandle); err != nil {
		t.Fatalf("other identity was deleted: %v", err)
	}
	if observations, err := s.AllSessionObservations(); err != nil {
		t.Fatalf("list observations: %v", err)
	} else if len(observations) != 0 {
		t.Fatalf("observations survived deprovisioning: %#v", observations)
	}
}

// TxBytes/RxBytes round-trip like every other observation field — a running
// total for the session, not a delta, so a value of 0 (a fresh session) must
// be distinguishable from a value that simply failed to persist.
func TestSessionObservationByteCountsRoundTrip(t *testing.T) {
	s := newStore(t)
	reporter, peer := newIdentity(t), newIdentity(t)
	reporterHandle, err := s.Register(reporter.Public(), testKeys())
	if err != nil {
		t.Fatalf("register reporter: %v", err)
	}
	peerHandle, err := s.Register(peer.Public(), testKeys())
	if err != nil {
		t.Fatalf("register peer: %v", err)
	}
	if err := s.ReplaceSessionObservations(reporterHandle, []node.SessionObservation{
		{PeerHandle: peerHandle, Path: "direct", TxBytes: 12_345, RxBytes: 67_890},
	}); err != nil {
		t.Fatalf("record: %v", err)
	}

	observations, err := s.SessionObservations(reporterHandle)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if len(observations) != 1 {
		t.Fatalf("got %d observations, want 1", len(observations))
	}
	if observations[0].TxBytes != 12_345 || observations[0].RxBytes != 67_890 {
		t.Fatalf("byte counts did not round-trip: %+v", observations[0])
	}
}

// A peer relayed through a TURN allocation must not poison the whole batch —
// issue #148 found "turn" rejected by validation, which discarded every
// other peer's observation in the same report too, not just the TURN one.
func TestSessionObservationAcceptsTurnPath(t *testing.T) {
	s := newStore(t)
	reporter, direct, relayed := newIdentity(t), newIdentity(t), newIdentity(t)
	reporterHandle, err := s.Register(reporter.Public(), testKeys())
	if err != nil {
		t.Fatalf("register reporter: %v", err)
	}
	directHandle, err := s.Register(direct.Public(), testKeys())
	if err != nil {
		t.Fatalf("register direct peer: %v", err)
	}
	relayedHandle, err := s.Register(relayed.Public(), testKeys())
	if err != nil {
		t.Fatalf("register relayed peer: %v", err)
	}
	if err := s.ReplaceSessionObservations(reporterHandle, []node.SessionObservation{
		{PeerHandle: directHandle, Path: "direct"},
		{PeerHandle: relayedHandle, Path: "turn"},
	}); err != nil {
		t.Fatalf("record: %v", err)
	}

	observations, err := s.SessionObservations(reporterHandle)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if len(observations) != 2 {
		t.Fatalf("got %d observations, want 2 (turn must not drop the whole batch)", len(observations))
	}
}

// Reporting the same relay again must not touch the row. Every node reports
// this on every poll, so an unconditional write is one update per node per
// refresh interval, and it moves UpdatedAt on rows nothing changed.
func TestRepeatingTheSameHomeRelayDoesNotWrite(t *testing.T) {
	s := newStore(t)
	k := newIdentity(t)
	h, err := s.Register(k.Public(), testKeys())
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	relay := bytes.Repeat([]byte{0x33}, 32)
	if err := s.SetHomeEstavelle(h, relay); err != nil {
		t.Fatalf("set: %v", err)
	}
	first, err := s.Get(h)
	if err != nil {
		t.Fatalf("get: %v", err)
	}

	time.Sleep(10 * time.Millisecond)
	if err := s.SetHomeEstavelle(h, relay); err != nil {
		t.Fatalf("set again: %v", err)
	}
	again, err := s.Get(h)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !again.UpdatedAt.Equal(first.UpdatedAt) {
		t.Fatalf("an unchanged report rewrote the row: %v then %v", first.UpdatedAt, again.UpdatedAt)
	}
}

// A value that cannot be a relay id is refused before it is stored: the id is
// a SHA-256 digest, so any other length is a bug or a lie, and either way it
// would be hashed into every peer's netmap version.
func TestHomeRelayLengthIsChecked(t *testing.T) {
	s := newStore(t)
	k := newIdentity(t)
	h, err := s.Register(k.Public(), testKeys())
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	for _, n := range []int{1, 31, 33, 64} {
		if err := s.SetHomeEstavelle(h, bytes.Repeat([]byte{1}, n)); !errors.Is(err, node.ErrBadHomeEstavelle) {
			t.Fatalf("%d bytes gave %v, want ErrBadHomeEstavelle", n, err)
		}
	}
	rec, err := s.Get(h)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if len(rec.HomeEstavelle) != 0 {
		t.Fatalf("a refused value was stored anyway: %x", rec.HomeEstavelle)
	}
}

// An unregistered handle is not an error. The caller has authenticated the
// node already, and a row that does not exist has nothing to hold — failing
// here would turn a harmless race with registration into a refused netmap.
func TestHomeRelayForUnknownHandleIsQuiet(t *testing.T) {
	s := newStore(t)
	if err := s.SetHomeEstavelle("nobody", bytes.Repeat([]byte{1}, 32)); err != nil {
		t.Fatalf("unknown handle: %v", err)
	}
}

func TestCandidatesAreStoredAndReplaced(t *testing.T) {
	s := newStore(t)
	k := newIdentity(t)
	h, err := s.Register(k.Public(), testKeys())
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	first := []string{"192.0.2.1:51820", "198.51.100.1:51820"}
	if err := s.SetCandidates(h, first); err != nil {
		t.Fatalf("set: %v", err)
	}
	rec, err := s.Get(h)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got := rec.CandidateList(); !slices.Equal(got, first) {
		t.Fatalf("stored %v, want %v", got, first)
	}

	second := []string{"203.0.113.1:51820"}
	if err := s.SetCandidates(h, second); err != nil {
		t.Fatalf("set: %v", err)
	}
	rec, err = s.Get(h)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got := rec.CandidateList(); !slices.Equal(got, second) {
		t.Fatalf("a move left %v, want %v", got, second)
	}

	// A node with no candidates to offer clears the list rather than
	// leaving a stale one every peer would keep being told to try.
	if err := s.SetCandidates(h, nil); err != nil {
		t.Fatalf("clear: %v", err)
	}
	rec, err = s.Get(h)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if got := rec.CandidateList(); len(got) != 0 {
		t.Fatalf("a withdrawal left %v", got)
	}
}

// Reporting the same candidate list again must not touch the row, the same
// reasoning TestRepeatingTheSameHomeRelayDoesNotWrite gives: every node
// reports this on every poll, whether or not it actually changed.
func TestRepeatingTheSameCandidatesDoesNotWrite(t *testing.T) {
	s := newStore(t)
	k := newIdentity(t)
	h, err := s.Register(k.Public(), testKeys())
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	candidates := []string{"192.0.2.1:51820"}
	if err := s.SetCandidates(h, candidates); err != nil {
		t.Fatalf("set: %v", err)
	}
	first, err := s.Get(h)
	if err != nil {
		t.Fatalf("get: %v", err)
	}

	time.Sleep(10 * time.Millisecond)
	if err := s.SetCandidates(h, candidates); err != nil {
		t.Fatalf("set again: %v", err)
	}
	again, err := s.Get(h)
	if err != nil {
		t.Fatalf("get: %v", err)
	}
	if !again.UpdatedAt.Equal(first.UpdatedAt) {
		t.Fatalf("an unchanged report rewrote the row: %v then %v", first.UpdatedAt, again.UpdatedAt)
	}
}

// An unregistered handle is not an error, for the same reason
// TestHomeRelayForUnknownHandleIsQuiet's is not.
func TestCandidatesForUnknownHandleIsQuiet(t *testing.T) {
	s := newStore(t)
	if err := s.SetCandidates("nobody", []string{"192.0.2.1:51820"}); err != nil {
		t.Fatalf("unknown handle: %v", err)
	}
}

// A fresh row's empty-string default, and anything else that fails to
// parse, decode to no candidates rather than an error — the same tolerance
// a malformed peer-reported entry gets everywhere else in this feature.
func TestMalformedCandidatesDecodeToNone(t *testing.T) {
	for _, value := range []string{"", "not json", "{}"} {
		id := node.Identity{Candidates: value}
		if got := id.CandidateList(); len(got) != 0 {
			t.Fatalf("Candidates=%q decoded to %v, want none", value, got)
		}
	}
}

func TestGetManyReturnsOnlyKnownHandles(t *testing.T) {
	s := newStore(t)
	a, b := newIdentity(t), newIdentity(t)
	ha, err := s.Register(a.Public(), testKeys())
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	hb, err := s.Register(b.Public(), testKeys())
	if err != nil {
		t.Fatalf("register: %v", err)
	}

	got, err := s.GetMany([]string{ha, hb, "not-a-handle"})
	if err != nil {
		t.Fatalf("get many: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d records, want 2", len(got))
	}
	if got[ha] == nil || got[hb] == nil {
		t.Fatal("a registered handle was missing")
	}
	if _, ok := got["not-a-handle"]; ok {
		t.Fatal("an unknown handle produced a record")
	}

	empty, err := s.GetMany(nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty query: %v, %d records", err, len(empty))
	}
}

// LookupFunc must return nil rather than an error for anything unresolvable:
// the caller is mid-handshake with an unauthenticated peer.
func TestLookupFuncReturnsNilForUnknown(t *testing.T) {
	s := newStore(t)
	f := s.LookupFunc()
	if f(nil) != nil {
		t.Fatal("empty node id resolved to a key")
	}
	if f([]byte("unknown")) != nil {
		t.Fatal("unknown handle resolved to a key")
	}

	k := newIdentity(t)
	handle, err := s.Register(k.Public(), testKeys())
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	if got := f([]byte(handle)); !bytes.Equal(got, k.Public()) {
		t.Fatal("registered handle did not resolve to its key")
	}
}

// Pin the construction independently, so the domain label cannot be dropped
// or changed without a test failing. An earlier version of this test compared
// Handle(x) against Handle(label||x), which passes whether or not the label is
// used and therefore proved nothing.
//
// The label matters because the data plane hashes public keys too — ADR-0005's
// peer_id_hint over the KEM key. Two unlabeled hashes of related material is
// how a correlation channel gets built by accident.
func TestHandleMatchesTheSpecifiedConstruction(t *testing.T) {
	k := newIdentity(t)
	pub := k.Public()

	h := sha256.New()
	h.Write([]byte("karst-node-handle-v1"))
	h.Write(pub)
	want := base64.StdEncoding.EncodeToString(h.Sum(nil))

	if got := node.Handle(pub); got != want {
		t.Fatalf("handle construction changed:\n got %s\nwant %s", got, want)
	}

	// And an unlabeled hash must not produce the same handle.
	bare := sha256.Sum256(pub)
	if node.Handle(pub) == base64.StdEncoding.EncodeToString(bare[:]) {
		t.Fatal("handle is a bare hash: the domain label is not being used")
	}
}

// withPeersTable creates a minimal stand-in for the forked server's `peers`
// table on the same database a Store already holds — just the two columns
// AccountsByHandle actually reads. A raw table rather than the real
// nbpeer.Peer model: what is under test is the join, not the upstream
// schema, and a hand-rolled table keeps this package's tests from taking on
// the whole account/peer model as a dependency.
func withPeersTable(t *testing.T, db *gorm.DB, rows map[string]string) {
	t.Helper()
	if err := db.Exec("DROP TABLE IF EXISTS peers").Error; err != nil {
		t.Fatalf("drop peers: %v", err)
	}
	if err := db.Exec("CREATE TABLE peers (key TEXT, account_id TEXT)").Error; err != nil {
		t.Fatalf("create peers: %v", err)
	}
	for key, accountID := range rows {
		if err := db.Exec("INSERT INTO peers (key, account_id) VALUES (?, ?)", key, accountID).Error; err != nil {
			t.Fatalf("insert peer: %v", err)
		}
	}
}

// storeWithDB is newStore, but also hands back the underlying *gorm.DB so a
// test can set up a peers table alongside it — ADR-0033.
func storeWithDB(t *testing.T) (*node.Store, *gorm.DB) {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file::memory:?cache=shared"), &gorm.Config{
		Logger: logger.Discard,
	})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if err := db.Exec("DROP TABLE IF EXISTS karst_node_identities").Error; err != nil {
		t.Fatalf("reset: %v", err)
	}
	s, err := node.NewStore(db)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	return s, db
}

func TestAccountsByHandleJoinsAgainstThePeersTable(t *testing.T) {
	s, db := storeWithDB(t)
	withPeersTable(t, db, map[string]string{
		"handle-a": "acct-1",
		"handle-b": "acct-2",
	})

	got, err := s.AccountsByHandle([]string{"handle-a", "handle-b"})
	if err != nil {
		t.Fatalf("accounts by handle: %v", err)
	}
	want := map[string]string{"handle-a": "acct-1", "handle-b": "acct-2"}
	if len(got) != len(want) || got["handle-a"] != "acct-1" || got["handle-b"] != "acct-2" {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// A handle with no live peer -- its peer row was deleted, or it was never
// created -- must be simply absent, not present with an empty string. The
// roster renderer's own skip logic (ADR-0033) depends on "absent" and "empty
// string" being distinguishable at this layer... but since Go's zero value
// for a missing map key is also "", the real contract this pins is narrower
// and just as important: an untracked handle must not silently acquire some
// *other* handle's account.
func TestAccountsByHandleOmitsHandlesWithNoLivePeer(t *testing.T) {
	s, db := storeWithDB(t)
	withPeersTable(t, db, map[string]string{"handle-a": "acct-1"})

	got, err := s.AccountsByHandle([]string{"handle-a", "handle-orphaned"})
	if err != nil {
		t.Fatalf("accounts by handle: %v", err)
	}
	if _, present := got["handle-orphaned"]; present {
		t.Fatalf("an untracked handle got an account entry: %v", got)
	}
	if got["handle-a"] != "acct-1" {
		t.Fatalf("got %v", got)
	}
}

func TestAccountsByHandleWithNoPeersTableReturnsEmpty(t *testing.T) {
	// A database with no peers table at all (a fixture, or bootstrap running
	// out of order) must not error the roster renderer out of existence --
	// see roster.Once's own comment on why a failure here is worse than an
	// empty result.
	//
	// Explicitly dropped rather than relying on a fresh database: this
	// package's tests share one process-wide sqlite cache (newStore's own
	// comment), so an earlier test's withPeersTable call would otherwise
	// leak a table into this one regardless of source order.
	s, db := storeWithDB(t)
	if err := db.Exec("DROP TABLE IF EXISTS peers").Error; err != nil {
		t.Fatalf("drop peers: %v", err)
	}
	got, err := s.AccountsByHandle([]string{"handle-a"})
	if err != nil {
		t.Fatalf("accounts by handle: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("got %v, want empty", got)
	}
}

func TestAccountsByHandleWithNoHandlesDoesNotQuery(t *testing.T) {
	s := newStore(t)
	got, err := s.AccountsByHandle(nil)
	if err != nil {
		t.Fatalf("accounts by handle: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("got %v, want empty", got)
	}
}
