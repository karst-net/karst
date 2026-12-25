// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package main

import (
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"time"

	pb "google.golang.org/protobuf/proto"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/management/internals/karst/bedrock"
	"github.com/netbirdio/netbird/management/internals/karst/control"
	"github.com/netbirdio/netbird/management/internals/karst/identity"
	"github.com/netbirdio/netbird/management/internals/karst/node"
	"github.com/netbirdio/netbird/management/internals/karst/policy"
	"github.com/netbirdio/netbird/management/internals/karst/psk"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// The netmap fixture: the *real* LoginHandler and NetmapHandler over an
// in-memory account.
//
// The account manager is stood in for, because standing up the fork's real one
// needs a SQL fixture, a metrics registry and four managers — and what is under
// test here is the node side of the wire, not the fork's business layer, which
// has its own tests (TestRegistrationAgainstTheRealAccountManager).
//
// Everything else is production code: the node store, the PSK deriver, the ACL
// compiler, the netmap assembly, the version hash and the request router. A
// Rust node driven against this exercises the whole pipeline it would use
// against a real deployment.

// The account's overlay allocation, matching what the fork hands out: a /16 out
// of 100.64.0.0/10 and a /64 ULA.
const (
	fixtureV4Bits = 16
	fixtureV6Bits = 64
)

type memoryAccount struct {
	dualStack bool
	mu        sync.Mutex
	peers     map[string]*nbpeer.Peer
	order     []string
	next      int
	// updates drives the deprovisioning push (GitHub issues [#72](https://github.com/karst-net/karst/issues/72) and [#73](https://github.com/karst-net/karst/issues/73)). Nil in every
	// mode but the end-to-end deprovisioning check — set from main.go, once
	// buildNetmapServer has returned an account to attach it to.
	updates network_map.PeersUpdateManager
}

// fixtureAccountID is the one account every fixture peer belongs to.
const fixtureAccountID = "fixture-account"

func newMemoryAccount() *memoryAccount {
	return &memoryAccount{peers: map[string]*nbpeer.Peer{}, next: 1}
}

// register adds a peer, assigning the next free address. Returns its assigned
// IP so the login response can carry it.
func (m *memoryAccount) register(handle, hostname string) *nbpeer.Peer {
	m.mu.Lock()
	defer m.mu.Unlock()

	if p, ok := m.peers[handle]; ok {
		return p
	}
	m.next++
	p := &nbpeer.Peer{
		ID:        fmt.Sprintf("peer-%d", m.next),
		Key:       handle,
		AccountID: fixtureAccountID,
		UserID:    "fixture-user",
		DNSLabel:  hostname,
		IP:        netip.AddrFrom4([4]byte{100, 64, 0, byte(m.next)}),
	}
	if m.dualStack {
		p.IPv6 = netip.MustParseAddr(fmt.Sprintf("fd42:6b61:7273::%x", m.next))
	}
	m.peers[handle] = p
	m.order = append(m.order, handle)
	return p
}

// remove deletes a peer, the way deprovisioning a user or revoking a device
// does. It reports whether anything was there.
//
// The netmap handler recomputes from this map on every request, so the removal
// is visible to every *other* node the moment their next netmap is assembled —
// which is precisely the latency plans/phase-5/08-scim-and-groups.md §2 is
// about, and what `a_revoked_peer_loses_its_session` measures.
//
// It also drives updates, when set: production's two deprovisioning paths
// both end at PeersUpdateManager.SendNotification and SendUpdate fanning out
// to every *surviving* peer's channel (GitHub issue [#73](https://github.com/karst-net/karst/issues/73) —
// sendUpdateAccountPeers), and this fixture had none at all until now. The
// removed peer is not itself notified — it is gone, and production's own
// removal notice to it is a distinct call this fixture has no equivalent of
// and does not need for the deprovisioning measurement, which watches a
// survivor.
//
// **Both calls, not just SendUpdate.** `PeersUpdateManager` keeps two
// separate maps behind two separate methods: `SendUpdate` writes to
// `peerChannels`, `SendNotification` writes to `notificationChannels`
// (`update_channel/updatechannel.go`). Karst's `control.Service.subscribeOnce`
// subscribes via `CreateNotificationChannel`, which only `SendNotification`
// signals — `SendUpdate` alone reaches a channel nothing in the Karst control
// path ever reads from. Production's `Controller.OnPeersDeleted` calls both
// together for exactly this reason; this fixture calling only one was the gap
// that made `a_revoked_peer_loses_its_session_inside_the_deprovisioning_budget`
// fall back to the 60 s poll on every run, deterministically, rather than
// receiving the push it exists to measure.
func (m *memoryAccount) remove(handle string) bool {
	m.mu.Lock()
	if _, ok := m.peers[handle]; !ok {
		m.mu.Unlock()
		return false
	}
	delete(m.peers, handle)
	for i, h := range m.order {
		if h == handle {
			m.order = append(m.order[:i], m.order[i+1:]...)
			break
		}
	}
	// SendUpdate/SendNotification are keyed by peer.ID (matching
	// CreateNotificationChannel in control.Service.subscribeOnce), not by
	// handle — m.order holds handles, so it is peers[handle].ID that goes
	// out, not the handle itself.
	survivorIDs := make([]string, 0, len(m.order))
	for _, h := range m.order {
		survivorIDs = append(survivorIDs, m.peers[h].ID)
	}
	m.mu.Unlock()

	m.notify(survivorIDs)
	return true
}

// allPeerIDs returns every currently registered peer's stable ID — for a
// change that potentially affects everyone still on the roster, the same set
// `remove`'s own survivor list computes for a revocation.
func (m *memoryAccount) allPeerIDs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	ids := make([]string, 0, len(m.order))
	for _, h := range m.order {
		ids = append(ids, m.peers[h].ID)
	}
	return ids
}

// notify pushes both halves production's own deprovisioning path fans out —
// see `remove`'s own doc comment for why both calls, not just one, are
// required to actually reach `control.Service.subscribeOnce`'s channel.
// `m.updates` is nil whenever the fixture was not started with `--control`,
// which every row but the ones driving this admin surface at all leaves it
// as.
func (m *memoryAccount) notify(peerIDs []string) {
	m.mu.Lock()
	updates := m.updates
	m.mu.Unlock()
	if updates == nil {
		return
	}
	for _, peerID := range peerIDs {
		updates.SendNotification(context.Background(), peerID)
		updates.SendUpdate(context.Background(), peerID, &network_map.UpdateMessage{})
	}
}

// listing is one row of the control surface's peer list.
type listing struct {
	Handle string `json:"handle"`
	Label  string `json:"label"`
	IP     string `json:"ip"`
}

// list returns the account's peers in registration order.
//
// The end-to-end test needs to name a specific device to revoke, and the only
// identifier it can see from the outside is the overlay address its peer holds
// — `karst status` prints allowed_ips and not handles. Both aquifer nodes run
// on one machine and therefore register the same hostname, so the label cannot
// discriminate either. The address can.
func (m *memoryAccount) list() []listing {
	m.mu.Lock()
	defer m.mu.Unlock()

	out := make([]listing, 0, len(m.order))
	for _, handle := range m.order {
		p, ok := m.peers[handle]
		if !ok {
			continue
		}
		out = append(out, listing{Handle: handle, Label: p.DNSLabel, IP: p.IP.String()})
	}
	return out
}

// ── control.PeerLoginer ─────────────────────────────────────────────────────

func (m *memoryAccount) GetAccountIDForPeerKey(_ context.Context, key string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.peers[key]; !ok {
		return "", errors.New("no such peer")
	}
	return "fixture-account", nil
}

func (m *memoryAccount) GetPeerByPeerPubKey(_ context.Context, key string) (*nbpeer.Peer, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.peers[key]
	if !ok {
		return nil, errors.New("no such peer")
	}
	return p, nil
}

func (m *memoryAccount) GetPeersFromAccount(_ context.Context, _, _, _ string) ([]*nbpeer.Peer, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*nbpeer.Peer, 0, len(m.order))
	for _, h := range m.order {
		out = append(out, m.peers[h])
	}
	return out, nil
}

func (m *memoryAccount) AccountPrefixes(context.Context, string) (uint8, uint8, error) {
	return fixtureV4Bits, fixtureV6Bits, nil
}

// ── the router ──────────────────────────────────────────────────────────────

// Kinds must match bootstrap's: they are on the wire.
const (
	kindLogin   byte = 1
	kindNetmap  byte = 2
	kindBedrock byte = 3
)

type router struct {
	compliance  *complianceFixture
	permit      *permitFixture
	rootDomains *rootDomainFixture
	netmap      *control.NetmapHandler
	bedrock     *control.BedrockHandler
	// bedrockFixture countersigns nodes as they register, when Bedrock is on.
	bedrockFixture *bedrockFixture
	// coverPreloaded is how many of the preloaded peers get countersigned. The
	// rest stay uncovered on purpose, so a test has something to be excluded.
	coverPreloaded int
	// account is consulted directly for registration, because the fixture
	// stands in for the account manager the LoginHandler would call.
	account *memoryAccount
	nodes   *node.Store
	// routes is the fixture's route-offer registry, present whenever
	// `NetmapHandler.Routes` is wired up — see `routeRegistry`'s own doc
	// comment. Held here too so `serveControl`'s `/routes` admin surface can
	// reach it without threading it through `router.Handle`.
	routes *routeRegistry
	relays *relayRegistry
	// usage is set with `--usage-audit`.
	usage *usageAudit
}

// sessionRecorder adapts router's node.Store to control.SessionRecorder, the
// same shape bootstrap.Install wires in production
// (bootstrap/session.go's own sessionRecorder — duplicated rather than
// exported and shared, since it is three trivial one-line methods and the two
// packages otherwise have no reason to depend on each other).
//
// Without this, control.Service.RecordSessionsWith is never called in
// `--netmap` mode, so a connecting node's session is never opened in
// node.Store — and control/routes.go's excludeOfflineGateways (GitHub issue
// #109) then finds no live session for any gateway candidate at all, no
// matter how genuinely connected it is, and filters every route offer down
// to nothing. This is exactly what broke every routing-fixture row in CI:
// the fixture used to be free to leave sessions unrecorded because nothing
// downstream depended on them; excludeOfflineGateways changed that
// unconditionally, and the fixture is what needs to catch up, not the
// feature it is failing to actually exercise.
type sessionRecorder struct{ nodes *node.Store }

func (r sessionRecorder) Opened(_ context.Context, handle, clientAddr string) (uint64, error) {
	return r.nodes.OpenSession(handle, clientAddr, time.Now())
}

func (r sessionRecorder) Touched(_ context.Context, id uint64) error {
	return r.nodes.TouchSession(id, time.Now())
}

func (r sessionRecorder) Closed(_ context.Context, id uint64) error {
	return r.nodes.CloseSession(id, time.Now())
}

func (r *router) Handle(ctx context.Context, nodeID, identityPub, payload []byte) ([]byte, error) {
	if len(payload) == 0 {
		return nil, errors.New("empty request")
	}
	kind, body := payload[0], payload[1:]
	switch kind {
	case kindLogin:
		return r.handleLogin(ctx, identityPub, body)
	case kindNetmap:
		return r.netmap.Handle(ctx, nodeID, identityPub, body)
	case control.KindCompliance:
		if r.compliance == nil {
			return nil, errors.New("compliance is not configured on this fixture")
		}
		return r.compliance.handle(ctx, nodeID, identityPub, body)
	case control.KindCompliancePermit:
		if r.permit == nil {
			return nil, errors.New("compliance permits are not configured on this fixture")
		}
		return r.permit.handler.Handle(ctx, nodeID, identityPub, body)
	case control.KindTrafficAudit:
		if r.usage == nil {
			return nil, errors.New("traffic audit is not configured on this fixture")
		}
		return r.usage.handler.Handle(ctx, nodeID, identityPub, body)
	case kindBedrock:
		if r.bedrock == nil {
			return nil, errors.New("bedrock is not configured on this fixture")
		}
		return r.bedrock.Handle(ctx, nodeID, identityPub, body)
	default:
		return nil, fmt.Errorf("unknown request kind %d", kind)
	}
}

// buildNetmapServer assembles the fixture. `preload` peers are registered up
// front so a node's first netmap is not empty.
// relayEntries builds the Phase 4 relay registry this server advertises.
//
// By default it is a single placeholder with the right *shape*: the identity
// need only have the ML-DSA-87 public-key width, because what the default
// exercises is that the registry crosses the authenticated control channel and
// that the node re-derives the relay id while decoding it.
//
// `--relay <addr> <hex-identity-pk>` replaces it with a real one, which is what
// an end-to-end test needs: a node cannot connect to a relay whose advertised
// key is a pattern of 0x91, and the relay id is *derived* from the key (§5.2)
// so it cannot be supplied separately without inviting a mismatch.
//
// The flag may be repeated, and **order is meaningful**: a node with nothing
// measured yet holds the first entry, so a test that wants two nodes to start
// on the same relay lists that one first.
// extraGrants reads every `--grant DST` (repeatable): an extra destination,
// in the policy's own "CIDR:port" form, that every node may reach. Added for
// scripts/kind-aven-verify.sh, whose aven forwards to a cluster's Service
// range, which no fixed destination above can know in advance. Like the
// routing fixture's 10.99.0.0/24 grant, it is explicit because a grant to the
// gateway itself does not authorize traffic the gateway merely forwards.
func extraGrants() []string {
	var grants []string
	args := os.Args[1:]
	for i, a := range args {
		if a == "--grant" && i+1 < len(args) {
			grants = append(grants, args[i+1])
		}
	}
	return grants
}

func relayEntries() []*proto.KarstEstavelle {
	var relays []*proto.KarstEstavelle

	args := os.Args[1:]
	for i, a := range args {
		if a != "--relay" || i+2 >= len(args) {
			continue
		}
		key, err := hex.DecodeString(args[i+2])
		if err != nil {
			// A misspelled key would otherwise surface as a node that cannot
			// connect to a relay that is running perfectly.
			panic(fmt.Sprintf("--relay identity key is not hex: %v", err))
		}
		relays = append(relays, relayRow(args[i+1], key))
	}
	if len(relays) == 0 {
		relays = append(relays, relayRow("127.0.0.1:443", pattern(2592, 0x91)))
	}
	return relays
}

func relayRow(address string, key []byte) *proto.KarstEstavelle {
	h := sha256.New()
	_, _ = h.Write([]byte("karst-estavelle-id-v1"))
	_, _ = h.Write(key)
	return &proto.KarstEstavelle{
		Address:       address,
		TlsServerName: "relay.test",
		EstavelleId:   h.Sum(nil),
		IdentityKey:   key,
		Region:        "test",
	}
}

// openMemoryDB opens the fixture's in-memory, shared-cache database with a
// single pooled connection, and pins a second, idle connection to it for the
// life of the process.
//
// **The pin is what keeps the data.** SQLite frees an in-memory database the
// moment its last connection closes, and database/sql closes a connection
// whenever a transaction's context ends before the transaction does: the
// sqlite3 driver cannot reset a session, so the pool discards the connection
// rather than reuse it. Every ctx-bound write in node.Store is such a
// transaction (GORM wraps each one), and the netmap handler makes several
// with the stream's context. A node killed mid-request ends that context, the
// pool's only connection goes, and the next query opens a fresh, empty
// database: every node is then unknown, IdentityLookup returns nil, and
// every reconnect is refused as "handshake failed". That is the end-to-end
// shard 3 failure where node B, restarted right after a route offer pushed it
// a netmap, could never sync again. Production runs on Postgres and is not
// affected; the pinned connection holds no transaction, so it takes no lock.
func openMemoryDB(name string) (*gorm.DB, error) {
	dsn := "file:" + name + "?mode=memory&cache=shared"
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		return nil, fmt.Errorf("db: %w", err)
	}
	if sqlDB, err := db.DB(); err == nil {
		sqlDB.SetMaxOpenConns(1)
	}
	keeper, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		return nil, fmt.Errorf("db keeper: %w", err)
	}
	keeperDB, err := keeper.DB()
	if err != nil {
		return nil, fmt.Errorf("db keeper: %w", err)
	}
	pinned, err := keeperDB.Conn(context.Background())
	if err != nil {
		return nil, fmt.Errorf("db keeper: %w", err)
	}
	memoryDBPins.Lock()
	memoryDBPins.conns = append(memoryDBPins.conns, pinned)
	memoryDBPins.Unlock()
	return db, nil
}

// memoryDBPins holds openMemoryDB's pinned connections, so nothing can
// collect or close them while the fixture runs.
var memoryDBPins struct {
	sync.Mutex
	conns []*sql.Conn
}

func buildNetmapServer(preload int, dnsZone string, sshPolicy string, gatewayVerification ...bool) (*router, error) {
	// This in-memory, shared-cache database now takes real concurrent
	// write traffic it did not before — every connected node's session
	// Opened/Touched/Closed calls (GitHub issue #109's
	// excludeOfflineGateways depends on them to know a gateway candidate is
	// actually reachable). "Shared cache" still means one *sqlite3* handle
	// per pooled connection, each serializing against the others, and
	// GORM's default pool hands out several. Ruled out as this fixture's
	// actual flakiness (see node.ConnectedGracePeriod for the real cause —
	// a routine session supersede-on-reconnect, not database contention),
	// but a single connection removes a genuine, if smaller, risk for free:
	// a handful of local test nodes have no concurrency worth pooling for,
	// and production runs on Postgres, which has no equivalent constraint.
	db, err := openMemoryDB("karst-testserver")
	if err != nil {
		return nil, err
	}
	nodes, err := node.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("node store: %w", err)
	}

	master, err := psk.GenerateSoftwareMaster()
	if err != nil {
		return nil, fmt.Errorf("psk master: %w", err)
	}
	deriver, err := psk.NewDeriver(master)
	if err != nil {
		return nil, fmt.Errorf("psk deriver: %w", err)
	}

	account := newMemoryAccount()
	verifyGateway := len(gatewayVerification) > 0 && gatewayVerification[0]
	account.dualStack = verifyGateway

	// A policy the Rust side can check it received: the preloaded peers may
	// reach this node on 22, and may reach the routing fixture's isolated
	// destination LAN on 22. The CIDR grant is explicit because a node-handle
	// grant to the gateway deliberately does not authorize traffic the gateway
	// merely forwards.
	//
	// sshPolicy layers the independent SSH gate on top, for the aquifer row
	// exercising plans/phase-6/07-acl-gated-ssh.md end to end over the real
	// wire: "grant" adds an "ssh" block naming "*" (both gates then permit
	// the same traffic the "acls" block alone already did); "deny" adds a
	// present-but-empty one (§3.2 — the acls grant is no longer enough on
	// its own); anything else (including the empty default) omits the "ssh"
	// key entirely, the fixed pre-existing document every other row expects.
	var sshBlock string
	switch sshPolicy {
	case "grant":
		sshBlock = `, "ssh": [ { "action": "accept", "src": ["*"], "dst": ["*"] } ]`
	case "deny":
		sshBlock = `, "ssh": []`
	}
	destinations := `"*:22", "10.99.0.0/24:22"`
	if verifyGateway {
		destinations += `, "*:53", "fd99::/64:22", "fd99::/64:53"`
	}
	for _, grant := range extraGrants() {
		quoted, err := json.Marshal(grant)
		if err != nil {
			return nil, fmt.Errorf("--grant %q: %w", grant, err)
		}
		destinations += ", " + string(quoted)
	}
	grantsBlock, err := auditedGrants()
	if err != nil {
		return nil, err
	}
	doc, err := policy.Parse([]byte(`{
      "acls": [ { "action": "accept", "src": ["*"], "dst": [` + destinations + `] } ]` + sshBlock + grantsBlock + `
    }`))
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}

	r := &router{
		netmap: &control.NetmapHandler{
			Nodes: nodes, Peers: account, PSK: deriver, Policy: doc,
			DNSZone: dnsZone,
		},
		account: account,
		nodes:   nodes,
	}
	r.netmap.Epoch.Store(7)
	r.routes = newRouteRegistry(account)
	// Unconditional, unlike `--relay`: an empty registry produces an empty
	// `Routes` repeated field either way protobuf encodes it (nil and
	// `[]T{}` are indistinguishable on the wire), so every row that predates
	// this gets a byte-identical netmap, and a routing row needs no extra
	// flag to reach the admin surface below.
	r.netmap.Routes = r.routes
	// #687: an Aven replacement's new Aven is held back from other nodes
	// until admitted, as avenalloc's HeldAvenCandidates does in production.
	r.netmap.HeldAvens = r.routes
	r.netmap.Estavelles = relayEntries()
	// Production pushes an account when a node's reported home moves (#684),
	// so its peers stop sending to the relay it left; so does the fixture.
	r.netmap.HomeMoved = func(string) { account.notify(account.allPeerIDs()) }
	// A RelayStore takes precedence over Estavelles whenever it lists
	// anything, which this one does from the start: the same `--relay` list,
	// until a test changes it through `/relays`.
	r.relays = newRelayRegistry(account, relayEntries())
	r.netmap.RelayStore = r.relays
	if usageAuditMode() {
		if r.usage, err = newUsageAudit(db, nodes); err != nil {
			return nil, fmt.Errorf("usage audit: %w", err)
		}
		r.netmap.TrafficAudit = r.usage.store
		r.netmap.DNS = account
	}

	// A prebuilt Bedrock log is the cross-implementation path: Rust produces
	// the bytes an offline ceremony would import and this Go server only
	// distributes them.  In particular, it must not quietly re-sign a node at
	// registration time, or an enforcement test would be exercising a fixture
	// privilege production deliberately does not have.
	if path, mode, ok := externalBedrockLog(); ok {
		if _, _, _, fixtureOK := bedrockMode(); fixtureOK {
			return nil, errors.New("--bedrock and --bedrock-log cannot be combined")
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read --bedrock-log: %w", err)
		}
		entries, err := bedrock.DecodeLog(raw)
		if err != nil {
			return nil, fmt.Errorf("decode --bedrock-log: %w", err)
		}
		state, err := bedrock.VerifyLog(entries)
		if err != nil {
			return nil, fmt.Errorf("verify --bedrock-log: %w", err)
		}
		log := &memoryBedrockLog{
			entries: entries,
			head:    state.Head,
			headSeq: state.HeadSeq,
			mode:    mode,
		}
		r.netmap.Bedrock = log
		r.netmap.BedrockMode = log
		r.bedrock = &control.BedrockHandler{Log: log, Peers: account}
	} else if cover, mode, coverEnrolling, ok := bedrockMode(); ok {
		// The generated fixture remains useful for focused control tests. The
		// aquifer enforcement test uses --bedrock-log above instead.
		// Both paths are wired into the netmap handler (which publishes the
		// head) and fetch handler (which serves entries).
		fixture, err := newBedrockFixture(mode)
		if err != nil {
			return nil, fmt.Errorf("bedrock fixture: %w", err)
		}
		r.netmap.Bedrock = fixture.log
		r.netmap.BedrockMode = fixture.log
		// Whether the enrolling node gets countersigned. Off lets a test see
		// the server's disclosure gate refuse a node that never was.
		fixture.coverEnrolling = coverEnrolling
		r.bedrock = &control.BedrockHandler{Log: fixture.log, Peers: account}
		r.bedrockFixture = fixture
		r.coverPreloaded = cover
	} else {
		// Neither flag was given, which is most rows in this file — but
		// `r.bedrock` still needs to be *something*: `router.Handle` refuses
		// KindBedrock outright when it is nil (`errors.New("bedrock is not
		// configured on this fixture")`), and every node sends a
		// KarstBedrockRequest on every sync. Production never hits that path
		// because bootstrap.go always constructs a BedrockHandler regardless
		// of whether an account has ever turned Bedrock on — only the log
		// content varies, and BedrockHandler.Handle already treats
		// bedrock.ErrNoLog from Head() as the normal "nothing to enforce"
		// case rather than a failure. A zero-value memoryBedrockLog gives
		// this fixture the same shape: Head returns ErrNoLog (headSeq is 0),
		// so the handler answers normally instead of refusing the request.
		//
		// This stopped being merely "a rejected request the node shrugs off"
		// once connections started being held open across polls
		// (GitHub issues [#72](https://github.com/karst-net/karst/issues/72) and [#73](https://github.com/karst-net/karst/issues/73)): control.Service.Session ends the whole stream
		// on any handler error, which used to cost nothing because the
		// connection was about to be dropped anyway and now silently kills
		// the very session a push depends on.
		r.bedrock = &control.BedrockHandler{Log: &memoryBedrockLog{}, Peers: account}
	}

	// Preloaded peers, so the netmap has content on the first fetch.
	for i := 0; i < preload; i++ {
		k, err := generateIdentity()
		if err != nil {
			return nil, err
		}
		handle, err := nodes.Register(k, node.DataPlaneKeys{
			KemPublicKey: kemKey(byte(0x40 + i)),
		})
		if err != nil {
			return nil, fmt.Errorf("preload peer: %w", err)
		}
		account.register(handle, fmt.Sprintf("preloaded-%d", i))

		if r.bedrockFixture != nil && i < r.coverPreloaded {
			if err := r.bedrockFixture.countersign(handle, k, kemKey(byte(0x40+i))); err != nil {
				return nil, fmt.Errorf("countersign preloaded peer: %w", err)
			}
		}
	}
	if err := installComplianceFixture(r, db); err != nil {
		return nil, err
	}
	if err := installPermitFixture(r); err != nil {
		return nil, err
	}
	return r, nil
}

// externalBedrockLog reads `--bedrock-log PATH --bedrock-mode MODE`.
//
// The bytes use Bedrock's compact `EncodeLog` representation, not a Go-only
// fixture format. This is deliberately enough configuration for an
// integration test: a production server obtains the same bytes through the
// bootstrap and signed-response import APIs.
func externalBedrockLog() (string, proto.KarstBedrockMode, bool) {
	args := os.Args[1:]
	var path string
	mode := proto.KarstBedrockMode_KARST_BEDROCK_MODE_OFF
	for i, arg := range args {
		switch arg {
		case "--bedrock-log":
			if i+1 >= len(args) {
				fail("--bedrock-log needs a path")
			}
			path = args[i+1]
		case "--bedrock-mode":
			if i+1 >= len(args) {
				fail("--bedrock-mode needs off, advisory or enforcing")
			}
			switch args[i+1] {
			case "off":
			case "advisory":
				mode = proto.KarstBedrockMode_KARST_BEDROCK_MODE_ADVISORY
			case "enforcing":
				mode = proto.KarstBedrockMode_KARST_BEDROCK_MODE_ENFORCING
			default:
				fail("--bedrock-mode must be off, advisory or enforcing")
			}
		}
	}
	return path, mode, path != ""
}

// handleLogin mirrors control.LoginHandler with the account manager stood in
// for. The parts that matter to the node are identical: the node's data-plane
// keys are registered through the real node.Store, and the handle it gets back
// is derived from the identity it proved possession of during the handshake —
// never from anything the request body claims.
func (r *router) handleLogin(_ context.Context, identityPub, body []byte) ([]byte, error) {
	req := &proto.KarstLoginRequest{}
	if err := pb.Unmarshal(body, req); err != nil {
		return nil, errors.New("malformed login request")
	}
	if req.GetMeta() == nil {
		return nil, errors.New("peer system meta is required")
	}

	handle, err := r.nodes.Register(identityPub, node.DataPlaneKeys{
		KemPublicKey: req.GetKemPublicKey(),
	})
	// Countersign the enrolling node, when Bedrock is on. Its handle is not
	// known until this moment, which is exactly the situation the offline
	// workflow exists to handle in production; here it stands in for an admin
	// who signed promptly. A node whose own key is uncovered cannot come up
	// under enforcement, so without this every enforcing test would fail on the
	// node itself rather than on the peer it is meant to be about.
	if err == nil && r.bedrockFixture != nil && r.bedrockFixture.coverEnrolling {
		if err := r.bedrockFixture.countersign(handle, identityPub,
			req.GetKemPublicKey()); err != nil {
			return nil, fmt.Errorf("countersign enrolling node: %w", err)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("register identity: %w", err)
	}

	hostname := req.GetMeta().GetHostname()
	if hostname == "" {
		hostname = "karst-node"
	}
	peer := r.account.register(handle, hostname)
	if r.compliance != nil {
		if err := r.compliance.enroll(peer); err != nil {
			return nil, err
		}
	}

	return pb.Marshal(&proto.KarstLoginResponse{
		NodeId:  []byte(handle),
		PeerIp:  peer.IP.String(),
		DnsName: peer.DNSLabel,
	})
}

func generateIdentity() ([]byte, error) {
	k, err := identity.Generate()
	if err != nil {
		return nil, fmt.Errorf("identity: %w", err)
	}
	return k.Public(), nil
}

// kemKey makes a real ML-KEM-1024 encapsulation key. A 1568-byte pattern is not
// one, and node.Register rejects it — deliberately, since a key that does not
// parse is shipped to every peer and none of them can handshake with it.
func kemKey(seed byte) []byte {
	var s [64]byte
	for i := range s {
		s[i] = seed + byte(i)
	}
	dk, err := mlkem.NewDecapsulationKey1024(s[:])
	if err != nil {
		fail("mlkem seed: %v", err)
	}
	return dk.EncapsulationKey().Bytes()
}

func pattern(n int, seed byte) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = seed + byte(i)
	}
	return out
}

// ── the Bedrock fixture ─────────────────────────────────────────────────────

// memoryBedrockLog is an in-memory bedrock.Log for the interop fixture.
//
// It serves one account's chain to every caller, because the fixture's account
// manager is a single account. The production store is per-account and scoped
// by the authenticated identity; that scoping is tested in logstore_test.go
// rather than here, where there is only one account to confuse.
type memoryBedrockLog struct {
	mu      sync.Mutex
	entries []bedrock.Entry
	head    []byte
	headSeq uint64
	mode    proto.KarstBedrockMode
}

// Mode implements control.NetmapHandler's BedrockMode.
func (m *memoryBedrockLog) Mode(context.Context, string) proto.KarstBedrockMode { return m.mode }

// State verifies the fixture's chain, exactly as the production store does.
// Re-verifying rather than caching a State keeps the fixture honest about the
// cost the real path pays.
func (m *memoryBedrockLog) State(context.Context, string) (*bedrock.State, error) {
	m.mu.Lock()
	entries := append([]bedrock.Entry(nil), m.entries...)
	m.mu.Unlock()
	if len(entries) == 0 {
		return nil, bedrock.ErrNoLog
	}
	return bedrock.VerifyLog(entries)
}

func (m *memoryBedrockLog) Entries(_ context.Context, _ string, sinceSeq uint64, limit int) ([]bedrock.Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if limit <= 0 || limit > bedrock.MaxEntriesPerResponse {
		limit = bedrock.MaxEntriesPerResponse
	}
	out := make([]bedrock.Entry, 0, limit)
	for _, e := range m.entries {
		if e.Seq > sinceSeq && len(out) < limit {
			out = append(out, e)
		}
	}
	return out, nil
}

func (m *memoryBedrockLog) Head(context.Context, string) ([]byte, uint64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.headSeq == 0 {
		return nil, 0, bedrock.ErrNoLog
	}
	return m.head, m.headSeq, nil
}

// bedrockFixture builds and extends a chain at runtime.
//
// Countersignatures are issued as nodes register, which is what lets the test
// cover the node under test — it enrolls dynamically and its handle is not known
// until it does. That models an admin who countersigns promptly; the
// interesting cases are the ones where they have not, which the fixture
// produces by leaving `cover` false.
type bedrockFixture struct {
	mu        sync.Mutex
	builder   *bedrock.Builder
	authority *bedrock.AuthorityKey
	log       *memoryBedrockLog
	at        int64
	covered   map[string]struct{}
	// coverEnrolling countersigns nodes as they enroll. False leaves them
	// uncovered, which is what a test needs to see a refusal.
	coverEnrolling bool
}

func newBedrockFixture(mode proto.KarstBedrockMode) (*bedrockFixture, error) {
	root, err := bedrock.GenerateRoot()
	if err != nil {
		return nil, fmt.Errorf("root: %w", err)
	}
	rootPub := root.Public()
	authority, err := bedrock.GenerateAuthority()
	if err != nil {
		return nil, fmt.Errorf("authority: %w", err)
	}

	b := bedrock.NewBuilder()
	entry, input := b.Prepare(1000, bedrock.OpGenesis, bedrock.GenesisBody(
		"fixture.karst.", [][]byte{rootPub}, 1, [][]byte{authority.Public()}, 1, nil))
	sigs, err := bedrock.SignRoots(input, bedrock.RootSigner{Index: 0, Key: root})
	if err != nil {
		return nil, fmt.Errorf("sign genesis: %w", err)
	}
	if err := b.Commit(entry, sigs); err != nil {
		return nil, fmt.Errorf("commit genesis: %w", err)
	}

	f := &bedrockFixture{
		builder:   b,
		authority: authority,
		log:       &memoryBedrockLog{mode: mode},
		at:        1000,
	}
	return f, f.refresh()
}

// countersign appends a node-sign for a handle and its real keys.
//
// The handle is passed rather than derived because the caller already has it
// from node.Store.Register, and the two must agree — verifyNodeSign checks that
// the handle is the one the identity key derives to, so a disagreement here
// fails loudly rather than producing a chain nobody can use.
func (f *bedrockFixture) countersign(handle string, identity, kem []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if _, done := f.covered[handle]; done {
		return nil
	}
	f.at++
	entry, input := f.builder.Prepare(f.at, bedrock.OpNodeSign,
		bedrock.NodeSignBody(handle, identity, kem, 0, 0))
	sigs, err := bedrock.SignAuthorities(input,
		bedrock.AuthoritySigner{Index: 0, Key: f.authority})
	if err != nil {
		return fmt.Errorf("sign %s: %w", handle, err)
	}
	if err := f.builder.Commit(entry, sigs); err != nil {
		return fmt.Errorf("commit %s: %w", handle, err)
	}
	if f.covered == nil {
		f.covered = map[string]struct{}{}
	}
	f.covered[handle] = struct{}{}
	return f.refresh()
}

// refresh re-verifies and republishes. Callers hold the lock, except the
// constructor, which has no concurrent reader yet.
func (f *bedrockFixture) refresh() error {
	state, err := f.builder.Verify()
	if err != nil {
		return fmt.Errorf("fixture chain does not verify: %w", err)
	}
	entries := f.builder.Entries()
	f.log.mu.Lock()
	f.log.entries = append([]bedrock.Entry(nil), entries...)
	f.log.head = state.Head
	f.log.headSeq = state.HeadSeq
	f.log.mu.Unlock()
	return nil
}
