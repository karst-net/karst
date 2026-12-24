// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Command karst-testserver runs KarstControlService on a real socket for
// cross-implementation testing.
//
// The vectors in spec/vectors/ prove the Go and Rust implementations agree on
// every derivation and framing function. They cannot prove the two ends
// actually talk: that needs sockets, HTTP/2, protobuf on the wire, and a real
// ML-KEM handshake between two processes in two languages.
//
// This binary is what `crates/karst-control-client/tests/interop.rs` spawns.
// It prints its listen address and the pins a node needs, as JSON on stdout,
// then serves until killed.
//
// It is a test fixture and says so: the account manager is a stub, because
// what is under test is the channel and the wire format, not the business
// layer that already has its own tests.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
	"github.com/netbirdio/netbird/management/internals/karst/channel"
	"github.com/netbirdio/netbird/management/internals/karst/control"
	"github.com/netbirdio/netbird/management/internals/karst/identity"
	"github.com/netbirdio/netbird/management/internals/karst/node"
	"github.com/netbirdio/netbird/management/internals/karst/roster"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// fixtureRosterSource stands in for roster.NodeSource, the same way
// memoryAccount stands in for the real account manager: this binary's account
// layer is a stub with no `peers` table for roster.NodeSource to join
// against (see buildNetmapServer's own comment), so every identity this
// fixture registers is placed under one fixed fixture account instead of a
// real per-node account lookup — ADR-0033.
type fixtureRosterSource struct {
	nodes     *node.Store
	accountID string
}

func (f fixtureRosterSource) All() ([]roster.Entry, error) {
	identities, err := f.nodes.All()
	if err != nil {
		return nil, err
	}
	entries := make([]roster.Entry, len(identities))
	for i := range identities {
		entries[i] = roster.Entry{Identity: identities[i], AccountID: f.accountID}
	}
	return entries, nil
}

type pins struct {
	Address   string `json:"address"`
	StaticKEM string `json:"static_kem"`
	VerifyKey string `json:"verify_key"`
}

func main() {
	// Quiet by default. The aquifer harness asks for more, into a log it
	// prints only when a row fails.
	level := log.ErrorLevel
	if l, err := log.ParseLevel(os.Getenv("KARST_TESTSERVER_LOG_LEVEL")); err == nil {
		level = l
	}
	log.SetLevel(level)

	// `--traffic-audit FILE` is its own server, see serveTrafficAudit.
	if len(os.Args) == 3 && os.Args[1] == "--traffic-audit" {
		if err := serveTrafficAudit(os.Args[2]); err != nil {
			fail("traffic audit fixture: %v", err)
		}
		return
	}

	static, err := channel.GenerateStatic()
	if err != nil {
		fail("static key: %v", err)
	}
	srvKey, err := identity.Generate()
	if err != nil {
		fail("server identity: %v", err)
	}

	// Two modes. The default is an echo handler, which is what the channel
	// tests need: it proves a payload survived the record layer in both
	// directions without a business layer in the way.
	//
	// `--netmap N` runs the *real* login and netmap handlers over an in-memory
	// account, preloaded with N peers. That is what the node-side test drives,
	// and it exercises production code all the way down — the node store, the
	// PSK deriver, the ACL compiler, the netmap assembly and the version hash.
	var handler control.Handler
	lookup := func([]byte) []byte { return nil }

	var netmapRouter *router
	if n, ok := netmapMode(); ok {
		r, err := buildNetmapServer(n, dnsZone(), sshPolicyMode(), gatewayVerificationMode())
		if err != nil {
			fail("netmap fixture: %v", err)
		}
		for i, arg := range os.Args {
			if arg == "--root-domain-dir" && i+1 < len(os.Args) {
				if err := installRootDomainFixture(r, os.Args[i+1]); err != nil {
					fail("root domain fixture: %v", err)
				}
			}
		}
		handler = r
		netmapRouter = r
		// The packaged desktop test enrolls unpredictable, locally generated
		// identities. Use the production refresher to admit them to its relay.
		for i, arg := range os.Args {
			if arg == "--roster" && i+1 < len(os.Args) {
				refresher, err := roster.New(fixtureRosterSource{nodes: r.nodes, accountID: "fixture-account"},
					roster.Config{Path: os.Args[i+1], Interval: time.Second}, log.Printf)
				if err != nil {
					fail("roster fixture: %v", err)
				}
				go refresher.Run(context.Background())
			}
		}
		// Real identity lookup, so a returning node is recognized by its handle
		// rather than having to present its key again.
		lookup = r.nodes.LookupFunc()
	} else {
		handler = control.HandlerFunc(func(_ context.Context, _, id, payload []byte) ([]byte, error) {
			// Include the authenticated identity so the test can check the
			// server really authenticated the node rather than echoing blindly.
			out := append([]byte("echo:"), payload...)
			out = append(out, byte(len(id)))
			return out, nil
		})
	}

	svc := control.New(static, identity.ControlSigner{Key: srvKey},
		lookup, identity.ControlVerifier{}, handler)

	// Without this, a `--netmap` node's session is never opened in
	// node.Store, and control/routes.go's excludeOfflineGateways (GitHub
	// issue #109) then finds no live session for any gateway candidate —
	// see sessionRecorder's own doc comment in netmap.go.
	if netmapRouter != nil {
		svc.RecordSessionsWith(sessionRecorder{nodes: netmapRouter.nodes})
	}

	// The push mechanism (GitHub issues [#72](https://github.com/karst-net/karst/issues/72) and [#73](https://github.com/karst-net/karst/issues/73)) matters to every row
	// that runs with --control: the deprovisioning check (peer removal, via
	// /remove) and the routing rows that measure /routes converging without
	// a restart (routeRegistry.upsert/delete call the same account.notify).
	// Every other row is unaffected: with nothing subscribing,
	// control.Service behaves exactly as it did before SubscribeToUpdatesWith
	// existed.
	if controlAddr() != "" && netmapRouter != nil {
		updates := update_channel.NewPeersUpdateManager(nil)
		netmapRouter.account.updates = updates
		svc.SubscribeToUpdatesWith(netmapRouter.account, updates)
		// GitHub issue #681: a route gateway's session opening or closing is
		// pushed to every node, the way bootstrap.gatewaySessionPush does in
		// production, so the routing rows can measure an offline gateway's
		// withdrawal arriving by push rather than by the 60 s poll.
		push := &control.AccountNotifier{
			Updates: updates,
			Peers: func(context.Context, string) ([]string, error) {
				ids := netmapRouter.account.allPeerIDs()
				for _, id := range ids {
					log.Printf("karst-testserver: session push to peer %s subscribed=%t", id, updates.HasNotificationChannel(id))
				}
				return ids, nil
			},
		}
		svc.NotifySessionChangesWith(func(handle string, connected bool) {
			serves := netmapRouter.routes.servesRoute(handle)
			log.Printf("karst-testserver: session %q connected=%t serves_route=%t", handle, connected, serves)
			if !serves {
				return
			}
			if connected {
				push.Notify(fixtureAccountID)
				return
			}
			push.NotifyAfter(fixtureAccountID, node.ConnectedGracePeriod+time.Second)
		})
	}

	lis, err := net.Listen("tcp", listenAddr())
	if err != nil {
		fail("listen: %v", err)
	}

	// Bind the control surface before printing the pins. The Rust side
	// takes the pins line as "ready" and may POST to --control at once;
	// binding inside serveControl's goroutine left a window where that POST
	// got "connection refused".
	var controlLis net.Listener
	if addr := controlAddr(); addr != "" && netmapRouter != nil {
		controlLis, err = net.Listen("tcp", addr)
		if err != nil {
			fail("control surface: %v", err)
		}
	}

	out, err := json.Marshal(pins{
		Address:   lis.Addr().String(),
		StaticKEM: hex.EncodeToString(svc.Pins().StaticKEM),
		VerifyKey: hex.EncodeToString(svc.Pins().VerifyKey),
	})
	if err != nil {
		fail("marshal pins: %v", err)
	}
	fmt.Println(string(out))
	// The Rust side blocks on this line, so it must not sit in a buffer.
	_ = os.Stdout.Sync()

	// An out-of-band way to change the account while nodes are connected.
	//
	// The end-to-end deprovisioning check needs to revoke a device *during* a
	// live session and time how long the other node keeps talking to it. There
	// is no other way in: the control channel only carries node-initiated
	// requests, and this fixture stands in for the account manager a console
	// would otherwise drive.
	if controlLis != nil {
		go serveControl(controlLis, netmapRouter)
	}

	srv := grpc.NewServer()
	proto.RegisterKarstControlServiceServer(srv, svc)
	if err := srv.Serve(lis); err != nil {
		fail("serve: %v", err)
	}
}

// controlAddr reads `--control ADDR`. Empty means no control surface, which is
// what every test but the deprovisioning one wants.
func controlAddr() string {
	args := os.Args[1:]
	for i, a := range args {
		if a == "--control" && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// serveControl exposes the operations the fixture needs driven from outside:
// remove a peer from the account, and create/update/delete a route offer.
//
//	GET    /peers                    -> [{handle, label, ip}, ...]
//	POST   /remove?handle=<handle>   -> 200 removed / 404 no such peer
//	POST   /routes                   -> {route_id, prefix, aven_handle,
//	                                      metric, masquerade, keep_route,
//	                                      enabled} as JSON; 200 on create
//	                                      or update (upsert by route_id),
//	                                      400 on a malformed or unresolvable
//	                                      request
//	DELETE /routes?id=<route_id>     -> 200 deleted / 404 no such route
//	POST   /relays                   -> {address, identity_key_hex,
//	                                      retiring} as JSON; registers a
//	                                      relay, or updates the one at
//	                                      address, and pushes the change
//	DELETE /relays?address=<addr>    -> 200 removed / 404 no such relay
//	POST   /routes/candidates        -> {route_id, aven_handle}: offer an
//	                                      existing route from one more Aven
//	DELETE /routes/candidates?route_id=<id>&aven_handle=<handle>
//	                                   -> 200 removed / 404 not a candidate
//	POST   /routes/hold              -> {route_id, aven_handle}: offer
//	                                      other nodes only that candidate
//	DELETE /routes/hold?route_id=<id> -> 200 released / 404 not held
//	POST   /avens/retiring           -> {aven_handle, retiring}: mark an
//	                                      Aven retiring (#682) and push
//
// The last three act out an Aven version replacement (#687) the way
// avenalloc's drive loop does: enroll the new Aven into the route, hold it
// back until it is admitted, mark the old one retiring, then remove it.
func serveControl(lis net.Listener, r *router) {
	mux := http.NewServeMux()
	if r.compliance != nil {
		mux.HandleFunc("/compliance", func(w http.ResponseWriter, req *http.Request) { r.compliance.serve(r, w, req) })
	}
	if r.permit != nil {
		mux.HandleFunc("/permit-draft", r.permit.serveDraft)
	}
	if r.rootDomains != nil {
		mux.Handle("/karst/v1/domains/", r.rootDomains.api)
	}
	mux.HandleFunc("/peers", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("content-type", "application/json")
		_ = json.NewEncoder(w).Encode(r.account.list())
	})
	// Test-only offline-authority action, on the explicitly enabled fixture
	// control listener. Production never exposes this signing shortcut.
	mux.HandleFunc("/approve", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost || r.bedrockFixture == nil {
			http.Error(w, "approval fixture unavailable", http.StatusBadRequest)
			return
		}
		identity, err := r.nodes.Get(req.URL.Query().Get("handle"))
		if err != nil {
			http.Error(w, "unknown node", http.StatusNotFound)
			return
		}
		if err := r.bedrockFixture.countersign(identity.Handle, identity.PublicKey, identity.KemPublicKey); err != nil {
			http.Error(w, "approval failed", http.StatusInternalServerError)
			return
		}
		fmt.Fprintln(w, "approved")
	})
	mux.HandleFunc("/remove", func(w http.ResponseWriter, req *http.Request) {
		handle := req.URL.Query().Get("handle")
		if handle == "" {
			http.Error(w, "handle is required", http.StatusBadRequest)
			return
		}
		if !r.account.remove(handle) {
			http.Error(w, "no such peer", http.StatusNotFound)
			return
		}
		fmt.Fprintln(w, "removed")
	})
	if r.usage != nil {
		mux.HandleFunc("/usage", serveUsage(r.usage.store))
	}
	mux.HandleFunc("/relays", r.relays.serve)
	mux.HandleFunc("/routes", func(w http.ResponseWriter, req *http.Request) {
		switch req.Method {
		case http.MethodPost:
			var body routeOfferRequest
			if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
				http.Error(w, fmt.Sprintf("decode: %v", err), http.StatusBadRequest)
				return
			}
			if err := r.routes.upsert(req.Context(), body); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			fmt.Fprintln(w, "ok")
		case http.MethodDelete:
			id := req.URL.Query().Get("id")
			if id == "" {
				http.Error(w, "id is required", http.StatusBadRequest)
				return
			}
			if !r.routes.delete(id) {
				http.Error(w, "no such route", http.StatusNotFound)
				return
			}
			fmt.Fprintln(w, "deleted")
		default:
			http.Error(w, "POST or DELETE only", http.StatusMethodNotAllowed)
		}
	})
	type avenRequest struct {
		RouteID    string `json:"route_id"`
		AvenHandle string `json:"aven_handle"`
		Retiring   bool   `json:"retiring"`
	}
	decodeAven := func(w http.ResponseWriter, req *http.Request) (avenRequest, bool) {
		var body avenRequest
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, fmt.Sprintf("decode: %v", err), http.StatusBadRequest)
			return body, false
		}
		if body.AvenHandle == "" {
			http.Error(w, "aven_handle is required", http.StatusBadRequest)
			return body, false
		}
		return body, true
	}
	mux.HandleFunc("/routes/candidates", func(w http.ResponseWriter, req *http.Request) {
		switch req.Method {
		case http.MethodPost:
			body, ok := decodeAven(w, req)
			if !ok {
				return
			}
			if err := r.routes.addCandidate(req.Context(), body.RouteID, body.AvenHandle); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			fmt.Fprintln(w, "ok")
		case http.MethodDelete:
			q := req.URL.Query()
			if !r.routes.removeCandidate(q.Get("route_id"), q.Get("aven_handle")) {
				http.Error(w, "not a candidate", http.StatusNotFound)
				return
			}
			fmt.Fprintln(w, "removed")
		default:
			http.Error(w, "POST or DELETE only", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/routes/hold", func(w http.ResponseWriter, req *http.Request) {
		switch req.Method {
		case http.MethodPost:
			body, ok := decodeAven(w, req)
			if !ok {
				return
			}
			r.routes.hold(body.RouteID, body.AvenHandle)
			fmt.Fprintln(w, "held")
		case http.MethodDelete:
			if !r.routes.release(req.URL.Query().Get("route_id")) {
				http.Error(w, "not held", http.StatusNotFound)
				return
			}
			fmt.Fprintln(w, "released")
		default:
			http.Error(w, "POST or DELETE only", http.StatusMethodNotAllowed)
		}
	})
	mux.HandleFunc("/avens/retiring", func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		body, ok := decodeAven(w, req)
		if !ok {
			return
		}
		if err := r.nodes.SetRetiring(req.Context(), body.AvenHandle, body.Retiring); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// SetRetiring does not push; its caller does, as the advertising
		// step does in production.
		r.account.notify(r.account.allPeerIDs())
		fmt.Fprintln(w, "ok")
	})
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := server.Serve(lis); err != nil {
		fail("control surface: %v", err)
	}
}

// netmapMode reads `--netmap N` from the command line.
// listenAddr is where the fixture serves.
//
// Loopback by default, because the interop tests run it in the same namespace
// they connect from and a fixture that listened on every interface by default
// would be a surprise on a developer's machine. `--listen` widens it for the
// end-to-end test, whose nodes live in a different network namespace and
// cannot reach 127.0.0.1 here.
func listenAddr() string {
	args := os.Args[1:]
	for i, a := range args {
		if a == "--listen" && i+1 < len(args) {
			return args[i+1]
		}
	}
	return "127.0.0.1:0"
}

// bedrockMode reads `--bedrock N[:mode][:self]`: seed a chain, countersign the
// first N preloaded peers, advertise `mode` (off, advisory, or enforcing), and
// countersign the enrolling node unless `self` is given as `nocover`.
//
// Absent means no Bedrock log at all, which is the common production state and
// the one every pre-existing test expects.
func bedrockMode() (int, proto.KarstBedrockMode, bool, bool) {
	args := os.Args[1:]
	for i, a := range args {
		if a != "--bedrock" || i+1 >= len(args) {
			continue
		}
		spec := args[i+1]
		mode := proto.KarstBedrockMode_KARST_BEDROCK_MODE_OFF
		coverEnrolling := true
		if name, rest, found := strings.Cut(spec, ":"); found {
			spec = name
			if m, tail, more := strings.Cut(rest, ":"); more {
				rest = m
				if tail == "nocover" {
					coverEnrolling = false
				}
			}
			switch rest {
			case "advisory":
				mode = proto.KarstBedrockMode_KARST_BEDROCK_MODE_ADVISORY
			case "enforcing":
				mode = proto.KarstBedrockMode_KARST_BEDROCK_MODE_ENFORCING
			case "off":
			default:
				fail("--bedrock mode must be off, advisory or enforcing")
			}
		}
		n, err := strconv.Atoi(spec)
		if err != nil {
			fail("--bedrock needs a covered-peer count: %v", err)
		}
		return n, mode, coverEnrolling, true
	}
	return 0, proto.KarstBedrockMode_KARST_BEDROCK_MODE_OFF, true, false
}

// gatewayVerificationMode opts into dual-stack overlay and isolated DNS/LAN
// policy. Existing fixtures retain their original IPv4-only addresses and ACL.
func gatewayVerificationMode() bool {
	for _, arg := range os.Args[1:] {
		if arg == "--gateway-verification" {
			return true
		}
	}
	return false
}

// dnsZone reads `--dns-zone ZONE` from the command line. Empty (the default)
// keeps MagicDNS off, which every fixture except the KarstDNS end-to-end row
// depends on: a non-empty zone turns on the node's `host_integration = "auto"`
// default, and `resolvconf` mode edits `/etc/resolv.conf` directly, with no
// regard for network namespaces. Turning that on for every row would risk the
// runner's own resolver, not just the fixture's.
func dnsZone() string {
	args := os.Args[1:]
	for i, a := range args {
		if a == "--dns-zone" && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

// sshPolicyMode reads `--ssh-policy MODE` — one of "grant" (an "ssh" block
// naming "*" as both src and dst), "deny" (a present-but-empty "ssh" block),
// or absent (the flag omitted entirely, the fixed "acls"-only document with
// no "ssh" key at all — today's behavior, unaffected by this workstream).
//
// Test-server fixture handles are derived from per-run identity seeds
// (plans/phase-6/07-acl-gated-ssh.md's aquifer row), so a policy naming a
// *specific* enrolled node cannot be written into this fixed document ahead
// of time; "grant"/"deny" exercise the wire delivery and the "absent versus
// present-empty" distinction (§3.2) without needing one.
func sshPolicyMode() string {
	args := os.Args[1:]
	for i, a := range args {
		if a == "--ssh-policy" && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func netmapMode() (int, bool) {
	args := os.Args[1:]
	for i, a := range args {
		if a != "--netmap" {
			continue
		}
		if i+1 >= len(args) {
			return 0, true
		}
		n, err := strconv.Atoi(args[i+1])
		if err != nil {
			fail("--netmap needs a peer count: %v", err)
		}
		return n, true
	}
	return 0, false
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
