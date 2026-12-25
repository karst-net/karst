// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package control serves KarstControlService: the post-quantum node<->server
// stream described in ADR-0011.
//
// It is deliberately a *parallel* service rather than a rewrite of the forked
// ManagementService handlers. Spike 0001 §5.2a found that NetBird's identity
// fusion is confined to the gRPC layer — below it, LoginPeer and friends take
// the peer handle as a plain string and never do a key operation on it. So the
// business layer is reusable as-is, and the forked handlers stay untouched,
// which is what keeps upstream security cherry-picks applying cleanly.
package control

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel"
	otelcodes "go.opentelemetry.io/otel/codes"
	oteltrace "go.opentelemetry.io/otel/trace"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/management/internals/karst/channel"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/shared/management/proto"
	nbstatus "github.com/netbirdio/netbird/shared/management/status"
)

// tracer names every span this package creates — plans/phase-6
// /08-observability.md §3.4. Reading from the *global* TracerProvider
// (rather than a field threaded through Service) is deliberate: telemetry
// .NewTracerProvider is registered once, in main(), and every span call site
// across internals/karst just calls tracer.Start the same way a log call
// site just calls log.WithContext — there is exactly one process-wide
// provider to wire up, not one per struct that wants to create spans.
var tracer = otel.Tracer("github.com/netbirdio/netbird/management/internals/karst/control")

// netmapPushTriggerUnknown labels management.karst.netmap.push.duration.ms
// on this package's one call site, which cannot know why a push fired: the
// channel network_map.PeersUpdateManager.SendNotification signals on carries
// no reason, only an empty struct{} — the taxonomy the metric's own doc
// comment names (peer_status, route_change, ...) belongs to update-manager
// events this package never sees. Falling back to "unknown" here is honest,
// not a placeholder for work left undone.
const netmapPushTriggerUnknown = "unknown"

// endSpan closes span, marking it as failed when err is non-nil so a trace
// viewer distinguishes an ordinary push from one that errored without
// needing to open the span and read a log line beside it.
func endSpan(span oteltrace.Span, err error) {
	if err != nil {
		span.RecordError(err)
		span.SetStatus(otelcodes.Error, err.Error())
	}
	span.End()
}

// KindPush marks a server-sent envelope that is not a reply to any client
// request — an unprompted "your netmap changed, re-fetch now" signal
// (GitHub issues [#72](https://github.com/karst-net/karst/issues/72) and [#73](https://github.com/karst-net/karst/issues/73), spec/karst-control-v1.md §5.3). It carries no payload:
// the byte itself is the whole sealed body, and a node MUST NOT treat it as
// carrying any content beyond that.
//
// bootstrap.go and testserver/netmap.go still own request-kind dispatch and
// duplicate this value locally, the same way they already duplicate
// KindLogin/KindNetmap/KindBedrock — this package never parses a request
// payload, so it has nowhere else to keep the numbering authoritative. All
// four values are on the wire and may not be reordered. Compliance ingestion
// adds KindCompliance (5), defined in compliance.go, without changing them.
const KindPush byte = 4

// Handler processes one decrypted request and returns the decrypted response.
//
// It receives the *authenticated* node identity, not a claim: by the time this
// is called the ML-DSA signature over the handshake transcript has verified,
// so identity is the key the node proved possession of.
type Handler interface {
	Handle(ctx context.Context, nodeID, identity, payload []byte) ([]byte, error)
}

// HandlerFunc adapts a function to Handler.
type HandlerFunc func(ctx context.Context, nodeID, identity, payload []byte) ([]byte, error)

func (f HandlerFunc) Handle(ctx context.Context, nodeID, identity, payload []byte) ([]byte, error) {
	return f(ctx, nodeID, identity, payload)
}

// nbStatusCode maps the business layer's own error type (github.com/netbirdio
// /netbird/shared/management/status, used throughout peer.go and friends —
// see this package's doc comment on why that layer is reusable as-is) to a
// gRPC code. It does not implement gRPC's status.Status interface, so
// status.FromError never recognizes it and every one of these errors —
// "setup key is invalid", "setup key expired", DNS-label conflicts, and so
// on — was being reported to the node as a bare codes.Internal "request
// failed", indistinguishable from an actual server bug. These messages are
// already client-facing: the console's own REST/gRPC API returns the same
// text for the same failures (e.g. internals/shared/grpc/proxy.go's
// nbstatus.FromError use), so passing them through here discloses nothing
// new.
func nbStatusCode(t nbstatus.Type) codes.Code {
	switch t {
	case nbstatus.NotFound:
		return codes.NotFound
	case nbstatus.PreconditionFailed:
		return codes.FailedPrecondition
	case nbstatus.PermissionDenied:
		return codes.PermissionDenied
	case nbstatus.InvalidArgument, nbstatus.BadRequest:
		return codes.InvalidArgument
	case nbstatus.AlreadyExists, nbstatus.UserAlreadyExists:
		return codes.AlreadyExists
	case nbstatus.Unauthorized, nbstatus.Unauthenticated:
		return codes.Unauthenticated
	case nbstatus.TooManyRequests:
		return codes.ResourceExhausted
	default:
		return codes.Internal
	}
}

// SessionRecorder is told when an authenticated node's stream opens, makes
// progress, and closes. It is what gives the portal a session history with a
// real end time and a real address instead of audit rows with neither
// (plans/phase-5/05-user-portal.md §1).
//
// Recording starts *after* the handshake, deliberately. A connection that
// fails to authenticate is not a session; writing a row for one would let an
// unauthenticated caller append to a table by connecting, and would show a
// user attempts that were never their device.
type SessionRecorder interface {
	// Opened returns an id that Touched and Closed refer to. An id of zero
	// means "not recording", and the other two methods ignore it.
	Opened(ctx context.Context, handle, clientAddr string) (uint64, error)
	Touched(ctx context.Context, id uint64) error
	Closed(ctx context.Context, id uint64) error
}

// Service implements proto.KarstControlServiceServer.
type Service struct {
	proto.UnimplementedKarstControlServiceServer

	static   *channel.StaticKey
	identity channel.Signer
	lookup   channel.IdentityLookup
	verifier channel.Verifier
	handler  Handler
	// sessions is optional. Nil means the deployment keeps no session
	// history — the default for a caller of New that has no node.Store to
	// record into (the echo-handler mode of karst-testserver, and every
	// caller outside this repo's own tests). The testserver's `--netmap`
	// mode does record sessions, via its own RecordSessionsWith call:
	// control/routes.go's excludeOfflineGateways (GitHub issue #109) depends
	// on them to know a gateway candidate is actually reachable.
	sessions SessionRecorder
	// maxSilence is set by CloseSilentSessionsAfter. Zero means the default.
	maxSilence time.Duration
	// sessionChanged is optional (GitHub issue #681): called with a node's
	// handle once its session has been recorded as opened, and again once
	// recorded as closed, so a route gateway coming or going can be pushed to
	// the nodes it serves. Only called when sessions is set: without session
	// rows, nothing reads a gateway's liveness anyway.
	sessionChanged func(handle string, connected bool)
	// peers and updates are optional together. Nil means the deployment sends
	// no server-initiated push and every node stays on the 60 s poll floor —
	// how the test server and every existing caller of New behave until they
	// opt in via SubscribeToUpdatesWith.
	peers   PeerLister
	updates network_map.PeersUpdateManager
	// metrics is optional, matching peers/updates' own optionality — nil
	// means push duration is simply not recorded, the same way nil updates
	// means no push happens at all. KarstMetrics' own Record*/Set* methods
	// are nil-receiver-safe, so every call site below reads exactly like it
	// would with metrics wired.
	metrics *telemetry.KarstMetrics
	// active holds the live session's *sessionHandle for every identity
	// currently connected, keyed by the canonical text encoding of identity — the authenticated
	// ML-DSA public key, not the caller-supplied nodeID, so this can never be
	// bypassed by presenting a different node ID over the same stolen key.
	// GitHub issue [#87](https://github.com/karst-net/karst/issues/87): a
	// second session for an identity that already has one used to run
	// forever alongside the first, with no eviction and no signal anywhere —
	// indistinguishable from an ordinary reconnect whether the cause was a
	// legitimate roam or a cloned identity.
	active sync.Map
	// ha is optional so SQLite and single-process test deployments retain the
	// original fast path. When present it makes claiming an identity durable
	// before this process accepts the stream.
	ha SessionCoordinator
}

// sessionHandle is the pointer identity Session's deferred cleanup compares
// against via CompareAndDelete: a plain map value can't safely be compared
// this way (func values panic on `==`), so eviction and cleanup both operate
// on the pointer, never the func it holds.
type sessionHandle struct {
	cancel context.CancelFunc
	token  string
}

// SessionCoordinator is the cross-replica counterpart to active. It is kept
// small so control does not know about PostgreSQL or a particular notifier.
type SessionCoordinator interface {
	Claim(context.Context, string, string) error
	Touch(context.Context, string, string) error
	Release(context.Context, string, string)
	OnSession(func(identity, replica, token string))
	Reconcile(context.Context) error
}

// RecordSessionsWith attaches a session recorder. Separate from New so that
// callers that do not keep session history — the test server, and anything
// constructing a service for one exchange — are unchanged by its existence.
func (s *Service) RecordSessionsWith(recorder SessionRecorder) { s.sessions = recorder }

// CloseSilentSessionsAfter changes how long a node may make no request before
// its session is closed, from [defaultMaxSilence].
//
// The session of a node that vanished must end, or its routes stay on offer
// (#831). Closing dead connections does not always do that: behind a reverse
// proxy, the connection here is the proxy's, and that one is alive. A node that
// is still there reconnects.
func (s *Service) CloseSilentSessionsAfter(d time.Duration) { s.maxSilence = d }

// NotifySessionChangesWith attaches a callback for recorded session opens
// and closes (GitHub issue #681). It must not block: it runs on the
// session's own goroutine.
func (s *Service) NotifySessionChangesWith(changed func(handle string, connected bool)) {
	s.sessionChanged = changed
}

// SubscribeToUpdatesWith attaches the deprovisioning-push mechanism
// (GitHub issues [#72](https://github.com/karst-net/karst/issues/72) and [#73](https://github.com/karst-net/karst/issues/73)): peers resolves a node's handle to the peer row the
// inherited update channel is keyed by, and updates is that channel registry.
// Separate from New for the same reason RecordSessionsWith is — callers that
// do not want push, such as a one-exchange fixture, are unaffected.
func (s *Service) SubscribeToUpdatesWith(peers PeerLister, updates network_map.PeersUpdateManager) {
	s.peers = peers
	s.updates = updates
}

// RecordMetricsWith attaches KarstMetrics, driving
// management.karst.netmap.push.duration.ms. Separate from New for the same
// reason RecordSessionsWith is — a caller that does not want metrics, such
// as a one-exchange fixture, is unaffected.
func (s *Service) RecordMetricsWith(m *telemetry.KarstMetrics) { s.metrics = m }

// CoordinateSessionsWith enables durable duplicate-identity eviction. The
// coordinator has already started LISTEN before this method returns; a missed
// notification is covered by the reconciliation pass.
func (s *Service) CoordinateSessionsWith(coordinator SessionCoordinator) error {
	s.ha = coordinator
	coordinator.OnSession(func(identity, _ string, token string) {
		if active, ok := s.active.Load(identity); ok && active.(*sessionHandle).token != token {
			active.(*sessionHandle).cancel()
		}
	})
	return coordinator.Reconcile(context.Background())
}

// New builds the service.
//
// static is the server's long-lived ML-KEM-768 key and identity is its
// ML-DSA-87 signing key. Nodes pin *both* public halves at enrollment: the KEM
// key authenticates the server implicitly, and the verification key is what
// makes the per-connection ephemeral trustworthy, and so what makes forward
// secrecy real (ADR-0011, spec/models/karst-control.pv).
func New(static *channel.StaticKey, identity channel.Signer, lookup channel.IdentityLookup, verifier channel.Verifier, handler Handler) *Service {
	return &Service{static: static, identity: identity, lookup: lookup, verifier: verifier, handler: handler}
}

// Pins are what a node must be given out of band at enrollment. Handing out
// only the KEM half silently downgrades forward secrecy.
func (s *Service) Pins() channel.ServerPins {
	return channel.ServerPins{StaticKEM: s.static.PublicKey(), VerifyKey: s.identity.PublicKey()}
}

// StaticPublicKey is the KEM half alone.
func (s *Service) StaticPublicKey() []byte { return s.static.PublicKey() }

// Connect runs one node's stream: handshake, then request/response until the
// peer goes away.
func (s *Service) Session(stream proto.KarstControlService_SessionServer) error {
	ctx := stream.Context()

	// karst.control.session_handshake (§3.4 item 3) covers exactly the
	// handshake-through-registration prefix of this function, not the
	// long-lived stream loop after it — a span left open for the life of a
	// connection would be a red flag in any trace viewer, not a useful one.
	// registered, set true right before the first subscribeOnce call below,
	// is what marks where that prefix ends: every return between here and
	// there — including every handshake failure path — falls through this
	// defer instead, so the span is always closed exactly once no matter
	// which of those paths is taken, without touching each one individually.
	handshakeCtx, handshakeSpan := tracer.Start(ctx, "karst.control.session_handshake")
	ctx = handshakeCtx
	registered := false
	defer func() {
		if !registered {
			endSpan(handshakeSpan, errors.New("session ended before the handshake reached registration"))
		}
	}()

	// The server speaks first. This is what makes a captured ChannelInit
	// useless on a new connection: the node signs over server_random, which
	// it has not seen yet.
	hello, pending, err := s.static.Hello(s.identity)
	if err != nil {
		log.WithContext(ctx).Errorf("karst: generating hello: %v", err)
		return status.Error(codes.Internal, "handshake setup failed")
	}
	if err := stream.Send(&proto.KarstServerMessage{
		Msg: &proto.KarstServerMessage_Hello{Hello: hello},
	}); err != nil {
		return err
	}

	first, err := stream.Recv()
	if err != nil {
		return err
	}
	init := first.GetInit()
	if init == nil {
		// An envelope before the handshake means either a confused client or
		// someone probing for a path that skips authentication.
		return status.Error(codes.InvalidArgument, "first message must be ChannelInit")
	}

	ch, identity, err := s.static.Accept(pending, init, s.lookup, s.verifier)
	if err != nil {
		// Deliberately uniform: distinguishing "no such node" from "bad
		// signature" would let an unauthenticated caller enumerate node IDs.
		// The reason stays in the server's own log, at Info rather than
		// Debug, so an operator can see why a known node is being turned
		// away without first raising the log level and waiting for it to
		// happen again.
		log.WithContext(ctx).Infof("karst: handshake rejected for node %q: %v", init.GetNodeId(), err)
		return status.Error(codes.Unauthenticated, "handshake failed")
	}
	nodeID := init.GetNodeId()
	identityKey := sessionIdentityKey(identity)

	// Exactly one live session per identity. A second one arriving is either
	// an ordinary reconnect (the old TCP path went stale without a clean
	// close) or a cloned identity racing the real device — either way,
	// newest wins and the older connection is torn down rather than left
	// running forever unnoticed (GitHub issue #87).
	//
	// Rooted in Background(), deliberately not derived from ctx: ctx is the
	// stream's own context and already ends the session when the client
	// disconnects, surfacing through recv's io.EOF. Deriving sessionCtx from
	// it would make an ordinary disconnect race the eviction case in the
	// select below — both become ready together — and risk logging a real
	// client hangup as a supersession. Rooting it independently means
	// sessionCtx.Done() fires for exactly one reason: eviction.
	sessionCtx, cancelSession := context.WithCancel(context.Background())
	defer cancelSession()
	var tokenBytes [32]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return status.Error(codes.Internal, "session setup failed")
	}
	token := hex.EncodeToString(tokenBytes[:])
	if s.ha != nil {
		claimCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		err := s.ha.Claim(claimCtx, identityKey, token)
		cancel()
		if err != nil {
			log.WithContext(ctx).WithError(err).Warn("karst: refusing new session because HA ownership cannot be recorded")
			return status.Error(codes.Unavailable, "session registry unavailable")
		}
	}
	mine := &sessionHandle{cancel: cancelSession, token: token}
	if previous, evicted := s.active.Swap(identityKey, mine); evicted {
		log.WithContext(ctx).Warnf("karst: a new session for node %x superseded an existing session for the same identity; closing the old connection", nodeID)
		previous.(*sessionHandle).cancel()
	}
	// CompareAndDelete, not Delete: if a newer session has already swapped
	// this identity's entry for its own *sessionHandle, this session's exit
	// must not clear that newer one's live registration out from under it.
	defer func() {
		s.active.CompareAndDelete(identityKey, mine)
		if s.ha != nil {
			s.ha.Release(context.Background(), identityKey, token)
		}
	}()
	// Keep the durable ownership record fresh without tying the liveness of an
	// already authenticated stream to the database. A database outage rejects
	// new claims but does not tear down this session; that preserves availability
	// while never accepting a new untracked identity.
	var heartbeat <-chan time.Time
	if s.ha != nil {
		ticker := time.NewTicker(sessionHeartbeatInterval)
		defer ticker.Stop()
		heartbeat = ticker.C
	}

	// From here the node is authenticated, so the connection is a session.
	//
	// The close is deferred rather than written at each return: this loop
	// leaves by seven different paths, one of them the ordinary io.EOF of a
	// node shutting down, and a session history that is correct only for the
	// tidy exits would be wrong exactly when someone is looking at it.
	//
	// A recording failure is logged and not returned. A device that cannot
	// connect because the server could not write a history row would be a
	// worse outcome than a missing row.
	var sessionID uint64
	// sessionHandle is the handle the session row and the session-change hook
	// are recorded under, set once. A known node presents it in its
	// handshake. A registering node presents none and adopts the handle its
	// login response assigns, mid-session (spec §5.3), so its row opens then:
	// recording it under the empty handshake handle would leave the hook
	// blind to it, and a freshly enrolled route gateway going offline would
	// never be pushed to anyone (#681).
	var sessionHandle string
	openSession := func(handle []byte, authenticated bool) {
		if s.sessions == nil || sessionHandle != "" || len(handle) == 0 {
			return
		}
		// An envelope's node ID is the client's to choose; only a handle
		// whose enrolled identity is this session's own may be recorded as
		// connected.
		if !authenticated && (s.lookup == nil || !bytes.Equal(s.lookup(handle), identity)) {
			return
		}
		id, err := s.sessions.Opened(ctx, string(handle), clientAddr(ctx))
		if err != nil {
			log.WithContext(ctx).Warnf("karst: recording session start for %x: %v", handle, err)
			return
		}
		sessionID, sessionHandle = id, string(handle)
		if s.sessionChanged != nil {
			s.sessionChanged(sessionHandle, true)
		}
	}
	if s.sessions != nil {
		openSession(nodeID, true)
		defer func() {
			if sessionHandle == "" {
				return
			}
			// ctx is canceled by the time this runs on a client hangup, and a
			// canceled context is one no write will be accepted on — so the
			// close gets its own.
			closeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sessionCloseTimeout)
			defer cancel()
			if err := s.sessions.Closed(closeCtx, sessionID); err != nil {
				log.WithContext(closeCtx).Warnf("karst: recording session end for %x: %v", sessionHandle, err)
			} else if s.sessionChanged != nil {
				s.sessionChanged(sessionHandle, false)
			}
		}()
	}

	// A registering node's envelopes carry no handle until its login response
	// has been sent (spec §5.3: "empty only on the very first ... of a
	// registration, before an ID exists"), so subscription happens lazily,
	// keyed off whatever the client's own envelopes say, rather than once at
	// the top from the handshake-time nodeID alone — which would never fire
	// for a brand new node in this session at all.
	var subscribedPeerID string
	var updates chan struct{}
	// ownChannel is the channel this session created, kept after `updates` is
	// cleared on seeing it closed. CreateNotificationChannel closes and
	// replaces any existing channel for a peer id, so a newer connection from
	// the same node takes over; the deferred cleanup below must then release
	// only this session's own channel, never the newer one's. Whether this
	// session's select loop happens to see its channel closed before it sees
	// its stream end cannot decide that: a superseded session sees both at
	// once, and used to close its successor's channel, leaving that node
	// without pushes (TestASupersededSessionNeverClosesItsSuccessorsNotificationChannel).
	var ownChannel chan struct{}
	subscribeOnce := func(handle []byte) {
		if s.updates == nil || ownChannel != nil || len(handle) == 0 {
			return
		}
		p, err := s.peers.GetPeerByPeerPubKey(ctx, string(handle))
		if err != nil {
			// Self-heals on the next envelope; logged at Debug because the
			// ordinary registration flow hits this exactly zero times (the
			// login request itself carries no handle at all, so the first
			// call this ever reaches with a non-empty one already has a row).
			log.WithContext(ctx).Debugf("karst: no peer row for %x yet, not subscribing to updates: %v", handle, err)
			return
		}
		subscribedPeerID = p.ID
		updates = s.updates.CreateNotificationChannel(ctx, subscribedPeerID)
		ownChannel = updates
	}
	subscribeOnce(nodeID)
	registered = true
	endSpan(handshakeSpan, nil)
	// The rest of the session is not part of the handshake span — a push
	// span created hours into a long-lived connection must not nest under a
	// parent that ended when the connection was still seconds old.
	ctx = stream.Context()
	if s.updates != nil {
		defer func() {
			if ownChannel != nil {
				releaseNotificationChannel(context.WithoutCancel(ctx), s.updates, subscribedPeerID, ownChannel)
			}
		}()
	}

	// A reader goroutine that only ever calls Recv, so stream.Send — called
	// below for both ordinary responses and unprompted pushes — has exactly
	// one caller and never needs its own lock. This is the minimal shape that
	// satisfies "stream.Send is not safe for concurrent goroutines": a writer
	// goroutine would have been one more goroutine than the invariant needs.
	type recvResult struct {
		msg *proto.KarstClientMessage
		err error
	}
	recv := make(chan recvResult, 1)
	go func() {
		for {
			msg, err := stream.Recv()
			recv <- recvResult{msg: msg, err: err}
			if err != nil {
				return
			}
		}
	}()

	maxSilence := s.maxSilence
	if maxSilence == 0 {
		maxSilence = defaultMaxSilence
	}
	silence := time.NewTimer(maxSilence)
	defer silence.Stop()

	for {
		select {
		case <-silence.C:
			if len(recv) > 0 {
				// Not silent: this server was too busy to read it.
				silence.Reset(maxSilence)
				continue
			}
			return status.Error(codes.DeadlineExceeded, "no request from this node for too long")
		case <-heartbeat:
			touchCtx, cancel := context.WithTimeout(context.Background(), sessionHeartbeatTimeout)
			err := s.ha.Touch(touchCtx, identityKey, token)
			cancel()
			if err != nil {
				log.WithContext(ctx).WithError(err).Warn("karst: HA session heartbeat failed")
			}
		case <-sessionCtx.Done():
			// Only reachable via eviction above — ctx's own cancellation
			// (the client hanging up) surfaces through recv's io.EOF instead,
			// since the reader goroutine is what is actually blocked on the
			// stream.
			return status.Error(codes.Aborted, "a newer session for this node identity superseded this connection")
		case r := <-recv:
			if r.err != nil {
				return r.err // includes io.EOF for a clean client hangup
			}
			silence.Reset(maxSilence)
			msg := r.msg
			if s.sessions != nil {
				if err := s.sessions.Touched(ctx, sessionID); err != nil {
					log.WithContext(ctx).Debugf("karst: advancing session for %x: %v", nodeID, err)
				}
			}
			if msg.GetInit() != nil {
				// Re-handshaking mid-stream would reset the sequence counters
				// under a key the peer has already used.
				return status.Error(codes.InvalidArgument, "channel already established")
			}
			env := msg.GetEnvelope()
			if env == nil {
				return status.Error(codes.InvalidArgument, "empty message")
			}
			subscribeOnce(env.GetNodeId())

			payload, err := ch.Open(env)
			if err != nil {
				// A failure here is not a lost packet — the stream is ordered
				// and authenticated, so this means tampering or a bug. Ending
				// the stream is the correct response; there is no recovery
				// that does not weaken the channel.
				log.WithContext(ctx).Warnf("karst: envelope from %x rejected: %v", nodeID, err)
				return status.Error(codes.Unauthenticated, "envelope rejected")
			}
			openSession(env.GetNodeId(), false)

			resp, err := s.handler.Handle(ctx, nodeID, identity, payload)
			if err != nil {
				if st, ok := status.FromError(err); ok {
					return st.Err()
				}
				if nbErr, ok := nbstatus.FromError(err); ok {
					return status.Error(nbStatusCode(nbErr.Type()), nbErr.Error())
				}
				log.WithContext(ctx).Errorf("karst: handler: %v", err)
				return status.Error(codes.Internal, "request failed")
			}
			if resp == nil {
				continue // one-way message; nothing to send back
			}

			out, err := ch.Seal(nodeID, resp)
			if err != nil {
				return status.Error(codes.Internal, "response sealing failed")
			}
			if err := stream.Send(&proto.KarstServerMessage{
				Msg: &proto.KarstServerMessage_Envelope{Envelope: out},
			}); err != nil {
				return err
			}

		case _, ok := <-updates:
			if !ok {
				// CreateNotificationChannel closes and replaces any existing channel for
				// the same peer id, which fires this when a second
				// connection from the same node supersedes this one's
				// registration. Stop selecting on a closed channel and
				// disclaim ownership, so the deferred cleanup above does not
				// close the other session's replacement channel. Nothing
				// was pushed, so neither the span nor the histogram below
				// fires for this branch — recording either here would be
				// the double-count §6 of the observability plan explicitly
				// calls out to guard against.
				updates = nil
				continue
			}
			// karst.netmap.push (§3.4 item 1) and
			// management.karst.netmap.push.duration.ms share one
			// start time and one outcome so they can never disagree about
			// what "the push" means — see RecordNetmapPushDuration's own
			// comment on why pushCtx (carrying this span) is what gets
			// passed to it.
			pushCtx, pushSpan := tracer.Start(ctx, "karst.netmap.push")
			pushStart := time.Now()
			out, sealErr := ch.Seal(nodeID, []byte{KindPush})
			var sendErr error
			if sealErr == nil {
				sendErr = stream.Send(&proto.KarstServerMessage{
					Msg: &proto.KarstServerMessage_Envelope{Envelope: out},
				})
			}
			pushErr := sealErr
			if pushErr == nil {
				pushErr = sendErr
			}
			endSpan(pushSpan, pushErr)
			s.metrics.RecordNetmapPushDuration(pushCtx, netmapPushTriggerUnknown, time.Since(pushStart))
			if sealErr != nil {
				return status.Error(codes.Internal, "push sealing failed")
			}
			if sendErr != nil {
				return sendErr
			}
		}
	}
}

// sessionIdentityKey is safe for both PostgreSQL text and its B-tree primary
// key. ML-DSA public keys are several kilobytes (and arbitrary bytes), which
// exceeds Postgres's 2704-byte indexed-value limit even when base64 encoded.
// SHA-256 is a fixed-width collision-resistant identity commitment; collision
// would be a cryptographic break, not a way to bypass eviction.
func sessionIdentityKey(identity []byte) string {
	digest := sha256.Sum256(identity)
	return hex.EncodeToString(digest[:])
}

// sessionCloseTimeout bounds the write that records a disconnect. It runs on a
// context detached from the dead stream's, so without a deadline a stalled
// database would hold the goroutine for that connection open indefinitely.
const sessionCloseTimeout = 5 * time.Second

// defaultMaxSilence is how long a node may make no request before its session
// is closed. karstd makes one every 60 seconds at most, and may spend another
// 30 on one that fails, so this allows for one lost request.
const defaultMaxSilence = 3 * time.Minute

const (
	sessionHeartbeatInterval = 30 * time.Second
	sessionHeartbeatTimeout  = 5 * time.Second
)

// clientAddr reports the address gRPC says the stream came from, or "" when
// the transport does not supply one — an in-process pipe in a test, for
// instance. See node.DeviceSession for what this address does and does not
// mean behind a proxy.
func clientAddr(ctx context.Context) string {
	if p, ok := peer.FromContext(ctx); ok && p.Addr != nil {
		return p.Addr.String()
	}
	return ""
}

// Client is the node side of the stream. It lives here rather than in the Rust
// node because the Go side needs it for tests, and having one reference
// implementation of the sequencing keeps the two from drifting.
type Client struct {
	stream proto.KarstControlService_SessionClient
	ch     *channel.Channel
	nodeID []byte
}

var ErrHandshake = errors.New("control: handshake failed")

// Dial completes the handshake on an already-open stream.
func Dial(stream proto.KarstControlService_SessionClient, pins channel.ServerPins, verifier channel.Verifier, nodeID []byte, signer channel.Signer, presentIdentity bool) (*Client, error) {
	msg, err := stream.Recv()
	if err != nil {
		return nil, fmt.Errorf("%w: receiving hello: %w", ErrHandshake, err)
	}
	hello := msg.GetHello()
	if hello == nil {
		return nil, fmt.Errorf("%w: first server message was not ChannelHello", ErrHandshake)
	}

	init, ch, err := channel.Initiate(hello, pins, verifier, nodeID, signer, presentIdentity)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrHandshake, err)
	}
	if err := stream.Send(&proto.KarstClientMessage{
		Msg: &proto.KarstClientMessage_Init{Init: init},
	}); err != nil {
		return nil, fmt.Errorf("%w: sending init: %w", ErrHandshake, err)
	}
	return &Client{stream: stream, ch: ch, nodeID: nodeID}, nil
}

// Request sends one payload and waits for its response.
func (c *Client) Request(payload []byte) ([]byte, error) {
	env, err := c.ch.Seal(c.nodeID, payload)
	if err != nil {
		return nil, err
	}
	if err := c.stream.Send(&proto.KarstClientMessage{
		Msg: &proto.KarstClientMessage_Envelope{Envelope: env},
	}); err != nil {
		return nil, err
	}
	msg, err := c.stream.Recv()
	if err != nil {
		return nil, err
	}
	in := msg.GetEnvelope()
	if in == nil {
		return nil, errors.New("control: expected an envelope")
	}
	return c.ch.Open(in)
}

// CloseSend signals no more requests.
func (c *Client) CloseSend() error { return c.stream.CloseSend() }

// SetNodeID adopts the handle a login response assigned, for the requests
// that follow on the same connection, as karstd's transport does after
// registering (spec §5.3).
func (c *Client) SetNodeID(nodeID []byte) { c.nodeID = nodeID }

// notificationChannelReleaser is implemented by update_channel's
// PeersUpdateManager: it closes a peer's notification channel only if it is
// still the given one.
type notificationChannelReleaser interface {
	CloseNotificationChannelIfCurrent(ctx context.Context, peerID string, ch chan struct{}) bool
}

// releaseNotificationChannel closes this session's own notification channel
// for peerID, and nothing a newer session has put in its place. An updates
// manager that cannot compare channels is closed only if the channel is
// still the session's, as far as an unlocked check can tell: no worse than
// before this existed.
func releaseNotificationChannel(ctx context.Context, updates network_map.PeersUpdateManager, peerID string, mine chan struct{}) {
	if r, ok := updates.(notificationChannelReleaser); ok {
		r.CloseNotificationChannelIfCurrent(ctx, peerID, mine)
		return
	}
	select {
	case _, open := <-mine:
		if !open {
			return // replaced: the channel is the newer session's now
		}
	default:
	}
	updates.CloseChannel(ctx, peerID)
}
