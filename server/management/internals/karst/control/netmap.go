// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	pb "google.golang.org/protobuf/proto"

	nbdns "github.com/netbirdio/netbird/dns"
	"github.com/netbirdio/netbird/management/internals/karst/bedrock"
	"github.com/netbirdio/netbird/management/internals/karst/compat"
	"github.com/netbirdio/netbird/management/internals/karst/ephemeralanchor"
	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/estavelleservice"
	"github.com/netbirdio/netbird/management/internals/karst/metrichistory"
	"github.com/netbirdio/netbird/management/internals/karst/node"
	"github.com/netbirdio/netbird/management/internals/karst/policy"
	"github.com/netbirdio/netbird/management/internals/karst/psk"
	"github.com/netbirdio/netbird/management/internals/karst/regionallow"
	"github.com/netbirdio/netbird/management/internals/karst/routetelemetry"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/management/server/types"
	nbroute "github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// PeerLister is the slice of the forked account manager the netmap needs:
// which peers a given peer may talk to. Narrow for the same reason
// PeerLoginer is.
type PeerLister interface {
	GetPeersFromAccount(ctx context.Context, accountID, peerID, userID string) ([]*nbpeer.Peer, error)
	GetAccountIDForPeerKey(ctx context.Context, peerKey string) (string, error)
	GetPeerByPeerPubKey(ctx context.Context, peerKey string) (*nbpeer.Peer, error)

	// AccountPrefixes returns the prefix lengths of the account's overlay
	// networks: the IPv4 subnet (a /16 out of 100.64.0.0/10) and the IPv6 ULA
	// (a /64).
	//
	// The node needs these to bring its interface up. A peer's address is
	// stored bare, and an address assigned without a prefix is a /32: the
	// interface comes up, the node has an address, and no peer is on-link, so
	// nothing routes and every packet is dropped before it reaches the tunnel.
	// The symptom looks like a handshake failure and is not one.
	AccountPrefixes(ctx context.Context, accountID string) (v4 uint8, v6 uint8, err error)
}

// NetmapHandler answers KarstNetmapRequest.
//
// This is the point at which ADR-0011 stops being an argument and starts being
// load-bearing: the response carries a per-pair PSK for every peer, so a
// netmap in plaintext would hand every PSK in the network to anything
// terminating TLS in front of the server.
type NetmapHandler struct {
	// HeldAvens, when set, keeps an Aven version replacement's new instance
	// out of other nodes' route offers until it is admitted (#687).
	HeldAvens heldAvenCandidates
	// HomeMoved, when set, is called with a node's account when the home
	// Estavelle it reports differs from the one recorded for it: every peer's
	// netmap names that home, and until a peer re-fetches it sends to the
	// relay the node left (#684). Production wires the account push.
	HomeMoved func(accountID string)
	// Metrics counts requests reporting a home Estavelle that is no longer
	// registered (#691). Nil-safe.
	Metrics *telemetry.KarstMetrics
	// ComplianceIngestion advertises schema 1 only when its handler/store are wired.
	ComplianceIngestion bool
	// CompliancePermit advertises compliance_permit_schema 1 only when
	// PermitHandler is wired -- independent of ComplianceIngestion, which it
	// neither implies nor depends on either direction (PermitHandler's own
	// doc comment). A present schema 1 means the server will *serve* a
	// structurally valid snapshot, never that any guardrail is configured.
	CompliancePermit bool
	// CompliancePolicyRevision, when set, supplies the real revision to
	// advertise alongside CompliancePermit instead of
	// UnconfiguredComplianceRevision -- for a caller that has wired
	// PermitHandler.Draft to an actual source and needs the netmap to
	// advertise the matching revision, not the hardcoded default every other
	// production deployment still gets. nil preserves today's exact
	// behavior. An empty string return (not an error) also falls back to
	// UnconfiguredComplianceRevision, the same way PermitHandler's own Draft
	// callback treats an empty TenantID as "nothing configured."
	CompliancePolicyRevision func(ctx context.Context, tenantID string) (string, error)
	Nodes                    *node.Store
	Peers                    PeerLister
	PSK                      *psk.Deriver
	// Epoch is the current PSK rotation epoch (CurrentEpoch's pure function of
	// the clock). Atomic because an EpochScheduler goroutine keeps it live for
	// the life of the process (epoch.go) while every netmap build reads it
	// concurrently — a plain field here was the bug epoch.go's own doc comment
	// explains. Zero-value is usable (epoch 0, "before Karst's own epoch": the
	// scheduler's first tick, run synchronously by bootstrap.Install before
	// this handler serves any request, corrects it immediately).
	Epoch   atomic.Uint32
	DNSZone string
	// DNS projects the account DNS settings into the smaller resolver contract
	// Karst nodes consume. Keeping this narrow prevents the control handler from
	// acquiring ownership of the management server's DNS storage.
	DNS interface {
		GetAccount(context.Context, string) (*types.Account, error)
	}
	// Routes supplies the inherited per-peer effective network map. That layer
	// already applies distribution groups, route ACLs, and HA gateway choice;
	// rebuilding those rules here would create two authorization systems.
	Routes interface {
		GetNetworkMap(context.Context, string) (*types.NetworkMap, error)
	}

	// Bedrock is the account's network-lock log, or nil where Bedrock is not
	// configured.
	//
	// The head is what travels in the netmap; the entries go on their own
	// request, so a netmap does not grow by the size of a chain. State is read
	// to decide whether the *requesting* node is covered — see §"the netmap is
	// not free" in Handle.
	Bedrock interface {
		Head(ctx context.Context, accountID string) ([]byte, uint64, error)
		State(ctx context.Context, accountID string) (*bedrock.State, error)
	}
	// BedrockMode reports the operator-selected enforcement level. Nil means
	// off. It is advertised, never imposed: a node takes the stronger of this
	// and its own configured floor, so a compromised server can raise
	// enforcement but not lower it (ADR-0006's rule, applied to the network
	// lock).
	BedrockMode interface {
		Mode(ctx context.Context, accountID string) proto.KarstBedrockMode
	}

	// RegionAllow is ADR-0045 §4c's deployment-wide region allowlist store,
	// and §4b's anchor-RTT histogram sink. Nil means the deployment has not
	// configured one — the projected KarstAllowedRegions is then absent, not
	// a permissive "every region", matching the fail-closed default
	// regionallow.go's own doc comment describes; an absent allowlist also
	// means every reported KarstAnchorRtt entry is rejected by
	// recordAnchorRTT below, since nothing is allowlisted to validate against.
	// Deployment-wide rather than account-scoped, so unlike every other store
	// here these methods take no accountID.
	RegionAllow interface {
		AllowedRegions(ctx context.Context) (regionallow.Document, error)
		RecordAnchorRTT(ctx context.Context, provider, region string, rttMs uint32) error
	}

	// EphemeralAnchors is ADR-0045 §4d's admin-maintained ephemeral-anchor
	// list and duty-cycle schedule store, and its RTT-histogram sink. Nil
	// means the deployment has not configured one — the projected
	// KarstEphemeralAnchors is then absent, matching the fail-closed
	// default RegionAllow's own doc comment describes for KarstAllowedRegions;
	// an absent (or empty) anchor list also means every reported
	// KarstEphemeralAnchorRtt entry is rejected by recordEphemeralAnchorRTT
	// below. Deployment-wide, not account-scoped, same as RegionAllow.
	EphemeralAnchors interface {
		Anchors(ctx context.Context) ([]ephemeralanchor.AnchorEntry, error)
		Schedule(ctx context.Context) (windowPeriodSeconds, dutyCycleSeconds uint32, err error)
		RecordEphemeralAnchorRTT(ctx context.Context, label string, rttMs uint32) error
	}

	// RouteTelemetry is issues #281 and #371's account-scoped,
	// latest-snapshot-only sink for per-route egress and ingress
	// byte/packet counts self-reported by each route's current gateway.
	// Nil means the deployment has not configured one — every
	// KarstRouteObservation is then silently dropped, the same "nil
	// store, no-op" posture every other optional store on this handler
	// already has.
	// History, when set, also keeps each aven report's CPU, memory and
	// egress-byte counter as a time series (ADR-0079), keyed by route id.
	History HistoryRecorder

	RouteTelemetry interface {
		RecordRouteBytes(ctx context.Context, accountID, routeID string, report routetelemetry.RouteReport) error
	}

	// TrafficAudit records which nodes are Avens and names the account their
	// usage reports belong to (ADR-0082). Nil offers no reporting.
	TrafficAudit interface {
		OfferAven(ctx context.Context, nodeID, account string) (string, error)
	}

	// Estavelles is the authenticated Ponor registry. Entries are static at this
	// boundary until relay administration is moved into the control database.
	RelayServices interface {
		Netmap(context.Context) (bool, []*proto.KarstEstavelle, error)
		Publication(context.Context) (estavelleservice.Publication, error)
	}
	Estavelles []*proto.KarstEstavelle
	RelayStore interface {
		NetmapRelays(context.Context) ([]*proto.KarstEstavelle, error)
	}

	// Policy is the ACL document to compile a per-node filter from (§4.3).
	//
	// A nil Policy means no rules, which compiles to an empty filter and so to
	// DEFAULT DENY. That is the safe direction: a server that has not yet
	// loaded a policy denies traffic rather than permitting all of it, and the
	// symptom is a network that does not work rather than one that works too
	// well.
	Policy      *policy.Document
	PolicyStore interface {
		Current(context.Context) (*policy.Version, error)
	}
	policyCacheMu sync.RWMutex
	policyCache   map[policyCacheKey]*policy.Document
}

// refuseIfUncovered declines to serve a netmap to a node the Bedrock log does
// not cover, when the aquifer is enforcing.
//
// Only under `enforcing`. Under `advisory` the whole point is that an operator
// can see what enforcement *would* do without anything being cut off, and a
// server that refused netmaps in advisory mode would cut them off — which is
// the one thing that mode exists to avoid.
//
// A node that is refused here is not stuck: it keeps polling, and the moment an
// authority countersigns it the next poll succeeds. That is the ordinary
// enroll-then-countersign order, and it costs the node a poll interval rather
// than a re-enrollment.
func (h *NetmapHandler) refuseIfUncovered(ctx context.Context, accountID, self string) error {
	if h.Bedrock == nil || h.BedrockMode == nil {
		return nil
	}
	if h.BedrockMode.Mode(ctx, accountID) != proto.KarstBedrockMode_KARST_BEDROCK_MODE_ENFORCING {
		return nil
	}

	state, err := h.Bedrock.State(ctx, accountID)
	if err != nil {
		if errors.Is(err, bedrock.ErrNoLog) {
			// Enforcing with no log covers nobody. Refusing every node in the
			// account is the correct reading and a severe one, so it is worth
			// being explicit: an operator cannot reach `enforcing` without a
			// log except by editing the database.
			return status.Error(codes.PermissionDenied,
				"KARST_BEDROCK_APPROVAL_REQUIRED: bedrock enforcement is on but this account has no log, so no node is covered")
		}
		return fmt.Errorf("bedrock state: %w", err)
	}
	if state.Disabled {
		return nil
	}

	identity, err := h.Nodes.Get(self)
	if err != nil {
		return status.Error(codes.NotFound, "node is not registered")
	}
	keys := bedrock.PeerKeys{
		KemPublicKey: identity.KemPublicKey,
	}
	if !state.IsCovered(self, keys, time.Now().UTC().Unix()) {
		return status.Error(codes.PermissionDenied,
			"KARST_BEDROCK_APPROVAL_REQUIRED: this node is not countersigned by the Bedrock log, and the aquifer is enforcing; "+
				"an authority must countersign its handle and static keys")
	}
	return nil
}

// expiredNetmapWarnEvery bounds warnIfLoginExpired to one line per node per
// interval: an expired node keeps polling at its normal cadence.
const expiredNetmapWarnEvery = time.Hour

// expiredNetmapWarned maps a node handle to when it was last warned about.
var expiredNetmapWarned sync.Map

// warnIfLoginExpired records that a login-expired node is still polling.
//
// Such a node is served a netmap as usual, but the account's netmap builder
// leaves it out of every other peer's map, and it reaches none of them: its
// own tunnel stays up and nothing on the device reports an error. That is
// what "the device lost its enrollment" looks like from the outside, and
// without this line nothing on the server records it while it is happening.
func warnIfLoginExpired(self string, p *nbpeer.Peer) {
	if p == nil || p.Status == nil || !p.Status.LoginExpired {
		expiredNetmapWarned.Delete(self)
		return
	}
	now := time.Now()
	if last, ok := expiredNetmapWarned.Load(self); ok && now.Sub(last.(time.Time)) < expiredNetmapWarnEvery {
		return
	}
	expiredNetmapWarned.Store(self, now)
	log.WithFields(log.Fields{
		"node":                     self,
		"peer_id":                  p.ID,
		"peer_name":                p.Name,
		"owner":                    p.UserID,
		"last_login":               p.GetLastLogin().UTC().Format(time.RFC3339),
		"login_expiration_enabled": p.LoginExpirationEnabled,
	}).Warn("login-expired Karst node is still polling for a netmap; peers no longer see it")
}

// policyCacheKey identifies an immutable stored revision. Policy versions are
// append-only per account, so a parsed document can be shared safely across
// netmap refreshes without delaying a newly written revision.
type policyCacheKey struct {
	accountID string
	version   uint64
}

const maxCachedPolicyDocuments = 128

// Handle implements Handler.
func (h *NetmapHandler) Handle(ctx context.Context, _, identity, payload []byte) ([]byte, error) {
	req := &proto.KarstNetmapRequest{}
	if err := pb.Unmarshal(payload, req); err != nil {
		return nil, status.Error(codes.InvalidArgument, "malformed netmap request")
	}

	// Derived from the authenticated identity, never from the request. A node
	// cannot ask for another node's netmap, and so cannot ask for PSKs it has
	// no business holding.
	self := node.Handle(identity)

	// §9.1's report, from the node that measured it. Recorded before the
	// response is assembled so that a node whose relay just moved sees its own
	// change reflected in the version it is handed, rather than one poll later.
	//
	// A malformed value is refused rather than ignored. Ignoring it would leave
	// the node believing it had published a relay while every peer kept dialing
	// the old one — an unreachable node with nothing anywhere saying why.
	homeMoved, err := h.Nodes.RecordHomeEstavelle(self, req.GetHomeEstavelle())
	if err != nil {
		if errors.Is(err, node.ErrBadHomeEstavelle) {
			return nil, status.Error(codes.InvalidArgument, "malformed home estavelle id")
		}
		return nil, fmt.Errorf("record home relay: %w", err)
	}
	// `karst_control.proto`'s `KarstNetmapRequest.candidates` — this node's
	// own current AVEN candidate list, recorded the same way `home_relay`
	// just above is, for the same reason: redistributed to this node's
	// peers below as `KarstNetmapPeer.candidates`, closing the gap where a
	// `CallMeMaybe` (and so every candidate it would have carried,
	// including a peer's own local/LAN address) never ships at all once
	// the relay itself is unreachable.
	if err := h.Nodes.SetCandidates(self, req.GetCandidates()); err != nil {
		return nil, fmt.Errorf("record candidates: %w", err)
	}
	accountID, err := h.Peers.GetAccountIDForPeerKey(ctx, self)
	if err != nil {
		return nil, status.Error(codes.NotFound, "node is not registered")
	}
	if homeMoved && h.HomeMoved != nil {
		h.HomeMoved(accountID)
	}
	// #683: read before anything the netmap carries, so the generation this
	// response is recorded at never claims a change it was built without.
	generation, generationErr := h.Nodes.CurrentNetmapGeneration(ctx, accountID)
	if generationErr != nil {
		log.WithContext(ctx).Warnf("karst: netmap generation for account %s: %v", accountID, generationErr)
	}

	// **A netmap is not free to hand out.** It carries every peer's handle,
	// data-plane keys, addresses and endpoints, and a per-pair PSK for each one
	// — so serving it to a node the log does not cover leaks the shape of the
	// whole network, and its PSKs, to whoever presented a setup key.
	//
	// The node-side filter (bedrock-v1.md §6) is what carries the security
	// property, and it is unchanged: this server may be compromised, so nothing
	// here is trusted by anyone. This is the *disclosure* half — a
	// non-compromised server declining to hand out what an uncovered node has
	// no use for, since every peer would refuse it anyway.
	if err := h.refuseIfUncovered(ctx, accountID, self); err != nil {
		return nil, err
	}

	selfPeer, err := h.Peers.GetPeerByPeerPubKey(ctx, self)
	if err != nil {
		return nil, status.Error(codes.NotFound, "node is not registered")
	}
	warnIfLoginExpired(self, selfPeer)
	// Software telemetry is independent of compliance collection and applies to
	// gateway and desktop/mobile agents alike. Never let advisory metadata deny
	// a netmap; invalid input must not refresh an older observation's timestamp.
	if report := req.GetSoftware(); report != nil {
		if err := h.Nodes.RecordSoftware(ctx, self, node.SoftwareIdentity{
			Version: report.GetVersion(), Revision: report.GetRevision(), ArtifactID: report.GetArtifactId(),
		}, time.Now().UTC()); err != nil {
			log.WithError(err).WithField("node", self).Warn("record Karst software observation")
		}
	}
	if err := h.Nodes.SetEstavelleLifecycleSchema(ctx, self, req.GetEstavelleLifecycleSchema()); err != nil {
		return nil, fmt.Errorf("record Relay lifecycle capability: %w", err)
	}
	// Recorded unconditionally, mirroring SetEstavelleLifecycleSchema just
	// above, so a current value is on record for every agent -- not only
	// ones that happen to trigger the gated FailedPrecondition check
	// further down for a destination-scoped filter rule. A rollout plan's
	// cross-component compatibility preview (ADR-0066) depends on this
	// being queryable without a live netmap round trip.
	if err := h.Nodes.SetAvenIngressSchema(ctx, self, req.GetAvenIngressSchema()); err != nil {
		return nil, fmt.Errorf("record Gateway ingress capability: %w", err)
	}
	// Recorded unconditionally, mirroring SetAvenIngressSchema just
	// above, for the same ADR-0066 fleet-compatibility-preview reason.
	if err := h.Nodes.SetDnsZoneAffinitySchema(ctx, self, req.GetDnsZoneAffinitySchema()); err != nil {
		return nil, fmt.Errorf("record DNS zone affinity capability: %w", err)
	}
	// Recorded unconditionally, mirroring SetDnsZoneAffinitySchema just
	// above, for the same ADR-0066 fleet-compatibility-preview reason --
	// ADR-0074's exit_availability_schema has no FailedPrecondition gate of
	// its own (a node that hasn't declared it simply never receives an
	// offline exit offer), so without this call its adoption would be
	// invisible outside a live netmap round trip.
	if err := h.Nodes.SetExitAvailabilitySchema(ctx, self, req.GetExitAvailabilitySchema()); err != nil {
		return nil, fmt.Errorf("record exit availability capability: %w", err)
	}
	if h.RelayServices != nil {
		publication, err := h.RelayServices.Publication(estavelleservice.WithAccount(ctx, accountID))
		if err != nil {
			return nil, fmt.Errorf("load Relay publication compatibility: %w", err)
		}
		if publication.Mode == "services" && publication.SchemaVersion >= 2 && req.GetEstavelleLifecycleSchema() != node.RequiredEstavelleLifecycleSchema {
			h.recordControlCheck(ctx, self, node.ControlCheck{Status: "incompatible", Capability: compat.CapabilityEstavelleLifecycleSchema, RequiredSchema: node.RequiredEstavelleLifecycleSchema, ReportedSchema: req.GetEstavelleLifecycleSchema()})
			return nil, status.Error(codes.FailedPrecondition, "Relay lifecycle schema 1 is required by this account; upgrade the agent before using service modes")
		}
	}
	peers, err := h.Peers.GetPeersFromAccount(ctx, accountID, selfPeer.ID, selfPeer.UserID)
	if err != nil {
		return nil, fmt.Errorf("list peers: %w", err)
	}
	// A report is only meaningful for another peer in the reporting node's
	// account. Without this check a malicious or stale client could create
	// arbitrary handles in the global observation table and leak them through
	// posture aggregation. Telemetry remains advisory: bad input is logged and
	// ignored, never allowed to deny the node its netmap.
	knownPeers := make(map[string]struct{}, len(peers))
	for _, p := range peers {
		if p.Key != self {
			knownPeers[p.Key] = struct{}{}
		}
	}
	observations := make([]node.SessionObservation, 0, len(req.GetSessions()))
	for _, report := range req.GetSessions() {
		peerHandle := string(report.GetPeerId())
		if _, ok := knownPeers[peerHandle]; !ok {
			log.WithFields(log.Fields{"node": self, "peer": peerHandle}).Warn("ignore Karst session observation for unauthorized peer")
			continue
		}
		observations = append(observations, node.SessionObservation{
			PeerHandle: peerHandle, Path: report.GetPath(),
			Endpoint: report.GetEndpoint(), LatticeOnly: report.GetLatticeOnly(), PSKEpoch: report.GetPskEpoch(),
			Suite: report.GetSuite(), TxBytes: report.GetTxBytes(), RxBytes: report.GetRxBytes(),
		})
	}
	// An absent repeated field is indistinguishable from an empty one in proto3.
	// Preserve the last report for pre-upgrade nodes rather than treating their
	// first old-client poll as a deletion of useful, explicitly timestamped data.
	if len(observations) > 0 {
		if err := h.Nodes.ReplaceSessionObservations(self, observations); err != nil {
			// Session telemetry is advisory. Losing a netmap over a failed
			// observation write turns monitoring pressure into a connectivity
			// outage, and a database failure is not a client protocol error.
			log.WithError(err).WithField("node", self).Warn("record Karst session observations")
		}
	}

	// ADR-0045 §4b. Like sessions above, this is advisory telemetry: a
	// failure to record never denies the node its netmap.
	h.recordAnchorRTT(ctx, self, req.GetAnchorRtt())

	// ADR-0045 §4d, the identical advisory-telemetry posture as anchor_rtt
	// above.
	h.recordEphemeralAnchorRTT(ctx, self, req.GetEphemeralAnchorRtt())

	handles := make([]string, 0, len(peers))
	for _, p := range peers {
		if p.Key == self {
			continue
		}
		handles = append(handles, p.Key)
	}
	keys, err := h.Nodes.GetMany(handles)
	if err != nil {
		return nil, fmt.Errorf("peer keys: %w", err)
	}

	// The prefix lengths the node's interface needs. Fetched rather than
	// assumed: hard-coding /16 and /64 would be right today and silently wrong
	// the day an account is allocated differently.
	v4Bits, v6Bits, err := h.Peers.AccountPrefixes(ctx, accountID)
	if err != nil {
		// Deliberately fatal. Falling back to a bare address would hand the node
		// a /32, which brings the interface up with no peer on-link — a network
		// where nothing routes and the symptom looks like a handshake failure.
		return nil, fmt.Errorf("account prefixes: %w", err)
	}

	// h.Estavelles is the fallback documented above: it applies only when the
	// account-scoped store has nothing of its own, not whenever a store
	// happens to be configured. RelayStore is always non-nil in a real
	// deployment, so treating its presence alone as the switch would make
	// the static, file/env-configured list permanently unreachable --
	// exactly the accounts it exists to serve.
	var relays []*proto.KarstEstavelle
	servicePublication := false
	if h.RelayServices != nil {
		servicePublication, relays, err = h.RelayServices.Netmap(estavelleservice.WithAccount(ctx, accountID))
		if err != nil {
			return nil, fmt.Errorf("load Relay services: %w", err)
		}
	}
	if !servicePublication {
		relays = h.Estavelles
		if h.RelayStore != nil {
			stored, err := h.RelayStore.NetmapRelays(estavellereg.WithAccount(ctx, accountID))
			if err != nil {
				return nil, fmt.Errorf("load relays: %w", err)
			}
			if len(stored) > 0 {
				relays = stored
			}
		}
	}
	// The account's registry, before the per-device access filter below:
	// a peer's home is checked against what the account has, not against
	// what this node may itself use. A home missing from it is a relay that
	// was replaced or withdrawn while the peer that reported it was offline,
	// or since; sending it on would have every peer dial a dead relay (#691).
	registered := make(map[string]bool, len(relays))
	for _, relay := range relays {
		registered[string(relay.GetEstavelleId())] = true
	}
	if home := req.GetHomeEstavelle(); len(home) > 0 && !registered[string(home)] {
		h.Metrics.RecordStaleHomeEstavelle(ctx, accountID)
	}
	if scoped, ok := h.RelayServices.(interface {
		FilterForPeer(context.Context, string, []*proto.KarstEstavelle) ([]*proto.KarstEstavelle, error)
	}); ok {
		relays, err = scoped.FilterForPeer(estavelleservice.WithAccount(ctx, accountID), selfPeer.ID, relays)
		if err != nil {
			return nil, fmt.Errorf("relay group access: %w", err)
		}
	}
	relays = gateRetiringEstavelles(relays, req.GetRetiringSchema())
	// Loaded once and reused for every peer below, rather than re-read per
	// peer: a rotation landing mid-response must not hand out a mix of old-
	// and new-epoch PSKs within what is supposed to be one consistent
	// netmap.
	epoch := h.Epoch.Load()
	resp := &proto.KarstNetmapResponse{
		PskEpoch:   epoch,
		NodeId:     []byte(self),
		Addresses:  addressesOf(selfPeer, v4Bits, v6Bits),
		DnsName:    selfPeer.DNSLabel,
		Estavelles: relays,
	}
	if h.ComplianceIngestion {
		resp.ComplianceIngestionSchema = 1
	}
	if h.CompliancePermit {
		resp.CompliancePermitSchema = 1
		// No prior wire message gives a node its own tenant_id/device_id, and
		// policy_revision is server state it has no other way to learn in
		// advance -- PermitHandler's own doc comment on why Draft is nil
		// today is why this is always UnconfiguredComplianceRevision for now.
		// If PermitHandler.Draft is ever wired to a real source, this must be
		// updated alongside it -- both read the same tenant's revision, and
		// a netmap advertising one revision while PermitHandler compiles
		// another would let a client validate a snapshot against the wrong
		// expectation.
		resp.ComplianceTenantId = accountID
		resp.ComplianceDeviceId = selfPeer.ID
		revision := UnconfiguredComplianceRevision
		if h.CompliancePolicyRevision != nil {
			r, err := h.CompliancePolicyRevision(ctx, accountID)
			if err != nil {
				return nil, fmt.Errorf("compliance policy revision: %w", err)
			}
			if r != "" {
				revision = r
			}
		}
		resp.CompliancePolicyRevision = revision
	}
	resp.DnsConfig, err = h.dnsConfig(ctx, accountID, selfPeer.ID)
	if err != nil {
		return nil, fmt.Errorf("project dns config: %w", err)
	}
	resp.AllowedRegions, err = h.allowedRegions(ctx)
	if err != nil {
		return nil, fmt.Errorf("project allowed regions: %w", err)
	}
	resp.EphemeralAnchors, err = h.ephemeralAnchors(ctx)
	if err != nil {
		return nil, fmt.Errorf("project ephemeral anchors: %w", err)
	}
	if h.Routes != nil {
		networkMap, routeErr := h.Routes.GetNetworkMap(ctx, selfPeer.ID)
		if routeErr != nil {
			return nil, fmt.Errorf("project routes: %w", routeErr)
		}
		if h.HeldAvens != nil {
			// A failed read fails the netmap rather than offering a new Aven
			// nothing has checked: the node keeps the netmap it has.
			held, heldErr := h.HeldAvens.HeldAvenCandidates(ctx, accountID)
			if heldErr != nil {
				return nil, fmt.Errorf("project routes: %w", heldErr)
			}
			networkMap.Routes = excludeHeldAvens(networkMap.Routes, self, held)
		}
		var offlineExitGroups map[nbroute.HAUniqueID]bool
		if h.Nodes != nil {
			// ADR-0074 (issue #629): only a node that declares it understands
			// KarstRouteOffer.aven_offline gets an exit route kept, flagged
			// offline, once every one of its candidates is. A node that
			// hasn't keeps today's behavior unchanged -- the route is
			// withdrawn entirely.
			keepOfflineExit := req.GetExitAvailabilitySchema() >= 1
			networkMap.Routes, offlineExitGroups, routeErr = excludeOfflineGateways(networkMap.Routes, self, h.Nodes, keepOfflineExit)
			if routeErr != nil {
				return nil, fmt.Errorf("project routes: %w", routeErr)
			}
		}
		var skipped []error
		resp.Routes, skipped = projectRouteOffers(networkMap, self, offlineExitGroups)
		withholdRouteNames(resp.Routes, req.GetRouteNameSchema())
		for _, err := range skipped {
			log.WithContext(ctx).Warnf("karst: leaving a route out of node %s's netmap: %v", self, err)
		}
		if h.Nodes != nil && req.GetRetiringSchema() >= 1 {
			if err := markRetiringCandidates(resp.Routes, h.Nodes); err != nil {
				return nil, fmt.Errorf("project routes: %w", err)
			}
		}
		// ADR-0068, the same discipline as the gateway_ingress_schema gate
		// below: a node that never declared dns_zone_affinity_schema >= 1
		// must never be sent a zone-scoped or pinned offer, which it would
		// otherwise silently misinterpret as an ordinary one.
		for _, offer := range resp.Routes {
			if offer.GetDnsZone() != "" || offer.GetPinnedEgressIp() != "" {
				if req.GetDnsZoneAffinitySchema() != node.RequiredDnsZoneAffinitySchema {
					h.recordControlCheck(ctx, self, node.ControlCheck{Status: "incompatible", Capability: compat.CapabilityDnsZoneAffinitySchema, RequiredSchema: node.RequiredDnsZoneAffinitySchema, ReportedSchema: req.GetDnsZoneAffinitySchema()})
					return nil, status.Error(codes.FailedPrecondition, "DNS-zone Gateway affinity requires dns_zone_affinity_schema 1; upgrade the agent")
				}
				resp.DnsZoneAffinitySchema = node.RequiredDnsZoneAffinitySchema
				break
			}
		}
	}

	// Issue #281. Advisory, like anchor-RTT above: a failure here never
	// costs the node its netmap. Validated against resp.Routes (the offers
	// this same response just computed), not a second fetch — self's
	// gateway role for a route_id cannot have changed since four lines
	// above computed it.
	h.recordRouteObservations(ctx, self, accountID, req.GetRouteObservations(), resp.Routes, req.GetResourceObservation())

	// `karst_control.proto`'s own comment on `KarstNetmapPeer.candidates`:
	// a server MUST NOT send it to a node declaring less than schema 1,
	// which would otherwise silently discard it as an unknown field
	// forever rather than falling back to anything else. Computed once —
	// it is this request's own declaration, not a per-peer fact.
	sendCandidates := req.GetCandidateDistributionSchema() >= 1

	for _, p := range peers {
		if p.Key == self {
			continue
		}
		id, ok := keys[p.Key]
		if !ok {
			// Registered as a peer but with no Karst data-plane keys on file:
			// a WireGuard-era row, or a registration that did not complete.
			// Shipping it would produce a peer no one can handshake with, and
			// a PSK for a pair that cannot use it.
			continue
		}

		entry := &proto.KarstNetmapPeer{
			NodeId:       []byte(p.Key),
			AllowedIps:   allowedIPsOf(p),
			DnsName:      p.DNSLabel,
			KemPublicKey: id.KemPublicKey,

			// Where to reach this peer when no direct path exists. Empty for a
			// peer holding no relay, which is a peer reachable only directly,
			// and for one whose reported relay is no longer registered: its
			// peers fall back to direct paths and their own discovery
			// instead of dialing a relay that is gone (#691).
			HomeEstavelle: registeredHome(id.HomeEstavelle, registered),
		}
		if sendCandidates {
			// This peer's own self-reported candidate list, redistributed —
			// see Identity.Candidates' own doc comment. Nil when that peer
			// has reported none, which produces an entry identical to one
			// from before this field existed. Covered by PeerDigest below
			// since 2026-10-31, so a peer whose only change is its
			// candidate list is now pushed via the delta mechanism too, not
			// only on a full fetch.
			entry.Candidates = id.CandidateList()
		}

		// The PSK is derived per (self, peer) pair and is the same value both
		// ends compute, because Pair sorts its arguments.
		k, err := h.PSK.Pair(self, p.Key, epoch)
		if err != nil {
			// A derivation failure must not silently downgrade the pair to the
			// all-zero fallback: that is a real security state (§2.6) reserved
			// for a node that genuinely has no PSK, and it is flagged as such
			// in the console. Manufacturing it here would hide a server bug as
			// a lattice-only session.
			return nil, fmt.Errorf("derive psk: %w", err)
		}
		entry.Psk = k.Bytes()

		// AVEN path discovery has its own pair key. Reusing the PHREATIC PSK
		// here would couple two independent authenticators and make a protocol
		// change in either one a cross-protocol key-reuse bug.
		disco, err := h.PSK.Disco(self, p.Key, epoch)
		if err != nil {
			return nil, fmt.Errorf("derive disco key: %w", err)
		}
		entry.DiscoKey = disco.Bytes()

		// And the previous epoch, because phreatic-v1.md §7.3 requires a
		// responder to accept n and n-1. Without it, a rotation leaves every
		// node unable to answer a peer that has not refetched yet — which §7.3
		// resolves by falling back to an all-zero PSK, so the visible symptom
		// is not an outage but a fleet-wide silent downgrade to lattice-only.
		if epoch > 0 {
			prev, err := h.PSK.Pair(self, p.Key, epoch-1)
			if err != nil {
				return nil, fmt.Errorf("derive previous psk: %w", err)
			}
			entry.PskPrevious = prev.Bytes()
		}

		resp.Peers = append(resp.Peers, entry)
	}

	// Stable order, so a node can compare two netmaps and so the version below
	// is a function of content rather than of map iteration order.
	sort.Slice(resp.Peers, func(i, j int) bool {
		return string(resp.Peers[i].NodeId) < string(resp.Peers[j].NodeId)
	})
	// The ACL-derived filters, compiled for this node alone — inbound and
	// outbound. Both are needed for §4.3's "enforced on both ends", and neither
	// is derivable from the other: Karst's ACLs are unidirectional grants, so a
	// node's inbound rules say nothing about what it may send.
	//
	// sshFilter is a third, independent gate (plans/phase-6/07-acl-gated-ssh.md
	// §3.1) — never merged into packet_filter — and sshFilterPresent carries
	// the nil-vs-empty distinction CompileSSH returns, since an absent "ssh"
	// block and one that grants nothing must not compile to the same wire
	// shape.
	compiled, err := h.compileFilter(policy.WithAccount(ctx, accountID), self, peers)
	if err != nil {
		return nil, err
	}
	for _, rule := range compiled.inbound {
		if len(rule.DstCidrs) != 0 {
			if req.GetAvenIngressSchema() != node.RequiredAvenIngressSchema {
				h.recordControlCheck(ctx, self, node.ControlCheck{Status: "incompatible", Capability: compat.CapabilityAvenIngressSchema, RequiredSchema: node.RequiredAvenIngressSchema, ReportedSchema: req.GetAvenIngressSchema()})
				return nil, status.Error(codes.FailedPrecondition, "Gateway destination-scoped ingress requires gateway_ingress_schema 1; upgrade the agent")
			}
			resp.AvenIngressSchema = node.RequiredAvenIngressSchema
		}
	}
	resp.PacketFilter = compiled.inbound
	resp.EgressFilter = compiled.outbound
	resp.SshFilter = compiled.ssh
	resp.SshFilterPresent = compiled.sshPresent
	h.offerTrafficAudit(ctx, self, accountID, resp, compiled)

	// The Bedrock log tip, so a node can tell whether the log it has verified
	// is the log the server is serving — bedrock-v1.md §5, layer 1. Absent when
	// the account has no log, which is the common case and not an error.
	if h.Bedrock != nil {
		hash, seq, err := h.Bedrock.Head(ctx, accountID)
		switch {
		case err == nil:
			mode := proto.KarstBedrockMode_KARST_BEDROCK_MODE_OFF
			if h.BedrockMode != nil {
				mode = h.BedrockMode.Mode(ctx, accountID)
			}
			resp.BedrockHead = &proto.KarstBedrockHead{Hash: hash, Seq: seq, Mode: mode}
		case errors.Is(err, bedrock.ErrNoLog):
		default:
			return nil, fmt.Errorf("bedrock head: %w", err)
		}
	}

	resp.Version = NetmapVersion(resp)

	// Recorded for an unchanged answer too: a node told "unchanged" holds
	// this very content. Advisory, like the observations above: a failure
	// costs only cutover confirmation, never the node its netmap.
	if generationErr == nil {
		if err := h.Nodes.RecordNetmapDelivery(ctx, self, generation, time.Now()); err != nil {
			log.WithContext(ctx).Warnf("karst: netmap delivery for %s: %v", self, err)
		}
	}

	// A delta, when the node told us what it holds.
	//
	// The node's digests are the server's memory: it keeps none of its own, so
	// two servers behind a load balancer answer identically and a restart
	// loses nothing. That is the property that would have been given up by
	// storing per-node history instead.
	if len(req.GetHolds()) > 0 {
		held := make(map[string]uint64, len(req.GetHolds()))
		for _, h := range req.GetHolds() {
			held[string(h.GetNodeId())] = h.GetDigest()
		}

		var changed []*proto.KarstNetmapPeer
		present := make(map[string]struct{}, len(resp.Peers))
		for _, p := range resp.Peers {
			id := string(p.GetNodeId())
			present[id] = struct{}{}
			if d, ok := held[id]; ok && d == PeerDigest(p, resp.GetPskEpoch()) {
				continue // the node already has this entry, unchanged
			}
			changed = append(changed, p)
		}

		var removed [][]byte
		for id := range held {
			if _, still := present[id]; !still {
				removed = append(removed, []byte(id))
			}
		}
		sort.Slice(removed, func(i, j int) bool { return string(removed[i]) < string(removed[j]) })

		resp.Peers = changed
		resp.RemovedPeers = removed
		resp.Delta = true
	}

	// Nothing has changed since the node last asked, so send no peers.
	//
	// This is not a delta — it is the case that makes deltas mostly
	// unnecessary. A node polls repeatedly and the answer is usually identical;
	// re-shipping 1568-byte KEM keys and a PSK per peer each time is the
	// expensive part, and it is pure waste. A true delta needs per-node
	// history, which costs the O(1) server state §2.6 chose deliberately.
	if req.GetKnownVersion() != 0 && req.GetKnownVersion() == resp.Version {
		resp.Peers = nil
		resp.RemovedPeers = nil
		resp.Delta = false
		resp.Unchanged = true
	}

	out, err := pb.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("marshal netmap: %w", err)
	}
	h.recordControlCheck(ctx, self, node.ControlCheck{Status: "accepted"})
	return out, nil
}

// offerTrafficAudit tells a node whether it may upload traffic audit batches,
// and, if it is an Aven, which account reference they must carry (ADR-0082).
// Whether it reports at all is its own operator's choice. A failure costs the
// node only this response's offer, never its netmap.
func (h *NetmapHandler) offerTrafficAudit(ctx context.Context, self, accountID string, resp *proto.KarstNetmapResponse, compiled compiledPolicy) {
	if h.TrafficAudit == nil {
		return
	}
	resp.TrafficAuditRecordedCidrs, resp.TrafficAuditRecordedRouteIds = recordedForRecipient(self, compiled.recorded, resp.GetRoutes())
	for _, offer := range resp.GetRoutes() {
		if offer.GetRole() != proto.KarstRouteRole_KARST_ROUTE_ROLE_AVEN || string(offer.GetAvenId()) != self {
			continue
		}
		mapping, err := h.TrafficAudit.OfferAven(ctx, self, accountID)
		if err != nil {
			log.WithContext(ctx).WithError(err).Warnf("karst: offering traffic audit to aven %s", self)
			return
		}
		resp.TrafficAuditMapping = mapping
		resp.TrafficAuditScopes = compiled.scopes
		resp.TrafficAuditDnsScopes = compiled.dnsScopes
		break
	}
	resp.TrafficAuditDnsRecorded = dnsRecordedForRecipient(self, compiled.dnsRecorded, resp.GetRoutes())
	resp.TrafficAuditSchema = 1
}

// recordedForRecipient says in which networks, and through which routes, this
// node's destinations may be recorded: only behind someone else's Aven, and only
// where a route and an audited network overlap.
func recordedForRecipient(self string, recorded []policy.AuditedNetwork, routes []*proto.KarstRouteOffer) (cidrs, routeIDs []string) {
	for _, offer := range routes {
		aven := string(offer.GetAvenId())
		route, err := netip.ParsePrefix(offer.GetPrefix())
		if err != nil || aven == self {
			continue
		}
		for _, network := range recorded {
			if !route.Overlaps(network.Prefix) || network.Aven != "" && network.Aven != aven {
				continue
			}
			// Of two overlapping prefixes, the longer is what they share.
			shared := network.Prefix
			if route.Bits() > shared.Bits() {
				shared = route.Masked()
			}
			cidrs = append(cidrs, shared.String())
			routeIDs = append(routeIDs, offer.GetRouteId())
		}
	}
	slices.Sort(cidrs)
	slices.Sort(routeIDs)
	return slices.Compact(cidrs), slices.Compact(routeIDs)
}

// dnsRecordedForRecipient says to which resolvers this node's query names may
// be recorded: only those it reaches through someone else's Aven on a subnet
// route, since names are never recorded on exit traffic.
func dnsRecordedForRecipient(self string, recorded []policy.RecordedResolver, routes []*proto.KarstRouteOffer) []string {
	var out []string
	for _, offer := range routes {
		aven := string(offer.GetAvenId())
		route, err := netip.ParsePrefix(offer.GetPrefix())
		if err != nil || aven == self || route.Bits() == 0 {
			continue
		}
		for _, resolver := range recorded {
			if !route.Contains(resolver.Addr.Addr()) || resolver.Aven != "" && resolver.Aven != aven {
				continue
			}
			out = append(out, resolver.Addr.String())
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func (h *NetmapHandler) recordControlCheck(ctx context.Context, self string, check node.ControlCheck) {
	observed := time.Now().UTC()
	check.ObservedAt = &observed
	if err := h.Nodes.RecordControlCheck(ctx, self, check); err != nil {
		// Monitoring failures must not turn a valid netmap into an outage or
		// replace the real capability rejection with an unrelated DB error.
		log.WithError(err).WithField("node", self).Warn("record Karst control compatibility check")
	}
}

// compiledPolicy is one node's share of the account's policy document.
type compiledPolicy struct {
	inbound    []*proto.KarstFilterRule
	outbound   []*proto.KarstEgressRule
	ssh        []*proto.KarstFilterRule
	sshPresent bool
	// scopes is what this node records if it is an Aven, recorded the networks
	// where its own destinations may be recorded.
	scopes   []*proto.KarstTrafficAuditScope
	recorded []policy.AuditedNetwork
	// dnsScopes are the resolvers whose query names this node records if it
	// is an Aven, dnsRecorded the resolvers to which its own may be recorded.
	dnsScopes   []*proto.KarstTrafficAuditScope
	dnsRecorded []policy.RecordedResolver
}

// compileFilter turns the policy into this node's packet filters: inbound,
// outbound, and the independent SSH admission gate. sshPresent carries
// CompileSSH's nil-vs-empty distinction onto the wire (§3.2).
func (h *NetmapHandler) compileFilter(ctx context.Context, self string, peers []*nbpeer.Peer) (compiledPolicy, error) {
	doc := h.Policy
	if h.PolicyStore != nil {
		version, err := h.PolicyStore.Current(ctx)
		if errors.Is(err, policy.ErrNoVersion) {
			// No version has been written for this account yet: fall back to
			// the configured document (doc already holds h.Policy from
			// above) rather than discarding it, per the fallback promised at
			// bootstrap.go's policyStore construction.
		} else if err != nil {
			return compiledPolicy{}, fmt.Errorf("load current policy: %w", err)
		} else if doc, err = h.parsedPolicy(version); err != nil {
			return compiledPolicy{}, err
		}
	}
	if doc == nil {
		// No policy loaded: empty filters, which are default deny in both
		// directions, and no SSH gate at all.
		return compiledPolicy{}, nil
	}

	var registry *types.Account
	if doc.UsesRegistryGroups() {
		if h.DNS == nil {
			return compiledPolicy{}, fmt.Errorf("registry group source unavailable")
		}
		account, accountErr := h.Peers.GetAccountIDForPeerKey(ctx, self)
		if accountErr != nil {
			return compiledPolicy{}, accountErr
		}
		registry, accountErr = h.DNS.GetAccount(ctx, account)
		if accountErr != nil || registry == nil || registry.Id != account {
			return compiledPolicy{}, fmt.Errorf("registry groups unavailable: %v", accountErr)
		}
	}
	all := make([]policy.Node, 0, len(peers))
	var target policy.Node
	for _, p := range peers {
		n := policy.Node{Handle: p.Key, User: p.UserID, Addresses: allowedIPsOf(p)}
		if registry != nil {
			if p.UserID != "" {
				owner := registry.Users[p.UserID]
				n.Inactive = owner == nil || owner.Blocked || owner.PendingApproval
			}
			for id := range registry.GetPeerGroups(p.ID) {
				n.GroupIDs = append(n.GroupIDs, id)
			}
		}
		all = append(all, n)
		if p.Key == self {
			target = n
		}
	}
	if target.Handle == "" {
		target = policy.Node{Handle: self}
	}

	compiled, err := doc.Compile(target, all)
	if err != nil {
		return compiledPolicy{}, fmt.Errorf("compile policy: %w", err)
	}
	compiledEgress, err := doc.CompileEgress(target, all)
	if err != nil {
		return compiledPolicy{}, fmt.Errorf("compile egress policy: %w", err)
	}
	compiledSSH, err := doc.CompileSSH(target, all)
	if err != nil {
		return compiledPolicy{}, fmt.Errorf("compile ssh policy: %w", err)
	}

	out := make([]*proto.KarstFilterRule, 0, len(compiled.Rules))
	for _, r := range compiled.Rules {
		out = append(out, &proto.KarstFilterRule{Srcs: r.Srcs, DstCidrs: r.DstCidrs, Ports: portRanges(r.Ports)})
	}
	eg := make([]*proto.KarstEgressRule, 0, len(compiledEgress.Rules))
	for _, r := range compiledEgress.Rules {
		eg = append(eg, &proto.KarstEgressRule{Dsts: r.Dsts, DstCidrs: r.DstCidrs, Ports: portRanges(r.Ports)})
	}
	var sshRules []*proto.KarstFilterRule
	if compiledSSH != nil {
		sshRules = make([]*proto.KarstFilterRule, 0, len(compiledSSH.Rules))
		for _, r := range compiledSSH.Rules {
			sshRules = append(sshRules, &proto.KarstFilterRule{Srcs: r.Srcs, Ports: portRanges(r.Ports)})
		}
	}
	scopes, recorded, err := doc.CompileAudit(target, all)
	if err != nil {
		return compiledPolicy{}, fmt.Errorf("compile traffic audit policy: %w", err)
	}
	result := compiledPolicy{inbound: out, outbound: eg, ssh: sshRules, sshPresent: compiledSSH != nil, recorded: recorded}
	for _, scope := range scopes {
		result.scopes = append(result.scopes, &proto.KarstTrafficAuditScope{Srcs: scope.Srcs, DstCidrs: scope.DstCidrs, Ports: portRanges(scope.Ports)})
	}
	dnsScopes, dnsRecorded, err := doc.CompileDNSAudit(target, all, namedResolvers(registry))
	if err != nil {
		return compiledPolicy{}, fmt.Errorf("compile traffic audit policy: %w", err)
	}
	result.dnsRecorded = dnsRecorded
	for _, scope := range dnsScopes {
		result.dnsScopes = append(result.dnsScopes, &proto.KarstTrafficAuditScope{Srcs: scope.Srcs, DstCidrs: scope.DstCidrs, Ports: portRanges(scope.Ports)})
	}
	return result, nil
}

// namedResolvers lists the plain DNS resolvers of the enabled nameserver
// groups an administrator marked for query-name recording (ADR-0082 §2), in a
// stable order so that the netmap does not churn.
func namedResolvers(registry *types.Account) []policy.NamedResolver {
	if registry == nil {
		return nil
	}
	ids := make([]string, 0, len(registry.NameServerGroups))
	for id, group := range registry.NameServerGroups {
		if group != nil && group.Enabled && group.RecordQueryNames {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	var out []policy.NamedResolver
	for _, id := range ids {
		group := registry.NameServerGroups[id]
		groups := slices.Clone(group.Groups)
		slices.Sort(groups)
		for _, ns := range group.NameServers {
			if ns.NSType != nbdns.UDPNameServerType || !ns.IP.IsValid() || ns.Port <= 0 || ns.Port > 65535 {
				continue
			}
			out = append(out, policy.NamedResolver{Addr: netip.AddrPortFrom(ns.IP.Unmap(), uint16(ns.Port)), Groups: groups})
		}
	}
	return out
}

func (h *NetmapHandler) parsedPolicy(version *policy.Version) (*policy.Document, error) {
	key := policyCacheKey{accountID: version.AccountID, version: version.Version}
	h.policyCacheMu.RLock()
	doc := h.policyCache[key]
	h.policyCacheMu.RUnlock()
	if doc != nil {
		return doc, nil
	}
	parsed, err := policy.Parse([]byte(version.Document))
	if err != nil {
		return nil, fmt.Errorf("stored policy: %w", err)
	}
	h.policyCacheMu.Lock()
	defer h.policyCacheMu.Unlock()
	if h.policyCache == nil {
		h.policyCache = make(map[policyCacheKey]*policy.Document)
	}
	if existing := h.policyCache[key]; existing != nil {
		return existing, nil
	}
	if len(h.policyCache) >= maxCachedPolicyDocuments {
		// Versions are immutable and the cache is only a parse optimization, so
		// arbitrary eviction preserves correctness while bounding memory under a
		// stream of policy edits.
		for stale := range h.policyCache {
			delete(h.policyCache, stale)
			break
		}
	}
	h.policyCache[key] = parsed
	return parsed, nil
}

func portRanges(in []policy.PortRange) []*proto.KarstPortRange {
	out := make([]*proto.KarstPortRange, 0, len(in))
	for _, p := range in {
		out = append(out, &proto.KarstPortRange{First: uint32(p.First), Last: uint32(p.Last)})
	}
	return out
}

// PeerDigest summarizes one peer entry, so a node can tell the server what it
// already holds without sending the entry back.
//
// Exported because both ends must compute it identically: the node derives it
// from what it stored, the server from what it would send, and a disagreement
// means either endless re-sending of unchanged entries or — worse — a change
// that is never delivered because both sides think it already arrived. It is
// pinned by spec/vectors/karst-control-v1.json for exactly that reason.
//
// The PSK bytes are deliberately excluded. A PSK is determined by (pair,
// epoch, master), so covering the epoch detects a rotation without making a
// value the node computes and transmits a function of secret material.
func PeerDigest(p *proto.KarstNetmapPeer, epoch uint32) uint64 {
	h := sha256.New()
	h.Write([]byte("karst-peer-digest-v1"))

	var e [4]byte
	binary.BigEndian.PutUint32(e[:], epoch)
	writeField(h, e[:])

	writeField(h, p.GetNodeId())
	writeField(h, p.GetKemPublicKey())

	writeField(h, []byte(p.GetDnsName()))
	writeField(h, []byte(p.GetEndpoint()))
	// The home relay is routable content: it is the second way a node reaches
	// this peer (ponor-v1.md §9.1). Omitting it would leave the digest
	// unchanged when a peer moved relay, the delta would never be sent, and
	// every other node would keep dialing a relay the peer had left.
	writeField(h, p.GetHomeEstavelle())
	for _, ip := range p.GetAllowedIps() {
		writeField(h, []byte(ip))
	}
	// Added 2026-10-31 (spec/aven-v1.md §7.3.1): this peer's own
	// self-reported AVEN candidate list, routable content exactly like
	// home_relay just above — omitting it previously meant a peer whose
	// only change was its candidate list never got a delta push, which is
	// precisely the gap this closes. A peer reporting none contributes zero
	// bytes here, the same zero-length encoding an empty allowed_ips would,
	// so every pre-existing digest for a peer with no candidates is
	// unchanged.
	for _, c := range p.GetCandidates() {
		writeField(h, []byte(c))
	}
	return binary.BigEndian.Uint64(h.Sum(nil)[:8])
}

// addressesOf is what the node assigns to its interface: its own host address
// with the *on-link* prefix length of the account's overlay.
//
// Note the asymmetry with allowedIPsOf below, which is deliberate and easy to
// get backwards. This one keeps the host bits and carries the network's prefix
// length, because that is what makes peers on-link. That one is a single-host
// prefix, because it states which addresses a peer owns.
func addressesOf(p *nbpeer.Peer, v4Bits, v6Bits uint8) []string {
	var out []string
	if p.IP.IsValid() {
		out = append(out, fmt.Sprintf("%s/%d", p.IP, v4Bits))
	}
	if p.IPv6.IsValid() && v6Bits > 0 {
		out = append(out, fmt.Sprintf("%s/%d", p.IPv6, v6Bits))
	}
	return out
}

// allowedIPsOf is the cryptokey-routing entry for a peer: the addresses it is
// permitted to source traffic from, as single-host prefixes.
//
// This is *not* the ACL. Karst's packet filter is compiled from policy and
// shipped separately (PLAN.md §4.3); this is the narrower statement that a
// peer owns these addresses and nothing else.
func allowedIPsOf(p *nbpeer.Peer) []string {
	var out []string
	if p.IP.IsValid() {
		out = append(out, p.IP.String()+"/32")
	}
	if p.IPv6.IsValid() {
		out = append(out, p.IPv6.String()+"/128")
	}
	return out
}

// allowedRegions projects ADR-0045 §4c's deployment-wide region allowlist.
// Nil RegionAllow (no store configured) produces a nil response field, the
// same "feature not configured" shape DnsConfig/Routes/Bedrock use elsewhere
// in this handler, and is not an error.
//
// Deployment-wide rather than account-scoped, unlike every other projector
// here: accountID plays no part, since the allowlist is one list for the
// whole control server, not per account.
func (h *NetmapHandler) allowedRegions(ctx context.Context) (*proto.KarstAllowedRegions, error) {
	if h.RegionAllow == nil {
		return nil, nil
	}
	doc, err := h.RegionAllow.AllowedRegions(ctx)
	if err != nil {
		return nil, err
	}
	if len(doc) == 0 {
		return nil, nil
	}
	providers := make([]string, 0, len(doc))
	for provider := range doc {
		providers = append(providers, provider)
	}
	sort.Strings(providers)
	entries := make([]*proto.KarstAllowedRegions_Entry, 0, len(providers))
	for _, provider := range providers {
		regions := append([]string(nil), doc[provider]...)
		sort.Strings(regions)
		entries = append(entries, &proto.KarstAllowedRegions_Entry{
			Provider: provider,
			Regions:  regions,
		})
	}
	return &proto.KarstAllowedRegions{Providers: entries}, nil
}

// recordAnchorRTT validates and records §4b's anchor-RTT reports.
//
// **Defense in depth, not trust.** The reporting node already had the
// allowlist handed to it on a previous response, so an honest node reports
// only (provider, region) pairs it was told about — but this re-checks every
// entry against the deployment's *current* allowlist anyway, the same way
// the session-observation block above re-checks peer handles against the
// account's *current* peer list rather than trusting what a node claims. A
// buggy or compromised node reporting an unlisted region must not be able to
// pollute an aggregate that Phase 1's Advisor will eventually read.
//
// An absent or empty allowlist rejects every entry: there is nothing to
// validate a report against, so §4c's fail-closed default extends here too.
func (h *NetmapHandler) recordAnchorRTT(ctx context.Context, self string, reports []*proto.KarstAnchorRtt) {
	if h.RegionAllow == nil || len(reports) == 0 {
		return
	}
	allowed, err := h.RegionAllow.AllowedRegions(ctx)
	if err != nil {
		log.WithError(err).WithField("node", self).Warn("load allowed regions for anchor RTT validation")
		return
	}
	for _, report := range reports {
		provider, region := report.GetProvider(), report.GetRegion()
		if !regionAllowed(allowed, provider, region) {
			log.WithFields(log.Fields{"node": self, "provider": provider, "region": region}).
				Warn("ignore Karst anchor RTT report for a region outside the deployment's allowlist")
			continue
		}
		if err := h.RegionAllow.RecordAnchorRTT(ctx, provider, region, report.GetRttMs()); err != nil {
			// Advisory, like session telemetry above: a database failure here
			// must not cost the node its netmap.
			log.WithError(err).WithFields(log.Fields{"node": self, "provider": provider, "region": region}).
				Warn("record Karst anchor RTT observation")
		}
	}
}

// recordRouteObservations validates and records issues #281 and #371's
// per-route egress and ingress telemetry, #404's forwarding_active
// readiness flag, and #554's self-reported observed_egress_ip (ADR-0068
// verification -- compared against the route's own pinned_egress_ip at
// read time, in api/gateways.go, never stored as a second copy here).
//
// **Defense in depth, not trust.** `offers` is the same, just-computed
// response this request is about to send self — so checking a reported
// route_id against it is checking self's *current* authenticated gateway
// role, not whatever self merely claims. A route_id self is not the
// GATEWAY for (not offered at all, or offered to self in a RECIPIENT role)
// is rejected outright: self could only have forwarded traffic for a route
// it actually gateways, so a report for anything else is either a stale
// client racing a revoked grant or a node misreporting, and either way
// recording it would let one node pollute another's NOC-visible throughput.
func (h *NetmapHandler) recordRouteObservations(ctx context.Context, self, accountID string, reports []*proto.KarstRouteObservation, offers []*proto.KarstRouteOffer, resource *proto.KarstResourceObservation) {
	if h.RouteTelemetry == nil || len(reports) == 0 {
		return
	}
	// ADR-0078: per-node, not per-route, so the same sample is attached to
	// every route report this tick -- self's CPU/mem does not vary by
	// which route it is currently forwarding for. Nil when the reporting
	// agent's platform sampler had nothing to report, same "neither
	// source has one" posture every other optional field here takes.
	var cpuPercent, memPercent *float64
	if resource != nil {
		cpu, mem := resource.GetCpuPercent(), resource.GetMemPercent()
		cpuPercent, memPercent = &cpu, &mem
	}
	// Issue #554: keyed to the offer itself, not just presence, so an
	// observation can be checked against the offer's own pinned_egress_ip
	// without a second lookup.
	gateways := make(map[string]*proto.KarstRouteOffer, len(offers))
	for _, offer := range offers {
		if offer.GetRole() == proto.KarstRouteRole_KARST_ROUTE_ROLE_AVEN && string(offer.GetAvenId()) == self {
			gateways[offer.GetRouteId()] = offer
		}
	}
	for _, report := range reports {
		routeID := report.GetRouteId()
		if _, ok := gateways[routeID]; !ok {
			log.WithFields(log.Fields{"node": self, "route": routeID}).
				Warn("ignore Karst route observation for a route this node is not the current gateway for")
			continue
		}
		if err := h.RouteTelemetry.RecordRouteBytes(ctx, accountID, routeID, routetelemetry.RouteReport{
			AvenID:            self,
			ReadinessReported: report.GetForwardingReadinessReported(),
			Bytes:             report.GetBytes(),
			Packets:           report.GetPackets(),
			IngressBytes:      report.GetIngressBytes(),
			IngressPackets:    report.GetIngressPackets(),
			ForwardingActive:  report.GetForwardingActive(),
			ObservedEgressIP:  report.GetObservedEgressIp(),
			CPUPercent:        cpuPercent,
			MemPercent:        memPercent,
		}); err != nil {
			// Advisory, like session/anchor-RTT telemetry above: a database
			// failure here must not cost the node its netmap.
			log.WithError(err).WithFields(log.Fields{"node": self, "route": routeID}).
				Warn("record Karst route observation")
			continue
		}
		if h.History != nil {
			egress := int64(report.GetBytes())
			if err := h.History.Record(ctx, metrichistory.Observation{AccountID: accountID, Kind: "route", ID: routeID, CPU: cpuPercent, Mem: memPercent, Bytes: &egress}); err != nil {
				log.WithError(err).WithFields(log.Fields{"node": self, "route": routeID}).Warn("record Karst route history")
			}
		}
	}
}

// HistoryRecorder is the slice of metrichistory.Store the report handlers
// write to, so a deployment with no history store configured simply leaves
// it nil.
type HistoryRecorder interface {
	Record(ctx context.Context, o metrichistory.Observation) error
}

func regionAllowed(doc regionallow.Document, provider, region string) bool {
	for _, allowed := range doc[provider] {
		if allowed == region {
			return true
		}
	}
	return false
}

// ephemeralAnchors projects ADR-0045 §4d's ephemeral-anchor list and
// duty-cycle schedule. Nil EphemeralAnchors (no store configured), or a
// configured store with no anchors, produces a nil response field — the
// same "feature not configured" shape allowedRegions uses above, and not
// an error. An empty anchor list produces nil even when a schedule is set:
// an admin who configured a duty cycle but added no anchor yet must not
// cause any client or bins/karst-anchor-scheduler to do anything.
//
// Deployment-wide, not account-scoped, same as allowedRegions.
func (h *NetmapHandler) ephemeralAnchors(ctx context.Context) (*proto.KarstEphemeralAnchors, error) {
	if h.EphemeralAnchors == nil {
		return nil, nil
	}
	anchors, err := h.EphemeralAnchors.Anchors(ctx)
	if err != nil {
		return nil, err
	}
	if len(anchors) == 0 {
		return nil, nil
	}
	windowPeriodSeconds, dutyCycleSeconds, err := h.EphemeralAnchors.Schedule(ctx)
	if err != nil {
		return nil, err
	}
	entries := make([]*proto.KarstEphemeralAnchors_Entry, 0, len(anchors))
	for _, a := range anchors {
		entries = append(entries, &proto.KarstEphemeralAnchors_Entry{
			Label:   a.Label,
			Address: a.Address,
			Port:    a.Port,
		})
	}
	return &proto.KarstEphemeralAnchors{
		Anchors:             entries,
		WindowPeriodSeconds: windowPeriodSeconds,
		DutyCycleSeconds:    dutyCycleSeconds,
	}, nil
}

// recordEphemeralAnchorRTT validates and records §4d's ephemeral-anchor RTT
// reports — the identical defense-in-depth posture recordAnchorRTT
// documents above, re-checking every entry's label against the deployment's
// *current* anchor list rather than trusting what a node claims.
func (h *NetmapHandler) recordEphemeralAnchorRTT(ctx context.Context, self string, reports []*proto.KarstEphemeralAnchorRtt) {
	if h.EphemeralAnchors == nil || len(reports) == 0 {
		return
	}
	anchors, err := h.EphemeralAnchors.Anchors(ctx)
	if err != nil {
		log.WithError(err).WithField("node", self).Warn("load ephemeral anchors for RTT validation")
		return
	}
	for _, report := range reports {
		label := report.GetLabel()
		if !ephemeralAnchorKnown(anchors, label) {
			log.WithFields(log.Fields{"node": self, "label": label}).
				Warn("ignore Karst ephemeral anchor RTT report for a label outside the deployment's anchor list")
			continue
		}
		if err := h.EphemeralAnchors.RecordEphemeralAnchorRTT(ctx, label, report.GetRttMs()); err != nil {
			// Advisory, like anchor_rtt above: a database failure here must
			// not cost the node its netmap.
			log.WithError(err).WithFields(log.Fields{"node": self, "label": label}).
				Warn("record Karst ephemeral anchor RTT observation")
		}
	}
}

func ephemeralAnchorKnown(anchors []ephemeralanchor.AnchorEntry, label string) bool {
	for _, a := range anchors {
		if a.Label == label {
			return true
		}
	}
	return false
}

// NetmapVersion is a content hash: identical netmaps always yield the same
// version, and any change yields a different one. That is what lets a node ask
// "has anything changed?" without the server keeping per-node history.
//
// A counter would not do. The version this replaced was `known_version + 1`,
// which increments on every request whether or not anything changed — so it
// could never answer the only question it exists to answer.
//
// # Both ends compute it
//
// Exported for the same reason PeerDigest is. The node recomputes this over
// the netmap it assembled and refuses one that does not reproduce the version
// the server reported — because if the two ever silently disagreed, the node
// would send back a version describing a netmap it does not hold, the server
// would answer "unchanged" forever, and a peer added afterwards would never be
// delivered. Pinned by spec/vectors/karst-control-v1.json.
//
// # The PSK bytes are deliberately not hashed
//
// A PSK is a deterministic function of (pair, epoch, master), so hashing the
// peer set and the epoch detects exactly the same changes as hashing the keys
// themselves. Feeding secret material into a value that is sent in clear buys
// nothing and means a public identifier is a function of a secret. Preimage
// resistance would almost certainly make that safe; "almost certainly safe"
// is not a reason to do it.
func NetmapVersion(resp *proto.KarstNetmapResponse) uint64 {
	h := sha256.New()
	h.Write([]byte("karst-netmap-version-v1"))

	var buf [8]byte
	binary.BigEndian.PutUint32(buf[:4], resp.GetPskEpoch())
	h.Write(buf[:4])
	writeField(h, resp.GetNodeId())
	writeField(h, []byte(resp.GetDnsName()))
	for _, a := range resp.GetAddresses() {
		writeField(h, []byte(a))
	}

	for _, p := range resp.GetPeers() {
		writeField(h, p.GetNodeId())
		writeField(h, p.GetKemPublicKey())

		writeField(h, []byte(p.GetDnsName()))
		writeField(h, []byte(p.GetEndpoint()))
		writeField(h, p.GetHomeEstavelle())
		for _, ip := range p.GetAllowedIps() {
			writeField(h, []byte(ip))
		}
		// Added 2026-10-31 (spec/aven-v1.md §7.3.1, spec/karst-control-v1.md
		// §5.5's matching compatibility note): a peer's candidates are
		// routable content exactly like home_relay above — a server that
		// redistributed a new candidate list without moving the version
		// could tell every peer "unchanged" and never deliver it.
		for _, c := range p.GetCandidates() {
			writeField(h, []byte(c))
		}
	}

	// Both filters are part of the content. Without this, changing a policy
	// would leave the version identical, every node would be told "unchanged",
	// and the new rules would never be delivered — a policy edit that appears
	// to apply and does not.
	for _, r := range resp.GetPacketFilter() {
		for _, src := range r.GetSrcs() {
			writeField(h, []byte(src))
		}
		for _, cidr := range r.GetDstCidrs() {
			writeField(h, []byte(cidr))
		}
		writePorts(h, r.GetPorts())
	}
	// A separator, not decoration. Concatenating the two rule lists without one
	// makes them indistinguishable: a rule moving from "who may reach me" to
	// "whom may I reach" produces the identical byte stream, the version does
	// not move, and the inverted policy is never delivered.
	writeField(h, []byte("karst-egress-filter"))
	for _, r := range resp.GetEgressFilter() {
		for _, dst := range r.GetDsts() {
			writeField(h, []byte(dst))
		}
		// Appended after Dsts with no separator of its own: an old, unpatched
		// netmap never populates this field, so an empty range here writes
		// zero bytes and every version computed before dst_cidrs existed
		// still hashes identically. A policy edit that adds or removes a CIDR
		// grant must still move the version — see the comment above
		// karst-egress-filter on why a filter's content has to be hashed at
		// all.
		for _, cidr := range r.GetDstCidrs() {
			writeField(h, []byte(cidr))
		}
		writePorts(h, r.GetPorts())
	}
	// A third, independent admission gate (§3.1), never merged with
	// packet_filter. The presence flag is hashed explicitly — an absent "ssh"
	// block and one that grants nothing must move the version differently even
	// though both currently produce an empty rule list.
	writeField(h, []byte("karst-ssh-filter"))
	if resp.GetSshFilterPresent() {
		binary.BigEndian.PutUint32(buf[:4], 1)
	} else {
		binary.BigEndian.PutUint32(buf[:4], 0)
	}
	h.Write(buf[:4])
	for _, r := range resp.GetSshFilter() {
		for _, src := range r.GetSrcs() {
			writeField(h, []byte(src))
		}
		writePorts(h, r.GetPorts())
	}

	writeField(h, []byte("karst-estavelles"))
	for _, relay := range resp.GetEstavelles() {
		writeField(h, []byte(relay.GetAddress()))
		writeField(h, []byte(relay.GetTlsServerName()))
		writeField(h, relay.GetEstavelleId())
		writeField(h, relay.GetIdentityKey())
		writeField(h, []byte(relay.GetRegion()))
		// ADR-0080 (#682): hashed only when set, so that every netmap
		// without a retiring Estavelle (which is every netmap a node below
		// retiring_schema 1 is ever sent) keeps the version it always had.
		if relay.GetRetiring() {
			writeField(h, []byte("retiring"))
		}
	}

	// Route offers are first-class authenticated content. In particular, an
	// EXIT offer must move the version even before a client consents to it.
	writeField(h, []byte("karst-routes"))
	for _, route := range resp.GetRoutes() {
		writeField(h, []byte(route.GetRouteId()))
		writeField(h, []byte(route.GetPrefix()))
		writeField(h, route.GetAvenId())
		binary.BigEndian.PutUint32(buf[:4], route.GetMetric())
		h.Write(buf[:4])
		binary.BigEndian.PutUint32(buf[:4], uint32(route.GetKind()))
		h.Write(buf[:4])
		if route.GetMasquerade() {
			binary.BigEndian.PutUint32(buf[:4], 1)
		} else {
			binary.BigEndian.PutUint32(buf[:4], 0)
		}
		h.Write(buf[:4])
		if route.GetKeepRoute() {
			binary.BigEndian.PutUint32(buf[:4], 1)
		} else {
			binary.BigEndian.PutUint32(buf[:4], 0)
		}
		h.Write(buf[:4])
		binary.BigEndian.PutUint32(buf[:4], uint32(route.GetRole()))
		h.Write(buf[:4])
		writeField(h, []byte(route.GetDnsZone()))
		writeField(h, []byte(route.GetPinnedEgressIp()))
		// ADR-0074 (issue #629): unconditional like masquerade/keep_route
		// above, not a presence-flag pattern -- this is a plain scalar, and
		// a selected exit flipping between live and offline must move the
		// version so the client is actually told. exit_availability_schema
		// itself is excluded from the hash, the same way dns_zone_affinity_schema
		// already is: only the content it gates moves the version.
		if route.GetAvenOffline() {
			binary.BigEndian.PutUint32(buf[:4], 1)
		} else {
			binary.BigEndian.PutUint32(buf[:4], 0)
		}
		h.Write(buf[:4])
		// ADR-0080 (#682): only when set, the same reason as
		// KarstEstavelle.retiring above.
		if route.GetRetiring() {
			writeField(h, []byte("retiring"))
		}
		// KarstRouteOffer.name: only when set, the same reason as retiring
		// just above -- a node below route_name_schema 1 is never sent one,
		// so every netmap it is sent keeps its version.
		if route.GetName() != "" {
			writeField(h, []byte("name"))
			writeField(h, []byte(route.GetName()))
		}
	}
	writeField(h, []byte("karst-dns"))
	dns := resp.GetDnsConfig()
	writeField(h, []byte(dns.GetZone()))
	if dns.GetMagicDns() {
		binary.BigEndian.PutUint32(buf[:4], 1)
	} else {
		binary.BigEndian.PutUint32(buf[:4], 0)
	}
	h.Write(buf[:4])
	for _, nameserver := range dns.GetNameservers() {
		writeField(h, []byte(nameserver))
	}
	for _, domain := range dns.GetSearchDomains() {
		writeField(h, []byte(domain))
	}
	// Structured upstreams — ADR-0034. An old netmap never populates this
	// field, so an empty list here writes zero bytes and every version
	// computed before it existed still hashes identically, the same
	// backward-compatibility property dst_cidrs established above.
	for _, upstream := range dns.GetUpstreams() {
		writeDNSUpstream(h, upstream)
	}
	for _, route := range dns.GetRoutes() {
		writeField(h, []byte(route.GetMatchDomain()))
		for _, resolver := range route.GetResolvers() {
			writeField(h, []byte(resolver))
		}
		for _, upstream := range route.GetUpstreams() {
			writeDNSUpstream(h, upstream)
		}
	}
	// The Bedrock head, so a server that advances its log cannot answer
	// "unchanged" and leave a node enforcing on a policy that has moved. An
	// absent head hashes as its all-zero default, exactly as an absent DNS
	// config does, so there is one construction rather than two.
	writeField(h, []byte("karst-bedrock"))
	head := resp.GetBedrockHead()
	writeField(h, head.GetHash())
	binary.BigEndian.PutUint64(buf[:], head.GetSeq())
	writeField(h, buf[:])
	// The mode too, so that enabling enforcement from a console reaches nodes
	// on their next poll. Without it, turning on the network lock would be the
	// one change the server could not deliver.
	binary.BigEndian.PutUint32(buf[:4], uint32(head.GetMode()))
	h.Write(buf[:4])

	// ADR-0045 §4c's region allowlist, so a narrowed or widened list reaches
	// nodes on their next poll instead of waiting for some unrelated field to
	// change. allowedRegions already returns providers and each provider's
	// regions sorted, so this hashes in the same deterministic order both
	// ends agree on.
	writeField(h, []byte("karst-allowed-regions"))
	for _, entry := range resp.GetAllowedRegions().GetProviders() {
		writeField(h, []byte(entry.GetProvider()))
		for _, region := range entry.GetRegions() {
			writeField(h, []byte(region))
		}
	}

	// ADR-0045 §4d's ephemeral-anchor list and duty-cycle schedule. The two
	// schedule integers are hashed even though they are not per-entry: a
	// schedule-only edit (duty_cycle_seconds changed, no anchor added or
	// removed) must still move the version, or a node would never learn the
	// new duty cycle. ephemeralAnchors already returns anchors sorted by
	// label, so this hashes in the same deterministic order both ends agree
	// on.
	writeField(h, []byte("karst-ephemeral-anchors"))
	for _, entry := range resp.GetEphemeralAnchors().GetAnchors() {
		writeField(h, []byte(entry.GetLabel()))
		writeField(h, []byte(entry.GetAddress()))
		binary.BigEndian.PutUint32(buf[:4], entry.GetPort())
		h.Write(buf[:4])
	}
	binary.BigEndian.PutUint32(buf[:4], resp.GetEphemeralAnchors().GetWindowPeriodSeconds())
	h.Write(buf[:4])
	binary.BigEndian.PutUint32(buf[:4], resp.GetEphemeralAnchors().GetDutyCycleSeconds())
	h.Write(buf[:4])

	sum := h.Sum(nil)
	v := binary.BigEndian.Uint64(sum[:8])
	// Zero means "I hold no netmap" on the request side, so it must never be a
	// legitimate version or a node holding it would be told nothing changed.
	if v == 0 {
		v = 1
	}
	return v
}

func writePorts(h hash.Hash, ports []*proto.KarstPortRange) {
	for _, p := range ports {
		var pr [8]byte
		binary.BigEndian.PutUint32(pr[:4], p.GetFirst())
		binary.BigEndian.PutUint32(pr[4:], p.GetLast())
		writeField(h, pr[:])
	}
}

// writeDNSUpstream hashes one structured resolver — ADR-0034. Shared by
// KarstDNSConfig.upstreams and KarstDNSRoute.upstreams.
func writeDNSUpstream(h hash.Hash, upstream *proto.KarstDNSUpstream) {
	writeField(h, []byte(upstream.GetAddress()))
	var t [4]byte
	binary.BigEndian.PutUint32(t[:], uint32(upstream.GetTransport()))
	h.Write(t[:])
	writeField(h, []byte(upstream.GetTlsServerName()))
	writeField(h, upstream.GetSpkiPin())
}

func writeField(h hash.Hash, field []byte) {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(field)))
	h.Write(l[:])
	h.Write(field)
}

// registeredHome is home if it names an Estavelle in registered, and nil
// otherwise: a home that is not registered is no home (#691).
func registeredHome(home []byte, registered map[string]bool) []byte {
	if len(home) == 0 || !registered[string(home)] {
		return nil
	}
	return home
}
