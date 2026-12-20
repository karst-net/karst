// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control

import (
	"context"
	"fmt"
	gproto "google.golang.org/protobuf/proto"
	"sort"

	"github.com/netbirdio/netbird/management/server/types"
	nbroute "github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// connectedChecker is the slice of node.Store excludeOfflineGateways needs —
// narrow for the same reason PeerLister and the other NetmapHandler fields
// are: it lets a test supply a fake without a database.
type connectedChecker interface {
	ConnectedHandles(handles []string) (map[string]struct{}, error)
}

// excludeOfflineGateways drops a route candidate whose gateway peer holds no
// live control-channel session, so a recipient never learns about a route
// through a gateway nothing can currently reach — plan §3.3 point 4, "an
// eligible, *connected* gateway is selected," which the inherited route sync
// this wraps does not itself enforce (GitHub issue #109: a gateway *group*
// route offered every member regardless of liveness, and nothing ever
// shrank that candidate set, so a recipient's client-side HA selection had
// nothing to reselect toward when the effective gateway died).
//
// A route where self is the gateway (`r.Peer == self`) is never dropped: a
// node always knows about its own routes, and the session carrying this very
// request is proof enough that self itself is connected.
//
// ADR-0074 (issue #629): an EXIT route (`r.Network.Bits() == 0`) is handled
// differently from a subnet route once every one of its HA candidates is
// offline. Withdrawing it entirely, as a subnet route still is, is how a
// recipient's selection goes dormant and traffic leaks from the host's own
// address instead of failing closed. When `keepOfflineExit` is true (the
// requesting node declared `exit_availability_schema >= 1`), every
// candidate in such a group is kept instead, and its `route.HAUniqueID` is
// returned in `offlineExitGroups` so the caller can flag the resulting
// offers `aven_offline`. When it is false, behavior is unchanged: the group
// is dropped, exactly as before this field existed.
func excludeOfflineGateways(routes []*nbroute.Route, self string, nodes connectedChecker, keepOfflineExit bool) (filtered []*nbroute.Route, offlineExitGroups map[nbroute.HAUniqueID]bool, err error) {
	var candidates []string
	for _, r := range routes {
		if r != nil && r.Peer != "" && r.Peer != self {
			candidates = append(candidates, r.Peer)
		}
	}
	if len(candidates) == 0 {
		return routes, nil, nil
	}
	connected, connErr := nodes.ConnectedHandles(candidates)
	if connErr != nil {
		return nil, nil, fmt.Errorf("route gateway liveness: %w", connErr)
	}
	isConnected := func(r *nbroute.Route) bool {
		if r.Peer == "" || r.Peer == self {
			return true
		}
		_, ok := connected[r.Peer]
		return ok
	}
	isExit := func(r *nbroute.Route) bool { return r.Network.Bits() == 0 }

	// First pass: for each EXIT route's HA group, is at least one of its
	// candidates connected? Only EXIT groups are tracked — subnet routes
	// keep today's per-candidate behavior regardless.
	groupHasConnected := make(map[nbroute.HAUniqueID]bool)
	for _, r := range routes {
		if r == nil || !isExit(r) {
			continue
		}
		group := r.GetHAUniqueID()
		if isConnected(r) {
			groupHasConnected[group] = true
		} else if _, seen := groupHasConnected[group]; !seen {
			groupHasConnected[group] = false
		}
	}

	filtered = make([]*nbroute.Route, 0, len(routes))
	for _, r := range routes {
		if r == nil {
			continue
		}
		if isConnected(r) {
			filtered = append(filtered, r)
			continue
		}
		if !isExit(r) {
			continue // subnet routes are unchanged: an offline candidate is dropped.
		}
		group := r.GetHAUniqueID()
		if groupHasConnected[group] {
			continue // another candidate in this group is live; this one still isn't offered.
		}
		if !keepOfflineExit {
			continue // the requester never declared exit_availability_schema; today's behavior.
		}
		if offlineExitGroups == nil {
			offlineExitGroups = make(map[nbroute.HAUniqueID]bool)
		}
		offlineExitGroups[group] = true
		filtered = append(filtered, r)
	}
	return filtered, offlineExitGroups, nil
}

// heldAvenCandidates is avenalloc.Store's HeldAvenCandidates: for each route
// whose Aven is being replaced and whose new Aven is not admitted yet, the
// one handle that may be offered for it.
type heldAvenCandidates interface {
	HeldAvenCandidates(ctx context.Context, accountID string) (map[string]string, error)
}

// excludeHeldAvens drops every candidate of a held route but the one
// allowed (#687): an Aven version replacement's new instance joins the
// allocation's group, and so the route's candidates, as soon as it enrolls,
// and without this it would be offered, and could win a client's selection,
// before anything had checked that it forwards. The new Aven itself is
// never dropped (r.Peer == self): it needs its own routes to bring
// forwarding up and report that it has.
//
// Runs before excludeOfflineGateways, so that a held candidate can never be
// what makes an exit group look live: with the Aven of record offline, the
// group must still be kept and flagged offline (ADR-0074), not dropped.
func excludeHeldAvens(routes []*nbroute.Route, self string, held map[string]string) []*nbroute.Route {
	if len(held) == 0 {
		return routes
	}
	filtered := make([]*nbroute.Route, 0, len(routes))
	for _, r := range routes {
		if r != nil && r.Peer != self {
			if allowed, ok := held[string(r.GetResourceID())]; ok && r.Peer != allowed {
				continue
			}
		}
		filtered = append(filtered, r)
	}
	return filtered
}

// projectRouteOffers adapts the inherited, per-peer effective route set into
// Karst's authenticated contract. The inherited network-map builder remains
// the owner of distribution, access-control, and HA selection semantics.
//
// A route Karst cannot express -- a domain route, one with no valid prefix or
// gateway, or a bad metric -- is left out and returned in skipped, for the
// caller to log; the remaining offers still go out. One bad row must never
// cost a node its whole netmap: before this, a single misstored route made
// control refuse the sync of every peer the route was distributed to, avens
// and recipients alike, until an operator deleted it.
//
// offlineExitGroups is excludeOfflineGateways' ADR-0074 output: the
// HAUniqueID of every EXIT route group kept despite every candidate being
// offline. A RECIPIENT offer in such a group gets `AvenOffline = true`; an
// AVEN (self) offer never does, since self making this request is itself
// proof of a live session.
func projectRouteOffers(networkMap *types.NetworkMap, self string, offlineExitGroups map[nbroute.HAUniqueID]bool) (offers []*proto.KarstRouteOffer, skipped []error) {
	if networkMap == nil {
		return nil, nil
	}
	offers = make([]*proto.KarstRouteOffer, 0, len(networkMap.Routes))
	for _, route := range networkMap.Routes {
		if route == nil || !route.Enabled {
			continue
		}
		if route.NetworkType != nbroute.IPv4Network && route.NetworkType != nbroute.IPv6Network {
			skipped = append(skipped, fmt.Errorf("route %q is not a supported CIDR route (network type %v)", route.ID, route.NetworkType))
			continue
		}
		prefix := route.Network.Masked()
		if !prefix.IsValid() || route.Peer == "" {
			skipped = append(skipped, fmt.Errorf("route %q has no valid prefix or gateway", route.ID))
			continue
		}
		if route.Metric < nbroute.MinMetric || route.Metric > nbroute.MaxMetric {
			skipped = append(skipped, fmt.Errorf("route %q has invalid metric %d", route.ID, route.Metric))
			continue
		}
		kind := proto.KarstRouteKind_KARST_ROUTE_KIND_SUBNET
		if prefix.Bits() == 0 {
			kind = proto.KarstRouteKind_KARST_ROUTE_KIND_EXIT
		}
		role := proto.KarstRouteRole_KARST_ROUTE_ROLE_RECIPIENT
		if route.Peer == self {
			role = proto.KarstRouteRole_KARST_ROUTE_ROLE_AVEN
		}
		offers = append(offers, &proto.KarstRouteOffer{
			RouteId: string(route.GetResourceID()), Prefix: prefix.String(),
			AvenId: []byte(route.Peer), Metric: uint32(route.Metric), Kind: kind,
			Masquerade: route.Masquerade, KeepRoute: route.KeepRoute, Role: role,
			DnsZone: route.DnsZone, PinnedEgressIp: route.PinnedEgressIP,
			AvenOffline: role == proto.KarstRouteRole_KARST_ROUTE_ROLE_RECIPIENT && offlineExitGroups[route.GetHAUniqueID()],
			// A display label; withheld from a node below route_name_schema 1
			// by withholdRouteNames. See KarstRouteOffer.name.
			Name: string(route.NetID),
		})
	}
	sort.Slice(offers, func(i, j int) bool {
		if offers[i].GetRouteId() != offers[j].GetRouteId() {
			return offers[i].GetRouteId() < offers[j].GetRouteId()
		}
		if offers[i].GetPrefix() != offers[j].GetPrefix() {
			return offers[i].GetPrefix() < offers[j].GetPrefix()
		}
		return string(offers[i].GetAvenId()) < string(offers[j].GetAvenId())
	})
	return offers, skipped
}

// withholdRouteNames clears every offer's name for a node that has not
// declared route_name_schema >= 1. Such a node ignores the field, so it
// would hash a netmap carrying names differently from NetmapVersion and be
// resent the same netmap on every sync.
func withholdRouteNames(offers []*proto.KarstRouteOffer, schema uint32) {
	if schema >= 1 {
		return
	}
	for _, offer := range offers {
		offer.Name = ""
	}
}

// retiringChecker is what markRetiringCandidates needs of the node store, for
// the same reason connectedChecker exists.
type retiringChecker interface {
	RetiringHandles(handles []string) (map[string]struct{}, error)
}

// markRetiringCandidates flags every RECIPIENT offer whose Aven is retiring
// (ADR-0080, #682). The offer itself stays: retiring is a preference the
// node applies when ranking candidates, never a withdrawal, so a route whose
// only candidate is retiring keeps working. An AVEN (self) offer is never
// flagged; it describes what the node itself serves.
//
// The caller only calls this for a node declaring retiring_schema >= 1.
func markRetiringCandidates(offers []*proto.KarstRouteOffer, nodes retiringChecker) error {
	var avens []string
	for _, offer := range offers {
		if offer.GetRole() == proto.KarstRouteRole_KARST_ROUTE_ROLE_RECIPIENT {
			avens = append(avens, string(offer.GetAvenId()))
		}
	}
	if len(avens) == 0 {
		return nil
	}
	retiring, err := nodes.RetiringHandles(avens)
	if err != nil {
		return fmt.Errorf("retiring Avens: %w", err)
	}
	for _, offer := range offers {
		if offer.GetRole() != proto.KarstRouteRole_KARST_ROUTE_ROLE_RECIPIENT {
			continue
		}
		if _, ok := retiring[string(offer.GetAvenId())]; ok {
			offer.Retiring = true
		}
	}
	return nil
}

// gateRetiringEstavelles returns relays as a node declaring schema should see
// them: unchanged for retiring_schema >= 1, and otherwise with no Estavelle
// marked retiring, so an older node sees a retiring one as an ordinary one
// rather than misreading a field it does not know. The entries it changes are
// copies; relays may be shared with a cache.
func gateRetiringEstavelles(relays []*proto.KarstEstavelle, schema uint32) []*proto.KarstEstavelle {
	if schema >= 1 {
		return relays
	}
	var out []*proto.KarstEstavelle
	for i, relay := range relays {
		if !relay.GetRetiring() {
			continue
		}
		if out == nil {
			out = append([]*proto.KarstEstavelle(nil), relays...)
		}
		ordinary := gproto.Clone(relay).(*proto.KarstEstavelle)
		ordinary.Retiring = false
		out[i] = ordinary
	}
	if out == nil {
		return relays
	}
	return out
}
