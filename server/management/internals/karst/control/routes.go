// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control

import (
	"fmt"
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
func excludeOfflineGateways(routes []*nbroute.Route, self string, nodes connectedChecker) ([]*nbroute.Route, error) {
	var candidates []string
	for _, r := range routes {
		if r != nil && r.Peer != "" && r.Peer != self {
			candidates = append(candidates, r.Peer)
		}
	}
	if len(candidates) == 0 {
		return routes, nil
	}
	connected, err := nodes.ConnectedHandles(candidates)
	if err != nil {
		return nil, fmt.Errorf("route gateway liveness: %w", err)
	}
	filtered := make([]*nbroute.Route, 0, len(routes))
	for _, r := range routes {
		if r == nil {
			continue
		}
		if r.Peer != "" && r.Peer != self {
			if _, ok := connected[r.Peer]; !ok {
				continue
			}
		}
		filtered = append(filtered, r)
	}
	return filtered, nil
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
func projectRouteOffers(networkMap *types.NetworkMap, self string) (offers []*proto.KarstRouteOffer, skipped []error) {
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
