// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package main

import (
	"context"
	"fmt"
	"net/netip"
	"sync"

	"github.com/netbirdio/netbird/management/server/types"
	nbroute "github.com/netbirdio/netbird/route"
)

// routeRegistry is the fixture's stand-in for the inherited account
// manager's route/group/policy projection — `control.NetmapHandler`'s
// `Routes` field needs a `GetNetworkMap(ctx, peerID)` implementation, and
// production's real one (distribution groups, access-control groups, HA
// gateway selection) already has its own Go tests
// (`server/management/internals/karst/control/routes_test.go` and the
// inherited `route`/`networkmap` package suites).
//
// This fixture skips all of that: every registered route is visible to
// every peer, tagged Gateway for whichever one holds it and Recipient for
// everybody else — `projectRouteOffers` does that tagging, unchanged from
// production. That is enough to drive what an `aquifer.rs` row needs to
// prove — the wire protocol, kernel-level route installation and
// forwarding, and local exit-node consent — without reimplementing group
// and ACL semantics a second time in a test fixture.
type routeRegistry struct {
	mu      sync.Mutex
	account *memoryAccount
	// routes holds each route's first candidate under its route ID, and any
	// further candidate (addCandidate) under "<route ID>:<handle>", the way
	// production's network map names one row per HA candidate.
	routes map[string]*nbroute.Route
	// held is what avenalloc's HeldAvenCandidates returns in production
	// (#687): route ID to the one candidate other nodes may be offered while
	// an Aven replacement holds its new Aven back.
	held map[string]string
}

func newRouteRegistry(account *memoryAccount) *routeRegistry {
	return &routeRegistry{account: account, routes: map[string]*nbroute.Route{}, held: map[string]string{}}
}

// GetNetworkMap implements the interface `control.NetmapHandler.Routes` wants.
func (r *routeRegistry) GetNetworkMap(_ context.Context, _ string) (*types.NetworkMap, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*nbroute.Route, 0, len(r.routes))
	for _, rt := range r.routes {
		out = append(out, rt)
	}
	return &types.NetworkMap{Routes: out}, nil
}

// routeOfferRequest is the admin surface's create/update body.
//
// `Enabled` is a pointer so an absent field defaults to `true` — the common
// case for a `POST /routes` a test makes to advertise a route, as opposed to
// the "disable without deleting" case, which sends `"enabled": false`
// explicitly. `projectRouteOffers` already skips a disabled route entirely,
// matching production.
type routeOfferRequest struct {
	RouteID    string `json:"route_id"`
	Prefix     string `json:"prefix"`
	AvenHandle string `json:"aven_handle"`
	Metric     int    `json:"metric"`
	Masquerade bool   `json:"masquerade"`
	KeepRoute  bool   `json:"keep_route"`
	Enabled    *bool  `json:"enabled"`
}

// upsert creates or replaces a route offer by ID — `POST /routes`'s "create"
// and "update" both land here, since a route offer is a value object with no
// meaningful partial-update shape a test needs.
func (r *routeRegistry) upsert(ctx context.Context, req routeOfferRequest) error {
	if req.RouteID == "" {
		return fmt.Errorf("route_id is required")
	}
	prefix, err := netip.ParsePrefix(req.Prefix)
	if err != nil {
		return fmt.Errorf("prefix: %w", err)
	}
	if _, err := r.account.GetPeerByPeerPubKey(ctx, req.AvenHandle); err != nil {
		return fmt.Errorf("aven_handle %q: %w", req.AvenHandle, err)
	}
	networkType := nbroute.IPv4Network
	if prefix.Addr().Is6() {
		networkType = nbroute.IPv6Network
	}
	metric := req.Metric
	if metric == 0 {
		metric = nbroute.MinMetric
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}

	r.mu.Lock()
	r.routes[req.RouteID] = &nbroute.Route{
		// GetResourceID() splits on the first colon; a route_id a test
		// supplies has none, so it round-trips unchanged.
		ID:          nbroute.ID(req.RouteID),
		Network:     prefix.Masked(),
		NetworkType: networkType,
		// The handle, not `gateway.ID` — `projectRouteOffers` compares `Peer`
		// against `self`, and `self` is `node.Handle(identity)`
		// (`control/netmap.go`), which is the same string as `p.Key` for every
		// peer entry on the wire. Karst repurposes the inherited route model's
		// `Peer` field to hold that handle rather than netbird's internal peer
		// ID, and `routeRegistry` has to follow the same convention or a
		// recipient's `handles.position(...)` lookup in `bins/karstd/src/
		// config.rs` never finds the gateway it was just told about.
		Peer:       req.AvenHandle,
		Metric:     metric,
		Masquerade: req.Masquerade,
		KeepRoute:  req.KeepRoute,
		Enabled:    enabled,
	}
	r.mu.Unlock()

	// Every registered peer, not just the gateway or a known recipient: this
	// fixture does not model distribution groups (its own doc comment above
	// explains why), so it cannot narrow who a route change actually affects
	// any more precisely than production's own group-scoped fan-out would —
	// see `memoryAccount.remove`'s identical reasoning for the same
	// broadcast-to-everyone simplification.
	r.account.notify(r.account.allPeerIDs())
	return nil
}

// servesRoute reports whether handle is the gateway of any enabled route —
// the fixture's counterpart of bootstrap.servesRoute. Routes here name their
// gateway by handle directly (see upsert), and there are no peer groups.
func (r *routeRegistry) servesRoute(handle string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, rt := range r.routes {
		if rt.Enabled && rt.Peer == handle {
			return true
		}
	}
	return false
}

// delete removes a route offer entirely — `DELETE /routes?id=<route_id>`.
// Reports whether anything was there, matching `memoryAccount.remove`'s own
// convention.
func (r *routeRegistry) delete(routeID string) bool {
	r.mu.Lock()
	if _, ok := r.routes[routeID]; !ok {
		r.mu.Unlock()
		return false
	}
	delete(r.routes, routeID)
	r.mu.Unlock()

	r.account.notify(r.account.allPeerIDs())
	return true
}

// addCandidate offers routeID from one more Aven, a copy of the route's own
// row with its gateway changed: what enrolling a second Aven into an Aven
// allocation's peer group does to that allocation's routes in production
// (#687). Pushed to every node.
func (r *routeRegistry) addCandidate(ctx context.Context, routeID, handle string) error {
	if _, err := r.account.GetPeerByPeerPubKey(ctx, handle); err != nil {
		return fmt.Errorf("aven_handle %q: %w", handle, err)
	}
	r.mu.Lock()
	primary, ok := r.routes[routeID]
	if !ok {
		r.mu.Unlock()
		return fmt.Errorf("no route %q to add a candidate to", routeID)
	}
	candidate := *primary
	candidate.ID = nbroute.ID(routeID + ":" + handle)
	candidate.Peer = handle
	r.routes[string(candidate.ID)] = &candidate
	r.mu.Unlock()
	r.account.notify(r.account.allPeerIDs())
	return nil
}

// removeCandidate takes one Aven out of routeID's candidates, whichever row
// it is on: what deleting an Aven's peer does to its allocation's routes.
func (r *routeRegistry) removeCandidate(routeID, handle string) bool {
	r.mu.Lock()
	key := routeID + ":" + handle
	if primary, ok := r.routes[routeID]; ok && primary.Peer == handle {
		key = routeID
	}
	_, ok := r.routes[key]
	delete(r.routes, key)
	r.mu.Unlock()
	if ok {
		r.account.notify(r.account.allPeerIDs())
	}
	return ok
}

// hold keeps every candidate of routeID but admitted out of other nodes'
// offers; release lifts it. Pushed, though production's admission is not
// pushed on its own: the advertising step that follows it is.
func (r *routeRegistry) hold(routeID, admitted string) {
	r.mu.Lock()
	r.held[routeID] = admitted
	r.mu.Unlock()
	r.account.notify(r.account.allPeerIDs())
}

func (r *routeRegistry) release(routeID string) bool {
	r.mu.Lock()
	_, ok := r.held[routeID]
	delete(r.held, routeID)
	r.mu.Unlock()
	if ok {
		r.account.notify(r.account.allPeerIDs())
	}
	return ok
}

// HeldAvenCandidates implements control.NetmapHandler.HeldAvens.
func (r *routeRegistry) HeldAvenCandidates(context.Context, string) (map[string]string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.held) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(r.held))
	for routeID, admitted := range r.held {
		out[routeID] = admitted
	}
	return out, nil
}
