// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/netbirdio/netbird/management/server/types"
	nbroute "github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/management/proto"
)

func effectiveRoute(id, prefix, gateway string) *nbroute.Route {
	network := netip.MustParsePrefix(prefix)
	networkType := nbroute.IPv4Network
	if network.Addr().Is6() {
		networkType = nbroute.IPv6Network
	}
	return &nbroute.Route{
		ID: nbroute.ID(id), Network: network, NetworkType: networkType, Peer: gateway,
		Metric: 100, Enabled: true, Masquerade: true,
	}
}

func TestProjectRouteOffersPreservesStableIdentityAndRole(t *testing.T) {
	route := effectiveRoute("route-a:selected-peer-id", "10.20.0.9/16", "gateway-a")
	offers, skipped := projectRouteOffers(&types.NetworkMap{Routes: []*nbroute.Route{route}}, "client-a", nil)
	if skipped != nil {
		t.Fatal(skipped)
	}
	if len(offers) != 1 {
		t.Fatalf("got %d offers, want 1", len(offers))
	}
	got := offers[0]
	if got.GetRouteId() != "route-a" || got.GetPrefix() != "10.20.0.0/16" {
		t.Fatalf("identity/prefix = %q %q", got.GetRouteId(), got.GetPrefix())
	}
	if got.GetRole() != proto.KarstRouteRole_KARST_ROUTE_ROLE_RECIPIENT {
		t.Fatalf("role = %s, want recipient", got.GetRole())
	}

	gateway, skipped := projectRouteOffers(&types.NetworkMap{Routes: []*nbroute.Route{route}}, "gateway-a", nil)
	if skipped != nil {
		t.Fatal(skipped)
	}
	if gateway[0].GetRole() != proto.KarstRouteRole_KARST_ROUTE_ROLE_AVEN {
		t.Fatalf("gateway role = %s", gateway[0].GetRole())
	}
}

func TestProjectRouteOffersMarksDefaultsAsExitAndSorts(t *testing.T) {
	routes := []*nbroute.Route{
		effectiveRoute("z", "::/0", "gateway-v6"),
		effectiveRoute("a", "0.0.0.0/0", "gateway-v4"),
	}
	offers, skipped := projectRouteOffers(&types.NetworkMap{Routes: routes}, "client-a", nil)
	if skipped != nil {
		t.Fatal(skipped)
	}
	if offers[0].GetRouteId() != "a" || offers[1].GetRouteId() != "z" {
		t.Fatalf("offers are not canonical: %q, %q", offers[0].GetRouteId(), offers[1].GetRouteId())
	}
	for _, offer := range offers {
		if offer.GetKind() != proto.KarstRouteKind_KARST_ROUTE_KIND_EXIT {
			t.Fatalf("%s kind = %s, want exit", offer.GetPrefix(), offer.GetKind())
		}
	}
}

func TestProjectRouteOffersSkipsUnsupportedRowsAndKeepsTheRest(t *testing.T) {
	cases := map[string]*nbroute.Route{
		"domain": {
			ID: "domain", NetworkType: nbroute.DomainNetwork, Peer: "gateway",
			Metric: 100, Enabled: true,
		},
		// What the aven allocator stored before it derived the type from
		// the prefix: a valid CIDR whose NetworkType is InvalidNetwork.
		"invalid network type": func() *nbroute.Route {
			r := effectiveRoute("untyped", "0.0.0.0/0", "gateway")
			r.NetworkType = nbroute.InvalidNetwork
			return r
		}(),
		"missing gateway": effectiveRoute("missing", "10.0.0.0/8", ""),
		"bad metric": func() *nbroute.Route {
			r := effectiveRoute("metric", "10.0.0.0/8", "gateway")
			r.Metric = 0
			return r
		}(),
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			good := effectiveRoute("good", "10.20.0.0/16", "gateway")
			offers, skipped := projectRouteOffers(&types.NetworkMap{Routes: []*nbroute.Route{bad, good}}, "client", nil)
			if len(skipped) != 1 || !strings.Contains(skipped[0].Error(), string(bad.ID)) {
				t.Fatalf("skipped = %v, want exactly the %q route", skipped, bad.ID)
			}
			if len(offers) != 1 || offers[0].GetRouteId() != "good" {
				t.Fatalf("offers = %v, want only the good route", offers)
			}
		})
	}
}

func TestProjectRouteOffersPropagatesDnsZoneAffinity(t *testing.T) {
	route := effectiveRoute("route-zone", "10.60.0.0/16", "gateway-zone")
	route.DnsZone = "legacy.example.internal"
	route.PinnedEgressIP = "203.0.113.10"
	offers, skipped := projectRouteOffers(&types.NetworkMap{Routes: []*nbroute.Route{route}}, "client-a", nil)
	if skipped != nil {
		t.Fatal(skipped)
	}
	if len(offers) != 1 {
		t.Fatalf("got %d offers, want 1", len(offers))
	}
	if got := offers[0].GetDnsZone(); got != "legacy.example.internal" {
		t.Fatalf("dns_zone = %q", got)
	}
	if got := offers[0].GetPinnedEgressIp(); got != "203.0.113.10" {
		t.Fatalf("pinned_egress_ip = %q", got)
	}
}

func TestProjectRouteOffersOmitsDisabledRows(t *testing.T) {
	route := effectiveRoute("disabled", "10.0.0.0/8", "gateway")
	route.Enabled = false
	offers, skipped := projectRouteOffers(&types.NetworkMap{Routes: []*nbroute.Route{route}}, "client", nil)
	if skipped != nil {
		t.Fatal(skipped)
	}
	if len(offers) != 0 {
		t.Fatalf("got %d offers for a disabled route", len(offers))
	}
}

// fakeConnectedChecker is a connectedChecker whose result is fixed at
// construction, so a test controls exactly which handles are "connected"
// without a database.
type fakeConnectedChecker map[string]struct{}

func (f fakeConnectedChecker) ConnectedHandles(handles []string) (map[string]struct{}, error) {
	out := make(map[string]struct{})
	for _, h := range handles {
		if _, ok := f[h]; ok {
			out[h] = struct{}{}
		}
	}
	return out, nil
}

func TestExcludeOfflineGatewaysDropsAnUnreachableCandidate(t *testing.T) {
	primary := effectiveRoute("route:primary", "10.50.0.0/24", "gw-primary")
	standby := effectiveRoute("route:standby", "10.50.0.0/24", "gw-standby")
	both := []*nbroute.Route{primary, standby}

	t.Run("both candidates connected", func(t *testing.T) {
		checker := fakeConnectedChecker{"gw-primary": {}, "gw-standby": {}}
		got, _, err := excludeOfflineGateways(both, "recipient", checker, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 2 {
			t.Fatalf("got %d routes, want 2", len(got))
		}
	})

	t.Run("the effective gateway is offline", func(t *testing.T) {
		checker := fakeConnectedChecker{"gw-standby": {}}
		got, _, err := excludeOfflineGateways(both, "recipient", checker, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Peer != "gw-standby" {
			t.Fatalf("got %+v, want only the standby route", got)
		}
	})

	t.Run("every candidate is offline", func(t *testing.T) {
		checker := fakeConnectedChecker{}
		got, _, err := excludeOfflineGateways(both, "recipient", checker, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 0 {
			t.Fatalf("got %d routes, want the route withdrawn entirely", len(got))
		}
	})

	t.Run("a node's own gateway route survives even if the liveness check would say no", func(t *testing.T) {
		checker := fakeConnectedChecker{}
		got, _, err := excludeOfflineGateways([]*nbroute.Route{primary}, "gw-primary", checker, false)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 {
			t.Fatalf("got %d routes, want self's own route kept unconditionally", len(got))
		}
	})
}

// ADR-0074 (issue #629): an EXIT route (prefix /0) whose every candidate is
// offline is kept, flagged, instead of withdrawn -- but only for a node that
// declared exit_availability_schema >= 1, and never for a subnet route.
func TestExcludeOfflineGatewaysKeepsAnAllOfflineExitGroupWhenDeclared(t *testing.T) {
	primary := effectiveRoute("exit:primary", "0.0.0.0/0", "gw-primary")
	standby := effectiveRoute("exit:standby", "0.0.0.0/0", "gw-standby")
	both := []*nbroute.Route{primary, standby}
	checker := fakeConnectedChecker{}

	got, offline, err := excludeOfflineGateways(both, "recipient", checker, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d routes, want both offline candidates kept", len(got))
	}
	if !offline[primary.GetHAUniqueID()] {
		t.Fatalf("offlineExitGroups = %v, want the group flagged", offline)
	}
}

func TestExcludeOfflineGatewaysStillDropsAnAllOfflineExitGroupWhenNotDeclared(t *testing.T) {
	primary := effectiveRoute("exit:primary", "0.0.0.0/0", "gw-primary")
	standby := effectiveRoute("exit:standby", "0.0.0.0/0", "gw-standby")
	both := []*nbroute.Route{primary, standby}
	checker := fakeConnectedChecker{}

	got, offline, err := excludeOfflineGateways(both, "recipient", checker, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("got %d routes, want the group withdrawn entirely (today's behavior)", len(got))
	}
	if len(offline) != 0 {
		t.Fatalf("offlineExitGroups = %v, want none", offline)
	}
}

func TestExcludeOfflineGatewaysStillDropsOneOfflineExitCandidateWhenAnotherIsLive(t *testing.T) {
	primary := effectiveRoute("exit:primary", "0.0.0.0/0", "gw-primary")
	standby := effectiveRoute("exit:standby", "0.0.0.0/0", "gw-standby")
	both := []*nbroute.Route{primary, standby}
	checker := fakeConnectedChecker{"gw-standby": {}}

	got, offline, err := excludeOfflineGateways(both, "recipient", checker, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Peer != "gw-standby" {
		t.Fatalf("got %+v, want only the live standby candidate -- a partially offline group is unchanged", got)
	}
	if len(offline) != 0 {
		t.Fatalf("offlineExitGroups = %v, want none: the group still has a live candidate", offline)
	}
}

func TestExcludeOfflineGatewaysNeverKeepsAnAllOfflineSubnetGroup(t *testing.T) {
	primary := effectiveRoute("subnet:primary", "10.50.0.0/24", "gw-primary")
	standby := effectiveRoute("subnet:standby", "10.50.0.0/24", "gw-standby")
	both := []*nbroute.Route{primary, standby}
	checker := fakeConnectedChecker{}

	got, offline, err := excludeOfflineGateways(both, "recipient", checker, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Fatalf("got %d routes, want a fully offline subnet group withdrawn regardless of keepOfflineExit", len(got))
	}
	if len(offline) != 0 {
		t.Fatalf("offlineExitGroups = %v, want none for a subnet route", offline)
	}
}

func TestProjectRouteOffersSetsAvenOfflineOnlyOnTheRecipientOffer(t *testing.T) {
	route := effectiveRoute("exit-offline", "0.0.0.0/0", "gw-offline")
	offlineExitGroups := map[nbroute.HAUniqueID]bool{route.GetHAUniqueID(): true}

	recipient, skipped := projectRouteOffers(&types.NetworkMap{Routes: []*nbroute.Route{route}}, "client-a", offlineExitGroups)
	if skipped != nil {
		t.Fatal(skipped)
	}
	if !recipient[0].GetAvenOffline() {
		t.Fatalf("recipient offer AvenOffline = false, want true")
	}

	aven, skipped := projectRouteOffers(&types.NetworkMap{Routes: []*nbroute.Route{route}}, "gw-offline", offlineExitGroups)
	if skipped != nil {
		t.Fatal(skipped)
	}
	if aven[0].GetAvenOffline() {
		t.Fatalf("aven's own offer AvenOffline = true, want false: self is proof of a live session")
	}
}

// Every exit shares 0.0.0.0/0, so the route's name is what lets a client
// label one apart from another: control sends it -- but only to a node that
// declared route_name_schema 1, since an older node would hash a named
// netmap differently from NetmapVersion and be resent it on every sync.
func TestProjectRouteOffersNamesRoutesOnlyForNodesThatDeclareIt(t *testing.T) {
	route := effectiveRoute("exit-or", "0.0.0.0/0", "gateway-a")
	route.NetID = "aven-demo-exit-or"
	project := func() []*proto.KarstRouteOffer {
		offers, skipped := projectRouteOffers(&types.NetworkMap{Routes: []*nbroute.Route{route}}, "client-a", nil)
		if skipped != nil {
			t.Fatal(skipped)
		}
		return offers
	}

	named := project()
	withholdRouteNames(named, 1)
	if got := named[0].GetName(); got != "aven-demo-exit-or" {
		t.Fatalf("name = %q, want the route's network id", got)
	}

	legacy := project()
	withholdRouteNames(legacy, 0)
	if got := legacy[0].GetName(); got != "" {
		t.Fatalf("name = %q sent to a node below route_name_schema 1", got)
	}
	unnamed := legacy[0]
	if NetmapVersion(&proto.KarstNetmapResponse{Routes: []*proto.KarstRouteOffer{unnamed}}) ==
		NetmapVersion(&proto.KarstNetmapResponse{Routes: named}) {
		t.Fatal("a named offer hashed the same as its unnamed form")
	}
}
