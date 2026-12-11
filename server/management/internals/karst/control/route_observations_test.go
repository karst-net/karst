// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control

import (
	"context"
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/netbirdio/netbird/management/internals/karst/routetelemetry"
	"github.com/netbirdio/netbird/management/server/types"
	nbroute "github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/management/proto"
)

func newRouteTelemetryTestStore(t *testing.T) *routetelemetry.Store {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("db: %v", err)
	}
	store, err := routetelemetry.NewStore(db)
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	return store
}

// This node (self) is route-a's gateway, so its egress and ingress report
// must both be recorded — the same defense-in-depth role check already
// covered by the non-gateway rejection test below, exercised here on its
// accepting path.
func TestRecordRouteObservationsStoresEgressAndIngress(t *testing.T) {
	store := newRouteTelemetryTestStore(t)
	h := &NetmapHandler{RouteTelemetry: store}
	route := effectiveRoute("route-a:selected-peer-id", "10.20.0.0/16", "gateway-a")
	offers, skipped := projectRouteOffers(&types.NetworkMap{Routes: []*nbroute.Route{route}}, "gateway-a", nil)
	if skipped != nil {
		t.Fatal(skipped)
	}

	reports := []*proto.KarstRouteObservation{{
		RouteId: "route-a", Bytes: 1000, Packets: 10, IngressBytes: 400, IngressPackets: 4,
	}}
	h.recordRouteObservations(context.Background(), "gateway-a", "acct-a", reports, offers, nil)

	byRoute, err := store.LatestByRoute(context.Background(), "acct-a")
	if err != nil {
		t.Fatal(err)
	}
	got, ok := byRoute["route-a"]
	if !ok {
		t.Fatalf("route-a not recorded in %+v", byRoute)
	}
	if got.Bytes != 1000 || got.Packets != 10 || got.IngressBytes != 400 || got.IngressPackets != 4 {
		t.Fatalf("got %+v, want bytes=1000 packets=10 ingress_bytes=400 ingress_packets=4", got)
	}
}

// Issue #404: forwarding_active is recorded alongside the byte counters,
// not derived from them -- a zero-byte, newly-installed rule and a failed
// apply must be distinguishable even though neither has moved traffic yet.
func TestRecordRouteObservationsStoresForwardingActive(t *testing.T) {
	store := newRouteTelemetryTestStore(t)
	h := &NetmapHandler{RouteTelemetry: store}
	route := effectiveRoute("route-a:selected-peer-id", "10.20.0.0/16", "gateway-a")
	offers, skipped := projectRouteOffers(&types.NetworkMap{Routes: []*nbroute.Route{route}}, "gateway-a", nil)
	if skipped != nil {
		t.Fatal(skipped)
	}

	reports := []*proto.KarstRouteObservation{{RouteId: "route-a", ForwardingActive: false}}
	h.recordRouteObservations(context.Background(), "gateway-a", "acct-a", reports, offers, nil)
	byRoute, err := store.LatestByRoute(context.Background(), "acct-a")
	if err != nil {
		t.Fatal(err)
	}
	if byRoute["route-a"].ForwardingActive {
		t.Fatalf("got %+v, want forwarding_active=false recorded as reported", byRoute["route-a"])
	}

	reports = []*proto.KarstRouteObservation{{RouteId: "route-a", ForwardingActive: true}}
	h.recordRouteObservations(context.Background(), "gateway-a", "acct-a", reports, offers, nil)
	byRoute, err = store.LatestByRoute(context.Background(), "acct-a")
	if err != nil {
		t.Fatal(err)
	}
	if !byRoute["route-a"].ForwardingActive {
		t.Fatalf("got %+v, want the later true report to replace the earlier false one", byRoute["route-a"])
	}
}

// Issue #554: observed_egress_ip is recorded alongside the other
// self-reported fields, keyed by the authenticated gateway -- the same
// defense-in-depth role check already covered by the non-gateway
// rejection test below, exercised here on its accepting path.
func TestRecordRouteObservationsStoresObservedEgressIP(t *testing.T) {
	store := newRouteTelemetryTestStore(t)
	h := &NetmapHandler{RouteTelemetry: store}
	route := effectiveRoute("route-a:selected-peer-id", "10.20.0.0/16", "gateway-a")
	offers, skipped := projectRouteOffers(&types.NetworkMap{Routes: []*nbroute.Route{route}}, "gateway-a", nil)
	if skipped != nil {
		t.Fatal(skipped)
	}

	reports := []*proto.KarstRouteObservation{{RouteId: "route-a", ObservedEgressIp: "203.0.113.9"}}
	h.recordRouteObservations(context.Background(), "gateway-a", "acct-a", reports, offers, nil)

	rows, err := store.LatestByAven(context.Background(), "acct-a")
	if err != nil {
		t.Fatal(err)
	}
	if got := rows["gateway-a"]["route-a"].ObservedEgressIP; got != "203.0.113.9" {
		t.Fatalf("got observed egress IP %q, want 203.0.113.9", got)
	}

	// #554's own acceptance criterion: simulate the address changing after
	// the binding was saved. A later report from the same authenticated
	// gateway must replace, not accumulate alongside, the earlier one.
	reports = []*proto.KarstRouteObservation{{RouteId: "route-a", ObservedEgressIp: "203.0.113.99"}}
	h.recordRouteObservations(context.Background(), "gateway-a", "acct-a", reports, offers, nil)
	rows, err = store.LatestByAven(context.Background(), "acct-a")
	if err != nil {
		t.Fatal(err)
	}
	if got := rows["gateway-a"]["route-a"].ObservedEgressIP; got != "203.0.113.99" {
		t.Fatalf("got observed egress IP %q, want the replaced 203.0.113.99", got)
	}
}

// self is route-a's recipient, not its gateway — the report must be
// rejected outright, egress and ingress alike, rather than partially
// recorded, or a node could pollute another gateway's NOC-visible
// throughput for a route it never actually forwarded.
func TestRecordRouteObservationsRejectsNonGatewayReportsEvenWithIngress(t *testing.T) {
	store := newRouteTelemetryTestStore(t)
	h := &NetmapHandler{RouteTelemetry: store}
	route := effectiveRoute("route-a:selected-peer-id", "10.20.0.0/16", "gateway-a")
	offers, skipped := projectRouteOffers(&types.NetworkMap{Routes: []*nbroute.Route{route}}, "not-the-gateway", nil)
	if skipped != nil {
		t.Fatal(skipped)
	}

	reports := []*proto.KarstRouteObservation{{
		RouteId: "route-a", Bytes: 1000, Packets: 10, IngressBytes: 400, IngressPackets: 4,
	}}
	h.recordRouteObservations(context.Background(), "not-the-gateway", "acct-a", reports, offers, nil)

	byRoute, err := store.LatestByRoute(context.Background(), "acct-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(byRoute) != 0 {
		t.Fatalf("got %+v, want nothing recorded for a non-gateway report", byRoute)
	}
}

// A pre-readiness binary has only counters. The proto3 default false must
// remain unknown; #422's true is useful even without the newer presence bit.
func TestGatewayReadinessMixedVersionReports(t *testing.T) {
	for _, tc := range []struct {
		name          string
		observation   *proto.KarstRouteObservation
		known, active bool
	}{
		{"counter-only", &proto.KarstRouteObservation{RouteId: "route-a", Bytes: 42}, false, false},
		{"422-ready", &proto.KarstRouteObservation{RouteId: "route-a", ForwardingActive: true}, true, true},
		{"422-false-ambiguous", &proto.KarstRouteObservation{RouteId: "route-a"}, false, false},
		{"explicit-degraded", &proto.KarstRouteObservation{RouteId: "route-a", ForwardingReadinessReported: true}, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := newRouteTelemetryTestStore(t)
			h := &NetmapHandler{RouteTelemetry: store}
			offers, skipped := projectRouteOffers(&types.NetworkMap{Routes: []*nbroute.Route{effectiveRoute("route-a:gateway-a", "10.20.0.0/16", "gateway-a")}}, "gateway-a", nil)
			if skipped != nil {
				t.Fatal(skipped)
			}
			h.recordRouteObservations(context.Background(), "gateway-a", "acct-a", []*proto.KarstRouteObservation{tc.observation}, offers, nil)
			rows, err := store.LatestByAven(context.Background(), "acct-a")
			if err != nil {
				t.Fatal(err)
			}
			got := rows["gateway-a"]["route-a"]
			if got.ReadinessReported != tc.known || got.ForwardingActive != tc.active {
				t.Fatalf("got %+v, want known=%v active=%v", got, tc.known, tc.active)
			}
		})
	}
}
