// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control

import (
	"testing"

	"github.com/netbirdio/netbird/shared/management/proto"
)

type fakeRetiring map[string]struct{}

func (f fakeRetiring) RetiringHandles([]string) (map[string]struct{}, error) { return f, nil }

// #682: a retiring Aven's offers stay, flagged, and only as offers to a
// recipient; what an Aven is told about its own routes is unchanged.
func TestARetiringAvensOffersStayFlaggedForRecipients(t *testing.T) {
	offers := []*proto.KarstRouteOffer{
		{RouteId: "exit", AvenId: []byte("old"), Role: proto.KarstRouteRole_KARST_ROUTE_ROLE_RECIPIENT},
		{RouteId: "exit", AvenId: []byte("new"), Role: proto.KarstRouteRole_KARST_ROUTE_ROLE_RECIPIENT},
		{RouteId: "lan", AvenId: []byte("old"), Role: proto.KarstRouteRole_KARST_ROUTE_ROLE_AVEN},
	}
	if err := markRetiringCandidates(offers, fakeRetiring{"old": {}}); err != nil {
		t.Fatalf("mark: %v", err)
	}
	if len(offers) != 3 {
		t.Fatalf("got %d offers, want all 3: retiring is not a withdrawal", len(offers))
	}
	if !offers[0].GetRetiring() || offers[1].GetRetiring() || offers[2].GetRetiring() {
		t.Fatalf("retiring = %v %v %v, want true false false",
			offers[0].GetRetiring(), offers[1].GetRetiring(), offers[2].GetRetiring())
	}
}

// #682: a node that never declared retiring_schema sees a retiring
// Estavelle as an ordinary one, and the shared entry is not touched.
func TestAnOlderNodeNeverSeesARetiringEstavelle(t *testing.T) {
	shared := []*proto.KarstEstavelle{
		{Address: "a:443", EstavelleId: []byte("a"), Retiring: true},
		{Address: "b:443", EstavelleId: []byte("b")},
	}
	older := gateRetiringEstavelles(shared, 0)
	if len(older) != 2 || older[0].GetRetiring() || older[0].GetAddress() != "a:443" {
		t.Fatalf("older node sees %v, want both Estavelles, neither retiring", older)
	}
	if !shared[0].GetRetiring() {
		t.Fatal("gating changed the shared entry")
	}
	if newer := gateRetiringEstavelles(shared, 1); !newer[0].GetRetiring() {
		t.Fatal("a node declaring retiring_schema 1 was not told")
	}
}

// #682: the flags move the netmap version when set, and leave every netmap
// without one at the version it always had: an older node, which is never
// sent either, must go on computing the same version as the server.
func TestRetiringMovesTheVersionOnlyWhenSet(t *testing.T) {
	resp := func(relayRetiring, routeRetiring bool) *proto.KarstNetmapResponse {
		return &proto.KarstNetmapResponse{
			Estavelles: []*proto.KarstEstavelle{{Address: "a:443", EstavelleId: []byte("a"), Retiring: relayRetiring}},
			Routes:     []*proto.KarstRouteOffer{{RouteId: "exit", AvenId: []byte("g"), Retiring: routeRetiring}},
		}
	}
	base := NetmapVersion(resp(false, false))
	if NetmapVersion(resp(true, false)) == base {
		t.Fatal("a retiring Estavelle did not move the version")
	}
	if NetmapVersion(resp(false, true)) == base {
		t.Fatal("a retiring route candidate did not move the version")
	}
	if NetmapVersion(resp(true, false)) == NetmapVersion(resp(false, true)) {
		t.Fatal("which resource is retiring does not move the version")
	}
}
