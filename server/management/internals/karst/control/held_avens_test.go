// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control

import (
	"testing"

	nbroute "github.com/netbirdio/netbird/route"
)

// #687: while an Aven version replacement holds its new Aven back, other
// nodes are offered only the Aven of record; the new Aven still gets its own
// routes; and a route nobody holds is untouched.
func TestAHeldAvenIsOfferedOnlyToItself(t *testing.T) {
	old := effectiveRoute("exit:old-key", "0.0.0.0/0", "old-key")
	newer := effectiveRoute("exit:new-key", "0.0.0.0/0", "new-key")
	other := effectiveRoute("subnet:gw", "10.1.0.0/24", "gw")
	routes := []*nbroute.Route{old, newer, other}
	held := map[string]string{"exit": "old-key"}

	got := excludeHeldAvens(routes, "recipient", held)
	if len(got) != 2 || got[0] != old || got[1] != other {
		t.Fatalf("a recipient was offered %v, want only the Aven of record and the unrelated route", peersOf(got))
	}
	if got := excludeHeldAvens(routes, "new-key", held); len(got) != 3 {
		t.Fatalf("the new Aven was offered %v, want its own route kept", peersOf(got))
	}
	if got := excludeHeldAvens(routes, "recipient", nil); len(got) != 3 {
		t.Fatalf("with nothing held, %v, want every route", peersOf(got))
	}
}

// The order matters: a held new Aven that is connected must not make an exit
// group look live when the Aven of record is offline. The group is then kept
// and flagged offline (ADR-0074), so a client fails closed, rather than
// dropped, which would let its traffic leave from its own address.
func TestAHeldAvenNeverMakesAnOfflineExitGroupLookLive(t *testing.T) {
	old := effectiveRoute("exit:old-key", "0.0.0.0/0", "old-key")
	newer := effectiveRoute("exit:new-key", "0.0.0.0/0", "new-key")
	connected := fakeConnectedChecker{"new-key": {}}

	routes := excludeHeldAvens([]*nbroute.Route{old, newer}, "recipient", map[string]string{"exit": "old-key"})
	got, offline, err := excludeOfflineGateways(routes, "recipient", connected, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != old || !offline[old.GetHAUniqueID()] {
		t.Fatalf("got %v, offline %v; want the Aven of record kept and its group flagged offline", peersOf(got), offline)
	}
}

func peersOf(routes []*nbroute.Route) []string {
	var out []string
	for _, r := range routes {
		out = append(out, r.Peer)
	}
	return out
}
