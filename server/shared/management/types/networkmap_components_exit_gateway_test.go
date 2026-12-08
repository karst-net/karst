package types

import (
	"context"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/route"
)

// Issue #636: a peer whose OS can't forward an exit route (0.0.0.0/0 or
// ::/0) must be dropped from that route's HA candidate set, however it
// ended up a member of the gateway group — but it must stay a normal
// candidate for an ordinary subnet route, which any OS can serve.
func TestGetRoutingPeerRoutes_DropsNonLinuxExitGatewayCandidate(t *testing.T) {
	exitRoute := &route.Route{
		ID:          "exit1",
		Network:     netip.MustParsePrefix("0.0.0.0/0"),
		NetworkType: route.IPv4Network,
		PeerGroups:  []string{"gw-group"},
		Enabled:     true,
		Metric:      9999,
	}
	subnetRoute := &route.Route{
		ID:          "subnet1",
		Network:     netip.MustParsePrefix("10.0.0.0/24"),
		NetworkType: route.IPv4Network,
		PeerGroups:  []string{"gw-group"},
		Enabled:     true,
		Metric:      9999,
	}

	components := &NetworkMapComponents{
		Peers: map[string]*ComponentPeer{
			"linux-peer":  {ID: "linux-peer", Key: "linux-key", GoOS: "linux"},
			"darwin-peer": {ID: "darwin-peer", Key: "darwin-key", GoOS: "darwin"},
		},
		Groups: map[string]*ComponentGroup{
			"gw-group": {ID: "gw-group", Name: "gw-group", Peers: []string{"linux-peer", "darwin-peer"}},
		},
		Routes: []*route.Route{exitRoute, subnetRoute},
	}

	ctx := context.Background()

	linuxRoutes, linuxDisabled := components.getRoutingPeerRoutes(ctx, "linux-peer")
	require.Empty(t, linuxDisabled)
	require.Len(t, linuxRoutes, 2, "a Linux candidate is a gateway for both the exit and the subnet route")

	darwinRoutes, darwinDisabled := components.getRoutingPeerRoutes(ctx, "darwin-peer")
	require.Empty(t, darwinDisabled)
	require.Len(t, darwinRoutes, 1, "a non-Linux candidate is dropped from the exit route's HA set, but keeps the subnet route")
	assert.Equal(t, route.ID("subnet1:darwin-peer"), darwinRoutes[0].ID)
	assert.Equal(t, "darwin-key", darwinRoutes[0].Peer)
}
