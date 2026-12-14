// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package bootstrap

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/route"
)

func TestServesRoute(t *testing.T) {
	routes := []*route.Route{
		nil,
		{Peer: "subnet-router", Enabled: true},
		{PeerGroups: []string{"aven-alloc-1"}, Enabled: true},
		{Peer: "retired", Enabled: false},
		{PeerGroups: []string{"disabled-group"}, Enabled: false},
	}
	require.True(t, servesRoute("subnet-router", nil, routes), "named directly")
	require.True(t, servesRoute("aven", []string{"all", "aven-alloc-1"}, routes), "through a peer group, as Aven allocations are")
	require.False(t, servesRoute("laptop", []string{"all"}, routes), "an ordinary device")
	require.False(t, servesRoute("retired", nil, routes), "a disabled route offers nothing")
	require.False(t, servesRoute("member", []string{"disabled-group"}, routes))
}
