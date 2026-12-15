// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package bootstrap

import (
	"context"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
	"github.com/netbirdio/netbird/management/internals/karst/control"
	"github.com/netbirdio/netbird/management/internals/karst/node"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/route"
)

// gatewayCloseMargin is added to node.ConnectedGracePeriod before pushing a
// route gateway's departure: until the grace period has passed,
// excludeOfflineGateways still counts the gateway as connected, and a push
// would only hand every node the netmap it already has.
const gatewayCloseMargin = time.Second

// newNetmapPusher builds the account-wide push of GitHub issue #681, reading
// an account's peers from the store so that, under HA, SendNotification's
// own publish reaches nodes held by other replicas.
//
// Each push advances the account's netmap generation (#683), so that an
// orchestrator can confirm the change it pushed has reached devices.
func newNetmapPusher(sql *store.SqlStore, updates network_map.PeersUpdateManager, nodes *node.Store) *control.AccountNotifier {
	return &control.AccountNotifier{
		Updates:    updates,
		Generation: nodes.BumpNetmapGeneration,
		Peers: func(ctx context.Context, accountID string) ([]string, error) {
			peers, err := sql.GetAccountPeers(ctx, store.LockingStrengthNone, accountID, "", "")
			if err != nil {
				return nil, err
			}
			ids := make([]string, 0, len(peers))
			for _, p := range peers {
				ids = append(ids, p.ID)
			}
			return ids, nil
		},
	}
}

// gatewaySessionPush returns control.Service's session hook: when a node
// that can serve a route opens or closes its session, the nodes of its
// account are told to re-fetch, so a route candidate's arrival or
// departure reaches recipients in seconds instead of on their next poll.
// Sessions of nodes that serve no route push nothing: an ordinary device
// connecting changes no other node's netmap.
func gatewaySessionPush(sql *store.SqlStore, notifier *control.AccountNotifier) func(handle string, connected bool) {
	return func(handle string, connected bool) {
		// The hook runs on the session's own goroutine; the lookups below
		// must not delay it.
		go func() {
			ctx := context.Background()
			peer, err := sql.GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, handle)
			if err != nil {
				return // not a mesh peer (yet): nothing routes through it
			}
			routes, err := sql.GetAccountRoutes(ctx, store.LockingStrengthNone, peer.AccountID)
			if err != nil {
				log.WithContext(ctx).Debugf("karst: netmap push: routes for account %s: %v", peer.AccountID, err)
				return
			}
			groups, err := sql.GetPeerGroupIDs(ctx, store.LockingStrengthNone, peer.AccountID, peer.ID)
			if err != nil {
				log.WithContext(ctx).Debugf("karst: netmap push: groups for peer %s: %v", peer.ID, err)
				return
			}
			if !servesRoute(peer.ID, groups, routes) {
				return
			}
			if connected {
				notifier.Notify(peer.AccountID)
				return
			}
			notifier.NotifyAfter(peer.AccountID, node.ConnectedGracePeriod+gatewayCloseMargin)
		}()
	}
}

// servesRoute reports whether a peer is a candidate gateway of any enabled
// route: named directly, or a member of one of the route's peer groups (how
// every Aven allocation's routes are built).
func servesRoute(peerID string, peerGroups []string, routes []*route.Route) bool {
	member := make(map[string]struct{}, len(peerGroups))
	for _, g := range peerGroups {
		member[g] = struct{}{}
	}
	for _, r := range routes {
		if r == nil || !r.Enabled {
			continue
		}
		if r.Peer == peerID {
			return true
		}
		for _, g := range r.PeerGroups {
			if _, ok := member[g]; ok {
				return true
			}
		}
	}
	return false
}
