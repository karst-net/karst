// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control

import (
	"context"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map"
)

// DefaultPushCoalesce is how long an AccountNotifier waits after the first
// change in an account before pushing, so a burst (an allocation's
// enrollment, grant and publication land within milliseconds of each other)
// costs every node one re-fetch, not one per change.
const DefaultPushCoalesce = 500 * time.Millisecond

// AccountPeerIDs lists the peer IDs of every node in an account, connected or
// not. Reading them from the store rather than from this replica's own
// notification channels is what lets a push reach a node held by another
// replica: SendNotification publishes each peer ID to the HA hub.
type AccountPeerIDs func(ctx context.Context, accountID string) ([]string, error)

// AccountNotifier tells every node in an account to re-fetch its netmap now
// (GitHub issue #681), for a change to something every one of those netmaps
// is built from: the Estavelle registry and its grants, or a route
// candidate coming or going. Without it, nodes learn of such a change on
// their next poll, up to control::REFRESH (60 s) later.
//
// It only ever sends the unprompted KindPush signal that #72/#73 built.
// Nodes that already hold the current netmap are answered `unchanged`, so an
// unnecessary push costs one cheap round trip, never a full netmap.
type AccountNotifier struct {
	Peers   AccountPeerIDs
	Updates network_map.PeersUpdateManager
	// Coalesce is the window after an account's first change in which
	// further changes join the same push. Zero means DefaultPushCoalesce.
	Coalesce time.Duration
	// Generation, when set, advances the account's netmap generation as a
	// push goes out (#683). Called then rather than at Notify, because only
	// by then has every change the push covers committed and, for a
	// NotifyAfter delay, taken effect: a generation bumped before its change
	// would count devices as having a netmap they were never sent.
	Generation func(ctx context.Context, accountID string) (uint64, error)

	mu      sync.Mutex
	pending map[string]struct{}
	// afterFunc is time.AfterFunc, replaceable in tests.
	afterFunc func(time.Duration, func()) *time.Timer
}

// Notify schedules a push to every node in accountID. It never blocks on
// the database or the network, so it is safe to call from a store's write
// path. A nil notifier, or an empty account, does nothing.
func (n *AccountNotifier) Notify(accountID string) {
	n.NotifyAfter(accountID, 0)
}

// NotifyAfter is Notify for a change that only takes effect after delay:
// a route gateway's ended session is still counted as connected for
// node.ConnectedGracePeriod, so pushing at once would hand every node the
// netmap it already has.
func (n *AccountNotifier) NotifyAfter(accountID string, delay time.Duration) {
	if n == nil || n.Updates == nil || n.Peers == nil || accountID == "" {
		return
	}
	if delay > 0 {
		n.after(delay, func() { n.NotifyAfter(accountID, 0) })
		return
	}
	n.mu.Lock()
	if n.pending == nil {
		n.pending = make(map[string]struct{})
	}
	if _, ok := n.pending[accountID]; ok {
		n.mu.Unlock()
		return
	}
	n.pending[accountID] = struct{}{}
	n.mu.Unlock()
	window := n.Coalesce
	if window <= 0 {
		window = DefaultPushCoalesce
	}
	n.after(window, func() { n.flush(accountID) })
}

// flush clears the account's pending mark before reading its peers, so a
// change that lands while the push is going out schedules a push of its
// own rather than being absorbed into one that may have read too early.
func (n *AccountNotifier) flush(accountID string) {
	n.mu.Lock()
	delete(n.pending, accountID)
	n.mu.Unlock()
	ctx := context.Background()
	if n.Generation != nil {
		if _, err := n.Generation(ctx, accountID); err != nil {
			// The push still goes out; only cutover confirmation is affected.
			log.WithContext(ctx).Warnf("karst: netmap push for account %s: bump generation: %v", accountID, err)
		}
	}
	peerIDs, err := n.Peers(ctx, accountID)
	if err != nil {
		// Nodes still poll; a missed push delays them by at most REFRESH.
		log.WithContext(ctx).Warnf("karst: netmap push for account %s: list peers: %v", accountID, err)
		return
	}
	for _, peerID := range peerIDs {
		n.Updates.SendNotification(ctx, peerID)
	}
}

func (n *AccountNotifier) after(d time.Duration, f func()) {
	if n.afterFunc != nil {
		n.afterFunc(d, f)
		return
	}
	time.AfterFunc(d, f)
}
