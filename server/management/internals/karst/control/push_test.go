// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
)

// manualTimers stands in for time.AfterFunc: each scheduled callback is
// recorded with its delay and runs only when the test fires it.
type manualTimers struct {
	delays []time.Duration
	funcs  []func()
}

func (m *manualTimers) afterFunc(d time.Duration, f func()) *time.Timer {
	m.delays = append(m.delays, d)
	m.funcs = append(m.funcs, f)
	return nil
}

// fire runs every callback scheduled so far, including ones those
// callbacks schedule, in order.
func (m *manualTimers) fire() {
	for len(m.funcs) > 0 {
		f := m.funcs[0]
		m.funcs, m.delays = m.funcs[1:], m.delays[1:]
		f()
	}
}

func pending(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func notifierFixture(t *testing.T, peers map[string][]string) (*AccountNotifier, *manualTimers, map[string]chan struct{}, *int) {
	t.Helper()
	ctx := context.Background()
	updates := update_channel.NewPeersUpdateManager(nil)
	channels := make(map[string]chan struct{})
	for _, ids := range peers {
		for _, id := range ids {
			channels[id] = updates.CreateNotificationChannel(ctx, id)
		}
	}
	timers := &manualTimers{}
	lookups := 0
	n := &AccountNotifier{
		Updates: updates,
		Peers: func(_ context.Context, accountID string) ([]string, error) {
			lookups++
			return peers[accountID], nil
		},
		afterFunc: timers.afterFunc,
	}
	return n, timers, channels, &lookups
}

func TestAccountNotifierPushesEveryNodeOfTheAccountOnce(t *testing.T) {
	n, timers, channels, lookups := notifierFixture(t, map[string][]string{
		"a": {"laptop", "aven"},
		"b": {"other-tenant"},
	})
	n.Notify("a")
	n.Notify("a")
	n.Notify("a")
	require.Equal(t, []time.Duration{DefaultPushCoalesce}, timers.delays, "a burst is one push")
	for _, ch := range channels {
		require.False(t, pending(ch), "nothing is pushed before the coalescing window ends")
	}
	timers.fire()
	require.Equal(t, 1, *lookups)
	require.True(t, pending(channels["laptop"]))
	require.True(t, pending(channels["aven"]))
	require.False(t, pending(channels["other-tenant"]), "another account's nodes are not woken")
}

func TestAccountNotifierPushesAgainForAChangeDuringAFlush(t *testing.T) {
	n, timers, channels, lookups := notifierFixture(t, map[string][]string{"a": {"laptop"}})
	n.Peers = func(_ context.Context, accountID string) ([]string, error) {
		*lookups++
		if *lookups == 1 {
			// A change commits while the first push is reading peers: it
			// must not be absorbed into a push that may have read too early.
			n.Notify(accountID)
		}
		return []string{"laptop"}, nil
	}
	n.Notify("a")
	timers.fire()
	require.Equal(t, 2, *lookups)
	require.True(t, pending(channels["laptop"]))
}

func TestAccountNotifierDelaysAndCoalescesNotifyAfter(t *testing.T) {
	n, timers, channels, _ := notifierFixture(t, map[string][]string{"a": {"laptop"}})
	n.NotifyAfter("a", 16*time.Second)
	require.Equal(t, []time.Duration{16 * time.Second}, timers.delays)
	timers.fire()
	require.True(t, pending(channels["laptop"]))
}

func TestAccountNotifierToleratesMissingPiecesAndLookupErrors(t *testing.T) {
	var nilNotifier *AccountNotifier
	nilNotifier.Notify("a")
	(&AccountNotifier{}).Notify("a")

	n, timers, channels, _ := notifierFixture(t, map[string][]string{"a": {"laptop"}})
	n.Notify("")
	require.Empty(t, timers.delays, "no account, no push")
	n.Peers = func(context.Context, string) ([]string, error) { return nil, errors.New("database down") }
	n.Notify("a")
	timers.fire()
	require.False(t, pending(channels["laptop"]), "a failed lookup pushes nothing; nodes fall back to polling")
	n.Peers = func(context.Context, string) ([]string, error) { return []string{"laptop"}, nil }
	n.Notify("a")
	timers.fire()
	require.True(t, pending(channels["laptop"]), "and the next change pushes again")
}

// #683: the generation advances when a push goes out, not when it is asked
// for: until then the change it covers may not have taken effect, and a
// device fetching in between must not be counted as having it.
func TestAccountNotifierAdvancesTheGenerationAsThePushGoesOut(t *testing.T) {
	n, timers, _, _ := notifierFixture(t, map[string][]string{"a": {"laptop"}})
	var bumped []string
	n.Generation = func(_ context.Context, accountID string) (uint64, error) {
		bumped = append(bumped, accountID)
		return uint64(len(bumped)), nil
	}
	n.NotifyAfter("a", 16*time.Second)
	n.Notify("a")
	require.Empty(t, bumped, "nothing advances before the push goes out")
	timers.fire()
	require.Equal(t, []string{"a"}, bumped, "one push, one generation")
}
