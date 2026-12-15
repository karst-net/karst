// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package telemetry

import (
	"context"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// KarstMetrics are the server-side metrics for Karst's own subsystems —
// Bedrock anchoring, the relay registry, and PSK epoch rotation — tracked
// separately from the eleven metrics types above because none of those
// packages (bedrock, estavellereg, karst/control) exist outside Karst.
//
// Every gauge here is an ObservableGauge read by callback rather than
// recorded on a timer: the underlying value is cheap to keep current in an
// in-memory field at the point it actually changes (a write to the Bedrock
// log, a relay registry mutation, an epoch rotation), so a callback that
// only reads that field — rather than re-deriving the value from a database
// read on every scrape — is the pattern GRPCMetrics.activeStreamsGauge
// already established for exactly this reason.
type KarstMetrics struct {
	ctx context.Context

	bedrockChainDepthGauge metric.Int64ObservableGauge
	bedrockAnchorAgeGauge  metric.Int64ObservableGauge
	pskEpochAgeGauge       metric.Int64ObservableGauge
	relayRegistrySizeGauge metric.Int64ObservableGauge

	// netmapPushDurationHistogram is recorded directly (not cached/observed
	// like the four gauges above) — a histogram has no single "current
	// value" to hold between scrapes, so there is nothing for a callback to
	// read; each push records its own sample as it happens, the same way
	// the eleven pre-existing *_metrics.go files' histograms already do.
	netmapPushDurationHistogram metric.Int64Histogram

	// staleHomeEstavelleCounter counts netmap requests whose reported home
	// Estavelle is not in the account's registry: a node returning after the
	// relay it was homed on was replaced or withdrawn (#691, ADR-0080).
	staleHomeEstavelleCounter metric.Int64Counter

	mu sync.Mutex
	// Keyed by account ID. Karst's server-side account model is single-tenant
	// per deployment in the intended use (PLAN.md §0, bedrock.Scheduler's own
	// doc comment), so these maps hold one entry in practice — but the write
	// sites (bedrock.Log.Import, bedrock.Scheduler.Tick, estavellereg.Store's
	// Create/Delete) already carry an accountID, and every other per-account
	// metric in this package (GRPCMetrics, AccountManagerMetrics) labels by
	// it, so dropping the label here would be the inconsistent choice.
	bedrockChainDepth     map[string]int64
	bedrockLastAnchoredAt map[string]time.Time
	relayRegistrySize     map[string]int64

	// pskEpochLastBumpAt has no account_id label: control.NetmapHandler.Epoch
	// is one value for the whole process (control/epoch.go), not a
	// per-account roster field, so there is nothing to key it by.
	pskEpochLastBumpAt time.Time
}

// NewKarstMetrics creates KarstMetrics and registers its four gauges'
// callback.
func NewKarstMetrics(ctx context.Context, meter metric.Meter) (*KarstMetrics, error) {
	bedrockChainDepthGauge, err := meter.Int64ObservableGauge("management.karst.bedrock.chain.depth",
		// Deliberately no WithUnit("1") — verified against a real scrape
		// (go.opentelemetry.io/otel/exporters/prometheus v0.64.0) that unit
		// "1" appends a "_ratio" suffix to the exported name, which is
		// wrong for a plain count. An empty unit exports as bare
		// management_karst_bedrock_chain_depth.
		metric.WithDescription("Head sequence number of an account's Bedrock audit chain"),
	)
	if err != nil {
		return nil, err
	}

	bedrockAnchorAgeGauge, err := meter.Int64ObservableGauge("management.karst.bedrock.anchor.age.seconds",
		metric.WithUnit("seconds"),
		metric.WithDescription("Time since an account's Bedrock audit chain was last anchored"),
	)
	if err != nil {
		return nil, err
	}

	pskEpochAgeGauge, err := meter.Int64ObservableGauge("management.karst.psk.epoch.age.seconds",
		metric.WithUnit("seconds"),
		metric.WithDescription("Time since the PSK rotation epoch last advanced"),
	)
	if err != nil {
		return nil, err
	}

	relayRegistrySizeGauge, err := meter.Int64ObservableGauge("management.karst.relay.registry.size",
		// No WithUnit("1") — see bedrockChainDepthGauge's identical comment.
		metric.WithDescription("Number of relays registered to an account"),
	)
	if err != nil {
		return nil, err
	}

	netmapPushDurationHistogram, err := meter.Int64Histogram("management.karst.netmap.push.duration.ms",
		metric.WithUnit("milliseconds"),
		metric.WithDescription("Duration of one server-initiated netmap push to a connected node"),
	)
	if err != nil {
		return nil, err
	}

	staleHomeEstavelleCounter, err := meter.Int64Counter("management.karst.netmap.stale_home_estavelle",
		// No WithUnit("1") — see bedrockChainDepthGauge's identical comment.
		metric.WithDescription("Netmap requests reporting a home Estavelle that is no longer registered to the account"),
	)
	if err != nil {
		return nil, err
	}

	m := &KarstMetrics{
		ctx:                         ctx,
		bedrockChainDepthGauge:      bedrockChainDepthGauge,
		bedrockAnchorAgeGauge:       bedrockAnchorAgeGauge,
		pskEpochAgeGauge:            pskEpochAgeGauge,
		relayRegistrySizeGauge:      relayRegistrySizeGauge,
		netmapPushDurationHistogram: netmapPushDurationHistogram,
		staleHomeEstavelleCounter:   staleHomeEstavelleCounter,
		bedrockChainDepth:           make(map[string]int64),
		bedrockLastAnchoredAt:       make(map[string]time.Time),
		relayRegistrySize:           make(map[string]int64),
	}

	if _, err := meter.RegisterCallback(m.observe,
		bedrockChainDepthGauge, bedrockAnchorAgeGauge, pskEpochAgeGauge, relayRegistrySizeGauge,
	); err != nil {
		return nil, err
	}

	return m, nil
}

// observe is the callback the exporter invokes on every scrape. It only
// reads state already cached by the Set* methods below — no database access
// happens here, which is the point of caching in the first place.
func (m *KarstMetrics) observe(_ context.Context, o metric.Observer) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	for accountID, depth := range m.bedrockChainDepth {
		o.ObserveInt64(m.bedrockChainDepthGauge, depth,
			metric.WithAttributes(attribute.String(AccountIDLabel, accountID)))
	}
	for accountID, at := range m.bedrockLastAnchoredAt {
		o.ObserveInt64(m.bedrockAnchorAgeGauge, int64(now.Sub(at).Seconds()),
			metric.WithAttributes(attribute.String(AccountIDLabel, accountID)))
	}
	for accountID, size := range m.relayRegistrySize {
		o.ObserveInt64(m.relayRegistrySizeGauge, size,
			metric.WithAttributes(attribute.String(AccountIDLabel, accountID)))
	}
	// Zero-value pskEpochLastBumpAt means the epoch has never been observed
	// to rotate yet (a freshly started process) — reporting age against it
	// would be a fabricated value, not a real "since", so it is omitted from
	// the scrape entirely rather than emitted as a huge or negative number.
	if !m.pskEpochLastBumpAt.IsZero() {
		o.ObserveInt64(m.pskEpochAgeGauge, int64(now.Sub(m.pskEpochLastBumpAt).Seconds()))
	}
	return nil
}

// SetBedrockChainDepth records accountID's current Bedrock chain head
// sequence number. m may be nil (metrics are optional plumbing throughout
// Karst — see control.EpochScheduler.Updates for the same convention), in
// which case every Set* method here is a no-op.
func (m *KarstMetrics) SetBedrockChainDepth(accountID string, depth uint64) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bedrockChainDepth[accountID] = int64(depth)
}

// SetBedrockLastAnchoredAt records when accountID's Bedrock chain was last
// anchored, so the age gauge can compute time.Since(at) at scrape time.
func (m *KarstMetrics) SetBedrockLastAnchoredAt(accountID string, at time.Time) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bedrockLastAnchoredAt[accountID] = at
}

// SetRelayRegistrySize records the current number of relays registered to
// accountID.
func (m *KarstMetrics) SetRelayRegistrySize(accountID string, size int) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.relayRegistrySize[accountID] = int64(size)
}

// RecordNetmapPushDuration records how long one server-initiated netmap push
// took, labeled by trigger — the update-manager event that caused it
// (`peer_status`, `route_change`, `policy_change`, `bedrock_anchor`), or
// "unknown" where the caller cannot tell (see control.Service's own comment
// on why its one call site always passes "unknown": the update-manager
// channel it reads carries no reason, by design — see
// network_map.PeersUpdateManager.SendNotification). ctx should carry the
// same span used to time the push, so the recorded sample gets a trace
// exemplar rather than existing as a number with no way back to the request
// that produced it.
func (m *KarstMetrics) RecordNetmapPushDuration(ctx context.Context, trigger string, d time.Duration) {
	if m == nil {
		return
	}
	m.netmapPushDurationHistogram.Record(ctx, d.Milliseconds(), metric.WithAttributes(attribute.String("trigger", trigger)))
}

// RecordStaleHomeEstavelle counts one netmap request whose reported home
// Estavelle is not registered to the account (#691).
func (m *KarstMetrics) RecordStaleHomeEstavelle(ctx context.Context, accountID string) {
	if m == nil {
		return
	}
	m.staleHomeEstavelleCounter.Add(ctx, 1, metric.WithAttributes(attribute.String("account_id", accountID)))
}

// SetPSKEpochLastBumpAt records when the PSK rotation epoch last advanced,
// called by control.EpochScheduler only on an actual rotation (not on every
// tick), so the age gauge reflects time since the last real change.
func (m *KarstMetrics) SetPSKEpochLastBumpAt(at time.Time) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pskEpochLastBumpAt = at
}
