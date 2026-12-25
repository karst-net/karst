// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package trafficaudit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/stretchr/testify/require"
	pb "google.golang.org/protobuf/proto"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/netbirdio/netbird/shared/management/proto"
)

type fakeAccounts struct {
	live map[string]string
	err  error
}

func (f *fakeAccounts) AccountsByHandle(handles []string) (map[string]string, error) {
	out := map[string]string{}
	for _, handle := range handles {
		if account, ok := f.live[handle]; ok {
			out[handle] = account
		}
	}
	return out, f.err
}

type fakeRelays struct{ denied map[string]bool }

func (f *fakeRelays) ServesAccount(_ context.Context, _, account string) (bool, error) {
	return !f.denied[account], nil
}

type env struct {
	*Store
	accounts *fakeAccounts
	relays   *fakeRelays
	clock    time.Time
}

var epoch0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

// testDB is SQLite, or an isolated schema of the PostgreSQL server CI supplies.
func testDB(t *testing.T) *gorm.DB {
	t.Helper()
	quiet := &gorm.Config{Logger: logger.Discard}
	dsn := os.Getenv("KARST_TEST_POSTGRES_DSN")
	if dsn == "" {
		db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "audit.db")), quiet)
		require.NoError(t, err)
		return db
	}
	admin, err := gorm.Open(postgres.Open(dsn), quiet)
	require.NoError(t, err)
	adminSQL, err := admin.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = adminSQL.Close() })
	schema := fmt.Sprintf("traffic_audit_%d", time.Now().UnixNano())
	require.NoError(t, admin.Exec("CREATE SCHEMA "+schema).Error)
	t.Cleanup(func() { require.NoError(t, admin.Exec("DROP SCHEMA "+schema+" CASCADE").Error) })
	cfg, err := pgx.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.RuntimeParams["search_path"] = schema
	pool := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = pool.Close() })
	db, err := gorm.Open(postgres.New(postgres.Config{Conn: pool}), quiet)
	require.NoError(t, err)
	return db
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db := testDB(t)
	var err error
	e := &env{accounts: &fakeAccounts{live: map[string]string{}}, relays: &fakeRelays{denied: map[string]bool{}}, clock: epoch0}
	e.Store, err = NewStore(db, e.accounts, e.relays, DefaultRetention)
	require.NoError(t, err)
	e.now = func() time.Time { return e.clock }
	return e
}

func (e *env) mapping(t *testing.T, account string) string {
	t.Helper()
	versions, err := e.MappingVersions(context.Background(), []string{account})
	require.NoError(t, err)
	return versions[account]
}

func nodeBytes(seed byte) []byte { return bytes.Repeat([]byte{seed}, 32) }
func handle(seed byte) string    { return base64.StdEncoding.EncodeToString(nodeBytes(seed)) }

func row(seed byte, mapping string, in, out uint64) *proto.KarstTrafficAuditRow {
	return &proto.KarstTrafficAuditRow{
		Kind:         proto.KarstTrafficAuditKind_KARST_TRAFFIC_AUDIT_KIND_ESTAVELLE_USAGE,
		SourceNodeId: nodeBytes(seed), AccountMapping: mapping, BytesIn: in, BytesOut: out,
	}
}

func window(sequence uint64, start time.Time, rows ...*proto.KarstTrafficAuditRow) *proto.KarstTrafficAuditBatch {
	return &proto.KarstTrafficAuditBatch{
		Epoch: bytes.Repeat([]byte{7}, 16), Sequence: sequence,
		WindowStartUs: start.UnixMicro(), WindowEndUs: start.Add(time.Minute).UnixMicro(), Rows: rows,
	}
}

func (e *env) send(t *testing.T, reporter string, in *proto.KarstTrafficAuditBatch) error {
	t.Helper()
	body, err := pb.Marshal(in)
	require.NoError(t, err)
	from := Reporter{Type: Estavelle, ID: reporter}
	if strings.HasPrefix(reporter, "aven") {
		from.Type = Aven
	}
	return e.Ingest(context.Background(), from, sha256.Sum256(body), in)
}

func avenRow(seed byte, mapping string, in, out uint64) *proto.KarstTrafficAuditRow {
	r := row(seed, mapping, in, out)
	r.Kind = proto.KarstTrafficAuditKind_KARST_TRAFFIC_AUDIT_KIND_AVEN_USAGE
	return r
}

func (e *env) list(t *testing.T, account string) []Sample {
	t.Helper()
	samples, next, err := e.List(context.Background(), e.lastDay(account))
	require.NoError(t, err)
	require.Empty(t, next)
	return samples
}

func (e *env) lastDay(account string) Query {
	return Query{AccountID: account, Start: e.clock.Add(-24 * time.Hour), End: e.clock.Add(time.Second), Limit: MaxPageSize}
}

func (e *env) quarantined(t *testing.T) []string {
	t.Helper()
	var reasons []string
	require.NoError(t, e.db.Model(&Sample{}).Where("account_id = ''").Order("id").Pluck("quarantine", &reasons).Error)
	return reasons
}

func TestABatchIsStoredOnceHoweverOftenItIsSent(t *testing.T) {
	e := newEnv(t)
	in := window(1, epoch0, row(1, e.mapping(t, "a"), 10, 20))
	for range 3 {
		require.NoError(t, e.send(t, "relay", in))
	}
	samples := e.list(t, "a")
	require.Len(t, samples, 1)
	require.Equal(t, handle(1), samples[0].SourceNodeID)
	require.EqualValues(t, 10, samples[0].BytesIn)
	require.EqualValues(t, 20, samples[0].BytesOut)
	require.True(t, samples[0].WindowStart.Equal(epoch0))
}

func TestAReusedBatchIdentityWithOtherContentIsRefused(t *testing.T) {
	e := newEnv(t)
	mapping := e.mapping(t, "a")
	require.NoError(t, e.send(t, "relay", window(1, epoch0, row(1, mapping, 10, 20))))
	require.ErrorIs(t, e.send(t, "relay", window(1, epoch0, row(1, mapping, 99, 20))), ErrConflict)
	require.NoError(t, e.send(t, "other-relay", window(1, epoch0, row(1, mapping, 5, 5))), "identities are per reporter")
	require.Len(t, e.list(t, "a"), 2)
}

func TestRowsWithoutAnEstablishedAccountAreQuarantined(t *testing.T) {
	e := newEnv(t)
	a, b := e.mapping(t, "a"), e.mapping(t, "b")
	e.relays.denied["b"] = true
	e.accounts.live[handle(4)] = "somebody-else"
	require.NoError(t, e.send(t, "relay", window(1, epoch0,
		row(1, "", 1, 1),
		row(2, strings.Repeat("0", 64), 1, 1),
		row(3, b, 1, 1),
		row(4, a, 1, 1),
		row(5, a, 1, 1),
	)))
	require.Equal(t, []string{quarantineUnresolved, quarantineUnresolved, quarantineNotServed, quarantineConflict}, e.quarantined(t))
	samples := e.list(t, "a")
	require.Len(t, samples, 1, "a node that is gone keeps its account")
	require.Equal(t, handle(5), samples[0].SourceNodeID)
	require.Empty(t, e.list(t, "b"))
	require.Empty(t, e.list(t, "somebody-else"))
	_, _, err := e.List(context.Background(), e.lastDay(""))
	require.ErrorIs(t, err, ErrQuery, "quarantined rows must not be reachable by naming no account")
}

func TestAFailedLookupStoresNothingSoTheBatchCanBeRetried(t *testing.T) {
	e := newEnv(t)
	in := window(1, epoch0, row(1, e.mapping(t, "a"), 1, 1))
	e.accounts.err = errors.New("database is down")
	err := e.send(t, "relay", in)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrInvalid)
	require.NotErrorIs(t, err, ErrConflict)
	e.accounts.err = nil
	require.NoError(t, e.send(t, "relay", in))
	require.Len(t, e.list(t, "a"), 1)
}

func TestInvalidBatchesAreRefused(t *testing.T) {
	e := newEnv(t)
	for name, spoil := range map[string]func(*proto.KarstTrafficAuditBatch){
		"epoch":     func(b *proto.KarstTrafficAuditBatch) { b.Epoch = []byte{1} },
		"sequence":  func(b *proto.KarstTrafficAuditBatch) { b.Sequence = 1 << 63 },
		"no window": func(b *proto.KarstTrafficAuditBatch) { b.WindowEndUs = b.WindowStartUs },
		"far future": func(b *proto.KarstTrafficAuditBatch) {
			b.WindowEndUs = 1 << 62
		},
		"kind":  func(b *proto.KarstTrafficAuditBatch) { b.Rows[0].Kind = 99 },
		"node":  func(b *proto.KarstTrafficAuditBatch) { b.Rows[0].SourceNodeId = nil },
		"bytes": func(b *proto.KarstTrafficAuditBatch) { b.Rows[0].BytesOut = 1 << 63 },
		"rows": func(b *proto.KarstTrafficAuditBatch) {
			for len(b.Rows) <= MaxRows {
				b.Rows = append(b.Rows, b.Rows[0])
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			in := window(1, epoch0, row(1, "", 1, 1))
			spoil(in)
			require.ErrorIs(t, e.send(t, "relay", in), ErrInvalid)
		})
	}
}

func TestPagingReturnsEveryRowOnce(t *testing.T) {
	e := newEnv(t)
	mapping := e.mapping(t, "a")
	for sequence := range uint64(3) {
		var rows []*proto.KarstTrafficAuditRow
		for seed := range byte(7) {
			rows = append(rows, row(seed, mapping, sequence, 0))
		}
		require.NoError(t, e.send(t, "relay", window(sequence, e.clock, rows...)))
		e.clock = e.clock.Add(time.Minute)
	}
	for _, limit := range []int{1, 2, 3, 7, 20, 21, 22} {
		q := e.lastDay("a")
		q.Limit = limit
		seen := map[uint64]bool{}
		for {
			samples, next, err := e.List(context.Background(), q)
			require.NoError(t, err)
			for _, sample := range samples {
				require.False(t, seen[sample.ID], "limit %d repeated a row", limit)
				seen[sample.ID] = true
			}
			if next == "" {
				break
			}
			q.Cursor = next
		}
		require.Len(t, seen, 21, "limit %d", limit)
	}
	for _, cursor := range []string{"x", "1", "1.x", "-1.1", "1.-1", "9223372036854775807.1"} {
		q := e.lastDay("a")
		q.Cursor = cursor
		_, _, err := e.List(context.Background(), q)
		require.ErrorIs(t, err, ErrQuery, cursor)
	}
}

func TestExpiredDataIsHiddenAtOnceAndThenDeleted(t *testing.T) {
	e := newEnv(t)
	require.NoError(t, e.send(t, "relay", window(1, epoch0, row(1, e.mapping(t, "a"), 1, 1), row(2, "", 1, 1))))
	e.clock = epoch0.Add(DefaultRetention + time.Hour)
	q := Query{AccountID: "a", Start: epoch0.Add(-time.Hour), End: epoch0.Add(time.Hour), Limit: 10}
	samples, _, err := e.List(context.Background(), q)
	require.NoError(t, err)
	require.Empty(t, samples)

	require.NoError(t, e.send(t, "relay", window(2, e.clock, row(1, e.mapping(t, "a"), 1, 1))))
	require.NoError(t, e.Prune(context.Background()))
	var sampleCount, batchCount int64
	require.NoError(t, e.db.Model(&Sample{}).Count(&sampleCount).Error)
	require.NoError(t, e.db.Model(&batch{}).Count(&batchCount).Error)
	require.EqualValues(t, 1, sampleCount)
	require.EqualValues(t, 1, batchCount)
}

func TestRetentionIsBounded(t *testing.T) {
	e := newEnv(t)
	for _, retention := range []time.Duration{0, -1, MaxRetention + 1} {
		_, err := NewStore(e.db, e.accounts, e.relays, retention)
		require.Error(t, err)
	}
}

func TestCoverageShowsHolesAndDeclaredGaps(t *testing.T) {
	e := newEnv(t)
	mapping := e.mapping(t, "a")
	require.NoError(t, e.send(t, "relay", window(1, epoch0, row(1, mapping, 1, 1))))
	require.NoError(t, e.send(t, "relay", window(2, epoch0.Add(time.Minute))))
	late := window(9, epoch0.Add(10*time.Minute))
	late.Gaps = []proto.KarstTrafficAuditGap{
		proto.KarstTrafficAuditGap_KARST_TRAFFIC_AUDIT_GAP_UNCLEAN_RESTART,
		proto.KarstTrafficAuditGap_KARST_TRAFFIC_AUDIT_GAP_UNCLEAN_RESTART, 42,
	}
	require.NoError(t, e.send(t, "relay", late))
	require.NoError(t, e.send(t, "stranger", window(1, epoch0)))

	reporters, err := e.Coverage(context.Background(), e.lastDay("a"), []string{"relay", "silent"})
	require.NoError(t, err)
	require.Len(t, reporters, 2, "an estavelle this account has nothing to do with is not listed")
	require.Equal(t, "relay", reporters[0].ID)
	require.True(t, reporters[0].FirstWindowStart.Equal(epoch0))
	require.True(t, reporters[0].LastWindowEnd.Equal(epoch0.Add(11*time.Minute)))
	require.Equal(t, []Gap{
		{Start: epoch0.Add(2 * time.Minute), End: epoch0.Add(10 * time.Minute), Reasons: []string{"not_received"}},
		{Start: epoch0.Add(10 * time.Minute), End: epoch0.Add(11 * time.Minute), Reasons: []string{"unclean_restart", "unknown"}},
	}, reporters[0].Gaps)
	require.Equal(t, "silent", reporters[1].ID)
	require.Nil(t, reporters[1].LastWindowEnd)
}

func TestMappingVersionsAreStableAndOpaque(t *testing.T) {
	e := newEnv(t)
	first := e.mapping(t, "account-a")
	require.Len(t, first, 64)
	require.NotContains(t, first, "account-a")
	require.NotEqual(t, first, e.mapping(t, "account-b"))
	again, err := NewStore(e.db, e.accounts, e.relays, DefaultRetention)
	require.NoError(t, err)
	versions, err := again.MappingVersions(context.Background(), []string{"account-a", "account-a", ""})
	require.NoError(t, err)
	require.Equal(t, map[string]string{"account-a": first}, versions)
}

func TestAnAvenReportsOnlyForAccountsItWasAnAvenOf(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	known, err := e.IsAven(ctx, "aven-1")
	require.NoError(t, err)
	require.False(t, known)

	a, err := e.OfferAven(ctx, "aven-1", "a")
	require.NoError(t, err)
	require.Equal(t, e.mapping(t, "a"), a)
	b, err := e.OfferAven(ctx, "aven-2", "b")
	require.NoError(t, err)
	known, err = e.IsAven(ctx, "aven-1")
	require.NoError(t, err)
	require.True(t, known)
	for _, bad := range [][2]string{{"", "a"}, {"aven-1", ""}} {
		_, err = e.OfferAven(ctx, bad[0], bad[1])
		require.Error(t, err)
	}
	known, err = e.IsAven(ctx, "")
	require.NoError(t, err)
	require.False(t, known, "an empty ID must not match every aven")

	e.accounts.live[handle(3)] = "b"
	require.NoError(t, e.send(t, "aven-1", window(1, epoch0, avenRow(1, a, 10, 20), avenRow(2, b, 1, 1), avenRow(3, a, 1, 1))))
	require.Equal(t, []string{quarantineNotServed, quarantineConflict}, e.quarantined(t))
	require.Empty(t, e.list(t, "b"))
	samples := e.list(t, "a")
	require.Len(t, samples, 1)
	require.Equal(t, KindAvenUsage, samples[0].Kind)
	require.Equal(t, Aven, samples[0].ReporterType())
}

func TestAReporterCannotSendTheOtherKindOfRow(t *testing.T) {
	e := newEnv(t)
	mapping, err := e.OfferAven(context.Background(), "aven-1", "a")
	require.NoError(t, err)
	require.ErrorIs(t, e.send(t, "aven-1", window(1, epoch0, row(1, mapping, 1, 1))), ErrInvalid)
	require.ErrorIs(t, e.send(t, "relay", window(1, epoch0, avenRow(1, mapping, 1, 1))), ErrInvalid)
}

func TestCoverageIncludesTheAccountsAvensEvenWhenSilent(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	for _, offer := range [][2]string{{"aven-1", "a"}, {"aven-2", "a"}, {"aven-3", "b"}} {
		_, err := e.OfferAven(ctx, offer[0], offer[1])
		require.NoError(t, err)
	}
	require.NoError(t, e.send(t, "aven-2", window(1, epoch0, avenRow(1, e.mapping(t, "a"), 1, 1))))
	reporters := func() []Reporter {
		coverage, err := e.Coverage(ctx, e.lastDay("a"), []string{"relay"})
		require.NoError(t, err)
		out := []Reporter{}
		for _, c := range coverage {
			out = append(out, c.Reporter)
		}
		return out
	}
	require.Equal(t, []Reporter{{Aven, "aven-2"}, {Estavelle, "relay"}, {Aven, "aven-1"}}, reporters())

	// An aven that still has its role is offered again and stays listed; one
	// that lost it drops out of later periods.
	e.clock = epoch0.Add(48 * time.Hour)
	_, err := e.OfferAven(ctx, "aven-1", "a")
	require.NoError(t, err)
	require.Equal(t, []Reporter{{Estavelle, "relay"}, {Aven, "aven-1"}}, reporters())

	e.clock = epoch0.Add(DefaultRetention + 24*time.Hour)
	require.NoError(t, e.Prune(ctx))
	known, err := e.IsAven(ctx, "aven-2")
	require.NoError(t, err)
	require.False(t, known)
	known, err = e.IsAven(ctx, "aven-1")
	require.NoError(t, err)
	require.True(t, known)
}

func flowRow(seed byte, mapping string, ip netip.Addr, port uint32) *proto.KarstTrafficAuditRow {
	r := row(seed, mapping, 100, 200)
	r.Kind = proto.KarstTrafficAuditKind_KARST_TRAFFIC_AUDIT_KIND_AVEN_SUBNET_FLOW
	r.DstIp, r.DstPort, r.Protocol = ip.AsSlice(), port, 6
	r.FirstSeenUs, r.LastSeenUs = epoch0.UnixMicro(), epoch0.Add(time.Second).UnixMicro()
	return r
}

func TestDestinationsAreStoredAndFiltered(t *testing.T) {
	e := newEnv(t)
	account := e.mapping(t, "a")
	_, err := e.OfferAven(context.Background(), "aven", "a")
	require.NoError(t, err)
	v4, v6 := netip.MustParseAddr("10.0.0.5"), netip.MustParseAddr("fd00::5")
	in := window(1, epoch0, avenRow(1, account, 100, 200), flowRow(1, account, v4, 443), flowRow(1, account, v6, 53))
	in.Gaps = []proto.KarstTrafficAuditGap{proto.KarstTrafficAuditGap_KARST_TRAFFIC_AUDIT_GAP_DESTINATIONS_OMITTED}
	require.NoError(t, e.send(t, "aven", in))

	find := func(narrow func(*Query)) []Sample {
		q := e.lastDay("a")
		narrow(&q)
		samples, _, err := e.List(context.Background(), q)
		require.NoError(t, err)
		return samples
	}
	require.Len(t, find(func(*Query) {}), 3)
	require.Len(t, find(func(q *Query) { q.Kind = KindAvenSubnetFlow }), 2)
	require.Len(t, find(func(q *Query) { q.DestinationPort = 53 }), 1)
	got := find(func(q *Query) { q.DestinationIP = "10.0.0.5" })
	require.Len(t, got, 1)
	require.Equal(t, KindAvenSubnetFlow, got[0].Kind)
	require.Equal(t, Aven, got[0].ReporterType())
	require.EqualValues(t, 443, got[0].DestinationPort)
	require.EqualValues(t, 6, got[0].Protocol)
	require.True(t, got[0].FirstSeen.Equal(epoch0))
	require.True(t, got[0].LastSeen.Equal(epoch0.Add(time.Second)))
	usage := find(func(q *Query) { q.Kind = KindAvenUsage })
	require.Len(t, usage, 1)
	require.Empty(t, usage[0].DestinationIP)
	require.Nil(t, usage[0].FirstSeen)

	coverage, err := e.Coverage(context.Background(), e.lastDay("a"), nil)
	require.NoError(t, err)
	require.Contains(t, coverage[0].Gaps[len(coverage[0].Gaps)-1].Reasons, "destinations_omitted")
}

func TestDestinationsAreAcceptedOnlyWhereTheyBelong(t *testing.T) {
	e := newEnv(t)
	good := func() *proto.KarstTrafficAuditRow { return flowRow(1, "", netip.MustParseAddr("10.0.0.5"), 443) }
	require.ErrorIs(t, e.send(t, "relay", window(1, epoch0, good())), ErrInvalid)
	usage := avenRow(1, "", 1, 1)
	usage.DstIp = []byte{10, 0, 0, 5}
	require.ErrorIs(t, e.send(t, "aven", window(1, epoch0, usage)), ErrInvalid)
	for name, spoil := range map[string]func(*proto.KarstTrafficAuditRow){
		"no address":  func(r *proto.KarstTrafficAuditRow) { r.DstIp = nil },
		"bad address": func(r *proto.KarstTrafficAuditRow) { r.DstIp = []byte{1, 2, 3} },
		"port":        func(r *proto.KarstTrafficAuditRow) { r.DstPort = 65536 },
		"protocol":    func(r *proto.KarstTrafficAuditRow) { r.Protocol = 256 },
		"no times":    func(r *proto.KarstTrafficAuditRow) { r.FirstSeenUs = 0 },
		"backwards":   func(r *proto.KarstTrafficAuditRow) { r.LastSeenUs = r.FirstSeenUs - 1 },
	} {
		r := good()
		spoil(r)
		require.ErrorIs(t, e.send(t, "aven", window(1, epoch0, r)), ErrInvalid, name)
	}
}

func exitRow(seed byte, mapping string, host string) *proto.KarstTrafficAuditRow {
	r := flowRow(seed, mapping, netip.MustParseAddr("203.0.113.7"), 443)
	r.Kind = proto.KarstTrafficAuditKind_KARST_TRAFFIC_AUDIT_KIND_AVEN_EXIT_FLOW
	r.SniHost = host
	return r
}

func TestHostNamesAreStoredFilteredAndChecked(t *testing.T) {
	e := newEnv(t)
	account := e.mapping(t, "a")
	_, err := e.OfferAven(context.Background(), "aven", "a")
	require.NoError(t, err)
	longest := strings.Repeat("a", 253)
	require.NoError(t, e.send(t, "aven", window(1, epoch0, exitRow(1, account, "a.example"), exitRow(1, account, longest), exitRow(1, account, ""))))
	require.Len(t, e.list(t, "a"), 3)
	q := e.lastDay("a")
	q.SNIHost = "a.example"
	samples, _, err := e.List(context.Background(), q)
	require.NoError(t, err)
	require.Len(t, samples, 1)
	require.Equal(t, KindAvenExitFlow, samples[0].Kind)
	require.Equal(t, "a.example", samples[0].SNIHost)
	require.Equal(t, Aven, samples[0].ReporterType())

	for _, host := range []string{"A.example", "-x", "=cmd", "a b", "a\n", "\u00e9.example", longest + "a"} {
		require.ErrorIs(t, e.send(t, "aven", window(2, epoch0, exitRow(1, account, host))), ErrInvalid, host)
	}
	subnet := flowRow(1, account, netip.MustParseAddr("10.0.0.5"), 443)
	subnet.SniHost = "a.example"
	require.ErrorIs(t, e.send(t, "aven", window(2, epoch0, subnet)), ErrInvalid)
}

func TestQueryNamesAreStoredFilteredAndChecked(t *testing.T) {
	e := newEnv(t)
	account := e.mapping(t, "a")
	_, err := e.OfferAven(context.Background(), "aven", "a")
	require.NoError(t, err)
	dnsRow := func(name string) *proto.KarstTrafficAuditRow {
		r := flowRow(1, account, netip.MustParseAddr("10.0.0.53"), 53)
		r.Protocol = 17
		r.DnsName = name
		return r
	}
	require.NoError(t, e.send(t, "aven", window(1, epoch0, dnsRow("payroll.internal"), dnsRow("wiki.internal"), dnsRow(""))))
	q := e.lastDay("a")
	q.DNSName = "payroll.internal"
	samples, _, err := e.List(context.Background(), q)
	require.NoError(t, err)
	require.Len(t, samples, 1)
	require.Equal(t, KindAvenSubnetFlow, samples[0].Kind)
	require.Equal(t, "payroll.internal", samples[0].DNSName)
	require.Empty(t, samples[0].SNIHost)

	for _, name := range []string{"Payroll.internal", "=cmd", "a b", strings.Repeat("a", 254)} {
		require.ErrorIs(t, e.send(t, "aven", window(2, epoch0, dnsRow(name))), ErrInvalid, name)
	}
	exit := exitRow(1, account, "")
	exit.DnsName = "a.example"
	require.ErrorIs(t, e.send(t, "aven", window(2, epoch0, exit)), ErrInvalid, "never on exit traffic")
}
