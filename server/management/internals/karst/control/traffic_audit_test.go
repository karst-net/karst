// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
	pb "google.golang.org/protobuf/proto"

	nbdns "github.com/netbirdio/netbird/dns"
	"github.com/netbirdio/netbird/management/internals/karst/node"
	"github.com/netbirdio/netbird/management/internals/karst/policy"
	"github.com/netbirdio/netbird/management/internals/karst/trafficaudit"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/proto"
)

type fakeTrafficAudit struct {
	reporter trafficaudit.Reporter
	avens    map[string]bool
	err      error
}

func (f *fakeTrafficAudit) IsAven(_ context.Context, id string) (bool, error) {
	return f.avens[id], f.err
}

func (f *fakeTrafficAudit) OfferAven(_ context.Context, id, account string) (string, error) {
	return id + "@" + account, f.err
}

func (f *fakeTrafficAudit) Ingest(_ context.Context, reporter trafficaudit.Reporter, _ [sha256.Size]byte, _ *proto.KarstTrafficAuditBatch) error {
	f.reporter = reporter
	return f.err
}

func TestTrafficAuditHandlerAcknowledgesOnlyWhatIsSettled(t *testing.T) {
	registry := newEstavelleReportTestStore(t)
	relay := mustCreateEstavelle(t, registry, "acct-a", 0x44)
	nodeID, err := base64.RawURLEncoding.DecodeString(relay.ID)
	require.NoError(t, err)
	body, err := pb.Marshal(&proto.KarstTrafficAuditBatch{Epoch: bytes.Repeat([]byte{1}, 16)})
	require.NoError(t, err)
	digest := sha256.Sum256(body)

	store := &fakeTrafficAudit{}
	h := &TrafficAuditHandler{Store: store, Relays: registry}
	ack := func(payload []byte) *proto.KarstTrafficAuditAck {
		t.Helper()
		reply, err := h.Handle(context.Background(), nodeID, nil, payload)
		require.NoError(t, err)
		out := &proto.KarstTrafficAuditAck{}
		require.NoError(t, pb.Unmarshal(reply, out))
		return out
	}

	got := ack(body)
	require.Equal(t, proto.KarstTrafficAuditAck_STORED, got.GetStatus())
	require.Equal(t, digest[:], got.GetDigest())
	require.Equal(t, trafficaudit.Reporter{Type: trafficaudit.Estavelle, ID: relay.ID}, store.reporter)

	for _, permanent := range []error{trafficaudit.ErrInvalid, trafficaudit.ErrConflict} {
		store.err = permanent
		got = ack(body)
		require.Equal(t, proto.KarstTrafficAuditAck_REJECTED, got.GetStatus())
		require.Equal(t, digest[:], got.GetDigest())
	}
	store.err = nil
	require.Equal(t, proto.KarstTrafficAuditAck_REJECTED, ack([]byte{0xff}).GetStatus())
	require.Equal(t, proto.KarstTrafficAuditAck_REJECTED, ack(make([]byte, maxTrafficAuditBytes+1)).GetStatus())

	store.err = errors.New("database is down")
	_, err = h.Handle(context.Background(), nodeID, nil, body)
	require.Error(t, err, "an acknowledgment here would delete the only copy")
}

func TestTrafficAuditHandlerAcceptsAnAvenUnderItsAuthenticatedIdentity(t *testing.T) {
	key := bytes.Repeat([]byte{5}, 64)
	store := &fakeTrafficAudit{avens: map[string]bool{node.Handle(key): true}}
	h := &TrafficAuditHandler{Store: store, Relays: newEstavelleReportTestStore(t)}
	// The node ID a client states is not what identifies it.
	for _, claimed := range [][]byte{nil, []byte(node.Handle(key)), []byte("someone else")} {
		store.reporter = trafficaudit.Reporter{}
		_, err := h.Handle(context.Background(), claimed, key, nil)
		require.NoError(t, err)
		require.Equal(t, trafficaudit.Reporter{Type: trafficaudit.Aven, ID: node.Handle(key)}, store.reporter)
	}
}

func TestTrafficAuditHandlerRefusesOtherNodesAndUnknownRelays(t *testing.T) {
	aven, other := bytes.Repeat([]byte{5}, 64), bytes.Repeat([]byte{6}, 64)
	store := &fakeTrafficAudit{avens: map[string]bool{node.Handle(aven): true}}
	h := &TrafficAuditHandler{Store: store, Relays: newEstavelleReportTestStore(t)}
	for _, sender := range []struct{ id, key []byte }{
		{nil, nil},
		{bytes.Repeat([]byte{9}, 32), aven},
		{[]byte(node.Handle(aven)), other},
		{[]byte(node.Handle(aven)), nil},
	} {
		_, err := h.Handle(context.Background(), sender.id, sender.key, nil)
		require.Error(t, err)
	}
	require.Empty(t, store.reporter)
}

func TestTrafficAuditIsOfferedToAvensOnly(t *testing.T) {
	const aven, client = proto.KarstRouteRole_KARST_ROUTE_ROLE_AVEN, proto.KarstRouteRole_KARST_ROUTE_ROLE_RECIPIENT
	offer := func(store *fakeTrafficAudit, routes ...*proto.KarstRouteOffer) (uint32, string) {
		resp := &proto.KarstNetmapResponse{Routes: routes}
		before := NetmapVersion(resp)
		(&NetmapHandler{TrafficAudit: store}).offerTrafficAudit(context.Background(), "self", "acct", resp, compiledPolicy{})
		require.Equal(t, before, NetmapVersion(resp), "an offer is not network map content")
		return resp.GetTrafficAuditSchema(), resp.GetTrafficAuditMapping()
	}

	schema, mapping := offer(&fakeTrafficAudit{},
		&proto.KarstRouteOffer{Role: client, AvenId: []byte("other")}, &proto.KarstRouteOffer{Role: aven, AvenId: []byte("self")})
	require.EqualValues(t, 1, schema)
	require.Equal(t, "self@acct", mapping)

	schema, mapping = offer(&fakeTrafficAudit{}, &proto.KarstRouteOffer{Role: client, AvenId: []byte("other")})
	require.EqualValues(t, 1, schema, "a former aven may still deliver what it holds")
	require.Empty(t, mapping)

	schema, mapping = offer(&fakeTrafficAudit{err: errors.New("database is down")}, &proto.KarstRouteOffer{Role: aven, AvenId: []byte("self")})
	require.Zero(t, schema, "an unknown answer must not look like a withdrawn role")
	require.Empty(t, mapping)
}

func TestDestinationsAreRecordedOnlyByAvensAndDisclosedToTheirUsers(t *testing.T) {
	const aven, client = proto.KarstRouteRole_KARST_ROUTE_ROLE_AVEN, proto.KarstRouteRole_KARST_ROUTE_ROLE_RECIPIENT
	audited := func(cidr, aven string) policy.AuditedNetwork {
		return policy.AuditedNetwork{Prefix: netip.MustParsePrefix(cidr), Aven: aven}
	}
	scopes := []*proto.KarstTrafficAuditScope{{Srcs: []string{"n"}, DstCidrs: []string{"10.0.0.0/24"}}}
	offer := func(store *fakeTrafficAudit, recorded []policy.AuditedNetwork, routes ...*proto.KarstRouteOffer) *proto.KarstNetmapResponse {
		resp := &proto.KarstNetmapResponse{Routes: routes}
		before := NetmapVersion(resp)
		(&NetmapHandler{TrafficAudit: store}).offerTrafficAudit(context.Background(), "self", "acct", resp, compiledPolicy{scopes: scopes, recorded: recorded})
		require.Equal(t, before, NetmapVersion(resp))
		return resp
	}
	from := func(id, aven, prefix string) *proto.KarstRouteOffer {
		return &proto.KarstRouteOffer{RouteId: id, Role: client, AvenId: []byte(aven), Prefix: prefix}
	}
	two := []policy.AuditedNetwork{audited("10.0.0.0/24", ""), audited("10.9.0.0/24", "")}

	got := offer(&fakeTrafficAudit{}, two, &proto.KarstRouteOffer{RouteId: "r", Role: aven, AvenId: []byte("self"), Prefix: "10.0.0.0/16"})
	require.Equal(t, scopes, got.GetTrafficAuditScopes())
	require.Empty(t, got.GetTrafficAuditRecordedCidrs(), "it does not record itself")

	got = offer(&fakeTrafficAudit{err: errors.New("database is down")}, two, from("r", "other", "10.0.0.0/8"))
	require.Empty(t, got.GetTrafficAuditScopes())
	require.Equal(t, []string{"10.0.0.0/24", "10.9.0.0/24"}, got.GetTrafficAuditRecordedCidrs())
	require.Equal(t, []string{"r"}, got.GetTrafficAuditRecordedRouteIds())

	got = offer(&fakeTrafficAudit{}, two, from("r", "other", "10.0.0.128/25"), from("elsewhere", "other", "10.1.0.0/24"))
	require.Equal(t, []string{"10.0.0.128/25"}, got.GetTrafficAuditRecordedCidrs(), "only what the route reaches")
	require.Equal(t, []string{"r"}, got.GetTrafficAuditRecordedRouteIds())

	exits := []*proto.KarstRouteOffer{from("exit-1", "one", "0.0.0.0/0"), from("exit-2", "two", "0.0.0.0/0")}
	got = offer(&fakeTrafficAudit{}, []policy.AuditedNetwork{audited("0.0.0.0/0", "two")}, exits...)
	require.Equal(t, []string{"0.0.0.0/0"}, got.GetTrafficAuditRecordedCidrs())
	require.Equal(t, []string{"exit-2"}, got.GetTrafficAuditRecordedRouteIds(), "the other exit does not record")
	got = offer(&fakeTrafficAudit{}, nil, exits...)
	require.Empty(t, got.GetTrafficAuditRecordedRouteIds())
}

func TestQueryNamesAreRecordedOnlyByAvensAndDisclosedForSubnetRoutes(t *testing.T) {
	const aven, client = proto.KarstRouteRole_KARST_ROUTE_ROLE_AVEN, proto.KarstRouteRole_KARST_ROUTE_ROLE_RECIPIENT
	dnsScopes := []*proto.KarstTrafficAuditScope{{Srcs: []string{"n"}, DstCidrs: []string{"10.0.0.53/32"}}}
	resolver := policy.RecordedResolver{Addr: netip.MustParseAddrPort("10.0.0.53:53"), Prefix: netip.MustParsePrefix("10.0.0.0/24")}
	offer := func(recorded []policy.RecordedResolver, routes ...*proto.KarstRouteOffer) *proto.KarstNetmapResponse {
		resp := &proto.KarstNetmapResponse{Routes: routes}
		before := NetmapVersion(resp)
		(&NetmapHandler{TrafficAudit: &fakeTrafficAudit{}}).offerTrafficAudit(context.Background(), "self", "acct", resp,
			compiledPolicy{dnsScopes: dnsScopes, dnsRecorded: recorded})
		require.Equal(t, before, NetmapVersion(resp))
		return resp
	}
	from := func(aven, prefix string) *proto.KarstRouteOffer {
		return &proto.KarstRouteOffer{RouteId: aven, Role: client, AvenId: []byte(aven), Prefix: prefix}
	}

	got := offer(nil, &proto.KarstRouteOffer{Role: aven, AvenId: []byte("self"), Prefix: "10.0.0.0/24"})
	require.Equal(t, dnsScopes, got.GetTrafficAuditDnsScopes())
	got = offer(nil, from("other", "10.0.0.0/24"))
	require.Empty(t, got.GetTrafficAuditDnsScopes(), "only an aven records")

	got = offer([]policy.RecordedResolver{resolver}, from("other", "10.0.0.0/24"))
	require.Equal(t, []string{"10.0.0.53:53"}, got.GetTrafficAuditDnsRecorded())
	got = offer([]policy.RecordedResolver{resolver}, from("other", "10.0.1.0/24"), from("exit", "0.0.0.0/0"))
	require.Empty(t, got.GetTrafficAuditDnsRecorded(), "names are not recorded behind an exit")
	named := resolver
	named.Aven = "another"
	got = offer([]policy.RecordedResolver{named}, from("other", "10.0.0.0/24"))
	require.Empty(t, got.GetTrafficAuditDnsRecorded(), "a grant naming one aven concerns only that one")
}

func TestNamedResolversAreThePlainDNSOnesAnAdministratorMarked(t *testing.T) {
	udp := func(ip string, port int) nbdns.NameServer {
		return nbdns.NameServer{IP: netip.MustParseAddr(ip), NSType: nbdns.UDPNameServerType, Port: port}
	}
	registry := &types.Account{NameServerGroups: map[string]*nbdns.NameServerGroup{
		"b": {Enabled: true, RecordQueryNames: true, Groups: []string{"g2", "g1"}, NameServers: []nbdns.NameServer{udp("10.0.0.53", 53),
			{IP: netip.MustParseAddr("10.0.0.54"), NSType: nbdns.DoTNameServerType, Port: 853}}},
		"a":        {Enabled: true, RecordQueryNames: true, Groups: []string{"g3"}, NameServers: []nbdns.NameServer{udp("fd00::53", 5353)}},
		"off":      {Enabled: false, RecordQueryNames: true, NameServers: []nbdns.NameServer{udp("10.0.0.1", 53)}},
		"unmarked": {Enabled: true, NameServers: []nbdns.NameServer{udp("10.0.0.2", 53)}},
	}}
	require.Equal(t, []policy.NamedResolver{
		{Addr: netip.MustParseAddrPort("[fd00::53]:5353"), Groups: []string{"g3"}},
		{Addr: netip.MustParseAddrPort("10.0.0.53:53"), Groups: []string{"g1", "g2"}},
	}, namedResolvers(registry))
	require.Empty(t, namedResolvers(nil))
}
