// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"time"

	"google.golang.org/grpc"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/netbirdio/netbird/management/internals/karst/channel"
	"github.com/netbirdio/netbird/management/internals/karst/control"
	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/estavelleservice"
	"github.com/netbirdio/netbird/management/internals/karst/identity"
	"github.com/netbirdio/netbird/management/internals/karst/node"
	"github.com/netbirdio/netbird/management/internals/karst/policy"
	"github.com/netbirdio/netbird/management/internals/karst/roster"
	"github.com/netbirdio/netbird/management/internals/karst/trafficaudit"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// trafficAuditFixture is the file `--traffic-audit` names. The same file
// starts the same server again: keys are derived from fixed seeds and the
// database is kept, so a test can stop the control plane and bring it back.
type trafficAuditFixture struct {
	Listen    string `json:"listen"`
	Database  string `json:"database"`
	Roster    string `json:"roster"`
	Estavelle string `json:"estavelle"`
	Clients   []struct {
		Key     string `json:"key"`
		Account string `json:"account"`
	} `json:"clients"`
}

type fixtureEntries []roster.Entry

func (f fixtureEntries) All() ([]roster.Entry, error) { return f, nil }

func (f fixtureEntries) AccountsByHandle(handles []string) (map[string]string, error) {
	out := map[string]string{}
	for _, handle := range handles {
		for _, entry := range f {
			if entry.Handle == handle {
				out[handle] = entry.AccountID
			}
		}
	}
	return out, nil
}

// trafficAuditHandler accepts what an Estavelle sends in production.
type trafficAuditHandler struct {
	audit  *control.TrafficAuditHandler
	report *control.EstavelleReportHandler
}

func (h trafficAuditHandler) Handle(ctx context.Context, nodeID, identityPub, payload []byte) ([]byte, error) {
	if len(payload) == 0 {
		return nil, errors.New("empty payload")
	}
	switch payload[0] {
	case control.KindTrafficAudit:
		return h.audit.Handle(ctx, nodeID, identityPub, payload[1:])
	case control.KindEstavelleReport:
		return h.report.Handle(ctx, nodeID, identityPub, payload[1:])
	}
	return nil, fmt.Errorf("unexpected request kind %d", payload[0])
}

// serveTrafficAudit runs the real store, handler, registry and roster writer.
// It prints the pins, plus an HTTP address answering `/usage?account=`.
func serveTrafficAudit(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var fixture trafficAuditFixture
	if err := json.Unmarshal(raw, &fixture); err != nil {
		return err
	}
	db, err := gorm.Open(sqlite.Open(filepath.Clean(fixture.Database)), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		return err
	}
	relays, err := estavellereg.NewStore(db)
	if err != nil {
		return err
	}
	services, err := estavelleservice.NewStore(db)
	if err != nil {
		return err
	}
	var entries fixtureEntries
	for _, client := range fixture.Clients {
		key, err := base64.StdEncoding.DecodeString(client.Key)
		if err != nil {
			return err
		}
		entries = append(entries, roster.Entry{Identity: node.Identity{Handle: node.Handle(key), PublicKey: key}, AccountID: client.Account})
		ctx := estavellereg.WithAccount(context.Background(), client.Account)
		registered, err := relays.List(ctx)
		if err != nil {
			return err
		}
		if len(registered) == 0 {
			if _, err := relays.Create(ctx, estavellereg.Entry{Address: "203.0.113.1:443", TLSServerName: "relay.test", IdentityKey: fixture.Estavelle}); err != nil {
				return err
			}
		}
	}
	store, err := trafficaudit.NewStore(db, entries, services, trafficaudit.DefaultRetention)
	if err != nil {
		return err
	}
	refresher, err := roster.New(entries, roster.Config{Path: fixture.Roster, Interval: 10 * time.Second, Audit: store}, func(format string, args ...any) {
		fmt.Fprintf(os.Stderr, format+"\n", args...)
	})
	if err != nil {
		return err
	}
	if err := refresher.Once(); err != nil {
		return err
	}
	go refresher.Run(context.Background())

	static, err := channel.NewStaticFromSeed(fixedSeed(64))
	if err != nil {
		return err
	}
	key, err := identity.FromSeed(fixedSeed(32))
	if err != nil {
		return err
	}
	svc := control.New(static, identity.ControlSigner{Key: key}, relays.LookupFunc(), identity.ControlVerifier{}, trafficAuditHandler{
		audit:  &control.TrafficAuditHandler{Store: store, Relays: relays},
		report: &control.EstavelleReportHandler{Relays: relays},
	})
	lis, err := net.Listen("tcp", fixture.Listen)
	if err != nil {
		return err
	}
	api, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	http.HandleFunc("/usage", serveUsage(store))
	go func() { _ = http.Serve(api, nil) }() //nolint:gosec // loopback test fixture

	ready, err := json.Marshal(map[string]string{
		"address": lis.Addr().String(), "api": api.Addr().String(),
		"static_kem": hex.EncodeToString(svc.Pins().StaticKEM), "verify_key": hex.EncodeToString(svc.Pins().VerifyKey),
	})
	if err != nil {
		return err
	}
	fmt.Println(string(ready))
	server := grpc.NewServer()
	proto.RegisterKarstControlServiceServer(server, svc)
	return server.Serve(lis)
}

// serveUsage answers `?account=` with everything stored for that account.
func serveUsage(store *trafficaudit.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := trafficaudit.Query{
			AccountID: r.URL.Query().Get("account"), Limit: trafficaudit.MaxPageSize,
			Start: time.Now().Add(-time.Hour), End: time.Now().Add(time.Minute),
		}
		if q.AccountID == "" {
			q.AccountID = fixtureAccountID
		}
		samples, _, err := store.List(r.Context(), q)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		reporters, err := store.Coverage(r.Context(), q, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"samples": samples, "reporters": reporters})
	}
}

// usageAudit gives a `--netmap --usage-audit` server the production store and
// handler for Aven usage. It has no Estavelle registry: only nodes report.
type usageAudit struct {
	store   *trafficaudit.Store
	handler *control.TrafficAuditHandler
}

func usageAuditMode() bool { return slices.Contains(os.Args[1:], "--usage-audit") }

// everyone is the group that holds every fixture node.
const everyone = "everyone"

// auditedGrants reads `--audit CIDR` for `--usage-audit`: a policy grant that
// asks for the destinations every node reaches in CIDR on port 22, as the
// policy member that follows "acls".
func auditedGrants() (string, error) {
	args := os.Args[1:]
	i := slices.Index(args, "--audit")
	if i < 0 || i+1 >= len(args) {
		return "", nil
	}
	if !usageAuditMode() {
		return "", fmt.Errorf("--audit needs --usage-audit")
	}
	grants, err := json.Marshal([]policy.Grant{{
		ID: "audited", Name: "Audited", SourceGroups: []string{everyone}, Networks: []string{args[i+1]}, Ports: "22", Audit: true,
	}})
	if err != nil {
		return "", fmt.Errorf("--audit: %w", err)
	}
	return `, "grants": ` + string(grants), nil
}

// GetAccount lets the policy above name a group.
func (m *memoryAccount) GetAccount(context.Context, string) (*types.Account, error) {
	return &types.Account{
		Id:     fixtureAccountID,
		Users:  map[string]*types.User{"fixture-user": {Id: "fixture-user"}},
		Groups: map[string]*types.Group{everyone: {ID: everyone, Name: everyone, Peers: m.allPeerIDs()}},
	}, nil
}

func newUsageAudit(db *gorm.DB, nodes *node.Store) (*usageAudit, error) {
	relays, err := estavellereg.NewStore(db)
	if err != nil {
		return nil, err
	}
	services, err := estavelleservice.NewStore(db)
	if err != nil {
		return nil, err
	}
	store, err := trafficaudit.NewStore(db, fixtureAccounts{nodes}, services, trafficaudit.DefaultRetention)
	if err != nil {
		return nil, err
	}
	return &usageAudit{store: store, handler: &control.TrafficAuditHandler{Store: store, Relays: relays}}, nil
}

// fixtureAccounts places every registered node in the one fixture account.
type fixtureAccounts struct{ nodes *node.Store }

func (f fixtureAccounts) AccountsByHandle(handles []string) (map[string]string, error) {
	out := map[string]string{}
	for _, handle := range handles {
		if _, err := f.nodes.Get(handle); err == nil {
			out[handle] = fixtureAccountID
		}
	}
	return out, nil
}

func fixedSeed(size int) []byte {
	seed := make([]byte, size)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return seed
}
