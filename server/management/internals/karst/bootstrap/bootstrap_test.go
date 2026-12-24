// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package bootstrap

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/netbirdio/netbird/management/internals/karst/control"
	"github.com/netbirdio/netbird/management/server/http/middleware/bypass"
	"github.com/netbirdio/netbird/management/server/types"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func newDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(
		sqlite.Open(fmt.Sprintf("file:bootstrap%s?mode=memory&cache=shared", t.Name())),
		&gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("db: %v", err)
	}
	if err := db.Exec("DROP TABLE IF EXISTS karst_server_keys").Error; err != nil {
		t.Fatalf("reset: %v", err)
	}
	return db
}

// The single most consequential property in this package. Nodes *pin* the
// public halves of these keys, so regenerating them on restart does not
// degrade gracefully — it breaks every enrolled node at once, and each one
// reports that the server failed to authenticate. An outage that looks like an
// attack.
func TestServerKeysSurviveRestart(t *testing.T) {
	db := newDB(t)

	first, err := loadOrCreateKeys(db, nil)
	if err != nil {
		t.Fatalf("first start: %v", err)
	}
	second, err := loadOrCreateKeys(db, nil)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}

	if !bytes.Equal(first.KemSeed, second.KemSeed) {
		t.Fatal("the KEM seed changed across a restart; every pinned node would break")
	}
	if !bytes.Equal(first.IdentitySeed, second.IdentitySeed) {
		t.Fatal("the identity seed changed across a restart")
	}
	if !bytes.Equal(first.PSKMaster, second.PSKMaster) {
		t.Fatal("the PSK master changed; every PSK in the network would change silently")
	}
}

func TestGeneratedKeysAreTheRightSizeAndNotEmpty(t *testing.T) {
	keys, err := loadOrCreateKeys(newDB(t), nil)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	for _, c := range []struct {
		name string
		got  []byte
		want int
	}{
		{"kem seed", keys.KemSeed, 64},
		{"identity seed", keys.IdentitySeed, 32},
		{"psk master", keys.PSKMaster, 32},
	} {
		if len(c.got) != c.want {
			t.Errorf("%s is %d bytes, want %d", c.name, len(c.got), c.want)
		}
		if allZero(c.got) {
			t.Errorf("%s is all zeros, so the CSPRNG did not run", c.name)
		}
	}
}

// Two fresh databases must not produce the same keys.
func TestSeparateDeploymentsGetSeparateKeys(t *testing.T) {
	a, err := loadOrCreateKeys(newDB(t), nil)
	if err != nil {
		t.Fatalf("a: %v", err)
	}
	// A distinct in-memory DSN.
	db, err := gorm.Open(sqlite.Open("file:bootstrap-other?mode=memory&cache=shared"),
		&gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("db: %v", err)
	}
	if err := db.Exec("DROP TABLE IF EXISTS karst_server_keys").Error; err != nil {
		t.Fatalf("reset: %v", err)
	}
	b, err := loadOrCreateKeys(db, nil)
	if err != nil {
		t.Fatalf("b: %v", err)
	}
	if bytes.Equal(a.PSKMaster, b.PSKMaster) {
		t.Fatal("two deployments derived the same PSK master")
	}
}

// Concurrent first starts must converge on one set of keys. Two processes each
// keeping their own would give half the fleet a pin the other half rejects.
func TestConcurrentFirstStartConverges(t *testing.T) {
	db := newDB(t)

	const n = 4
	type result struct {
		keys *ServerKeys
		err  error
	}
	results := make(chan result, n)
	for i := 0; i < n; i++ {
		go func() {
			k, err := loadOrCreateKeys(db, nil)
			results <- result{k, err}
		}()
	}

	var first *ServerKeys
	for i := 0; i < n; i++ {
		r := <-results
		if r.err != nil {
			t.Fatalf("concurrent start: %v", r.err)
		}
		if first == nil {
			first = r.keys
			continue
		}
		if !bytes.Equal(first.PSKMaster, r.keys.PSKMaster) {
			t.Fatal("concurrent first starts produced different keys")
		}
	}
}

// CurrentEpoch and EpochSeconds moved to control.CurrentEpoch/EpochSeconds
// (control/epoch.go) along with the tests of their pure-function-of-the-clock
// property and the clock-skew tolerance those tests establish — see
// control/epoch_test.go.

// The router dispatches on the first byte, and an unknown kind must not reach
// a handler.
func TestHandlerRoutesOnKind(t *testing.T) {
	h := &handler{}
	ctx := context.Background()

	if _, err := h.Handle(ctx, nil, nil, nil); err == nil {
		t.Fatal("an empty request was accepted")
	}
	if _, err := h.Handle(ctx, nil, nil, []byte{99}); err == nil {
		t.Fatal("an unknown request kind was accepted")
	}
	// A nil estavelleReport (as above) must error, not panic -- the same
	// guard every other kind's handler already has.
	if _, err := h.Handle(ctx, nil, nil, []byte{control.KindEstavelleReport}); err == nil {
		t.Fatal("a report with no estavelleReport handler configured was accepted")
	}
	if _, err := h.Handle(ctx, nil, nil, []byte{control.KindTrafficAudit}); err == nil {
		t.Fatal("a batch with no trafficAudit handler configured was accepted")
	}
	// Kinds are on the wire, so their values may not drift.
	if KindLogin != 1 || KindNetmap != 2 || control.KindEstavelleReport != 7 || control.KindTrafficAudit != 8 {
		t.Fatal("request kind values changed; existing nodes would break")
	}
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func TestLegacyCleanupPreservesAdministratorInvitations(t *testing.T) {
	db := newDB(t)
	if err := db.AutoMigrate(&types.SetupKey{}); err != nil {
		t.Fatal(err)
	}
	expiry := time.Now().Add(time.Hour)
	keys := []types.SetupKey{
		{Id: "legacy", Name: "portal device"},
		{Id: "member", Name: "portal device", OwnerUserID: "member"},
		{Id: "invitation", Name: "portal device", InvitationIssuerID: "admin", ExpiresAt: &expiry, UsageLimit: 1},
	}
	for i := range keys {
		if err := db.Create(&keys[i]).Error; err != nil {
			t.Fatal(err)
		}
	}
	if err := invalidateLegacyEnrollmentGrants(db); err != nil {
		t.Fatal(err)
	}
	for _, key := range keys {
		var stored types.SetupKey
		if err := db.Where("id = ?", key.Id).First(&stored).Error; err != nil {
			t.Fatal(err)
		}
		if stored.Revoked != (key.Id == "legacy") {
			t.Fatalf("wrong revocation state for %s: %v", key.Id, stored.Revoked)
		}
	}
}

// Regression test for the gap this package's own RegisterAPIExtension
// comment now explains: a relay-signed endpoint registered directly on the
// "/api" router (not karstRouter) still runs AuthMiddleware -- router.Use
// applies to the whole subrouter, not just routes added through
// karstRouter -- so without an explicit bypass entry every real call 401s
// before the handler's own signature check ever runs. estavellesEnroll had
// exactly this gap until PR #575; estavelleroster's own pull endpoint had it
// unnoticed through PRs #577-#579. This does not spin up the full
// RegisterAPIExtension closure (too many live dependencies for a unit
// test) -- it instead pins the exact bypass pattern bootstrap.go registers
// against a realistic request path, the same way a missing or mistyped "*"
// would actually fail in production.
func TestEstavelleRosterBypassPathMatchesARealPullRequest(t *testing.T) {
	registerRelaySignedEndpointAuthBypasses()
	defer func() {
		for _, p := range relaySignedEndpointBypassPaths {
			bypass.RemovePath(p)
		}
	}()

	dummyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// A real base64url-encoded 32-byte estavelle id: "-" and "_" are valid
	// characters in that alphabet, so this also guards against a glob
	// implementation that treats them as path separators.
	realPath := "/api/karst/v1/estavelles/SAvZbeQv8q43VC04qGZLohozu3Sb1-Sf3OUMukqp-XM/roster"
	request, err := http.NewRequest(http.MethodPost, realPath, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	recorder := httptest.NewRecorder()

	if !bypass.ShouldBypass(realPath, dummyHandler, recorder, request) {
		t.Fatal("a real roster-pull request path was not bypassed; AuthMiddleware would 401 it before estavelleroster.pull's own signature check ever runs")
	}
	if recorder.Code != http.StatusOK {
		t.Fatalf("bypassed request did not reach the handler: got status %d", recorder.Code)
	}
}

func TestTrafficAuditRetentionIsBounded(t *testing.T) {
	for raw, want := range map[string]time.Duration{"": 90 * 24 * time.Hour, "1": 24 * time.Hour, "365": 365 * 24 * time.Hour} {
		t.Setenv(trafficAuditRetentionEnv, raw)
		if got, err := trafficAuditRetention(); err != nil || got != want {
			t.Fatalf("%q: got %v, %v", raw, got, err)
		}
	}
	for _, raw := range []string{"0", "-1", "366", "90d", "forever"} {
		t.Setenv(trafficAuditRetentionEnv, raw)
		if _, err := trafficAuditRetention(); err == nil {
			t.Fatalf("%q was accepted", raw)
		}
	}
}
