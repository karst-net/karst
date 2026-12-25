// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/karst/audit"
	"github.com/netbirdio/netbird/management/internals/karst/bedrock"
	"github.com/netbirdio/netbird/management/internals/karst/compliance"
	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/grouplocation"
	"github.com/netbirdio/netbird/management/internals/karst/identity"
	"github.com/netbirdio/netbird/management/internals/karst/node"
	karstpolicy "github.com/netbirdio/netbird/management/internals/karst/policy"
	"github.com/netbirdio/netbird/management/internals/karst/regionallow"
	"github.com/netbirdio/netbird/management/internals/karst/routetelemetry"
	"github.com/netbirdio/netbird/management/internals/karst/scalingmode"
	"github.com/netbirdio/netbird/management/server/account"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/permissions/roles"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/route"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/status"
	"gopkg.in/yaml.v3"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// karstOpenAPISchemas is deliberately a small, strict response-field checker.
// OpenAPI permits undeclared extra fields by default, but Karst does not: an
// undeclared response field is invisible to generated clients and is contract
// drift. This test guard catches that class while keeping the schema as the
// source of truth rather than maintaining a second response model in tests.
type karstOpenAPISchemas struct {
	Paths      map[string]map[string]any `yaml:"paths"`
	Components struct {
		Schemas map[string]map[string]any `yaml:"schemas"`
	} `yaml:"components"`
}

func loadKarstOpenAPISchemas(t *testing.T) karstOpenAPISchemas {
	t.Helper()
	path := filepath.Join("shared", "management", "http", "api", "karst-openapi.yml")
	contents, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		path = filepath.Join("..", "..", "..", "..", "shared", "management", "http", "api", "karst-openapi.yml")
		contents, err = os.ReadFile(path)
	}
	require.NoError(t, err)
	var spec karstOpenAPISchemas
	require.NoError(t, yaml.Unmarshal(contents, &spec))
	return spec
}

func responseSchema(spec karstOpenAPISchemas, path, method, status string) map[string]any {
	operation, ok := spec.Paths[path][strings.ToLower(method)].(map[string]any)
	if !ok {
		return nil
	}
	responses, _ := operation["responses"].(map[string]any)
	response, _ := responses[status].(map[string]any)
	content, _ := response["content"].(map[string]any)
	jsonContent, _ := content["application/json"].(map[string]any)
	schema, _ := jsonContent["schema"].(map[string]any)
	return schema
}

func assertDeclaredResponseFields(t *testing.T, spec karstOpenAPISchemas, schema map[string]any, value any, where string) {
	t.Helper()
	if reference, ok := schema["$ref"].(string); ok {
		schema = spec.Components.Schemas[strings.TrimPrefix(reference, "#/components/schemas/")]
	}
	object, ok := value.(map[string]any)
	if !ok {
		return
	}
	properties := schemaProperties(spec, schema)
	for key, child := range object {
		childSchema, declared := properties[key].(map[string]any)
		require.Truef(t, declared, "%s returns undeclared field %q", where, key)
		if nested, ok := child.(map[string]any); ok {
			assertDeclaredResponseFields(t, spec, childSchema, nested, where+"."+key)
		}
		if values, ok := child.([]any); ok {
			itemSchema, _ := childSchema["items"].(map[string]any)
			for _, item := range values {
				assertDeclaredResponseFields(t, spec, itemSchema, item, where+"."+key)
			}
		}
	}
}

func schemaProperties(spec karstOpenAPISchemas, schema map[string]any) map[string]any {
	if reference, ok := schema["$ref"].(string); ok {
		schema = spec.Components.Schemas[strings.TrimPrefix(reference, "#/components/schemas/")]
	}
	properties, _ := schema["properties"].(map[string]any)
	result := make(map[string]any, len(properties))
	for key, value := range properties {
		result[key] = value
	}
	allOf, _ := schema["allOf"].([]any)
	for _, item := range allOf {
		child, _ := item.(map[string]any)
		for key, value := range schemaProperties(spec, child) {
			result[key] = value
		}
	}
	return result
}

type fakeNodes map[string]*node.Identity

func (f fakeNodes) Get(handle string) (*node.Identity, error) {
	identity, ok := f[handle]
	if !ok {
		return nil, node.ErrUnknownNode
	}
	return identity, nil
}

func (f fakeNodes) RespondingHandles([]string) (map[string]struct{}, error) { return nil, nil }

func (f fakeNodes) LastSeen(string) (*time.Time, error) { return nil, nil }

func (f fakeNodes) SessionObservations(string) ([]node.SessionObservation, error) { return nil, nil }

// nodesWithSessions is fakeNodes plus real per-reporter session observations,
// for tests that need getNodePaths to see something other than "no data yet".
type nodesWithSessions struct {
	fakeNodes
	observations map[string][]node.SessionObservation
}

func (n nodesWithSessions) SessionObservations(reporter string) ([]node.SessionObservation, error) {
	return n.observations[reporter], nil
}
func (f fakeNodes) AllSessionObservations() ([]node.SessionObservation, error) { return nil, nil }
func (fakeNodes) BindEnrollmentKey(string, string, ...bool) error              { return nil }
func (f fakeNodes) All() ([]node.Identity, error) {
	items := make([]node.Identity, 0, len(f))
	for _, identity := range f {
		items = append(items, *identity)
	}
	return items, nil
}

type fakePeers []*peer.Peer

func (f fakePeers) GetPeers(_ context.Context, _, _, _, _ string) ([]*peer.Peer, error) {
	return f, nil
}

func (f fakePeers) GetAdminPeers(_ context.Context, _, _, _, _ string) ([]*peer.Peer, error) {
	return f, nil
}

// deniedAdminPeers models a member with neither an account-wide peer grant
// nor a mesh-domain delegation. It still exposes ordinary peer reads so the
// test proves the /nodes route uses the stricter admin-only view.
type deniedAdminPeers struct{ fakePeers }

func (deniedAdminPeers) GetAdminPeers(context.Context, string, string, string, string) ([]*peer.Peer, error) {
	return nil, status.NewPermissionDeniedError()
}

type fakeOwnDevices struct{ peers fakePeers }

func (f fakeOwnDevices) GetPeers(_ context.Context, _, userID, _, _ string) ([]*peer.Peer, error) {
	owned := make([]*peer.Peer, 0, len(f.peers))
	for _, item := range f.peers {
		if item.UserID == userID {
			owned = append(owned, item)
		}
	}
	return owned, nil
}

func (f fakeOwnDevices) GetAdminPeers(_ context.Context, _, _, _, _ string) ([]*peer.Peer, error) {
	return nil, status.NewPermissionDeniedError()
}

func (f fakeOwnDevices) UpdatePeer(_ context.Context, _, _ string, p *peer.Peer) (*peer.Peer, error) {
	return p, nil
}
func (f fakeOwnDevices) DeletePeer(context.Context, string, string, string) error { return nil }
func (f fakeOwnDevices) RenameOwnPeer(_ context.Context, _, userID, peerID, name string) (*peer.Peer, error) {
	for _, item := range f.peers {
		if item.ID == peerID && item.UserID == userID {
			copy := *item
			copy.Name = name
			return &copy, nil
		}
	}
	return nil, status.Errorf(status.NotFound, "peer not found")
}
func (f fakeOwnDevices) DeleteOwnPeer(_ context.Context, _, peerID, userID string) error {
	for _, item := range f.peers {
		if item.ID == peerID && item.UserID == userID {
			return nil
		}
	}
	return status.Errorf(status.NotFound, "peer not found")
}
func (f fakeOwnDevices) PortalPeers(context.Context, string) ([]*peer.Peer, error) {
	return f.peers, nil
}

type enrollmentWriter struct {
	fakeOwnDevices
	got *struct {
		keyType   types.SetupKeyType
		expiry    time.Duration
		limit     int
		user      string
		ephemeral bool
	}
}

func (w enrollmentWriter) CreateEnrollmentKey(_ context.Context, _ string, user string) (*types.SetupKey, error) {
	keyType, expiry, limit, ephemeral := types.SetupKeyOneOff, 15*time.Minute, 1, false
	*w.got = struct {
		keyType   types.SetupKeyType
		expiry    time.Duration
		limit     int
		user      string
		ephemeral bool
	}{keyType, expiry, limit, user, ephemeral}
	expires := time.Now().UTC().Add(expiry)
	return &types.SetupKey{Key: "one-time-key", Type: keyType, UsageLimit: limit, ExpiresAt: &expires}, nil
}

type portalPolicy struct{ version karstpolicy.Version }

func (p portalPolicy) Current(context.Context) (*karstpolicy.Version, error) { return &p.version, nil }
func (p portalPolicy) Write(context.Context, string, string, uint64) (*karstpolicy.Version, error) {
	return &p.version, nil
}
func (p portalPolicy) Get(context.Context, uint64) (*karstpolicy.Version, error) {
	return &p.version, nil
}
func (p portalPolicy) List(context.Context, int, int) ([]karstpolicy.Version, error) {
	return []karstpolicy.Version{p.version}, nil
}

type scanAudit struct{}

func (scanAudit) Append(context.Context, string, string, string, string) (*audit.Entry, error) {
	return &audit.Entry{}, nil
}
func (scanAudit) AccountHead(context.Context, string) (uint64, string, error) {
	return 0, "", audit.ErrEmpty
}
func (scanAudit) Verify(context.Context) (uint64, error) { return 0, nil }
func (scanAudit) ListFilteredForAccount(context.Context, string, string, string, int, int) ([]audit.Entry, error) {
	return nil, nil
}
func (scanAudit) ListBeforeForAccount(context.Context, string, uint64, int) ([]audit.Entry, error) {
	return nil, nil
}
func (scanAudit) CountSince(context.Context, string, uint64) (uint64, error) { return 0, nil }
func (scanAudit) AddSink(context.Context, string, string) (*audit.Sink, error) {
	return &audit.Sink{ID: "sink"}, nil
}
func (scanAudit) ListSinks(context.Context) ([]audit.Sink, error) { return nil, nil }
func (scanAudit) RemoveSink(context.Context, string) error        { return nil }

type exportAudit struct{ entries []audit.Entry }

func (exportAudit) Append(context.Context, string, string, string, string) (*audit.Entry, error) {
	return &audit.Entry{}, nil
}
func (a exportAudit) AccountHead(context.Context, string) (uint64, string, error) {
	return 1, "head", nil
}
func (a exportAudit) Verify(context.Context) (uint64, error) { return 1, nil }
func (a exportAudit) ListFilteredForAccount(context.Context, string, string, string, int, int) ([]audit.Entry, error) {
	return a.entries, nil
}
func (a exportAudit) ListBeforeForAccount(_ context.Context, _ string, before uint64, _ int) ([]audit.Entry, error) {
	if before != 0 {
		return nil, nil
	}
	return a.entries, nil
}
func (a exportAudit) CountSince(context.Context, string, uint64) (uint64, error) {
	return uint64(len(a.entries)), nil
}
func (exportAudit) AddSink(context.Context, string, string) (*audit.Sink, error) {
	return &audit.Sink{ID: "sink"}, nil
}
func (exportAudit) ListSinks(context.Context) ([]audit.Sink, error) { return nil, nil }
func (exportAudit) RemoveSink(context.Context, string) error        { return nil }

type scanPolicy struct{}

func (scanPolicy) Current(context.Context) (*karstpolicy.Version, error) {
	return nil, karstpolicy.ErrNoVersion
}
func (scanPolicy) Write(context.Context, string, string, uint64) (*karstpolicy.Version, error) {
	return &karstpolicy.Version{}, nil
}
func (scanPolicy) Get(context.Context, uint64) (*karstpolicy.Version, error) {
	return nil, karstpolicy.ErrNoVersion
}
func (scanPolicy) List(context.Context, int, int) ([]karstpolicy.Version, error) { return nil, nil }

// spyAccountUpdater records every UpdateAccountPeers call — GitHub issue
// #109's policy-write netmap-push gap needs a fixture that can prove a push
// happened, not merely that the write succeeded.
type spyAccountUpdater struct {
	accountID string
	reasons   []types.UpdateReason
}

func (s *spyAccountUpdater) UpdateAccountPeers(_ context.Context, accountID string, reason types.UpdateReason) {
	s.accountID = accountID
	s.reasons = append(s.reasons, reason)
}

type scanRelays struct{}

func (scanRelays) List(context.Context) ([]estavellereg.StoredEstavelle, error) { return nil, nil }
func (scanRelays) Create(context.Context, estavellereg.Entry) (*estavellereg.StoredEstavelle, error) {
	return &estavellereg.StoredEstavelle{}, nil
}
func (scanRelays) Delete(context.Context, string) error                { return nil }
func (scanRelays) DeleteByAddress(context.Context, string) error       { return nil }
func (scanRelays) DeleteByTLSServerName(context.Context, string) error { return nil }
func (scanRelays) LatestTelemetry(context.Context, string) (*estavellereg.EstavelleTelemetryRecord, error) {
	return nil, nil
}
func (scanRelays) DemandByRegion(context.Context) ([]estavellereg.RegionDemand, error) {
	return nil, nil
}
func (scanRelays) DemandHistory(context.Context, time.Time, time.Time) ([]estavellereg.RegionDemandSample, error) {
	return nil, nil
}

// scanRelaysExists reports every Create as a duplicate — the
// estavellesEnroll/estavellesCreate "relay already exists" path.
type scanRelaysExists struct{ scanRelays }

func (scanRelaysExists) Create(context.Context, estavellereg.Entry) (*estavellereg.StoredEstavelle, error) {
	return nil, estavellereg.ErrExists
}

// scanRelaysMissing reports every DeleteByAddress/DeleteByTLSServerName as
// not-found — the estavelleDeenroll "no relay registered under that key" path
// (#319/#329).
type scanRelaysMissing struct{ scanRelays }

func (scanRelaysMissing) DeleteByAddress(context.Context, string) error {
	return estavellereg.ErrNotFound
}

func (scanRelaysMissing) DeleteByTLSServerName(context.Context, string) error {
	return estavellereg.ErrNotFound
}

// scanRelayEnrollAccounts fakes the two ADR-0045 §7 Phase 2 methods
// estavelleEnrollTokensCreate/estavellesEnroll type-assert for (MintEstavelleEnrollKey,
// ConsumeEstavelleEnrollKey), plus the accountUpdater method every other
// RegisterEndpoints test fixture here already has to implement.
type scanRelayEnrollAccounts struct {
	mintToken string
	mintErr   error

	consumeAccountID string
	consumeKeyID     string
	consumeErr       error

	// mintCalls and consumeCalls, when set, count calls, so a test can
	// show a refused request never reached the minter or spent a key.
	mintCalls    *int
	consumeCalls *int
}

func (scanRelayEnrollAccounts) UpdateAccountPeers(context.Context, string, types.UpdateReason) {}

func (s scanRelayEnrollAccounts) MintEstavelleEnrollKey(context.Context, string, string, time.Duration) (string, error) {
	if s.mintCalls != nil {
		*s.mintCalls++
	}
	if s.mintErr != nil {
		return "", s.mintErr
	}
	return s.mintToken, nil
}

func (s scanRelayEnrollAccounts) ConsumeEstavelleEnrollKey(context.Context, string) (string, string, error) {
	if s.consumeCalls != nil {
		*s.consumeCalls++
	}
	if s.consumeErr != nil {
		return "", "", s.consumeErr
	}
	return s.consumeAccountID, s.consumeKeyID, nil
}

type fixedRelays []estavellereg.StoredEstavelle

func (f fixedRelays) List(context.Context) ([]estavellereg.StoredEstavelle, error) { return f, nil }
func (f fixedRelays) Create(context.Context, estavellereg.Entry) (*estavellereg.StoredEstavelle, error) {
	return &f[0], nil
}
func (fixedRelays) Delete(context.Context, string) error                { return nil }
func (fixedRelays) DeleteByAddress(context.Context, string) error       { return nil }
func (fixedRelays) DeleteByTLSServerName(context.Context, string) error { return nil }
func (fixedRelays) LatestTelemetry(context.Context, string) (*estavellereg.EstavelleTelemetryRecord, error) {
	return nil, nil
}
func (fixedRelays) DemandByRegion(context.Context) ([]estavellereg.RegionDemand, error) {
	return nil, nil
}
func (fixedRelays) DemandHistory(context.Context, time.Time, time.Time) ([]estavellereg.RegionDemandSample, error) {
	return nil, nil
}

// relaysWithTelemetry layers a fixed LatestTelemetry record onto fixedRelays
// -- for exercising locationFor's detected-overrides-declared precedence
// (ADR-0048), which fixedRelays' own always-nil LatestTelemetry cannot.
type relaysWithTelemetry struct {
	fixedRelays
	telemetry *estavellereg.EstavelleTelemetryRecord
}

func (r relaysWithTelemetry) LatestTelemetry(context.Context, string) (*estavellereg.EstavelleTelemetryRecord, error) {
	return r.telemetry, nil
}

type scanPermissions struct{ role types.UserRole }

func (p scanPermissions) ValidateUserPermissions(ctx context.Context, _, _ string, _ modules.Module, operation operations.Operation) (bool, context.Context, error) {
	// Mirrors managerImpl.ValidateAccountAccess's nbcontext.WithRole call:
	// requireAdvisorRole (nodes.go) reads the role back out of context the
	// same way the real permissions.Manager puts it there.
	ctx = nbcontext.WithRole(ctx, string(p.role))
	return roles.RolesMap[p.role].Permissions[modules.KarstControl][operation], ctx, nil
}
func (p scanPermissions) ValidateDomainScopedPermission(ctx context.Context, accountID, userID, _ string, module modules.Module, operation operations.Operation) (bool, context.Context, error) {
	return p.ValidateUserPermissions(ctx, accountID, userID, module, operation)
}
func (p scanPermissions) ValidateRoleModuleAccess(_ context.Context, _ string, role roles.RolePermissions, module modules.Module, operation operations.Operation) bool {
	return role.Permissions[module][operation]
}
func (scanPermissions) ValidateAccountAccess(ctx context.Context, _ string, _ *types.User, _ bool) (context.Context, error) {
	return ctx, nil
}
func (scanPermissions) GetPermissionsByRole(_ context.Context, role types.UserRole) (roles.Permissions, error) {
	return roles.RolesMap[role].Permissions, nil
}
func (scanPermissions) SetAccountManager(account.Manager) {}

var _ permissions.Manager = scanPermissions{}

func TestListNodes_OnlyEnrolledNodesAndNoKeyMaterial(t *testing.T) {
	created := time.Date(2026, 8, 22, 12, 0, 0, 0, time.UTC)
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{
		"handle-a": {Handle: "handle-a", PublicKey: []byte("identity-public-material"), KemPublicKey: []byte("kem-public-material"), CreatedAt: created, SoftwareVersion: "v1", SoftwareRevision: "source-commit", SoftwareArtifactID: "sha256:artifact", SoftwareObservedAt: &created, ControlCheck: node.ControlCheck{Status: "accepted", ObservedAt: &created}},
	}, fakePeers{
		{Key: "fork-only-peer", Name: "not-karst", UserID: "user-a"},
		{Key: "handle-a", Name: "karst-node", UserID: "user-a", Status: &peer.PeerStatus{LastSeen: created}},
	}, nil, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	req := httptest.NewRequest(http.MethodGet, "/karst/v1/nodes?limit=1", nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)

	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.NotContains(t, response.Body.String(), "public_key")
	require.NotContains(t, response.Body.String(), "kem_public_key")
	require.NotContains(t, response.Body.String(), "dh_public_key")

	var page nodePage
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &page))
	require.Len(t, page.Items, 1)
	require.Equal(t, "handle-a", page.Items[0].Handle)
	require.NotNil(t, page.Items[0].Software)
	require.Equal(t, "v1", *page.Items[0].Software.Version)
	require.Equal(t, "source-commit", *page.Items[0].Software.Revision)
	require.Equal(t, "sha256:artifact", *page.Items[0].Software.ArtifactId)
	require.True(t, page.Items[0].Software.ObservedAt.Equal(created))
	require.NotNil(t, page.Items[0].ControlCheck)
	require.Equal(t, "accepted", string(page.Items[0].ControlCheck.Status))
	require.True(t, page.Items[0].ControlCheck.ObservedAt.Equal(created))
	require.Equal(t, "unknown", page.Items[0].Posture.Status)
	require.Nil(t, page.NextCursor)
}

// A REST response is a plaintext boundary. Seed material that resembles the
// three classes of secret prohibited by the contract and make the list/detail
// handlers prove that their join structs cannot accidentally serialize it.
func TestNodeResponsesNeverContainSecretFixtureMaterial(t *testing.T) {
	secrets := []string{"known-psk-fixture-bytes", "known-disco-fixture-bytes", "known-setup-key-fixture-bytes"}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{"handle-a": {Handle: "handle-a", PublicKey: []byte(secrets[0]), KemPublicKey: []byte(secrets[1])}}, fakePeers{{Key: "handle-a", Name: "node", UserID: "user-a", SSHKey: secrets[2]}}, nil, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	for _, path := range []string{"/karst/v1/nodes", "/karst/v1/nodes/handle-a"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
		for _, secret := range secrets {
			require.NotContains(t, response.Body.String(), secret, path)
		}
	}
}

func TestGetNode_HidesNodesOutsideAuthorizedPeerSet(t *testing.T) {
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{
		"handle-a": {Handle: "handle-a"},
		"handle-b": {Handle: "handle-b", SoftwareVersion: "other-account-release"},
	}, fakePeers{{Key: "handle-a", Name: "visible", UserID: "user-a"}}, nil, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	req := httptest.NewRequest(http.MethodGet, "/karst/v1/nodes/handle-b", nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)

	require.Equal(t, http.StatusNotFound, response.Code, response.Body.String())
	require.NotContains(t, response.Body.String(), "other-account-release")
}

func TestUserRoleIsDeniedByKarstAuthorization(t *testing.T) {
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, deniedAdminPeers{}, nil, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleUser}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	req := httptest.NewRequest(http.MethodGet, "/karst/v1/nodes", nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusForbidden, response.Code, response.Body.String())
}

// ADR-0045 §7 Phase 2: the Scaler role may mint relay-enroll tokens, and
// Admin/Owner (who already hold Create on KarstControl) may too — the same
// relationship estavellesCreate already has with those roles.
func TestRelayEnrollTokensCreate_ScalerAndAdminCanMintAdvisorCannot(t *testing.T) {
	for _, tc := range []struct {
		role     types.UserRole
		wantCode int
	}{
		{types.UserRoleScaler, http.StatusCreated},
		{types.UserRoleAdmin, http.StatusCreated},
		{types.UserRoleOwner, http.StatusCreated},
		{types.UserRoleAdvisor, http.StatusForbidden},
		{types.UserRoleUser, http.StatusForbidden},
	} {
		t.Run(string(tc.role), func(t *testing.T) {
			router := mux.NewRouter()
			accounts := scanRelayEnrollAccounts{mintToken: "RELAY-ENROLL-SECRET"}
			RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, scanRelays{}, nil, nil, accounts, scanPermissions{role: tc.role}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
			req := httptest.NewRequest(http.MethodPost, estavelleEnrollTokensPath, strings.NewReader(`{"pool_id":"aws-use1"}`))
			req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			require.Equal(t, tc.wantCode, response.Code, response.Body.String())
			if tc.wantCode != http.StatusCreated {
				return
			}
			var decoded estavelleEnrollTokenResponse
			require.NoError(t, json.Unmarshal(response.Body.Bytes(), &decoded))
			require.Equal(t, "RELAY-ENROLL-SECRET", decoded.Token)
		})
	}
}

// The token is a bearer credential for an unauthenticated endpoint, so its
// lifetime is capped: a request outside 0..maxEstavelleEnrollTokenSecs is
// refused before anything is minted, including a count of seconds large
// enough to overflow time.Duration and wrap under the cap.
func TestRelayEnrollTokensCreate_CapsTheLifetime(t *testing.T) {
	for _, tc := range []struct {
		name     string
		body     string
		wantCode int
	}{
		{"default", `{"pool_id":"aws-use1"}`, http.StatusCreated},
		{"at the cap", fmt.Sprintf(`{"expires_in_secs":%d}`, maxEstavelleEnrollTokenSecs), http.StatusCreated},
		{"over the cap", fmt.Sprintf(`{"expires_in_secs":%d}`, maxEstavelleEnrollTokenSecs+1), http.StatusBadRequest},
		{"negative", `{"expires_in_secs":-1}`, http.StatusBadRequest},
		{"overflows a duration", `{"expires_in_secs":18446744074}`, http.StatusBadRequest},
		{"wraps to a small duration", `{"expires_in_secs":9223372037}`, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := mux.NewRouter()
			mints := 0
			accounts := scanRelayEnrollAccounts{mintToken: "RELAY-ENROLL-SECRET", mintCalls: &mints}
			RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, scanRelays{}, nil, nil, accounts, scanPermissions{role: types.UserRoleScaler}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
			req := httptest.NewRequest(http.MethodPost, estavelleEnrollTokensPath, strings.NewReader(tc.body))
			req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			require.Equal(t, tc.wantCode, response.Code, response.Body.String())
			if tc.wantCode == http.StatusCreated {
				require.Equal(t, 1, mints)
			} else {
				require.Zero(t, mints, "a refused lifetime must not mint a key")
			}
		})
	}
}

// The Scaler role's own Create grant on modules.KarstControl is coarser
// than its actual job (see roles.Scaler's own doc comment) — this proves
// karstAuthorization's hard allowlist, not that grant, is what keeps it
// from reaching any other mutation under /karst/v1.
func TestScalerRoleCannotReachAnyOtherKarstRoute(t *testing.T) {
	router := mux.NewRouter()
	accounts := scanRelayEnrollAccounts{mintToken: "irrelevant"}
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, scanRelays{}, nil, nil, accounts, scanPermissions{role: types.UserRoleScaler}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	req := httptest.NewRequest(http.MethodPost, "/karst/v1/estavelles", strings.NewReader(`{}`))
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusForbidden, response.Code, response.Body.String())
}

// ADR-0045 §6: estavellesEnroll authenticates by bearer token alone, with no
// session at all — the exact gap a scaled-up relay with nothing but its
// minted token needs bridged.
func TestRelaysEnroll(t *testing.T) {
	identityKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{5}, estavellereg.IdentityKeySize))
	entryBody := `{"address":"10.0.0.5:443","tls_server_name":"relay.example.test","identity_key":"` + identityKey + `","region":"aws-use1"}`

	t.Run("no bearer token is unauthenticated", func(t *testing.T) {
		router := mux.NewRouter()
		RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, scanRelays{}, nil, nil, scanRelayEnrollAccounts{}, scanPermissions{role: types.UserRoleUser}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
		req := httptest.NewRequest(http.MethodPost, "/karst/v1/estavelles/enroll", strings.NewReader(entryBody))
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		require.Equal(t, http.StatusUnauthorized, response.Code, response.Body.String())
	})

	t.Run("an invalid token is refused", func(t *testing.T) {
		router := mux.NewRouter()
		accounts := scanRelayEnrollAccounts{consumeErr: status.Errorf(status.PermissionDenied, "relay enroll key is invalid")}
		RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, scanRelays{}, nil, nil, accounts, scanPermissions{role: types.UserRoleUser}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
		req := httptest.NewRequest(http.MethodPost, "/karst/v1/estavelles/enroll", strings.NewReader(entryBody))
		req.Header.Set("Authorization", "Bearer wrong-secret")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		require.Equal(t, http.StatusForbidden, response.Code, response.Body.String())
	})

	t.Run("a valid token registers the relay into the token's own account", func(t *testing.T) {
		router := mux.NewRouter()
		accounts := scanRelayEnrollAccounts{consumeAccountID: "account-from-token", consumeKeyID: "key-1"}
		RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, scanRelays{}, nil, nil, accounts, scanPermissions{role: types.UserRoleUser}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
		req := httptest.NewRequest(http.MethodPost, "/karst/v1/estavelles/enroll", strings.NewReader(entryBody))
		req.Header.Set("Authorization", "Bearer the-real-secret")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		require.Equal(t, http.StatusCreated, response.Code, response.Body.String())
	})

	t.Run("the response carries the control pins when the server has them (ADR-0078)", func(t *testing.T) {
		t.Cleanup(func() { enrollControlPins.Store(nil) })
		router := mux.NewRouter()
		accounts := scanRelayEnrollAccounts{consumeAccountID: "account-from-token", consumeKeyID: "key-1"}
		RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, scanRelays{}, nil, nil, accounts, scanPermissions{role: types.UserRoleUser}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
		enroll := func() map[string]any {
			req := httptest.NewRequest(http.MethodPost, "/karst/v1/estavelles/enroll", strings.NewReader(entryBody))
			req.Header.Set("Authorization", "Bearer the-real-secret")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			require.Equal(t, http.StatusCreated, response.Code, response.Body.String())
			var body map[string]any
			require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
			return body
		}

		unset := enroll()
		require.NotContains(t, unset, "control_kem_pin")
		require.NotContains(t, unset, "control_verify_pin")

		SetEstavelleEnrollPins([]byte{0x01, 0xab}, []byte{0xcd, 0x02})
		set := enroll()
		require.Equal(t, "01ab", set["control_kem_pin"])
		require.Equal(t, "cd02", set["control_verify_pin"])
		require.Contains(t, set, "identity_key", "the registered estavelle must still be flattened into the body")
	})

	// The key is one-off: a body that cannot register a relay must be
	// refused before the key is spent, so the relay can retry with it.
	for _, bad := range []struct {
		name, body string
		wantCode   int
	}{
		{"malformed JSON", `{"address":`, http.StatusBadRequest},
		{"an identity key that is not a public key", `{"address":"10.0.0.5:443","tls_server_name":"relay.example.test","identity_key":"a-public-key"}`, http.StatusUnprocessableEntity},
		{"a DNS name as the address", `{"address":"relay.example.test:443","tls_server_name":"relay.example.test","identity_key":"` + identityKey + `"}`, http.StatusUnprocessableEntity},
	} {
		t.Run(bad.name+" is refused without spending the token", func(t *testing.T) {
			router := mux.NewRouter()
			consumes := 0
			accounts := scanRelayEnrollAccounts{consumeAccountID: "account-from-token", consumeKeyID: "key-1", consumeCalls: &consumes}
			RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, scanRelays{}, nil, nil, accounts, scanPermissions{role: types.UserRoleUser}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
			req := httptest.NewRequest(http.MethodPost, "/karst/v1/estavelles/enroll", strings.NewReader(bad.body))
			req.Header.Set("Authorization", "Bearer the-real-secret")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			require.Equal(t, bad.wantCode, response.Code, response.Body.String())
			require.Zero(t, consumes, "an invalid body must not spend the one-off key")
		})
	}

	t.Run("an already-registered relay is a precondition failure, same as estavellesCreate", func(t *testing.T) {
		router := mux.NewRouter()
		accounts := scanRelayEnrollAccounts{consumeAccountID: "account-from-token", consumeKeyID: "key-1"}
		RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, scanRelaysExists{}, nil, nil, accounts, scanPermissions{role: types.UserRoleUser}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
		req := httptest.NewRequest(http.MethodPost, "/karst/v1/estavelles/enroll", strings.NewReader(entryBody))
		req.Header.Set("Authorization", "Bearer the-real-secret")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		require.Equal(t, http.StatusPreconditionFailed, response.Code, response.Body.String())
	})
}

func TestRelayDeenroll_ScalerAndAdminCanRemoveAdvisorCannot(t *testing.T) {
	for _, tc := range []struct {
		role     types.UserRole
		wantCode int
	}{
		{types.UserRoleScaler, http.StatusNoContent},
		{types.UserRoleAdmin, http.StatusNoContent},
		{types.UserRoleOwner, http.StatusNoContent},
		{types.UserRoleAdvisor, http.StatusForbidden},
		{types.UserRoleUser, http.StatusForbidden},
	} {
		t.Run(string(tc.role), func(t *testing.T) {
			router := mux.NewRouter()
			RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, scanRelays{}, nil, nil, nil, scanPermissions{role: tc.role}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
			req := httptest.NewRequest(http.MethodPost, estavelleDeenrollPath, strings.NewReader(`{"address":"203.0.113.9:443"}`))
			req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			require.Equal(t, tc.wantCode, response.Code, response.Body.String())
		})
	}
}

// Confirms estavelleDeenroll passes estavellereg.ErrNotFound through as 404, the
// same contract estavellesDelete already has, rather than masking it as a
// generic error.
func TestRelayDeenroll_UnknownAddressIsNotFound(t *testing.T) {
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, scanRelaysMissing{}, nil, nil, nil, scanPermissions{role: types.UserRoleAdmin}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	req := httptest.NewRequest(http.MethodPost, estavelleDeenrollPath, strings.NewReader(`{"address":"203.0.113.99:443"}`))
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusNotFound, response.Code, response.Body.String())
}

// Mirrors TestRelayDeenroll_UnknownAddressIsNotFound for the AWS driver's
// own key (#329): estavelleDeenroll must dispatch to DeleteByTLSServerName,
// not just DeleteByAddress, when that's the field the request carries.
func TestRelayDeenroll_UnknownTLSServerNameIsNotFound(t *testing.T) {
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, scanRelaysMissing{}, nil, nil, nil, scanPermissions{role: types.UserRoleAdmin}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	req := httptest.NewRequest(http.MethodPost, estavelleDeenrollPath, strings.NewReader(`{"tls_server_name":"pool-never-registered.aws.karst.internal"}`))
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusNotFound, response.Code, response.Body.String())
}

// estavelleDeenroll must refuse a request naming both keys, or neither --
// exactly one driver-known key is meaningful per call, never a choice
// the handler should silently make on the caller's behalf.
func TestRelayDeenroll_RequiresExactlyOneOfAddressOrTLSServerName(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{"neither", `{}`},
		{"both", `{"address":"203.0.113.9:443","tls_server_name":"pool-aaaaaa.aws.karst.internal"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			router := mux.NewRouter()
			RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, scanRelays{}, nil, nil, nil, scanPermissions{role: types.UserRoleAdmin}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
			req := httptest.NewRequest(http.MethodPost, estavelleDeenrollPath, strings.NewReader(tc.body))
			req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			require.Equal(t, http.StatusBadRequest, response.Code, response.Body.String())
		})
	}
}

// The Scaler role's own narrow allowlist must still refuse the ordinary
// admin route for the exact same underlying resource -- gaining
// estavelleDeenroll must not have widened reach to estavellesDelete too.
func TestScalerRoleCannotReachRelaysDeleteEvenThoughItCanReachRelayDeenroll(t *testing.T) {
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, scanRelays{}, nil, nil, nil, scanPermissions{role: types.UserRoleScaler}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	req := httptest.NewRequest(http.MethodDelete, "/karst/v1/estavelles/some-id", nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusForbidden, response.Code, response.Body.String())
}

// The member hostility test walks the same router that production serves. A
// newly-added admin route therefore cannot silently become usable by Members.
func TestMemberCannotUseAnyAdminRouteButCanUseOwnPortal(t *testing.T) {
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{"handle-a": {Handle: "handle-a"}}, fakeOwnDevices{peers: fakePeers{{ID: "peer-a", Key: "handle-a", Name: "mine", UserID: "user-a"}}}, nil, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleUser}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	require.NoError(t, router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		template, err := route.GetPathTemplate()
		if err != nil || !strings.HasPrefix(template, "/karst/v1/") || strings.HasPrefix(template, "/karst/v1/me/") {
			return nil
		}
		// Mesh-domain routes (ADR-0032), and device invitations for the same
		// reason, are exceptions: a domain-scoped delegated admin has no
		// account-wide KarstControl grant, so they must not be blanket-rejected
		// here. /nodes is deliberately not exempt: GetAdminPeers is its scoped
		// authorization boundary and fakeOwnDevices proves it rejects a regular
		// member even when that member owns a device.
		if strings.HasPrefix(template, "/karst/v1/domains") || strings.HasPrefix(template, "/karst/v1/invitations") {
			return nil
		}
		// estavellesEnroll (ADR-0045 §6) is bearer-token-gated, not
		// session-gated -- it deliberately sits outside karstAuthorization
		// (see its own doc comment), so a member's session cannot reach
		// KarstControl's permission check to be denied by in the first
		// place. It still correctly refuses a member with no enroll token
		// (401, checked by TestRelaysEnroll below) -- this walk's own
		// "every admin route denies a session-bearing member" shape just
		// does not apply to a route with no session-based gate at all.
		if template == "/karst/v1/estavelles/enroll" {
			return nil
		}
		methods, err := route.GetMethods()
		if err != nil {
			return nil
		}
		for _, method := range methods {
			if method == http.MethodOptions {
				continue
			}
			path := strings.NewReplacer("{handle}", "handle-a", "{version}", "1", "{relayId}", "relay-a", "{turnId}", "turn-a").Replace(template)
			body := `{}`
			if method == http.MethodPatch && strings.HasPrefix(template, "/karst/v1/nodes/") {
				// A syntactically valid node update reaches GetAdminPeers rather
				// than being rejected by input validation first.
				body = `{"name":"member-cannot-rename"}`
			}
			req := httptest.NewRequest(method, path, strings.NewReader(body))
			req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			require.Equalf(t, http.StatusForbidden, response.Code, "member %s %s", method, template)
		}
		return nil
	}))
	request := httptest.NewRequest(http.MethodGet, "/karst/v1/me/devices", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code)
	// There is no user id in a /me path. A guessed device handle is a 404, not
	// a disclosure that a different user's device exists.
	request = httptest.NewRequest(http.MethodDelete, "/karst/v1/me/devices/someone-elses-device", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusNotFound, response.Code)
}

func TestMemberPortalCanRenameAndRevokeOnlyOwnDevice(t *testing.T) {
	devices := fakePeers{{ID: "mine", Key: "handle-a", Name: "old", UserID: "user-a", Meta: peer.PeerSystemMeta{GoOS: "linux"}}, {ID: "theirs", Key: "handle-b", Name: "other", UserID: "user-b", Meta: peer.PeerSystemMeta{GoOS: "windows"}}}
	ownedDevices := fakeOwnDevices{peers: devices}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{"handle-a": {Handle: "handle-a"}, "handle-b": {Handle: "handle-b"}}, ownedDevices, ownedDevices, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleUser}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	list := httptest.NewRequest(http.MethodGet, "/karst/v1/me/devices", nil)
	list = nbcontext.SetUserAuthInRequest(list, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	listResponse := httptest.NewRecorder()
	router.ServeHTTP(listResponse, list)
	require.Equal(t, http.StatusOK, listResponse.Code, listResponse.Body.String())
	require.JSONEq(t, `[{"handle":"handle-a","name":"old","platform":"linux","last_seen_at":null}]`, listResponse.Body.String())
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{http.MethodPatch, "/karst/v1/me/devices/handle-a", `{"name":"new"}`, http.StatusOK},
		{http.MethodDelete, "/karst/v1/me/devices/handle-a", "", http.StatusNoContent},
		{http.MethodPatch, "/karst/v1/me/devices/handle-b", `{"name":"nope"}`, http.StatusNotFound},
		{http.MethodDelete, "/karst/v1/me/devices/handle-b", "", http.StatusNotFound},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		require.Equal(t, tc.want, response.Code, tc.method+" "+tc.path)
	}
}

// relabelingPeerWriter mirrors the real UpdatePeer's contract: it stores and
// returns a fresh peer whose DNS label is re-derived from the new name,
// leaving the caller's argument untouched.
type relabelingPeerWriter struct{ fakePeers }

func (relabelingPeerWriter) UpdatePeer(_ context.Context, _, _ string, p *peer.Peer) (*peer.Peer, error) {
	stored := *p
	stored.DNSLabel = p.Name
	return &stored, nil
}
func (relabelingPeerWriter) DeletePeer(context.Context, string, string, string) error { return nil }

// #677: the admin rename response must carry the label UpdatePeer derived,
// not the pre-rename one still on the handler's copy of the peer.
func TestAdminNodeRenameRespondsWithUpdatedDNSLabel(t *testing.T) {
	peers := fakePeers{{ID: "aven", Key: "handle-a", Name: "1cde94f844b1", DNSLabel: "1cde94f844b1", Meta: peer.PeerSystemMeta{GoOS: "linux"}}}
	writer := relabelingPeerWriter{peers}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{"handle-a": {Handle: "handle-a"}}, peers, writer, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdmin}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	request := httptest.NewRequest(http.MethodPatch, "/karst/v1/nodes/handle-a", strings.NewReader(`{"name":"shannon-aven"}`))
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var body struct {
		Name     string `json:"name"`
		DNSLabel string `json:"dns_label"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
	require.Equal(t, "shannon-aven", body.Name)
	require.Equal(t, "shannon-aven", body.DNSLabel)
}

func TestMemberPortalRevokeAcceptsEscapedHandle(t *testing.T) {
	handle := "base64/handle+="
	device := &peer.Peer{ID: "mine", Key: handle, UserID: "user-a"}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{handle: {Handle: handle}}, fakeOwnDevices{peers: fakePeers{device}}, fakeOwnDevices{peers: fakePeers{device}}, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleUser}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	req := httptest.NewRequest(http.MethodDelete, "/karst/v1/me/devices/"+url.PathEscape(handle), nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)

	require.Equal(t, http.StatusNoContent, response.Code, response.Body.String())
}

func TestMemberAccessExplainsCompiledDestinationWithRuleAndGroup(t *testing.T) {
	devices := fakePeers{{ID: "mine", Key: "handle-a", Name: "laptop", UserID: "user-a"}, {ID: "database", Key: "handle-b", Name: "db-prod", UserID: "user-b"}}
	policy := portalPolicy{version: karstpolicy.Version{Version: 4, Author: "alice@example.test", CreatedAt: time.Date(2026, 8, 12, 0, 0, 0, 0, time.UTC), Document: `{"groups":{"group:sre":["user-a"],"group:db":["user-b"]},"acls":[{"action":"accept","src":["group:sre"],"dst":["group:db:5432"]}]}`}}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{"handle-a": {Handle: "handle-a"}, "handle-b": {Handle: "handle-b"}}, devices, fakeOwnDevices{peers: devices}, nil, policy, nil, nil, nil, nil, scanPermissions{role: types.UserRoleUser}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	req := httptest.NewRequest(http.MethodGet, "/karst/v1/me/access", nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var items []struct {
		Destination, Group string
		Rule               int
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &items))
	require.Equal(t, []struct {
		Destination, Group string
		Rule               int
	}{{Destination: "db-prod:5432", Group: "group:sre", Rule: 1}}, items)
}

func TestMemberEnrollmentIssuesShortLivedSingleUseKey(t *testing.T) {
	devices := fakePeers{{ID: "mine", Key: "handle-a", UserID: "user-a"}}
	got := &struct {
		keyType   types.SetupKeyType
		expiry    time.Duration
		limit     int
		user      string
		ephemeral bool
	}{}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, devices, enrollmentWriter{fakeOwnDevices: fakeOwnDevices{peers: devices}, got: got}, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleUser}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	req := httptest.NewRequest(http.MethodPost, "/karst/v1/me/devices/enroll", nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.Equal(t, types.SetupKeyOneOff, got.keyType)
	require.Equal(t, 15*time.Minute, got.expiry)
	require.Equal(t, 1, got.limit)
	require.Equal(t, "user-a", got.user)
	require.False(t, got.ephemeral)
}

func TestFilterPostureRows_OnlyReturnsRequestedPosture(t *testing.T) {
	rows := []node.SessionObservation{{PeerHandle: "a"}, {PeerHandle: "b", LatticeOnly: true}, {PeerHandle: "c", LatticeOnly: true}}
	filtered := filterPostureRows(rows, "lattice_only")
	require.Len(t, filtered, 2)
	require.Equal(t, "b", filtered[0].PeerHandle)
	require.Equal(t, "c", filtered[1].PeerHandle)
}

// The schema needs no policy store at all — it describes the document shape,
// not any account's saved version of one — so this registers with a nil
// policy store to prove the route does not accidentally depend on it.
func TestNodePathsIncludesReportedByteCounts(t *testing.T) {
	nodes := nodesWithSessions{
		fakeNodes: fakeNodes{"handle-a": {Handle: "handle-a"}},
		observations: map[string][]node.SessionObservation{
			"handle-a": {{PeerHandle: "handle-b", Path: "direct", TxBytes: 12_345, RxBytes: 67_890}},
		},
	}
	router := mux.NewRouter()
	RegisterEndpoints(nodes, fakePeers{{ID: "peer-a", Key: "handle-a", Name: "mine", UserID: "user-a"}}, nil, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdmin}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	req := httptest.NewRequest(http.MethodGet, "/karst/v1/nodes/handle-a/paths", nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())

	var result struct {
		Paths []struct {
			PeerHandle string `json:"peer_handle"`
			TxBytes    int    `json:"tx_bytes"`
			RxBytes    int    `json:"rx_bytes"`
		} `json:"paths"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &result))
	require.Len(t, result.Paths, 1)
	require.Equal(t, "handle-b", result.Paths[0].PeerHandle)
	require.Equal(t, 12_345, result.Paths[0].TxBytes)
	require.Equal(t, 67_890, result.Paths[0].RxBytes)
}

func TestPolicySchemaNeedsNoPolicyStore(t *testing.T) {
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	req := httptest.NewRequest(http.MethodGet, "/karst/v1/policy/schema", nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.Contains(t, response.Header().Get("Content-Type"), "application/json")
	var schema map[string]any
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &schema))
	require.Contains(t, schema, "properties")
}

// GitHub issue #109: a policy write persisted a new version but never
// pushed an updated netmap to already-connected peers, unlike every route
// or group mutation. Confirmed live against a real deployment before this
// fix — an already-connected node's compiled filter stayed stale for 90+
// seconds with no push at all, until an unrelated reconnect.
func TestPolicyWritePushesAnAccountWideUpdate(t *testing.T) {
	accounts := &spyAccountUpdater{}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, scanPolicy{}, nil, nil, nil, accounts, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	req := httptest.NewRequest(http.MethodPut, "/karst/v1/policy", strings.NewReader(`{"document":"{\"acls\":[]}"}`))
	req.Header.Set("If-Match", `"0"`)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)

	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.Len(t, accounts.reasons, 1, "a policy write must push exactly one account-wide update")
	require.Equal(t, "account-a", accounts.accountID)
	require.Equal(t, types.UpdateResourcePolicy, accounts.reasons[0].Resource)
}

// rollbackablePolicy is scanPolicy plus a Get that actually finds a prior
// version — scanPolicy's own Get always returns ErrNoVersion, which is
// right for exercising the "nothing to roll back to" 404 elsewhere in this
// file but would never reach policy.Write (and so never reach
// pushPolicyUpdate) here.
type rollbackablePolicy struct{ scanPolicy }

func (rollbackablePolicy) Get(context.Context, uint64) (*karstpolicy.Version, error) {
	return &karstpolicy.Version{Version: 1, Document: `{"acls":[]}`}, nil
}

// The mirror case for rollback (nodes.go's policyRollback also calls
// policy.Write) — it must push too, not just the direct-write path.
func TestPolicyRollbackPushesAnAccountWideUpdate(t *testing.T) {
	accounts := &spyAccountUpdater{}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, rollbackablePolicy{}, nil, nil, nil, accounts, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	req := httptest.NewRequest(http.MethodPost, "/karst/v1/policy/rollback/1", nil)
	req.Header.Set("If-Match", `"1"`)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)

	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.Len(t, accounts.reasons, 1, "a policy rollback must push exactly one account-wide update")
	require.Equal(t, types.UpdateResourcePolicy, accounts.reasons[0].Resource)
}

// No accountUpdater configured (every other test in this file) must not
// panic on a policy write — pushPolicyUpdate degrades to a no-op, the same
// pattern as every other optional capability interface in this package.
func TestPolicyWriteWithNoAccountUpdaterDoesNotPanic(t *testing.T) {
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, scanPolicy{}, nil, nil, nil, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	req := httptest.NewRequest(http.MethodPut, "/karst/v1/policy", strings.NewReader(`{"document":"{\"acls\":[]}"}`))
	req.Header.Set("If-Match", `"0"`)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	require.NotPanics(t, func() { router.ServeHTTP(response, req) })
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
}

func TestPolicyPreviewCompilesFiftyNodesUnderOneSecond(t *testing.T) {
	nodes := make(fakeNodes, 50)
	peers := make(fakePeers, 0, 50)
	for i := 0; i < 50; i++ {
		handle := fmt.Sprintf("node-%02d", i)
		nodes[handle] = &node.Identity{Handle: handle}
		peers = append(peers, &peer.Peer{Key: handle, Name: handle, UserID: fmt.Sprintf("user-%02d@example.test", i)})
	}
	router := mux.NewRouter()
	RegisterEndpoints(nodes, peers, nil, nil, scanPolicy{}, nil, nil, nil, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	req := httptest.NewRequest(http.MethodPost, "/karst/v1/policy/preview", strings.NewReader(`{"document":"{\"acls\":[{\"action\":\"accept\",\"src\":[\"*\"],\"dst\":[\"*:443\"]}]}"}`))
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	started := time.Now()
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.Less(t, time.Since(started), time.Second)
	var result struct {
		Added []policyFlow `json:"added"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &result))
	// A wildcard remains one concrete compiler flow per source rather than
	// being expanded into a quadratic presentation-only set.
	require.Len(t, result.Added, 50)
}

// The preview endpoint describes an "ssh" rule's effect as a principal/target
// grant rather than folding it into the acls flow list (plans/phase-6/
// 07-acl-gated-ssh.md §3.5): an operator reviewing a policy edit must see SSH
// access named by what it is, not lumped in with — or absent from — the
// generic reachability diff.
func TestPolicyPreviewDescribesSshGrantsSeparately(t *testing.T) {
	nodes := fakeNodes{
		"prod": {Handle: "prod"},
		"jump": {Handle: "jump"},
	}
	peers := fakePeers{
		{Key: "prod", UserID: "user-a"},
		{Key: "jump", UserID: "user-a"},
	}
	router := mux.NewRouter()
	RegisterEndpoints(nodes, peers, nil, nil, scanPolicy{}, nil, nil, nil, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	body := `{"document":"{\"ssh\":[{\"action\":\"accept\",\"src\":[\"jump\"],\"dst\":[\"prod\"]}]}"}`
	req := httptest.NewRequest(http.MethodPost, "/karst/v1/policy/preview", strings.NewReader(body))
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())

	var result struct {
		Added      []policyFlow `json:"added"`
		SSHAdded   []sshGrant   `json:"ssh_added"`
		SSHRemoved []sshGrant   `json:"ssh_removed"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &result))
	require.Empty(t, result.Added, "an ssh-only policy must not appear in the acls flow diff")
	require.Equal(t, []sshGrant{{Principal: "jump", Target: "prod"}}, result.SSHAdded)
	require.Empty(t, result.SSHRemoved)
}

// The console reads the length of each list, so `null` for "nothing was
// removed" broke its review of every policy change that only added access.
func TestPolicyPreviewSendsEmptyListsNotNull(t *testing.T) {
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{"prod": {Handle: "prod"}}, fakePeers{{Key: "prod", UserID: "user-a"}}, nil, nil, scanPolicy{}, nil, nil, nil, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	req := httptest.NewRequest(http.MethodPost, "/karst/v1/policy/preview", strings.NewReader(`{"document":"{}"}`))
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.JSONEq(t, `{"added":[],"removed":[],"ssh_added":[],"ssh_removed":[]}`, response.Body.String())
}

type savedPolicy struct {
	scanPolicy
	document string
}

func (p savedPolicy) Current(context.Context) (*karstpolicy.Version, error) {
	return &karstpolicy.Version{Version: 1, Document: p.document}, nil
}

// Network access used to be missing, so an administrator could give a group
// the Internet and be told that no connections were added.
func TestPolicyPreviewDescribesNetworks(t *testing.T) {
	const acl = `{"action":"accept","src":["laptop"],"dst":["server:22"]}`
	document := func(rules string) string { return `{"acls":[` + acl + rules + `]}` }
	subnet := policyFlow{Source: "laptop", Destination: "10.77.5.0/24", Protocol: "tcp", Ports: "443"}
	internet := policyFlow{Source: "laptop", Destination: "0.0.0.0/0", Protocol: "tcp", Ports: "0-65535"}
	const subnetRule = `,{"action":"accept","src":["laptop"],"dst":["10.77.5.0/24:443"]}`
	const internetRule = `,{"action":"accept","src":["laptop"],"dst":["0.0.0.0/0:*"]}`
	for name, tc := range map[string]struct {
		current, candidate string
		added, removed     []policyFlow
	}{
		"add a subnet":           {document(""), document(subnetRule), []policyFlow{subnet}, []policyFlow{}},
		"add the Internet":       {document(""), document(internetRule), []policyFlow{internet}, []policyFlow{}},
		"remove the Internet":    {document(internetRule), document(""), []policyFlow{}, []policyFlow{internet}},
		"swap one for the other": {document(subnetRule), document(internetRule), []policyFlow{internet}, []policyFlow{subnet}},
	} {
		t.Run(name, func(t *testing.T) {
			router := mux.NewRouter()
			RegisterEndpoints(fakeNodes{"laptop": {Handle: "laptop"}, "server": {Handle: "server"}}, fakePeers{{Key: "laptop", UserID: "user-a"}, {Key: "server", UserID: "user-a"}}, nil, nil, savedPolicy{document: tc.current}, nil, nil, nil, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
			body, err := json.Marshal(map[string]string{"document": tc.candidate})
			require.NoError(t, err)
			req := nbcontext.SetUserAuthInRequest(httptest.NewRequest(http.MethodPost, "/karst/v1/policy/preview", strings.NewReader(string(body))), auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
			response := httptest.NewRecorder()
			router.ServeHTTP(response, req)
			require.Equal(t, http.StatusOK, response.Code, response.Body.String())
			var result struct{ Added, Removed []policyFlow }
			require.NoError(t, json.Unmarshal(response.Body.Bytes(), &result))
			require.Equal(t, tc.added, result.Added)
			require.Equal(t, tc.removed, result.Removed)
		})
	}
}

// Moving a grant to another Aven changes who carries the traffic, so it must
// not look like no change.
func TestCompiledFlowsNameTheAvenOfAGrant(t *testing.T) {
	nodes := []karstpolicy.Node{{Handle: "laptop", GroupIDs: []string{"staff"}}, {Handle: "aven-a"}, {Handle: "aven-b"}}
	flows := func(aven string) map[string]policyFlow {
		result, err := compiledFlows(&karstpolicy.Document{
			ACLs:   []karstpolicy.Rule{{Action: "accept", Src: []string{"laptop"}, Dst: []string{"aven-a:22"}}},
			Grants: []karstpolicy.Grant{{ID: "exit", Name: "Internet", SourceGroups: []string{"staff"}, Networks: []string{"0.0.0.0/0"}, Ports: "443", Aven: aven}},
		}, nodes)
		require.NoError(t, err)
		return result
	}
	through := func(aven string) []policyFlow {
		return []policyFlow{{Source: "laptop", Destination: "0.0.0.0/0", Protocol: "tcp", Ports: "443", Aven: aven}}
	}
	added, removed := diffFlows(flows("aven-a"), flows("aven-b"))
	require.Equal(t, through("aven-b"), added)
	require.Equal(t, through("aven-a"), removed)
	added, removed = diffFlows(flows("aven-a"), flows(""))
	require.Equal(t, through(""), added)
	require.Equal(t, through("aven-a"), removed)
}

func TestBedrockEnforcingStaleacknowledgmentReturnsConflict(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:api-bedrock-409?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	store, err := bedrock.NewStore(db)
	require.NoError(t, err)
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{"node-a": {Handle: "node-a"}, "node-b": {Handle: "node-b"}}, fakePeers{{Key: "node-a", UserID: "user-a"}, {Key: "node-b", UserID: "user-a"}}, nil, nil, nil, nil, store, nil, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	req := httptest.NewRequest(http.MethodPut, "/karst/v1/bedrock/mode", strings.NewReader(`{"mode":"enforcing","acknowledged_cut_off_handles":["node-a"]}`))
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusConflict, response.Code, response.Body.String())
	require.JSONEq(t, `{"code":"acknowledgment_mismatch","message":"bedrock: acknowledgment list does not match uncovered nodes: required [node-a node-b]","required_cut_off_handles":["node-a","node-b"]}`, response.Body.String())
}

// GET /bedrock must publish the same set PUT /bedrock/mode demands back. Without
// it a client has to guess the cut-off list from node liveness, which is a
// different set — coverage is a property of the signed log, not of whether a
// node is up — and so is a guaranteed 409. The field was returned but undeclared
// in karst-openapi.yml, which kept it out of the generated client entirely.
func TestBedrockStatusPublishesUncoveredHandles(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:api-bedrock-uncovered?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	store, err := bedrock.NewStore(db)
	require.NoError(t, err)
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{"node-a": {Handle: "node-a"}, "node-b": {Handle: "node-b"}}, fakePeers{{Key: "node-a", UserID: "user-a"}, {Key: "node-b", UserID: "user-a"}}, nil, nil, nil, nil, store, nil, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	req := httptest.NewRequest(http.MethodGet, "/karst/v1/bedrock", nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var status struct {
		Mode      string   `json:"mode"`
		Uncovered []string `json:"uncovered_handles"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &status))
	// Exactly what the 409 above says it requires.
	require.Equal(t, []string{"node-a", "node-b"}, status.Uncovered)
}

// This is the operator's actual ceremony, without test-only shortcuts: a root
// bootstraps the log, enrollment makes the node visible, the server exports a
// durable request, an authority signs it offline, and only then can enforcing
// mode be enabled without cutting the enrolled node off.
func TestBedrockOfflineCeremonyCoversEnrollmentBeforeEnforcing(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open("file:api-bedrock-ceremony?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	configuration, err := bedrock.NewStore(db)
	require.NoError(t, err)
	chain, err := bedrock.NewLog(db)
	require.NoError(t, err)
	auditLog, err := audit.New(db)
	require.NoError(t, err)

	root, err := bedrock.RootFromSeed(bytes.Repeat([]byte{0x11}, bedrock.RootSeedSize))
	require.NoError(t, err)
	authority, err := bedrock.AuthorityFromSeed(bytes.Repeat([]byte{0x22}, bedrock.AuthoritySeedSize))
	require.NoError(t, err)
	nodeKey, err := identity.FromSeed(bytes.Repeat([]byte{0x33}, identity.SeedSize))
	require.NoError(t, err)
	identityKey := nodeKey.Public()
	handle := node.Handle(identityKey)
	kem := bytes.Repeat([]byte{0x44}, bedrock.KemPublicKeySize)

	builder := bedrock.NewBuilder()
	genesis, input := builder.Prepare(1, bedrock.OpGenesis, bedrock.GenesisBody("test.karst.", [][]byte{root.Public()}, 1, [][]byte{authority.Public()}, 1, nil))
	rootSigs, err := bedrock.SignRoots(input, bedrock.RootSigner{Index: 0, Key: root})
	require.NoError(t, err)
	require.NoError(t, builder.Commit(genesis, rootSigs))

	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{handle: {Handle: handle, PublicKey: identityKey, KemPublicKey: kem}}, fakePeers{{Key: handle, UserID: "user-a"}}, nil, auditLog, nil, nil, configuration, chain, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	user := auth.UserAuth{AccountId: "account-a", UserId: "user-a"}
	bootstrapBody, err := json.Marshal(map[string]string{"format": "bedrock-log-v1", "payload": base64.StdEncoding.EncodeToString(bedrock.EncodeLog(builder.Entries()))})
	require.NoError(t, err)
	bootstrap := httptest.NewRequest(http.MethodPost, "/karst/v1/bedrock/bootstrap/import", bytes.NewReader(bootstrapBody))
	bootstrap = nbcontext.SetUserAuthInRequest(bootstrap, user)
	bootstrapped := httptest.NewRecorder()
	router.ServeHTTP(bootstrapped, bootstrap)
	require.Equal(t, http.StatusNoContent, bootstrapped.Code, bootstrapped.Body.String())

	export := httptest.NewRequest(http.MethodPost, "/karst/v1/bedrock/requests/export", nil)
	export = nbcontext.SetUserAuthInRequest(export, user)
	exported := httptest.NewRecorder()
	router.ServeHTTP(exported, export)
	require.Equal(t, http.StatusOK, exported.Code, exported.Body.String())
	var bundle struct{ Format, Payload string }
	require.NoError(t, json.Unmarshal(exported.Body.Bytes(), &bundle))
	require.Equal(t, "bedrock-signed-bundle-v1", bundle.Format)
	requestJSON, err := base64.StdEncoding.DecodeString(bundle.Payload)
	require.NoError(t, err)
	require.Contains(t, string(requestJSON), `"kind": "request"`)

	pending, err := chain.Pending(ctx, "account-a")
	require.NoError(t, err)
	require.NotNil(t, pending)
	entries, err := bedrock.DecodeLog(pending.Entries)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	var offlineResponse []byte
	if signer := os.Getenv("KARST_BEDROCK_BIN"); signer != "" {
		// This optional path is run by scripts/test_bedrock_vertical_slice.sh.
		// It proves the exact JSON bytes exported by this handler are accepted
		// by the independently-built offline signer, before its response comes
		// back through this API. The normal unit test remains self-contained.
		dir := t.TempDir()
		requestPath := filepath.Join(dir, "request.json")
		keyPath := filepath.Join(dir, "authority.key")
		responsePath := filepath.Join(dir, "response.json")
		require.NoError(t, os.WriteFile(requestPath, requestJSON, 0o600))
		require.NoError(t, os.WriteFile(keyPath, bytes.Repeat([]byte{0x22}, bedrock.AuthoritySeedSize), 0o600))
		command := exec.Command(signer, "sign", requestPath, keyPath, responsePath)
		command.Stdin = strings.NewReader("sign\n")
		output, runErr := command.CombinedOutput()
		require.NoErrorf(t, runErr, "offline signer failed: %s", output)
		offlineResponse, err = os.ReadFile(responsePath)
		require.NoError(t, err)
	} else {
		authoritySigs, err := bedrock.SignAuthorities(entries[0].SigningInput(genesis.Hash), bedrock.AuthoritySigner{Index: 0, Key: authority})
		require.NoError(t, err)
		offlineResponse, err = json.Marshal(map[string]any{
			"bundle": "bedrock-bundle-v1", "kind": "response",
			"signatures": []map[string]any{{"seq": entries[0].Seq, "signer_index": 0, "sig": hex.EncodeToString(authoritySigs[0].Sig)}},
		})
		require.NoError(t, err)
	}
	importBody, err := json.Marshal(map[string]string{"format": "bedrock-signed-bundle-v1", "payload": base64.StdEncoding.EncodeToString(offlineResponse)})
	require.NoError(t, err)
	importRequest := httptest.NewRequest(http.MethodPost, "/karst/v1/bedrock/responses/import", bytes.NewReader(importBody))
	importRequest = nbcontext.SetUserAuthInRequest(importRequest, user)
	imported := httptest.NewRecorder()
	router.ServeHTTP(imported, importRequest)
	require.Equal(t, http.StatusNoContent, imported.Code, imported.Body.String())

	statusRequest := httptest.NewRequest(http.MethodGet, "/karst/v1/bedrock", nil)
	statusRequest = nbcontext.SetUserAuthInRequest(statusRequest, user)
	statusResponse := httptest.NewRecorder()
	router.ServeHTTP(statusResponse, statusRequest)
	require.Equal(t, http.StatusOK, statusResponse.Code, statusResponse.Body.String())
	var state struct {
		Uncovered []string `json:"uncovered_handles"`
		Covered   int      `json:"covered_count"`
	}
	require.NoError(t, json.Unmarshal(statusResponse.Body.Bytes(), &state))
	require.Empty(t, state.Uncovered)
	require.Equal(t, 1, state.Covered)

	enforce := httptest.NewRequest(http.MethodPut, "/karst/v1/bedrock/mode", strings.NewReader(`{"mode":"enforcing","acknowledged_cut_off_handles":[]}`))
	enforce = nbcontext.SetUserAuthInRequest(enforce, user)
	enforced := httptest.NewRecorder()
	router.ServeHTTP(enforced, enforce)
	require.Equal(t, http.StatusOK, enforced.Code, enforced.Body.String())
	stored, err := configuration.Configuration(ctx, "account-a")
	require.NoError(t, err)
	require.Equal(t, bedrock.ModeEnforcing, stored.Mode)

	// The audit anchor is a second instance of the same offline authority
	// ceremony. It must cover a real, non-empty audit head and become
	// independently verifiable only after the signed response is imported.
	anchorExport := httptest.NewRequest(http.MethodPost, "/karst/v1/bedrock/audit-anchor/export", nil)
	anchorExport = nbcontext.SetUserAuthInRequest(anchorExport, user)
	anchored := httptest.NewRecorder()
	router.ServeHTTP(anchored, anchorExport)
	require.Equal(t, http.StatusOK, anchored.Code, anchored.Body.String())
	pending, err = chain.Pending(ctx, "account-a")
	require.NoError(t, err)
	require.NotNil(t, pending)
	anchorEntries, err := bedrock.DecodeLog(pending.Entries)
	require.NoError(t, err)
	require.Len(t, anchorEntries, 1)
	require.Equal(t, bedrock.OpAnchor, anchorEntries[0].Op)
	previousHead, _, err := chain.Head(ctx, "account-a")
	require.NoError(t, err)
	anchorSigs, err := bedrock.SignAuthorities(anchorEntries[0].SigningInput(previousHead), bedrock.AuthoritySigner{Index: 0, Key: authority})
	require.NoError(t, err)
	anchorResponse, err := json.Marshal(map[string]any{"bundle": "bedrock-bundle-v1", "kind": "response", "signatures": []map[string]any{{"seq": anchorEntries[0].Seq, "signer_index": 0, "sig": hex.EncodeToString(anchorSigs[0].Sig)}}})
	require.NoError(t, err)
	anchorImportBody, err := json.Marshal(map[string]string{"format": "bedrock-signed-bundle-v1", "payload": base64.StdEncoding.EncodeToString(anchorResponse)})
	require.NoError(t, err)
	anchorImport := httptest.NewRequest(http.MethodPost, "/karst/v1/bedrock/responses/import", bytes.NewReader(anchorImportBody))
	anchorImport = nbcontext.SetUserAuthInRequest(anchorImport, user)
	anchorImported := httptest.NewRecorder()
	router.ServeHTTP(anchorImported, anchorImport)
	require.Equal(t, http.StatusNoContent, anchorImported.Code, anchorImported.Body.String())
	anchorState, err := chain.State(ctx, "account-a")
	require.NoError(t, err)
	broken, err := bedrock.VerifyAnchored(ctx, anchorState, auditLog)
	require.NoError(t, err)
	require.Zero(t, broken)
	auditRequest := httptest.NewRequest(http.MethodGet, "/karst/v1/audit?limit=10", nil)
	auditRequest = nbcontext.SetUserAuthInRequest(auditRequest, user)
	auditResponse := httptest.NewRecorder()
	router.ServeHTTP(auditResponse, auditRequest)
	require.Equal(t, http.StatusOK, auditResponse.Code, auditResponse.Body.String())
	var auditPage struct {
		Anchor struct {
			Sequence    *int `json:"last_anchored_sequence"`
			Since       int  `json:"entries_since_anchor"`
			Contradicts bool `json:"contradicts_anchor"`
		} `json:"anchor"`
	}
	require.NoError(t, json.Unmarshal(auditResponse.Body.Bytes(), &auditPage))
	require.NotNil(t, auditPage.Anchor.Sequence)
	require.Equal(t, int(anchorState.Anchor.AuditSeq), *auditPage.Anchor.Sequence)
	require.GreaterOrEqual(t, auditPage.Anchor.Since, 0)
	// A real ceremony's anchor is written against the log it actually
	// commits to, so the endpoint's VerifyAnchored wiring (ADR-0016) must
	// find it intact rather than reporting a contradiction.
	require.False(t, auditPage.Anchor.Contradicts)
}

// The payoff of ADR-0016's audit-status wiring: a log whose anchor entry
// commits to a head the audit log never produced. VerifyAnchored exists
// specifically to catch this — a server that truncated or rewrote its audit
// log after anchoring it — and TestBedrockOfflineCeremonyCoversEnrollmentBeforeEnforcing
// above already covers the intact case.
func TestAuditListReportsAnchorContradiction(t *testing.T) {
	ctx := context.Background()
	db, err := gorm.Open(sqlite.Open("file:api-audit-anchor-contradiction?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	chain, err := bedrock.NewLog(db)
	require.NoError(t, err)
	auditLog, err := audit.New(db)
	require.NoError(t, err)

	_, err = auditLog.Append(ctx, "admin", "test.action", "test/target", "")
	require.NoError(t, err)
	auditSeq, _, err := auditLog.Head(ctx)
	require.NoError(t, err)

	root, err := bedrock.RootFromSeed(bytes.Repeat([]byte{0x11}, bedrock.RootSeedSize))
	require.NoError(t, err)
	authority, err := bedrock.AuthorityFromSeed(bytes.Repeat([]byte{0x22}, bedrock.AuthoritySeedSize))
	require.NoError(t, err)

	builder := bedrock.NewBuilder()
	genesis, input := builder.Prepare(1, bedrock.OpGenesis, bedrock.GenesisBody("test.karst.", [][]byte{root.Public()}, 1, [][]byte{authority.Public()}, 1, nil))
	rootSigs, err := bedrock.SignRoots(input, bedrock.RootSigner{Index: 0, Key: root})
	require.NoError(t, err)
	require.NoError(t, builder.Commit(genesis, rootSigs))

	// An anchor entry the real audit log will never match: a fabricated head
	// hash at the log's real sequence.
	anchorEntry, input := builder.Prepare(2, bedrock.OpAnchor, bedrock.AnchorBody([]byte("fabricated-audit-head"), auditSeq))
	authSigs, err := bedrock.SignAuthorities(input, bedrock.AuthoritySigner{Index: 0, Key: authority})
	require.NoError(t, err)
	require.NoError(t, builder.Commit(anchorEntry, authSigs))

	// Imported directly rather than through the bootstrap-import endpoint,
	// which only accepts a single genesis entry — this test needs the anchor
	// entry in the store too, not just the genesis.
	require.NoError(t, chain.Import(ctx, "account-a", builder.Entries()))

	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, auditLog, nil, nil, nil, chain, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	user := auth.UserAuth{AccountId: "account-a", UserId: "admin"}

	auditRequest := httptest.NewRequest(http.MethodGet, "/karst/v1/audit?limit=10", nil)
	auditRequest = nbcontext.SetUserAuthInRequest(auditRequest, user)
	auditResponse := httptest.NewRecorder()
	router.ServeHTTP(auditResponse, auditRequest)
	require.Equal(t, http.StatusOK, auditResponse.Code, auditResponse.Body.String())
	var auditPage struct {
		Anchor struct {
			Sequence    *int `json:"last_anchored_sequence"`
			Contradicts bool `json:"contradicts_anchor"`
		} `json:"anchor"`
	}
	require.NoError(t, json.Unmarshal(auditResponse.Body.Bytes(), &auditPage))
	require.NotNil(t, auditPage.Anchor.Sequence)
	require.Equal(t, int(auditSeq), *auditPage.Anchor.Sequence)
	require.True(t, auditPage.Anchor.Contradicts, "a fabricated anchor head must be reported as a contradiction")
}

func TestAllRegisteredResponsesExcludeSecretSentinels(t *testing.T) {
	secrets := []string{"scan-psk", "scan-disco", "scan-setup"}
	spec := loadKarstOpenAPISchemas(t)
	db, err := gorm.Open(sqlite.Open("file:api-scan?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	bedrockStore, err := bedrock.NewStore(db)
	require.NoError(t, err)
	for _, role := range []types.UserRole{types.UserRoleOwner, types.UserRoleAdmin, types.UserRoleNetworkAdmin, types.UserRoleAuditor, types.UserRoleUser, types.UserRoleAdvisor} {
		router := mux.NewRouter()
		RegisterEndpoints(fakeNodes{"handle-a": {Handle: "handle-a", PublicKey: []byte(secrets[0]), KemPublicKey: []byte(secrets[1])}}, fakePeers{{ID: "peer-a", Key: "handle-a", Name: "node", UserID: "user-a", SSHKey: secrets[2]}}, nil, scanAudit{}, scanPolicy{}, scanRelays{}, bedrockStore, nil, nil, scanPermissions{role: role}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
		require.NoError(t, router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
			template, err := route.GetPathTemplate()
			if err != nil || !strings.HasPrefix(template, "/karst/v1/") {
				return nil
			}
			methods, err := route.GetMethods()
			if err != nil {
				return nil // mux emits the /me subrouter prefix without methods.
			}
			path := strings.NewReplacer("{handle}", "handle-a", "{version}", "1", "{relayId}", "relay-a", "{turnId}", "turn-a").Replace(template)
			for _, method := range methods {
				if method == http.MethodOptions {
					continue
				}
				body := strings.NewReader(`{"document":"{\"acls\":[]}","mode":"off","acknowledged_cut_off_handles":[],"kind":"webhook","endpoint":"https://example.test"}`)
				req := httptest.NewRequest(method, path, body)
				req.Header.Set("If-Match", "0")
				req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
				response := httptest.NewRecorder()
				router.ServeHTTP(response, req)
				for _, secret := range secrets {
					require.NotContainsf(t, response.Body.String(), secret, "%s %s %s", role, method, path)
				}
				if method != http.MethodGet || response.Code < http.StatusOK || response.Code >= http.StatusMultipleChoices || response.Body.Len() == 0 {
					continue
				}
				schema := responseSchema(spec, strings.TrimPrefix(template, "/karst/v1"), method, fmt.Sprint(response.Code))
				if schema == nil {
					continue // No JSON body is declared for this successful response.
				}
				var decoded any
				require.NoErrorf(t, json.Unmarshal(response.Body.Bytes(), &decoded), "%s %s", method, path)
				assertDeclaredResponseFields(t, spec, schema, decoded, method+" "+template)
			}
			return nil
		}))
	}
}

func TestAuditExportRequiresAndStreamsRequestedFormat(t *testing.T) {
	entries := []audit.Entry{{
		Seq:       7,
		CreatedAt: time.Date(2026, 8, 28, 12, 0, 0, 0, time.UTC),
		Actor:     "admin",
		Action:    "policy.write",
		Target:    "default",
		Detail:    "approved",
		PrevHash:  "previous",
		Hash:      "current",
	}}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, exportAudit{entries: entries}, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdmin}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	request := func(query string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/karst/v1/audit/export"+query, nil)
		req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "admin"})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}

	missing := request("")
	require.Equal(t, http.StatusUnprocessableEntity, missing.Code)

	jsonExport := request("?format=json")
	require.Equal(t, http.StatusOK, jsonExport.Code, jsonExport.Body.String())
	require.Contains(t, jsonExport.Header().Get("Content-Type"), "application/json")
	var got []map[string]any
	require.NoError(t, json.Unmarshal(jsonExport.Body.Bytes(), &got))
	require.Len(t, got, 1)
	require.Equal(t, float64(7), got[0]["sequence"])
	require.Equal(t, "current", got[0]["hash"])

	csvExport := request("?format=csv")
	require.Equal(t, http.StatusOK, csvExport.Code, csvExport.Body.String())
	require.Contains(t, csvExport.Header().Get("Content-Type"), "text/csv")
	require.Contains(t, csvExport.Header().Get("Content-Disposition"), "karst-audit.csv")
	require.Equal(t, "sequence,created_at,actor,action,target,detail,previous_hash,hash\n7,2026-08-28T12:00:00Z,admin,policy.write,default,approved,previous,current\n", csvExport.Body.String())
}

func TestSuccessfulMutationAppendsToTheAuditLog(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:audit-mutation?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	auditLog, err := audit.New(db)
	require.NoError(t, err)
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, auditLog, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdmin}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	req := httptest.NewRequest(http.MethodPost, "/karst/v1/audit/sinks", strings.NewReader(`{"kind":"webhook","endpoint":"https://siem.example.test/ingest"}`))
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "admin"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusCreated, response.Code, response.Body.String())
	entries, err := auditLog.List(context.Background(), 0, 10)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "admin", entries[0].Actor)
	require.Equal(t, "karst.post", entries[0].Action)
	require.Equal(t, "audit/sinks", entries[0].Target)
}

func TestAuditSinkListAndDelete(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:audit-sink-list?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	auditLog, err := audit.New(db)
	require.NoError(t, err)
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, auditLog, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdmin}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	authed := func(req *http.Request) *http.Request {
		return nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "admin"})
	}

	empty := httptest.NewRecorder()
	router.ServeHTTP(empty, authed(httptest.NewRequest(http.MethodGet, "/karst/v1/audit/sinks", nil)))
	require.Equal(t, http.StatusOK, empty.Code, empty.Body.String())
	require.JSONEq(t, `[]`, empty.Body.String())

	create := httptest.NewRecorder()
	router.ServeHTTP(create, authed(httptest.NewRequest(http.MethodPost, "/karst/v1/audit/sinks",
		strings.NewReader(`{"kind":"webhook","endpoint":"https://siem.example.test/ingest"}`))))
	require.Equal(t, http.StatusCreated, create.Code, create.Body.String())
	var created map[string]any
	require.NoError(t, json.Unmarshal(create.Body.Bytes(), &created))
	id, _ := created["id"].(string)
	require.NotEmpty(t, id)

	listed := httptest.NewRecorder()
	router.ServeHTTP(listed, authed(httptest.NewRequest(http.MethodGet, "/karst/v1/audit/sinks", nil)))
	require.Equal(t, http.StatusOK, listed.Code, listed.Body.String())
	var sinks []map[string]any
	require.NoError(t, json.Unmarshal(listed.Body.Bytes(), &sinks))
	require.Len(t, sinks, 1)
	require.Equal(t, id, sinks[0]["id"])
	require.Equal(t, "webhook", sinks[0]["kind"])
	require.Equal(t, "https://siem.example.test/ingest", sinks[0]["endpoint"])

	deleted := httptest.NewRecorder()
	router.ServeHTTP(deleted, authed(httptest.NewRequest(http.MethodDelete, "/karst/v1/audit/sinks/"+id, nil)))
	require.Equal(t, http.StatusNoContent, deleted.Code, deleted.Body.String())

	// Idempotent: deleting the same id again is still success, not a 404.
	deletedAgain := httptest.NewRecorder()
	router.ServeHTTP(deletedAgain, authed(httptest.NewRequest(http.MethodDelete, "/karst/v1/audit/sinks/"+id, nil)))
	require.Equal(t, http.StatusNoContent, deletedAgain.Code, deletedAgain.Body.String())

	afterDelete := httptest.NewRecorder()
	router.ServeHTTP(afterDelete, authed(httptest.NewRequest(http.MethodGet, "/karst/v1/audit/sinks", nil)))
	require.Equal(t, http.StatusOK, afterDelete.Code, afterDelete.Body.String())
	require.JSONEq(t, `[]`, afterDelete.Body.String())
}

// #172 / ADR-0035: before this fix, GET /karst/v1/audit had no account
// filter at all — any authenticated user with audit-read access could list
// every tenant's activity in a deployment with more than one account, not
// merely see a leaked count. Two accounts' real mutations, through the real
// auditMutations middleware and a real *audit.Log, must not cross.
func TestAuditListIsScopedToTheAskingAccount(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:audit-list-scoped?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	auditLog, err := audit.New(db)
	require.NoError(t, err)
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, auditLog, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdmin}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	mutate := func(accountID string) {
		req := httptest.NewRequest(http.MethodPost, "/karst/v1/audit/sinks",
			strings.NewReader(`{"kind":"webhook","endpoint":"https://siem.example.test/ingest"}`))
		req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: accountID, UserId: "admin"})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		require.Equal(t, http.StatusCreated, response.Code, response.Body.String())
	}
	mutate("account-a")
	mutate("account-b")

	listReq := httptest.NewRequest(http.MethodGet, "/karst/v1/audit?limit=10", nil)
	listReq = nbcontext.SetUserAuthInRequest(listReq, auth.UserAuth{AccountId: "account-b", UserId: "admin"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, listReq)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())

	var page struct {
		Items  []map[string]any `json:"items"`
		Anchor struct {
			EntriesSinceAnchor int `json:"entries_since_anchor"`
		} `json:"anchor"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &page))
	require.Len(t, page.Items, 1, "account-b must only see its own entry, not account-a's")
	require.Equal(t, 1, page.Anchor.EntriesSinceAnchor, "entries_since_anchor must count account-b's own entries only")
}

// Every Karst route is discovered from mux rather than copied into this test.
// A route added without a KarstControl role entry therefore fails closed here.
func TestRoleMatrixCoversEveryKarstRoute(t *testing.T) {
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	var routes []struct {
		method    string
		operation operations.Operation
	}
	require.NoError(t, router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		template, err := route.GetPathTemplate()
		if err != nil || !strings.HasPrefix(template, "/karst/v1/") || strings.HasPrefix(template, "/karst/v1/me/") {
			return nil
		}
		methods, err := route.GetMethods()
		if err != nil {
			return nil // mux emits the /me subrouter prefix without methods.
		}
		for _, method := range methods {
			if method == http.MethodOptions {
				continue
			}
			operation := operationForRequest(method, template)
			routes = append(routes, struct {
				method    string
				operation operations.Operation
			}{method, operation})
		}
		return nil
	}))
	require.NotEmpty(t, routes)
	for _, role := range []types.UserRole{types.UserRoleOwner, types.UserRoleAdmin, types.UserRoleNetworkAdmin, types.UserRoleAuditor, types.UserRoleNOC, types.UserRoleAdvisor, types.UserRoleUser} {
		permissions, ok := roles.RolesMap[role].Permissions[modules.KarstControl]
		require.Truef(t, ok, "%s has no KarstControl permission entry", role)
		for _, route := range routes {
			allowed, listed := permissions[route.operation]
			require.Truef(t, listed, "%s %s has no %s matrix entry", role, route.method, route.operation)
			want := role == types.UserRoleOwner || role == types.UserRoleAdmin || role == types.UserRoleNetworkAdmin ||
				((role == types.UserRoleAuditor || role == types.UserRoleNOC || role == types.UserRoleAdvisor) && route.operation == operations.Read)
			require.Equalf(t, want, allowed, "%s %s permission", role, route.method)
		}
	}
}

// TestNOCRoleReachesComponentsAndDrilldownButNotWrites covers #241/ADR-0046
// §6 directly, rather than relying only on the generic matrix scan above: a
// NOC-role caller can load the map and drill into one relay, and cannot
// create or delete one.
func TestNOCRoleReachesComponentsAndDrilldownButNotWrites(t *testing.T) {
	relays := fixedRelays{{AccountID: "account-a", ID: "relay-id", Address: "203.0.113.7:443", Region: "eu"}}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, relays, nil, nil, nil, scanPermissions{role: types.UserRoleNOC}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/karst/v1/noc/components", http.StatusOK},
		{http.MethodGet, "/karst/v1/noc/estavelles/relay-id", http.StatusOK},
		{http.MethodPost, "/karst/v1/estavelles", http.StatusForbidden},
		{http.MethodDelete, "/karst/v1/estavelles/relay-id", http.StatusForbidden},
	} {
		request := httptest.NewRequest(tc.method, tc.path, nil)
		request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "noc-viewer"})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		require.Equalf(t, tc.want, response.Code, "%s %s: %s", tc.method, tc.path, response.Body.String())
	}
}

// TestNOCViewAndDrilldownAreAuditLoggedOnGET covers ADR-0046 §6's audit
// requirement directly: auditMutations (nodes.go) skips every GET, so
// without an explicit Append call inside the NOC handlers these actions
// would never reach the audit log at all.
func TestNOCViewAndDrilldownAreAuditLoggedOnGET(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:noc-audit?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	auditLog, err := audit.New(db)
	require.NoError(t, err)
	relays := fixedRelays{{AccountID: "account-a", ID: "relay-id", Address: "203.0.113.7:443", Region: "eu"}}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, auditLog, nil, relays, nil, nil, nil, scanPermissions{role: types.UserRoleNOC}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	for _, path := range []string{"/karst/v1/noc/components", "/karst/v1/noc/estavelles/relay-id"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "noc-viewer"})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	}

	// auditMutations (nodes.go) only fires on a non-GET, non-2xx-excluded
	// mutation -- these are both GETs, so these entries exist only because
	// nocComponents/nocEstavelle call audit.Append explicitly. List is
	// newest-first (audit.go's ListFiltered, "ORDER BY seq DESC").
	entries, err := auditLog.List(context.Background(), 0, 10)
	require.NoError(t, err)
	require.Len(t, entries, 2)
	require.Equal(t, "noc-viewer", entries[0].Actor)
	require.Equal(t, "karst.noc.drilldown", entries[0].Action)
	require.Equal(t, "relay/relay-id", entries[0].Target)
	require.Equal(t, "karst.noc.view", entries[1].Action)
	require.Equal(t, "components", entries[1].Target)
}

// fixedAnchors is a demandReader with a fixed set of rows, mirroring
// fixedRelays' own shape.
type fixedAnchors []regionallow.AnchorHistogramEntry

func (f fixedAnchors) AnchorHistogram(context.Context) ([]regionallow.AnchorHistogramEntry, error) {
	return f, nil
}

// TestAdvisorRoleReachesDemandEndpointsButNotWrites covers ADR-0045 §7
// Phase 1 directly, the same way TestNOCRoleReachesComponentsAndDrilldownButNotWrites
// covers NOC: an Advisor-role caller can read both demand endpoints and
// cannot create or delete a relay.
func TestAdvisorRoleReachesDemandEndpointsButNotWrites(t *testing.T) {
	relays := fixedRelays{{AccountID: "account-a", ID: "relay-id", Address: "203.0.113.7:443", Region: "eu"}}
	anchors := fixedAnchors{{Provider: "aws", Region: "us-east-1", Bucket: "under_20ms", Count: 3}}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, relays, nil, nil, nil, scanPermissions{role: types.UserRoleAdvisor}, nil, nil, anchors, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/karst/v1/demand/regions", http.StatusOK},
		{http.MethodGet, "/karst/v1/demand/anchors", http.StatusOK},
		{http.MethodPost, "/karst/v1/estavelles", http.StatusForbidden},
		{http.MethodDelete, "/karst/v1/estavelles/relay-id", http.StatusForbidden},
	} {
		request := httptest.NewRequest(tc.method, tc.path, nil)
		request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "advisor-viewer"})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		require.Equalf(t, tc.want, response.Code, "%s %s: %s", tc.method, tc.path, response.Body.String())
	}
}

// TestOnlyAdvisorRoleReachesDemandEndpoints covers the gap
// karstAuthorization's blanket module gate cannot close on its own: every
// other role that already holds Read on modules.KarstControl (NOC, Auditor,
// NetworkAdmin, Admin, Owner) must still be refused at the route level, or
// UserRoleAdvisor's entire reason for existing -- not letting an existing
// role see every tenant's demand data -- would not hold in practice.
func TestOnlyAdvisorRoleReachesDemandEndpoints(t *testing.T) {
	relays := fixedRelays{{AccountID: "account-a", ID: "relay-id", Address: "203.0.113.7:443", Region: "eu"}}
	anchors := fixedAnchors{{Provider: "aws", Region: "us-east-1", Bucket: "under_20ms", Count: 3}}

	for _, role := range []types.UserRole{
		types.UserRoleOwner, types.UserRoleAdmin, types.UserRoleNetworkAdmin,
		types.UserRoleAuditor, types.UserRoleNOC, types.UserRoleUser,
	} {
		router := mux.NewRouter()
		RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, relays, nil, nil, nil, scanPermissions{role: role}, nil, nil, anchors, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

		for _, path := range []string{
			"/karst/v1/demand/regions",
			"/karst/v1/demand/regions/history?since=2026-01-01T00:00:00Z&until=2026-01-02T00:00:00Z",
			"/karst/v1/demand/anchors",
		} {
			request := httptest.NewRequest(http.MethodGet, path, nil)
			request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "non-advisor-viewer"})
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			require.Equalf(t, http.StatusForbidden, response.Code, "role %s on %s: %s", role, path, response.Body.String())
		}
	}
}

// fixedDemandHistory answers DemandHistory with a fixed set of samples,
// embedding fixedRelays for every other estavelleReader method this doesn't
// need to customize.
type fixedDemandHistory struct {
	fixedRelays
	samples []estavellereg.RegionDemandSample
}

func (f fixedDemandHistory) DemandHistory(context.Context, time.Time, time.Time) ([]estavellereg.RegionDemandSample, error) {
	return f.samples, nil
}

// TestDemandRegionsHistoryResponseShape confirms the wire response uses the
// openapi.yml field spelling (snake_case), the same discipline
// TestDemandRegionsResponseShape already holds demandRegions to.
func TestDemandRegionsHistoryResponseShape(t *testing.T) {
	sampledAt := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	relays := fixedDemandHistory{samples: []estavellereg.RegionDemandSample{
		{Region: "eu", AccountID: "account-a", SampledAt: sampledAt, RTTUnder20ms: 5, RTT20To50ms: 1, RTT50To100ms: 2, RTTOver100ms: 3},
	}}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, relays, nil, nil, nil, scanPermissions{role: types.UserRoleAdvisor}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	request := httptest.NewRequest(http.MethodGet, "/karst/v1/demand/regions/history?since=2026-01-01T00:00:00Z&until=2026-01-02T00:00:00Z", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "advisor-viewer"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.JSONEq(t,
		`[{"region":"eu","account_id":"account-a","sampled_at":"2026-01-01T12:00:00Z","rtt_under_20ms":5,"rtt_20_to_50ms":1,"rtt_50_to_100ms":2,"rtt_over_100ms":3}]`,
		response.Body.String())
}

// TestDemandRegionsHistoryRequiresSinceAndUntil confirms the range is
// mandatory -- there is no sensible default window for a query whose whole
// point is "a specific range to train or chart against".
func TestDemandRegionsHistoryRequiresSinceAndUntil(t *testing.T) {
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, fixedRelays{}, nil, nil, nil, scanPermissions{role: types.UserRoleAdvisor}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	for _, path := range []string{
		"/karst/v1/demand/regions/history",
		"/karst/v1/demand/regions/history?since=2026-01-01T00:00:00Z",
		"/karst/v1/demand/regions/history?until=2026-01-02T00:00:00Z",
		// until before since: the [since, until) contract inverted.
		"/karst/v1/demand/regions/history?since=2026-01-02T00:00:00Z&until=2026-01-01T00:00:00Z",
	} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "advisor-viewer"})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		require.Equalf(t, http.StatusBadRequest, response.Code, "%s: %s", path, response.Body.String())
	}
}

// TestDemandRegionsResponseShape confirms the wire response uses the
// openapi.yml field spelling (snake_case), not estavellereg.RegionDemand's bare
// Go field names.
func TestDemandRegionsResponseShape(t *testing.T) {
	relays := fixedRelays{{AccountID: "account-a", ID: "relay-id", Address: "203.0.113.7:443", Region: "eu"}}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, relays, nil, nil, nil, scanPermissions{role: types.UserRoleAdvisor}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	request := httptest.NewRequest(http.MethodGet, "/karst/v1/demand/regions", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "advisor-viewer"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	// relayStore here is a scanRelays-backed nil DemandByRegion (empty), so
	// this only has to confirm an empty array, not crash/404 — the fixed-data
	// shape assertion is TestDemandAnchorsResponseShape below, which has
	// fixture rows to assert field names against.
	require.JSONEq(t, "[]", response.Body.String())
}

// TestDemandAnchorsResponseShape is demandAnchors' counterpart to
// TestDemandRegionsResponseShape, with fixture data to assert field names
// against directly.
func TestDemandAnchorsResponseShape(t *testing.T) {
	anchors := fixedAnchors{{Provider: "aws", Region: "us-east-1", Bucket: "under_20ms", Count: 3}}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdvisor}, nil, nil, anchors, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	request := httptest.NewRequest(http.MethodGet, "/karst/v1/demand/anchors", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "advisor-viewer"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.JSONEq(t, `[{"provider":"aws","region":"us-east-1","bucket":"under_20ms","count":3}]`, response.Body.String())
}

// TestDemandEndpointsAreAuditLoggedOnGET mirrors
// TestNOCViewAndDrilldownAreAuditLoggedOnGET: both demand endpoints call
// audit.Append explicitly, since auditMutations skips every GET and these
// are deliberately more sensitive (demandRegions is cross-account) than an
// ordinary GET.
func TestDemandEndpointsAreAuditLoggedOnGET(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:demand-audit?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	auditLog, err := audit.New(db)
	require.NoError(t, err)
	relays := fixedRelays{{AccountID: "account-a", ID: "relay-id", Address: "203.0.113.7:443", Region: "eu"}}
	anchors := fixedAnchors{{Provider: "aws", Region: "us-east-1", Bucket: "under_20ms", Count: 1}}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, auditLog, nil, relays, nil, nil, nil, scanPermissions{role: types.UserRoleAdvisor}, nil, nil, anchors, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	for _, path := range []string{"/karst/v1/demand/regions", "/karst/v1/demand/anchors"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "advisor-viewer"})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	}

	entries, err := auditLog.List(context.Background(), 0, 10)
	require.NoError(t, err)
	require.Len(t, entries, 2)
	require.Equal(t, "advisor-viewer", entries[0].Actor)
	require.Equal(t, "karst.demand.anchors.view", entries[0].Action)
	require.Equal(t, "karst.demand.regions.view", entries[1].Action)
}

// scalerFixtureBody is a fixed karst-scaler advise `/recommendations` body
// -- the exact shape bins/karst-scaler/src/metrics_http.rs's own `Snapshot`
// serializes, used across the scalerRecommendations tests below.
const scalerFixtureBody = `{"tick_unix":1700000000,"recommendation":{"pools":[{"pool_id":"aws-use1","desired_nodes":5,"cost_delta":340.5,"binding_constraint":"headroom"}],"total_cost_delta":-10,"baseline_cost":500},"configured_nodes":{"aws-use1":2}}`

// TestRoleGateOnScalerRecommendations covers issue #531: unlike the demand
// endpoints (TestOnlyAdvisorRoleReachesDemandEndpoints), this one does not
// call requireAdvisorRole, so every role that already holds Read on
// modules.KarstControl (not just UserRoleAdvisor) must reach it, while a
// role without that Read grant (UserRoleUser) must still be refused by
// karstAuthorization's own blanket gate.
func TestRoleGateOnScalerRecommendations(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(scalerFixtureBody))
	}))
	defer upstream.Close()

	for _, role := range []types.UserRole{
		types.UserRoleOwner, types.UserRoleAdmin, types.UserRoleNetworkAdmin,
		types.UserRoleAuditor, types.UserRoleNOC, types.UserRoleAdvisor,
	} {
		router := mux.NewRouter()
		RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, nil, nil, nil, nil, scanPermissions{role: role}, nil, nil, nil, upstream.URL, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

		request := httptest.NewRequest(http.MethodGet, "/karst/v1/scaler/recommendations", nil)
		request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "viewer"})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		require.Equalf(t, http.StatusOK, response.Code, "role %s: %s", role, response.Body.String())
	}

	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleUser}, nil, nil, nil, upstream.URL, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	request := httptest.NewRequest(http.MethodGet, "/karst/v1/scaler/recommendations", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "no-read-viewer"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusForbidden, response.Code, response.Body.String())
}

// TestScalerRecommendationsIsPreconditionFailedWhenUnconfigured covers a
// deployment that has not set KARST_SCALER_ADVISOR_URL: RegisterEndpoints'
// own doc comment promises precondition-failed, not a 404 -- the same
// "optional capability, not a missing route" posture h.estavelles/h.anchors
// being nil already has.
func TestScalerRecommendationsIsPreconditionFailedWhenUnconfigured(t *testing.T) {
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdvisor}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	request := httptest.NewRequest(http.MethodGet, "/karst/v1/scaler/recommendations", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "advisor-viewer"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusPreconditionFailed, response.Code, response.Body.String())
}

// TestScalerRecommendationsProxiesUpstreamJSON confirms the response is the
// upstream karst-scaler advise body, decoded and re-encoded through
// scalerRecommendationsResponse (field names unchanged either way, so this
// also doubles as TestDemandRegionsResponseShape's counterpart for this
// endpoint).
func TestScalerRecommendationsProxiesUpstreamJSON(t *testing.T) {
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(scalerFixtureBody))
	}))
	defer upstream.Close()

	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdvisor}, nil, nil, nil, upstream.URL, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	request := httptest.NewRequest(http.MethodGet, "/karst/v1/scaler/recommendations", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "advisor-viewer"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.Equal(t, "/recommendations", gotPath)
	require.JSONEq(t, scalerFixtureBody, response.Body.String())
}

// TestScalerRecommendationsPropagatesUpstreamFailure covers karst-scaler
// advise being configured but unreachable or erroring -- the console page
// (PR 5's own view) must see this as a real error, not an empty or
// fabricated recommendation set.
func TestScalerRecommendationsPropagatesUpstreamFailure(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("karst-scaler advise: no tick has completed yet\n"))
	}))
	defer upstream.Close()

	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdvisor}, nil, nil, nil, upstream.URL, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	request := httptest.NewRequest(http.MethodGet, "/karst/v1/scaler/recommendations", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "advisor-viewer"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.NotEqual(t, http.StatusOK, response.Code, response.Body.String())
}

// TestScalerRecommendationsIsAuditLoggedOnGET mirrors
// TestDemandEndpointsAreAuditLoggedOnGET: this is itself a view of the
// operator's single, deployment-wide cost model, the same "more sensitive
// than an ordinary GET" reasoning that endpoint's own doc comment gives.
func TestScalerRecommendationsIsAuditLoggedOnGET(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(scalerFixtureBody))
	}))
	defer upstream.Close()

	db, err := gorm.Open(sqlite.Open("file:scaler-audit?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	auditLog, err := audit.New(db)
	require.NoError(t, err)

	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, auditLog, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdvisor}, nil, nil, nil, upstream.URL, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	request := httptest.NewRequest(http.MethodGet, "/karst/v1/scaler/recommendations", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "advisor-viewer"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())

	entries, err := auditLog.List(context.Background(), 0, 10)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "advisor-viewer", entries[0].Actor)
	require.Equal(t, "karst.scaler.recommendations.view", entries[0].Action)
}

// scalerSuggestionsFixtureBody is a fixed karst-scaler advise
// `/suggestions` body -- the exact shape metrics_http::Suggestions
// serializes (issue #381), used across the scalerSuggestions tests below.
const scalerSuggestionsFixtureBody = `{"tick_unix":1700000000,"latency_breaches":[{"region":"eu-west-1","p95_rtt_ms":120,"threshold_ms":50}],"region_candidates":[{"provider":"aws","region":"us-west-2","estimated_p95_rtt_ms":35,"observations":42}]}`

// TestRoleGateOnScalerSuggestions mirrors TestRoleGateOnScalerRecommendations:
// the sibling endpoint needs the identical relaxed role gate for the
// identical reason (issue #531).
func TestRoleGateOnScalerSuggestions(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(scalerSuggestionsFixtureBody))
	}))
	defer upstream.Close()

	for _, role := range []types.UserRole{
		types.UserRoleOwner, types.UserRoleAdmin, types.UserRoleNetworkAdmin,
		types.UserRoleAuditor, types.UserRoleNOC, types.UserRoleAdvisor,
	} {
		router := mux.NewRouter()
		RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, nil, nil, nil, nil, scanPermissions{role: role}, nil, nil, nil, upstream.URL, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

		request := httptest.NewRequest(http.MethodGet, "/karst/v1/scaler/suggestions", nil)
		request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "viewer"})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		require.Equalf(t, http.StatusOK, response.Code, "role %s: %s", role, response.Body.String())
	}

	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleUser}, nil, nil, nil, upstream.URL, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	request := httptest.NewRequest(http.MethodGet, "/karst/v1/scaler/suggestions", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "no-read-viewer"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusForbidden, response.Code, response.Body.String())
}

// TestScalerSuggestionsIsPreconditionFailedWhenUnconfigured mirrors
// TestScalerRecommendationsIsPreconditionFailedWhenUnconfigured.
func TestScalerSuggestionsIsPreconditionFailedWhenUnconfigured(t *testing.T) {
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdvisor}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	request := httptest.NewRequest(http.MethodGet, "/karst/v1/scaler/suggestions", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "advisor-viewer"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusPreconditionFailed, response.Code, response.Body.String())
}

// TestScalerSuggestionsProxiesUpstreamJSON mirrors
// TestScalerRecommendationsProxiesUpstreamJSON.
func TestScalerSuggestionsProxiesUpstreamJSON(t *testing.T) {
	var gotPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(scalerSuggestionsFixtureBody))
	}))
	defer upstream.Close()

	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdvisor}, nil, nil, nil, upstream.URL, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	request := httptest.NewRequest(http.MethodGet, "/karst/v1/scaler/suggestions", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "advisor-viewer"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.Equal(t, "/suggestions", gotPath)
	require.JSONEq(t, scalerSuggestionsFixtureBody, response.Body.String())
}

// TestScalerSuggestionsPropagatesUpstreamFailure mirrors
// TestScalerRecommendationsPropagatesUpstreamFailure.
func TestScalerSuggestionsPropagatesUpstreamFailure(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("karst-scaler advise: no tick has completed yet\n"))
	}))
	defer upstream.Close()

	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdvisor}, nil, nil, nil, upstream.URL, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	request := httptest.NewRequest(http.MethodGet, "/karst/v1/scaler/suggestions", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "advisor-viewer"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.NotEqual(t, http.StatusOK, response.Code, response.Body.String())
}

// TestScalerSuggestionsIsAuditLoggedOnGET mirrors
// TestScalerRecommendationsIsAuditLoggedOnGET.
func TestScalerSuggestionsIsAuditLoggedOnGET(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(scalerSuggestionsFixtureBody))
	}))
	defer upstream.Close()

	db, err := gorm.Open(sqlite.Open("file:scaler-suggestions-audit?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	auditLog, err := audit.New(db)
	require.NoError(t, err)

	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, auditLog, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdvisor}, nil, nil, nil, upstream.URL, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	request := httptest.NewRequest(http.MethodGet, "/karst/v1/scaler/suggestions", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "advisor-viewer"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())

	entries, err := auditLog.List(context.Background(), 0, 10)
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, "advisor-viewer", entries[0].Actor)
	require.Equal(t, "karst.scaler.suggestions.view", entries[0].Action)
}

// Relay responses are a public contract, not a direct dump of database fields.
// Test the served route so tags, the response adapter, and its health field
// cannot drift independently.
func TestRelayResponsesUseContractFieldsAndHealth(t *testing.T) {
	relays := fixedRelays{{
		AccountID:     "account-a",
		ID:            "relay-id",
		Address:       "203.0.113.7:443",
		TLSServerName: "relay.example.test",
		IdentityKey:   "identity-key",
		Region:        "eu",
	}}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, relays, nil, nil, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	request := httptest.NewRequest(http.MethodGet, "/karst/v1/estavelles", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "admin"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.JSONEq(t, `[{"id":"relay-id","address":"203.0.113.7:443","tls_server_name":"relay.example.test","identity_key":"identity-key","region":"eu","health":{"source":"roster_mtime","last_confirmed_at":null,"sessions":null,"bytes":null,"admission_state":"unknown"}}]`, response.Body.String())
}

// TestDetectedLocationOverridesDeclared covers ADR-0048 §3: when a relay
// has both a registry-declared location and a telemetry-detected one, the
// response shows the detected one and says so via location_source.
func TestDetectedLocationOverridesDeclared(t *testing.T) {
	lat, lon := 47.6062, -122.3321
	declaredLat, declaredLon := 39.7392, -104.9903
	relays := relaysWithTelemetry{
		fixedRelays: fixedRelays{{
			AccountID: "account-a", ID: "relay-id", Address: "203.0.113.7:443", Region: "eu",
			LocationLat: &declaredLat, LocationLon: &declaredLon, LocationLabel: "Denver",
		}},
		telemetry: &estavellereg.EstavelleTelemetryRecord{DetectedLat: &lat, DetectedLon: &lon},
	}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, relays, nil, nil, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	request := httptest.NewRequest(http.MethodGet, "/karst/v1/estavelles", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "admin"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())

	var decoded []struct {
		Location       *struct{ Lat, Lon float64 } `json:"location"`
		LocationSource string                      `json:"location_source"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &decoded))
	require.Len(t, decoded, 1)
	require.Equal(t, "detected", decoded[0].LocationSource)
	require.NotNil(t, decoded[0].Location)
	require.Equal(t, lat, decoded[0].Location.Lat)
	require.Equal(t, lon, decoded[0].Location.Lon)
}

// TestDeclaredLocationSurvivesWithNoTelemetry is the companion case: a
// relay that has never reported telemetry (or reported no location) still
// shows its declared one, rather than the detected-overrides rule
// silently dropping it.
func TestDeclaredLocationSurvivesWithNoTelemetry(t *testing.T) {
	declaredLat, declaredLon := 39.7392, -104.9903
	relays := fixedRelays{{
		AccountID: "account-a", ID: "relay-id", Address: "203.0.113.7:443", Region: "eu",
		LocationLat: &declaredLat, LocationLon: &declaredLon, LocationLabel: "Denver",
	}}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, nil, nil, relays, nil, nil, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	request := httptest.NewRequest(http.MethodGet, "/karst/v1/estavelles", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "account-a", UserId: "admin"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())

	var decoded []struct {
		Location       *struct{ Label string } `json:"location"`
		LocationSource string                  `json:"location_source"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &decoded))
	require.Len(t, decoded, 1)
	require.Equal(t, "declared", decoded[0].LocationSource)
	require.NotNil(t, decoded[0].Location)
	require.Equal(t, "Denver", decoded[0].Location.Label)
}

// fixedGroupLocations is a groupLocationReader with a fixed List result —
// Set is never exercised by routeGroupComponents, which only reads.
type fixedGroupLocations []grouplocation.StoredGroupLocation

func (f fixedGroupLocations) Set(context.Context, grouplocation.Entry) (*grouplocation.StoredGroupLocation, error) {
	return nil, fmt.Errorf("fixedGroupLocations: Set not implemented")
}

func (f fixedGroupLocations) List(context.Context) ([]grouplocation.StoredGroupLocation, error) {
	return f, nil
}

func (f fixedGroupLocations) Delete(context.Context, string) error {
	return fmt.Errorf("fixedGroupLocations: Delete not implemented")
}

// fixedRoutes is a routeLister with a fixed ListRoutes result.
type fixedRoutes []*route.Route

func (f fixedRoutes) ListRoutes(context.Context, string, string) ([]*route.Route, error) {
	return f, nil
}

// TestNOCRouteComponentCarriesEgressAndIngress covers issue #372: the
// "route" kind's response now carries ingress_bytes/ingress_packets
// alongside the existing egress bytes/packets, both summed from the same
// routetelemetry.StoredRouteBytes row routeGroupComponents already reads.
// assertDeclaredResponseFields also confirms the new fields are declared in
// karst-openapi.yml's NocComponent schema, not just returned by the handler.
func TestNOCRouteComponentCarriesEgressAndIngress(t *testing.T) {
	spec := loadKarstOpenAPISchemas(t)
	db, err := gorm.Open(sqlite.Open("file:noc-route-ingress?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	routeTelemetryStore, err := routetelemetry.NewStore(db)
	require.NoError(t, err)
	require.NoError(t, routeTelemetryStore.RecordRouteBytes(context.Background(), "account-a", "route-a", routetelemetry.RouteReport{
		Bytes: 1000, Packets: 10, IngressBytes: 400, IngressPackets: 4,
	}))

	groupLocations := fixedGroupLocations{{AccountID: "account-a", GroupID: "group-a", Lat: 1, Lon: 2, Label: "group-a label"}}
	routes := fixedRoutes{{ID: "route-a:selected-peer-id", NetID: "net-a", PeerGroups: []string{"group-a"}, Enabled: true}}

	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleNOC}, nil, nil, nil, "", nil, nil, groupLocations, nil, routes, nil, nil, routeTelemetryStore, nil, nil, nil, nil, nil, nil, nil, router)

	req := httptest.NewRequest(http.MethodGet, "/karst/v1/noc/components", nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "noc-viewer"})
	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, req)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	var components []map[string]any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &components))
	var route map[string]any
	for _, c := range components {
		if c["kind"] == "route" {
			route = c
		}
	}
	require.NotNilf(t, route, "no \"route\" kind component in %v", components)
	require.InDelta(t, 1000, route["bytes"], 0)
	require.InDelta(t, 10, route["packets"], 0)
	require.InDelta(t, 400, route["ingress_bytes"], 0)
	require.InDelta(t, 4, route["ingress_packets"], 0)

	schema := responseSchema(spec, "/noc/components", http.MethodGet, "200")
	require.NotNil(t, schema, "no declared 200 response for GET /noc/components")
	var decoded any
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &decoded))
	assertDeclaredResponseFields(t, spec, schema, decoded, "GET /noc/components")
}

// TestScalingModeDefaultsToAutomatedAndRoundTrips covers issue #380: GET
// needs no elevated role beyond karstAuthorization's own module-Read
// gate (NOC here, standing in for the console's NOC view or
// karst-scaler's own tick), PUT needs that same middleware's
// Update-operation check plus an operator account, and an invalid mode value is
// rejected rather than silently stored.
func TestScalingModeDefaultsToAutomatedAndRoundTrips(t *testing.T) {
	// The scaling mode is shared by every tenant, so only an operator
	// account may set it (see operator_test.go for the tenant case).
	SetOperatorAccounts([]string{"account-a"})
	t.Cleanup(func() { SetOperatorAccounts(nil) })
	db, err := gorm.Open(sqlite.Open("file:scaling-mode-api?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	scalingModeStore, err := scalingmode.NewStore(db)
	require.NoError(t, err)

	doRequest := func(role types.UserRole, method, body string) *httptest.ResponseRecorder {
		router := mux.NewRouter()
		RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, nil, nil, nil, nil, scanPermissions{role: role}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, scalingModeStore, nil, nil, nil, nil, nil, nil, router)
		var reader *strings.Reader
		if body == "" {
			reader = strings.NewReader("")
		} else {
			reader = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, "/karst/v1/scaling/mode", reader)
		req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "caller"})
		resp := httptest.NewRecorder()
		router.ServeHTTP(resp, req)
		return resp
	}

	get := doRequest(types.UserRoleNOC, http.MethodGet, "")
	require.Equal(t, http.StatusOK, get.Code, get.Body.String())
	require.JSONEq(t, `{"mode":"automated"}`, get.Body.String())

	forbidden := doRequest(types.UserRoleNOC, http.MethodPut, `{"mode":"manual"}`)
	require.Equal(t, http.StatusForbidden, forbidden.Code, forbidden.Body.String())

	invalid := doRequest(types.UserRoleOwner, http.MethodPut, `{"mode":"sometimes"}`)
	require.Equal(t, http.StatusUnprocessableEntity, invalid.Code, invalid.Body.String())

	set := doRequest(types.UserRoleOwner, http.MethodPut, `{"mode":"manual"}`)
	require.Equal(t, http.StatusOK, set.Code, set.Body.String())
	require.JSONEq(t, `{"mode":"manual"}`, set.Body.String())

	getAfter := doRequest(types.UserRoleNOC, http.MethodGet, "")
	require.Equal(t, http.StatusOK, getAfter.Code, getAfter.Body.String())
	require.JSONEq(t, `{"mode":"manual"}`, getAfter.Body.String())
}

// fakeCompliance is a minimal complianceReader stub. It records the subject
// and handle it was called with so tests can confirm the handler resolves
// the authenticated peer's own AccountID/ID (ADR-0055's Subject), not a
// client-asserted value.
type fakeCompliance struct {
	accepted   compliance.AcceptedEvidence
	err        error
	gotSubject compliance.Subject
	gotHandle  string
}

func (f *fakeCompliance) Latest(_ context.Context, subject compliance.Subject, handle string, _ time.Time) (compliance.AcceptedEvidence, error) {
	f.gotSubject = subject
	f.gotHandle = handle
	if f.err != nil {
		return compliance.AcceptedEvidence{}, f.err
	}
	return f.accepted, nil
}

func TestGetNodeComplianceIsUnconfiguredWithNoStoreWired(t *testing.T) {
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{{ID: "peer-a", Key: "handle-a", UserID: "user-a"}}, nil, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdmin}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	req := httptest.NewRequest(http.MethodGet, "/karst/v1/nodes/handle-a/compliance", nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.JSONEq(t, `{"status":"unconfigured"}`, response.Body.String())
}

func TestGetNodeComplianceIsUnreportedWithNoRetainedEvidence(t *testing.T) {
	fake := &fakeCompliance{err: compliance.ErrNoEvidence}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{{ID: "peer-a", AccountID: "account-a", Key: "handle-a", UserID: "user-a"}}, nil, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdmin}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, fake, nil, router)

	req := httptest.NewRequest(http.MethodGet, "/karst/v1/nodes/handle-a/compliance", nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.JSONEq(t, `{"status":"unreported"}`, response.Body.String())
	require.Equal(t, compliance.Subject{TenantID: "account-a", DeviceID: "peer-a"}, fake.gotSubject)
	require.Equal(t, "handle-a", fake.gotHandle)
}

func TestGetNodeComplianceReturnsRetainedSelfReportedEvidence(t *testing.T) {
	receivedAt := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	fake := &fakeCompliance{accepted: compliance.AcceptedEvidence{
		Evidence: compliance.Evidence{
			Subject:       compliance.Subject{TenantID: "account-a", DeviceID: "peer-a"},
			ReceivedAt:    receivedAt,
			Provenance:    compliance.SelfReported,
			Platform:      compliance.Linux,
			Distribution:  "ubuntu",
			ClientVersion: compliance.Observation{Status: compliance.Collected, Version: "1.2.3"},
			OSVersion:     compliance.Observation{Status: compliance.Collected, Version: "22.04"},
		},
		CollectorVersion: "collector-9",
		Generation:       3,
	}}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{{ID: "peer-a", Key: "handle-a", UserID: "user-a"}}, nil, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdmin}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, fake, nil, router)

	req := httptest.NewRequest(http.MethodGet, "/karst/v1/nodes/handle-a/compliance", nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	require.JSONEq(t, `{
		"status": "reported",
		"platform": "linux",
		"distribution": "ubuntu",
		"client_version_status": "collected",
		"client_version": "1.2.3",
		"os_version_status": "collected",
		"os_version": "22.04",
		"collector_version": "collector-9",
		"generation": 3,
		"received_at": "2026-03-01T12:00:00Z"
	}`, response.Body.String())
}

func TestGetNodeComplianceIsNotFoundForAnUnownedHandle(t *testing.T) {
	fake := &fakeCompliance{err: compliance.ErrNoEvidence}
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{{ID: "peer-a", Key: "handle-a", UserID: "user-a"}}, nil, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleAdmin}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, fake, nil, router)

	req := httptest.NewRequest(http.MethodGet, "/karst/v1/nodes/handle-not-mine/compliance", nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusNotFound, response.Code, response.Body.String())
}
