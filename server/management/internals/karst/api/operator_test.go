// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/netbirdio/netbird/management/internals/karst/ephemeralanchor"
	"github.com/netbirdio/netbird/management/internals/karst/regionallow"
	"github.com/netbirdio/netbird/management/internals/karst/scalingmode"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
)

const (
	operatorAccountID = "operator-account"
	tenantAccountID   = "tenant-account"
)

// sharedSettingsWrites is every route that changes state shared by all
// tenants. A new deployment-wide write belongs here so the tests below
// prove it is operator-only.
type sharedSettingsWrite struct {
	name, method, path, body string
	want                     int
}

func sharedSettingsWrites() []sharedSettingsWrite {
	return []sharedSettingsWrite{
		{"add an allowed region", http.MethodPost, "/karst/v1/regions", `{"provider":"aws","region":"us-east-1"}`, http.StatusCreated},
		{"remove an allowed region", http.MethodDelete, "/karst/v1/regions/aws/us-east-1", "", http.StatusNoContent},
		{"add an ephemeral anchor", http.MethodPost, "/karst/v1/ephemeral-anchors", `{"label":"use1","region":"us-east-1","instance_id":"i-0123","address":"198.51.100.7"}`, http.StatusCreated},
		{"set the ephemeral anchor schedule", http.MethodPut, "/karst/v1/ephemeral-anchors/schedule", `{"window_period_seconds":3600,"duty_cycle_seconds":600}`, http.StatusOK},
		{"remove an ephemeral anchor", http.MethodDelete, "/karst/v1/ephemeral-anchors/use1", "", http.StatusNoContent},
		{"set the scaling mode", http.MethodPut, "/karst/v1/scaling/mode", `{"mode":"manual"}`, http.StatusOK},
	}
}

// allowAllPermissions grants every KarstControl operation to whatever role
// it carries, so a test can reach requireDeploymentOperator's own role
// check with a role the real RBAC table would already stop earlier.
type allowAllPermissions struct{ scanPermissions }

func (p allowAllPermissions) ValidateUserPermissions(ctx context.Context, _, _ string, _ modules.Module, _ operations.Operation) (bool, context.Context, error) {
	return true, nbcontext.WithRole(ctx, string(p.role)), nil
}

type sharedSettingsFixture struct {
	router *mux.Router
}

func newSharedSettingsFixture(t *testing.T, manager permissions.Manager) *sharedSettingsFixture {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:%s?mode=memory&cache=shared", strings.ReplaceAll(t.Name(), "/", "_"))), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	regions, err := regionallow.NewStore(db)
	require.NoError(t, err)
	anchors, err := ephemeralanchor.NewStore(db)
	require.NoError(t, err)
	mode, err := scalingmode.NewStore(db)
	require.NoError(t, err)
	router := mux.NewRouter()
	RegisterEndpoints(fakeNodes{}, fakePeers{}, nil, scanAudit{}, nil, nil, nil, nil, nil, manager, nil, nil, nil, "", nil, nil, nil, nil, nil, regions, anchors, nil, mode, nil, nil, nil, nil, nil, nil, router)
	return &sharedSettingsFixture{router: router}
}

func (f *sharedSettingsFixture) do(method, path, body string, user auth.UserAuth) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req = nbcontext.SetUserAuthInRequest(req, user)
	resp := httptest.NewRecorder()
	f.router.ServeHTTP(resp, req)
	return resp
}

func withOperatorAccounts(t *testing.T, ids ...string) {
	t.Helper()
	SetOperatorAccounts(ids)
	t.Cleanup(func() { SetOperatorAccounts(nil) })
}

// The finding this fixes: an owner of one tenant account could rewrite the
// region allowlist, ephemeral anchors and scaling mode every other tenant
// runs on, because karstAuthorization only checks a per-account grant.
func TestSharedSettingsWritesAreRefusedForATenantOwner(t *testing.T) {
	withOperatorAccounts(t, operatorAccountID)
	f := newSharedSettingsFixture(t, scanPermissions{role: types.UserRoleOwner})
	tenant := auth.UserAuth{AccountId: tenantAccountID, UserId: "tenant-owner"}
	for _, c := range sharedSettingsWrites() {
		t.Run(c.name, func(t *testing.T) {
			resp := f.do(c.method, c.path, c.body, tenant)
			require.Equal(t, http.StatusForbidden, resp.Code, resp.Body.String())
		})
	}
	// The refused writes changed nothing.
	require.JSONEq(t, `[]`, f.do(http.MethodGet, "/karst/v1/regions", "", tenant).Body.String())
	require.JSONEq(t, `[]`, f.do(http.MethodGet, "/karst/v1/ephemeral-anchors", "", tenant).Body.String())
	require.JSONEq(t, `{"mode":"automated"}`, f.do(http.MethodGet, "/karst/v1/scaling/mode", "", tenant).Body.String())
}

func TestSharedSettingsWritesSucceedForAnOperatorAdmin(t *testing.T) {
	withOperatorAccounts(t, "another-operator", operatorAccountID)
	for _, role := range []types.UserRole{types.UserRoleOwner, types.UserRoleAdmin} {
		t.Run(string(role), func(t *testing.T) {
			f := newSharedSettingsFixture(t, scanPermissions{role: role})
			operator := auth.UserAuth{AccountId: operatorAccountID, UserId: "operator-" + string(role)}
			for _, c := range sharedSettingsWrites() {
				resp := f.do(c.method, c.path, c.body, operator)
				require.Equal(t, c.want, resp.Code, "%s: %s", c.name, resp.Body.String())
			}
			require.JSONEq(t, `{"mode":"manual"}`, f.do(http.MethodGet, "/karst/v1/scaling/mode", "", operator).Body.String())
		})
	}
}

// With KARST_OPERATOR_ACCOUNTS unset, no account is an operator: the
// fail-closed default, not "every admin is an operator".
func TestSharedSettingsWritesAreRefusedWithNoOperatorAccounts(t *testing.T) {
	withOperatorAccounts(t)
	f := newSharedSettingsFixture(t, scanPermissions{role: types.UserRoleOwner})
	owner := auth.UserAuth{AccountId: operatorAccountID, UserId: "owner"}
	for _, c := range sharedSettingsWrites() {
		resp := f.do(c.method, c.path, c.body, owner)
		require.Equal(t, http.StatusForbidden, resp.Code, "%s: %s", c.name, resp.Body.String())
	}
}

// An ADR-0037 ?account= grant into the operator account lets someone view
// it; it must not let them act as the operator.
func TestSharedSettingsWritesAreRefusedThroughACrossTenantGrant(t *testing.T) {
	withOperatorAccounts(t, operatorAccountID)
	f := newSharedSettingsFixture(t, scanPermissions{role: types.UserRoleOwner})
	visitor := auth.UserAuth{AccountId: operatorAccountID, UserId: "tenant-owner", IsChild: true}
	for _, c := range sharedSettingsWrites() {
		resp := f.do(c.method, c.path, c.body, visitor)
		require.Equal(t, http.StatusForbidden, resp.Code, "%s: %s", c.name, resp.Body.String())
	}
}

// Defense in depth: even if a role below admin were ever granted a
// KarstControl write, it still could not change deployment-wide settings.
func TestSharedSettingsWritesRequireOwnerOrAdminInTheOperatorAccount(t *testing.T) {
	withOperatorAccounts(t, operatorAccountID)
	for _, role := range []types.UserRole{types.UserRoleUser, types.UserRoleAuditor, types.UserRoleNOC, types.UserRoleAdvisor} {
		t.Run(string(role), func(t *testing.T) {
			f := newSharedSettingsFixture(t, allowAllPermissions{scanPermissions{role: role}})
			caller := auth.UserAuth{AccountId: operatorAccountID, UserId: "caller-" + string(role)}
			for _, c := range sharedSettingsWrites() {
				resp := f.do(c.method, c.path, c.body, caller)
				require.Equal(t, http.StatusForbidden, resp.Code, "%s: %s", c.name, resp.Body.String())
			}
		})
	}
}

// Every tenant still reads the shared settings: nodes, the console's NOC
// view, karst-scaler and karst-anchor-scheduler all depend on it.
func TestSharedSettingsReadsStayOpenToTenants(t *testing.T) {
	withOperatorAccounts(t, operatorAccountID)
	f := newSharedSettingsFixture(t, scanPermissions{role: types.UserRoleAdvisor})
	tenant := auth.UserAuth{AccountId: tenantAccountID, UserId: "tenant-advisor"}
	for _, path := range []string{"/karst/v1/regions", "/karst/v1/ephemeral-anchors", "/karst/v1/ephemeral-anchors/schedule", "/karst/v1/scaling/mode"} {
		resp := f.do(http.MethodGet, path, "", tenant)
		require.Equal(t, http.StatusOK, resp.Code, "%s: %s", path, resp.Body.String())
	}
}

func TestParseOperatorAccounts(t *testing.T) {
	ids, err := ParseOperatorAccounts("")
	require.NoError(t, err)
	require.Empty(t, ids)

	ids, err = ParseOperatorAccounts("  ")
	require.NoError(t, err)
	require.Empty(t, ids)

	ids, err = ParseOperatorAccounts(" acct-a , acct-b")
	require.NoError(t, err)
	require.Equal(t, []string{"acct-a", "acct-b"}, ids)

	_, err = ParseOperatorAccounts("acct-a,,acct-b")
	require.Error(t, err)
	_, err = ParseOperatorAccounts("acct-a,")
	require.Error(t, err)
}
