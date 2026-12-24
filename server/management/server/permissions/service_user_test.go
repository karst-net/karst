// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package permissions

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/permissions/roles"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
)

// newServiceUserTestManager stores one service user and one regular user
// for every role in roles.RolesMap, both in the same account, and returns
// a store-backed Manager over them.
func newServiceUserTestManager(t *testing.T) Manager {
	t.Helper()
	ctx := context.Background()
	s, cleanup, err := store.NewTestStoreFromSQL(ctx, "", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)
	require.NoError(t, s.SaveAccount(ctx, &types.Account{Id: "account"}))
	for role := range roles.RolesMap {
		service := types.NewUser("service-"+string(role), role, true, false, "svc-"+string(role), nil, types.UserIssuedAPI, "", "")
		service.AccountID = "account"
		require.NoError(t, s.SaveUser(ctx, service))
		regular := types.NewUser("regular-"+string(role), role, false, false, "", nil, types.UserIssuedAPI, "", "")
		regular.AccountID = "account"
		require.NoError(t, s.SaveUser(ctx, regular))
	}
	return NewManager(s)
}

// TestServiceUserReadFollowsRole pins service users to exactly their role.
// ValidateUserPermissions used to answer every Read from a service user
// with true before looking at the role, which overrode each explicit Read
// deny: TrafficAudit for NOC/Auditor/Advisor, and everything for the
// Scaler and User roles.
func TestServiceUserReadFollowsRole(t *testing.T) {
	ctx := context.Background()
	mgr := newServiceUserTestManager(t)
	allOperations := []operations.Operation{operations.Read, operations.Create, operations.Update, operations.Delete}

	for role, rolePermissions := range roles.RolesMap {
		for module := range modules.All {
			for _, op := range allOperations {
				want := mgr.ValidateRoleModuleAccess(ctx, "account", rolePermissions, module, op)

				got, _, err := mgr.ValidateUserPermissions(ctx, "account", "service-"+string(role), module, op)
				require.NoError(t, err)
				assert.Equal(t, want, got, "service user with role %s: %s on %s", role, op, module)

				regular, _, err := mgr.ValidateUserPermissions(ctx, "account", "regular-"+string(role), module, op)
				require.NoError(t, err)
				assert.Equal(t, regular, got, "service and regular user with role %s disagree: %s on %s", role, op, module)
			}
		}
	}
}

// TestServiceUserExplicitReadDenies names the denies the review called out,
// so a future shortcut that reintroduces any of them fails with a readable
// message rather than only inside the table above.
func TestServiceUserExplicitReadDenies(t *testing.T) {
	ctx := context.Background()
	mgr := newServiceUserTestManager(t)

	denied := []struct {
		role   types.UserRole
		module modules.Module
	}{
		{types.UserRoleNOC, modules.TrafficAudit},
		{types.UserRoleAuditor, modules.TrafficAudit},
		{types.UserRoleAdvisor, modules.TrafficAudit},
		{types.UserRoleScaler, modules.KarstControl},
		{types.UserRoleScaler, modules.TrafficAudit},
		{types.UserRoleScaler, modules.Peers},
		{types.UserRoleScaler, modules.Users},
		{types.UserRoleScaler, modules.SetupKeys},
		{types.UserRoleScaler, modules.Policies},
		{types.UserRoleUser, modules.KarstControl},
		{types.UserRoleUser, modules.TrafficAudit},
		{types.UserRoleUser, modules.Peers},
		{types.UserRoleUser, modules.Policies},
	}
	for _, tc := range denied {
		allowed, _, err := mgr.ValidateUserPermissions(ctx, "account", "service-"+string(tc.role), tc.module, operations.Read)
		require.NoError(t, err)
		assert.False(t, allowed, "service user with role %s must not read %s", tc.role, tc.module)
	}

	// What Karst's own service users actually use keeps working: the
	// Advisor PAT (karst-scaler advise/drive, karst-anchor-scheduler) reads
	// KarstControl, and the Scaler PAT's routes are all POSTs.
	allowed, _, err := mgr.ValidateUserPermissions(ctx, "account", "service-"+string(types.UserRoleAdvisor), modules.KarstControl, operations.Read)
	require.NoError(t, err)
	assert.True(t, allowed, "the Advisor service user must still read KarstControl")

	allowed, _, err = mgr.ValidateUserPermissions(ctx, "account", "service-"+string(types.UserRoleScaler), modules.KarstControl, operations.Create)
	require.NoError(t, err)
	assert.True(t, allowed, "the Scaler service user must still create under KarstControl")

	allowed, _, err = mgr.ValidateUserPermissions(ctx, "account", "service-"+string(types.UserRoleAdmin), modules.Peers, operations.Read)
	require.NoError(t, err)
	assert.True(t, allowed, "an admin service user must still read peers")
}
