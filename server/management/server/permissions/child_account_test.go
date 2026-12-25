// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package permissions

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
)

// TestChildAccountActorIsReadOnly keeps ADR-0037 cross-tenant access
// view-only at the permission check, not only in the auth middleware.
// Account access for a child-account request fails closed today, so the
// owner here is checked against their own account: that is the state the
// check has to hold in once cross-tenant access is made to work.
func TestChildAccountActorIsReadOnly(t *testing.T) {
	ctx := context.Background()
	s, cleanup, err := store.NewTestStoreFromSQL(ctx, "", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)
	require.NoError(t, s.SaveAccount(ctx, &types.Account{Id: "account"}))
	owner := types.NewUser("owner", types.UserRoleOwner, false, false, "", nil, types.UserIssuedAPI, "", "")
	owner.AccountID = "account"
	require.NoError(t, s.SaveUser(ctx, owner))
	mgr := NewManager(s)

	childCtx := nbcontext.SetUserAuthInContext(ctx, auth.UserAuth{
		UserId:        "owner",
		AccountId:     "account",
		HomeAccountId: "home",
		IsChild:       true,
	})
	otherActorCtx := nbcontext.SetUserAuthInContext(ctx, auth.UserAuth{
		UserId:  "someone-else",
		IsChild: true,
	})

	for _, op := range []operations.Operation{operations.Create, operations.Update, operations.Delete} {
		allowed, _, err := mgr.ValidateUserPermissions(ctx, "account", "owner", modules.Peers, op)
		require.NoError(t, err)
		assert.True(t, allowed, "owner should be allowed %s on their own account", op)

		allowed, _, err = mgr.ValidateUserPermissions(childCtx, "account", "owner", modules.Peers, op)
		require.NoError(t, err)
		assert.False(t, allowed, "child-account request must not be allowed %s", op)

		allowed, _, err = mgr.ValidateUserPermissions(otherActorCtx, "account", "owner", modules.Peers, op)
		require.NoError(t, err)
		assert.True(t, allowed, "a child-account context for another user must not affect %s for this one", op)
	}

	allowed, _, err := mgr.ValidateUserPermissions(childCtx, "account", "owner", modules.Peers, operations.Read)
	require.NoError(t, err)
	assert.True(t, allowed, "child-account request should still follow the role for Read")
}
