// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/activity"
	nbcache "github.com/netbirdio/netbird/management/server/cache"
	"github.com/netbirdio/netbird/management/server/idp"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

const scalerTestUserID = "scaler-service-user"

// newScalerTestManager builds an account owned by mockUserID with one
// Scaler-role service user, the shape karst-scaler's own PAT belongs to.
func newScalerTestManager(t *testing.T) *DefaultAccountManager {
	t.Helper()
	s, cleanup, err := store.NewTestStoreFromSQL(context.Background(), "", t.TempDir())
	require.NoError(t, err)
	t.Cleanup(cleanup)

	account := newAccountWithId(context.Background(), mockAccountID, mockUserID, "", "", "", false)
	scaler := types.NewUser(scalerTestUserID, types.UserRoleScaler, true, false, "karst-scaler", nil, types.UserIssuedAPI, "", "")
	scaler.AccountID = mockAccountID
	account.Users[scaler.Id] = scaler
	require.NoError(t, s.SaveAccount(context.Background(), account))

	am := &DefaultAccountManager{
		Store:              s,
		eventStore:         &activity.InMemoryEventStore{},
		cacheLoading:       map[string]chan struct{}{},
		permissionsManager: permissions.NewManager(s),
	}
	cs, err := nbcache.NewStore(context.Background(), nbcache.DefaultIDPCacheExpirationMax, nbcache.DefaultIDPCacheCleanupInterval, nbcache.DefaultIDPCacheOpenConn)
	require.NoError(t, err)
	am.cacheManager = nbcache.NewAccountUserDataCache(am.loadAccount, cs)
	return am
}

func requirePermissionDenied(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	st, ok := status.FromError(err)
	require.True(t, ok, "expected a status error, got %v", err)
	assert.Equal(t, status.PermissionDenied, st.Type(), "expected permission denied, got %v", err)
}

// A stolen scaler PAT must not be able to grow itself into an admin. Each
// case below is a Create on a module roles.Scaler does not list, which the
// role's AutoAllowNew used to grant.
func TestScalerRoleCannotEscalate(t *testing.T) {
	ctx := context.Background()

	t.Run("cannot invite an admin", func(t *testing.T) {
		am := newScalerTestManager(t)
		reachedIdP := false
		am.idpManager = &idp.MockIDP{
			CreateUserFunc: func(_ context.Context, email, name, _, _ string) (*idp.UserData, error) {
				reachedIdP = true
				return &idp.UserData{Email: email, Name: name, ID: "invited"}, nil
			},
			GetAccountFunc: func(_ context.Context, _ string) ([]*idp.UserData, error) {
				return []*idp.UserData{{Email: "owner@example.com", Name: "owner", ID: mockUserID}}, nil
			},
		}
		_, err := am.inviteNewUser(ctx, mockAccountID, scalerTestUserID, &types.UserInfo{
			Name:  "attacker",
			Email: "attacker@example.com",
			Role:  string(types.UserRoleAdmin),
		})
		requirePermissionDenied(t, err)
		assert.False(t, reachedIdP, "scaler invite must not reach the IdP")
	})

	t.Run("cannot create an admin service user", func(t *testing.T) {
		am := newScalerTestManager(t)
		_, err := am.CreateUser(ctx, mockAccountID, scalerTestUserID, &types.UserInfo{
			Name:          "backdoor",
			Role:          string(types.UserRoleAdmin),
			IsServiceUser: true,
		})
		requirePermissionDenied(t, err)

		account, err := am.Store.GetAccount(ctx, mockAccountID)
		require.NoError(t, err)
		assert.Len(t, account.Users, 2, "no user should have been added")
	})

	t.Run("cannot mint itself a PAT", func(t *testing.T) {
		am := newScalerTestManager(t)
		_, err := am.CreatePAT(ctx, mockAccountID, scalerTestUserID, scalerTestUserID, mockTokenName, mockExpiresIn)
		requirePermissionDenied(t, err)
	})

	t.Run("cannot create a setup key", func(t *testing.T) {
		am := newScalerTestManager(t)
		_, err := am.CreateSetupKey(ctx, mockAccountID, "rogue", types.SetupKeyReusable, time.Hour, nil, 0, scalerTestUserID, false, false)
		requirePermissionDenied(t, err)
	})

	t.Run("cannot create a policy", func(t *testing.T) {
		am := newScalerTestManager(t)
		_, err := am.SavePolicy(ctx, mockAccountID, scalerTestUserID, &types.Policy{Name: "allow-all", Enabled: true}, true)
		requirePermissionDenied(t, err)
	})

	t.Run("cannot create a group", func(t *testing.T) {
		am := newScalerTestManager(t)
		err := am.CreateGroup(ctx, mockAccountID, scalerTestUserID, &types.Group{ID: "rogue", Name: "rogue"})
		requirePermissionDenied(t, err)
	})
}
