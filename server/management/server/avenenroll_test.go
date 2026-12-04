// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package server

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
)

func avenEnrollFixture(t *testing.T) (*DefaultAccountManager, string, string) {
	t.Helper()
	manager, _, err := createManager(t)
	require.NoError(t, err)
	account, err := manager.GetOrCreateAccountByUser(context.Background(), auth.UserAuth{UserId: "aven-enroll-user"})
	require.NoError(t, err)
	group := &types.Group{ID: "avengroup0000000000a", Name: "aven test", Issued: types.GroupIssuedAPI}
	require.NoError(t, manager.CreateGroup(context.Background(), account.Id, activity.SystemInitiator, group))
	return manager, account.Id, group.ID
}

// ADR-0071's scope, checked on the stored row: one-off, one use, short-lived,
// and exactly the allocation's own group -- nothing an admin chose.
func TestMintAvenEnrollKey_IsScopedToOneUseOneGroup(t *testing.T) {
	manager, accountID, groupID := avenEnrollFixture(t)

	secret, keyID, err := manager.MintAvenEnrollKey(context.Background(), accountID, "alloc1", groupID, time.Hour)
	require.NoError(t, err)
	require.NotEmpty(t, secret)

	key, err := manager.Store.GetSetupKeyByID(context.Background(), store.LockingStrengthNone, accountID, keyID)
	require.NoError(t, err)
	require.Equal(t, types.SetupKeyOneOff, key.Type)
	require.Equal(t, 1, key.UsageLimit)
	require.Equal(t, []string{groupID}, key.AutoGroups)
	require.False(t, key.Ephemeral)
	require.NotNil(t, key.ExpiresAt)
	require.WithinDuration(t, time.Now().Add(AvenEnrollKeyMaxExpiry), *key.ExpiresAt, time.Minute,
		"a requested hour is capped at the maximum")
	require.NotEqual(t, secret, key.Key, "only the hash is stored")
}

func TestMintAvenEnrollKey_RefusesAGroupOutsideTheAccount(t *testing.T) {
	manager, accountID, _ := avenEnrollFixture(t)

	_, _, err := manager.MintAvenEnrollKey(context.Background(), accountID, "alloc1", "no-such-group", time.Minute)
	require.Error(t, err)
	_, _, err = manager.MintAvenEnrollKey(context.Background(), accountID, "alloc1", "", time.Minute)
	require.Error(t, err)
}

func TestDeleteAvenEnrollKey_IsIdempotentAndOnlyTouchesAvenKeys(t *testing.T) {
	manager, accountID, groupID := avenEnrollFixture(t)

	_, keyID, err := manager.MintAvenEnrollKey(context.Background(), accountID, "alloc1", groupID, time.Minute)
	require.NoError(t, err)
	require.NoError(t, manager.DeleteAvenEnrollKey(context.Background(), accountID, keyID))
	require.NoError(t, manager.DeleteAvenEnrollKey(context.Background(), accountID, keyID), "already gone is success")
	require.NoError(t, manager.DeleteAvenEnrollKey(context.Background(), accountID, ""), "nothing recorded is success")

	adminKey, err := manager.CreateSetupKey(context.Background(), accountID, "an admin's key",
		types.SetupKeyReusable, time.Hour, nil, 0, "aven-enroll-user", false, false)
	require.NoError(t, err)
	require.Error(t, manager.DeleteAvenEnrollKey(context.Background(), accountID, adminKey.Id),
		"a key the allocation did not issue is never deleted through this path")
	_, err = manager.Store.GetSetupKeyByID(context.Background(), store.LockingStrengthNone, accountID, adminKey.Id)
	require.NoError(t, err)
}
