// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package estavelleservice

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestServesAccount(t *testing.T) {
	store, _, service := fixture(t)
	ctx := context.Background()
	serves := func(account string) bool {
		t.Helper()
		ok, err := store.ServesAccount(ctx, service.PonorID, account)
		require.NoError(t, err)
		return ok
	}
	require.True(t, serves("a"))
	require.True(t, serves("b"), "an estavelle no account has restricted carries everyone")

	require.NoError(t, store.db.Create(&BackendAccess{AccountID: "c", EstavelleID: service.PonorID, Groups: []string{}}).Error)
	require.True(t, serves("a"), "registered to it")
	require.False(t, serves("b"))
	require.True(t, serves("c"), "granted, whatever its groups currently are")
}
