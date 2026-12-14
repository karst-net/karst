// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package estavelleservice

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// GitHub issue #681: every committed change to which Estavelles an account's
// nodes are offered or may use reports that account; a refused one reports
// nothing.
func TestOnChangeReportsEachCommittedServiceChange(t *testing.T) {
	s, svc := accessFixture(t)
	ctx := WithAccount(context.Background(), "a")
	var changed []string
	s.OnChange = func(accountID string) { changed = append(changed, accountID) }

	created, err := s.Create(ctx, svc)
	require.NoError(t, err)
	_, err = s.Create(ctx, svc)
	require.Error(t, err)
	require.Equal(t, []string{"a"}, changed, "create, and a refused duplicate")

	updated, err := s.UpdateAccess(ctx, created.ID, *created)
	require.NoError(t, err)
	_, err = s.UpdateAccess(ctx, created.ID, *created)
	require.ErrorIs(t, err, ErrExists)
	require.Len(t, changed, 2, "update, and a refused stale one")

	_, err = s.SetModes(ctx, updated.ID, false)
	require.NoError(t, err)
	_, err = s.SetPublication(ctx, "services")
	require.NoError(t, err)
	require.NoError(t, s.Delete(ctx, updated.ID))
	require.ErrorIs(t, s.Delete(ctx, updated.ID), ErrNotFound)
	require.Equal(t, []string{"a", "a", "a", "a", "a"}, changed)
}
