// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package server

import (
	"context"
	"testing"
)

// A stolen scaler PAT must not be able to read the account either.
// roles.Scaler denies Read on every module, but the permissions manager
// used to grant every service user Read before it looked at the role, so
// the scaler could list setup keys and policies through their own managers.
func TestScalerRoleCannotRead(t *testing.T) {
	ctx := context.Background()

	t.Run("cannot list setup keys", func(t *testing.T) {
		am := newScalerTestManager(t)
		_, err := am.ListSetupKeys(ctx, mockAccountID, scalerTestUserID)
		requirePermissionDenied(t, err)
	})

	t.Run("cannot list policies", func(t *testing.T) {
		am := newScalerTestManager(t)
		_, err := am.ListPolicies(ctx, mockAccountID, scalerTestUserID)
		requirePermissionDenied(t, err)
	})

	t.Run("owner still lists setup keys", func(t *testing.T) {
		am := newScalerTestManager(t)
		_, err := am.ListSetupKeys(ctx, mockAccountID, mockUserID)
		if err != nil {
			t.Fatalf("owner ListSetupKeys: %v", err)
		}
	})
}
