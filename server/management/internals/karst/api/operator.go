// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package api

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"

	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

// operatorAccounts is the set of accounts whose owners and admins operate
// the deployment itself, as opposed to one tenant on it (ADR-0033). Only
// they may change the settings every tenant shares: the region allowlist,
// the ephemeral-anchor list and schedule, and the scaling mode. Empty (the
// default, KARST_OPERATOR_ACCOUNTS unset) means nobody may change them over
// the API -- the region allowlist and ephemeral anchors still come from
// their boot-time files, and the scaling mode keeps its stored value.
var operatorAccounts atomic.Pointer[map[string]struct{}]

// SetOperatorAccounts replaces the deployment-operator account set. Call
// once at startup, before serving; tests may call it again.
func SetOperatorAccounts(accountIDs []string) {
	set := make(map[string]struct{}, len(accountIDs))
	for _, id := range accountIDs {
		set[id] = struct{}{}
	}
	operatorAccounts.Store(&set)
}

// ParseOperatorAccounts reads KARST_OPERATOR_ACCOUNTS: a comma-separated
// list of account ids. Surrounding whitespace is ignored; an empty entry
// (a stray comma) is an error, since it is almost certainly a typo in a
// security-relevant setting rather than something to skip silently.
func ParseOperatorAccounts(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	ids := make([]string, 0, len(parts))
	for i, part := range parts {
		id := strings.TrimSpace(part)
		if id == "" {
			return nil, fmt.Errorf("operator accounts: entry %d is empty", i+1)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

func isOperatorAccount(accountID string) bool {
	set := operatorAccounts.Load()
	if set == nil {
		return false
	}
	_, ok := (*set)[accountID]
	return ok
}

// requireDeploymentOperator gates every write to deployment-wide state.
// karstAuthorization has already checked the caller's KarstControl
// Create/Update/Delete grant, but that grant is per account: any tenant's
// own admin holds it. This adds the missing cross-tenant check. The caller
// must be acting in their own account (not reaching another through an
// ADR-0037 ?account= grant), that account must be a configured operator
// account, and their role there must be owner or admin.
func requireDeploymentOperator(ctx context.Context) error {
	user, err := nbcontext.GetUserAuthFromContext(ctx)
	if err != nil {
		return err
	}
	if user.IsChild || !isOperatorAccount(user.AccountId) {
		return status.Errorf(status.PermissionDenied, "changing deployment-wide settings requires an account listed in KARST_OPERATOR_ACCOUNTS")
	}
	role, ok := nbcontext.RoleFromContext(ctx)
	if !ok {
		return status.Errorf(status.Internal, "failed to get user role from context")
	}
	if r := types.UserRole(role); r != types.UserRoleOwner && r != types.UserRoleAdmin {
		return status.Errorf(status.PermissionDenied, "changing deployment-wide settings requires the owner or admin role in an operator account")
	}
	return nil
}
