package permissions

//go:generate go run github.com/golang/mock/mockgen -package permissions -destination=manager_mock.go -source=./manager.go -build_flags=-mod=mod

import (
	"context"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/modules/meshdomain"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/activity"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/permissions/roles"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

type Manager interface {
	ValidateUserPermissions(ctx context.Context, accountID, userID string, module modules.Module, operation operations.Operation) (bool, context.Context, error)
	// ValidateDomainScopedPermission is ValidateUserPermissions, plus a
	// fallback to the user's delegated mesh-domain admin bindings
	// (ADR-0032) when the account-wide check fails. domainID is the
	// resource's stable domain ID, or "" for a resource with no domain
	// (only an account-wide grant can ever satisfy that, since there is no
	// domain to hold a delegation against).
	ValidateDomainScopedPermission(ctx context.Context, accountID, userID, domainID string, module modules.Module, operation operations.Operation) (bool, context.Context, error)
	ValidateRoleModuleAccess(ctx context.Context, accountID string, role roles.RolePermissions, module modules.Module, operation operations.Operation) bool
	ValidateAccountAccess(ctx context.Context, accountID string, user *types.User, allowOwnerAndAdmin bool) (context.Context, error)

	GetPermissionsByRole(ctx context.Context, role types.UserRole) (roles.Permissions, error)
	SetAccountManager(accountManager account.Manager)
}

type managerImpl struct {
	store store.Store
}

func NewManager(store store.Store) Manager {
	return &managerImpl{
		store: store,
	}
}

func (m *managerImpl) ValidateUserPermissions(
	ctx context.Context,
	accountID string,
	userID string,
	module modules.Module,
	operation operations.Operation,
) (bool, context.Context, error) {
	if userID == activity.SystemInitiator {
		return true, ctx, nil
	}

	user, err := m.store.GetUserByUserID(ctx, store.LockingStrengthNone, userID)
	if err != nil {
		return false, ctx, err
	}

	if user == nil {
		return false, ctx, status.NewUserNotFoundError(userID)
	}

	if user.IsBlocked() && !user.PendingApproval {
		return false, ctx, status.NewUserBlockedError()
	}

	if user.IsBlocked() && user.PendingApproval {
		return false, ctx, status.NewUserPendingApprovalError()
	}

	ctxEnriched, err := m.ValidateAccountAccess(ctx, accountID, user, false)
	if err != nil {
		return false, ctx, err
	}

	// ADR-0037 cross-tenant access is view-only. The auth middleware already
	// refuses writes made through the ?account= override; this keeps any
	// non-Read check made on that caller's behalf denied as well, so a GET
	// handler that asks for Create, Update or Delete cannot be satisfied by
	// a role the caller holds somewhere else.
	if operation != operations.Read && isChildAccountActor(ctx, userID) {
		return false, ctxEnriched, nil
	}

	// Service users resolve through their role like every other user. An
	// earlier blanket "service users may Read anything" shortcut here ran
	// before the role lookup, so it overrode every explicit Read deny a
	// role carries: TrafficAudit for NOC/Auditor/Advisor, and every module
	// for the Scaler and User roles (audit, audit sinks, policy, Bedrock,
	// the admin node view). Karst's own service users never needed it: the
	// Advisor PAT (karst-scaler advise/drive, karst-anchor-scheduler) reads
	// only KarstControl, which roles.Advisor grants explicitly, and the
	// Scaler PAT only POSTs (operations.Create).
	role, ok := roles.RolesMap[user.Role]
	if !ok {
		return false, ctxEnriched, status.NewUserRoleNotFoundError(string(user.Role))
	}

	return m.ValidateRoleModuleAccess(ctx, accountID, role, module, operation), ctxEnriched, nil
}

// isChildAccountActor reports whether ctx carries an ADR-0037 child-account
// request made by userID.
func isChildAccountActor(ctx context.Context, userID string) bool {
	userAuth, err := nbcontext.GetUserAuthFromContext(ctx)
	if err != nil {
		return false
	}
	return userAuth.IsChild && userAuth.UserId == userID
}

// domainDelegableModules are the only modules a mesh-domain admin binding
// (ADR-0032) can ever grant, regardless of what operations it lists --
// delegation exists so a subdomain admin can manage that subdomain's peers,
// invitations, and further subdomains, not to reach any wider account
// surface (users, billing, KarstControl, ...).
var domainDelegableModules = map[modules.Module]struct{}{
	modules.Domains:   {},
	modules.Peers:     {},
	modules.SetupKeys: {},
}

func (m *managerImpl) ValidateDomainScopedPermission(
	ctx context.Context,
	accountID string,
	userID string,
	domainID string,
	module modules.Module,
	operation operations.Operation,
) (bool, context.Context, error) {
	allowed, ctxOut, err := m.ValidateUserPermissions(ctx, accountID, userID, module, operation)
	if err != nil || allowed {
		return allowed, ctxOut, err
	}
	if domainID == "" {
		return false, ctxOut, nil
	}
	if _, ok := domainDelegableModules[module]; !ok {
		return false, ctxOut, nil
	}

	bindings, err := m.store.GetUserDomainRoleBindings(ctx, accountID, userID)
	if err != nil {
		return false, ctxOut, err
	}
	if len(bindings) == 0 {
		return false, ctxOut, nil
	}
	domains, err := m.store.GetAccountDomains(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		return false, ctxOut, err
	}
	return meshdomain.NewAdminScope(accountID, userID, domains, bindings).Covers(domainID), ctxOut, nil
}

// ValidateRoleModuleAccess resolves an operation against the role's explicit
// grant for the module, then the grant for its parent module when the module
// is a dotted submodule, and finally the role's AutoAllowNew default.
func (m *managerImpl) ValidateRoleModuleAccess(
	ctx context.Context,
	accountID string,
	role roles.RolePermissions,
	module modules.Module,
	operation operations.Operation,
) bool {
	if permissions, ok := lookupModulePermissions(role, module); ok {
		if allowed, exists := permissions[operation]; exists {
			return allowed
		}
		log.WithContext(ctx).Tracef("operation %s not found on module %s for role %s", operation, module, role.Role)
		return false
	}

	return role.AutoAllowNew[operation]
}

// lookupModulePermissions returns the role's explicit permission set for the
// module, falling back to the parent module's set for dotted submodules. The
// second return reports whether any explicit set was found.
func lookupModulePermissions(role roles.RolePermissions, module modules.Module) (map[operations.Operation]bool, bool) {
	if permissions, ok := role.Permissions[module]; ok {
		return permissions, true
	}
	if parent, hasParent := module.Parent(); hasParent {
		if permissions, ok := role.Permissions[parent]; ok {
			return permissions, true
		}
	}
	return nil, false
}

func (m *managerImpl) ValidateAccountAccess(ctx context.Context, accountID string, user *types.User, allowOwnerAndAdmin bool) (context.Context, error) {
	if user.AccountID != accountID {
		return ctx, status.NewUserNotPartOfAccountError()
	}

	ctx = nbcontext.WithRole(ctx, string(user.Role))

	return ctx, nil
}

func (m *managerImpl) GetPermissionsByRole(ctx context.Context, role types.UserRole) (roles.Permissions, error) {
	roleMap, ok := roles.RolesMap[role]
	if !ok {
		return roles.Permissions{}, status.NewUserRoleNotFoundError(string(role))
	}

	permissions := roles.Permissions{}

	for k := range modules.All {
		if rolePermissions, ok := lookupModulePermissions(roleMap, k); ok {
			permissions[k] = rolePermissions
			continue
		}
		permissions[k] = roleMap.AutoAllowNew
	}

	return permissions, nil
}

func (m *managerImpl) SetAccountManager(accountManager account.Manager) {
	// no-op
}
