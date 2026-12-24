package roles

import (
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/types"
)

var Auditor = RolePermissions{
	Role: types.UserRoleAuditor,
	AutoAllowNew: map[operations.Operation]bool{
		operations.Read:   true,
		operations.Create: false,
		operations.Update: false,
		operations.Delete: false,
	},
	Permissions: Permissions{
		modules.KarstControl: {operations.Read: true, operations.Create: false, operations.Update: false, operations.Delete: false},
		// Usage by individual devices is more sensitive than what this role was
		// granted for (ADR-0082 §6).
		modules.TrafficAudit: {operations.Read: false, operations.Create: false, operations.Update: false, operations.Delete: false},
	},
}
