// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package bootstrap

import (
	"github.com/netbirdio/netbird/management/internals/karst/avenalloc"
	"github.com/netbirdio/netbird/management/server"
)

// Install starts the aven worker only if the account manager satisfies
// avenalloc.Accounts (a runtime assertion, so a signature drift would just
// log "worker was not started"). This makes that drift a build failure.
var _ avenalloc.Accounts = (*server.DefaultAccountManager)(nil)
