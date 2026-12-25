// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package bootstrap

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/karst/estavelleusage"
	"github.com/netbirdio/netbird/management/internals/karst/httplimit"
)

// The router-wide cap must not cut off a full relay usage batch, and must
// keep the default everywhere else, unauthenticated setup included.
func TestAPIBodyLimit(t *testing.T) {
	limit, err := apiBodyLimit()
	require.NoError(t, err)

	uploadPath := estavelleusage.APIPrefix + estavelleusage.UploadPath
	assert.Equal(t, estavelleusage.MaxUploadBodyBytes, limit.LimitFor(uploadPath))
	assert.Greater(t, estavelleusage.MaxUploadBodyBytes, int64(estavelleusage.MaxPayloadSize))

	for _, p := range []string{"/api/setup", "/api/users", estavelleusage.APIPrefix + paddleWebhookPath} {
		assert.Equal(t, httplimit.DefaultBodyLimit, limit.LimitFor(p), p)
	}
}
