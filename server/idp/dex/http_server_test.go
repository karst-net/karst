// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package dex

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDexHTTPServerLimits(t *testing.T) {
	var readErr error
	srv := newDexHTTPServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, readErr = io.ReadAll(r.Body)
	}))
	assert.Equal(t, dexReadHeaderTimeout, srv.ReadHeaderTimeout)
	assert.Equal(t, dexReadTimeout, srv.ReadTimeout)
	assert.Equal(t, dexWriteTimeout, srv.WriteTimeout)
	assert.Equal(t, dexIdleTimeout, srv.IdleTimeout)

	req := httptest.NewRequest(http.MethodPost, "/oauth2/token", strings.NewReader(strings.Repeat("a", dexMaxRequestBodyBytes+1)))
	srv.Handler.ServeHTTP(httptest.NewRecorder(), req)
	var tooLarge *http.MaxBytesError
	assert.ErrorAs(t, readErr, &tooLarge)
}
