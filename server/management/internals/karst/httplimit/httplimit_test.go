// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package httplimit

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// readAll answers 413 when the body hit the cap and 200 when it read it all.
var readAll = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	_, err := io.ReadAll(r.Body)
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		w.WriteHeader(http.StatusRequestEntityTooLarge)
	case err != nil:
		w.WriteHeader(http.StatusInternalServerError)
	default:
		w.WriteHeader(http.StatusOK)
	}
})

func post(t *testing.T, b *BodyLimit, path string, size int64) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(strings.Repeat("a", int(size))))
	rec := httptest.NewRecorder()
	b.Middleware(readAll).ServeHTTP(rec, req)
	return rec.Code
}

func TestDefaultLimit(t *testing.T) {
	b, err := NewBodyLimit(DefaultBodyLimit, nil)
	require.NoError(t, err)

	assert.Equal(t, http.StatusOK, post(t, b, "/api/setup", DefaultBodyLimit))
	assert.Equal(t, http.StatusRequestEntityTooLarge, post(t, b, "/api/setup", DefaultBodyLimit+1))
	assert.Equal(t, http.StatusRequestEntityTooLarge, post(t, b, "/api/peers/p1", DefaultBodyLimit+1))
}

func TestPathLimitAppliesToThatPathOnly(t *testing.T) {
	const upload = "/api/karst/v1/test/big-upload"
	const big = 3 * DefaultBodyLimit
	b, err := NewBodyLimit(DefaultBodyLimit, map[string]int64{upload: big})
	require.NoError(t, err)

	assert.Equal(t, http.StatusOK, post(t, b, upload, big))
	assert.Equal(t, http.StatusRequestEntityTooLarge, post(t, b, upload, big+1))
	assert.Equal(t, http.StatusRequestEntityTooLarge, post(t, b, upload+"/x", DefaultBodyLimit+1))
}

func TestNewBodyLimitRejectsBadLimits(t *testing.T) {
	_, err := NewBodyLimit(0, nil)
	require.Error(t, err)
	_, err = NewBodyLimit(DefaultBodyLimit, map[string]int64{"/api/x": -1})
	require.Error(t, err)
}

func TestBodylessRequestPassesThrough(t *testing.T) {
	b, err := NewBodyLimit(DefaultBodyLimit, nil)
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodGet, "/api/peers", nil)
	rec := httptest.NewRecorder()
	b.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, http.NoBody, r.Body)
		w.WriteHeader(http.StatusNoContent)
	})).ServeHTTP(rec, req)
	assert.Equal(t, http.StatusNoContent, rec.Code)
}
