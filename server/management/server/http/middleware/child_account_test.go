// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package middleware

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/server/auth"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/types"
	nbauth "github.com/netbirdio/netbird/shared/auth"
)

const grantedChildAccount = "granted-child"

// newChildAccountTestMiddleware grants userID access to grantedChildAccount
// and nothing else, the shape an ADR-0037 tenancy grant gives
// BaseServer.IsValidChildAccount.
func newChildAccountTestMiddleware(ensureCalls *int) *AuthMiddleware {
	mockAuth := &auth.MockManager{
		ValidateAndParseTokenFunc:       mockValidateAndParseToken,
		EnsureUserAccessByJWTGroupsFunc: mockEnsureUserAccessByJWTGroups,
		MarkPATUsedFunc:                 mockMarkPATUsed,
		GetPATInfoFunc:                  mockGetAccountInfoFromPAT,
	}
	limiter := NewAPIRateLimiter(nil)
	limiter.SetEnabled(false)
	return NewAuthMiddleware(
		mockAuth,
		func(_ context.Context, userAuth nbauth.UserAuth) (string, string, error) {
			*ensureCalls++
			return userAuth.AccountId, userAuth.UserId, nil
		},
		func(context.Context, nbauth.UserAuth) error { return nil },
		func(context.Context, nbauth.UserAuth) (*types.User, error) { return &types.User{}, nil },
		limiter,
		nil,
		func(_ context.Context, user, _, child string) bool {
			return user == userID && child == grantedChildAccount
		},
	)
}

// TestAuthMiddleware_ChildAccountIsReadOnly pins ADR-0037 cross-tenant
// access to safe methods: a granted ?account= override switches a GET,
// HEAD or OPTIONS request to the child account and records the real
// actor's home account, and refuses every other method with 403 before
// account resolution or the handler runs.
func TestAuthMiddleware_ChildAccountIsReadOnly(t *testing.T) {
	authHeaders := map[string]string{
		"JWT": "Bearer " + JWT,
		"PAT": "Token " + PAT,
	}

	for kind, header := range authHeaders {
		isPAT := kind == "PAT"

		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodOptions} {
			t.Run(kind+" "+method+" granted override is a child-account read", func(t *testing.T) {
				var ensureCalls int
				var got *nbauth.UserAuth
				handler := newChildAccountTestMiddleware(&ensureCalls).Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					userAuth, err := nbcontext.GetUserAuthFromRequest(r)
					require.NoError(t, err)
					got = &userAuth
				}))

				req := httptest.NewRequest(method, "http://testing/api/peers?account="+grantedChildAccount, nil)
				req.Header.Set("Authorization", header)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)

				assert.Equal(t, http.StatusOK, rec.Code)
				require.NotNil(t, got, "handler should run")
				assert.True(t, got.IsChild)
				assert.Equal(t, grantedChildAccount, got.AccountId)
				assert.Equal(t, accountID, got.HomeAccountId, "home account of the real actor should be kept")
				assert.Equal(t, userID, got.UserId, "the real actor's own user ID should be kept")
				assert.Equal(t, isPAT, got.IsPAT)
			})
		}

		for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			t.Run(kind+" "+method+" granted override is refused", func(t *testing.T) {
				var ensureCalls int
				handlerRan := false
				handler := newChildAccountTestMiddleware(&ensureCalls).Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
					handlerRan = true
				}))

				req := httptest.NewRequest(method, "http://testing/api/peers?account="+grantedChildAccount, nil)
				req.Header.Set("Authorization", header)
				rec := httptest.NewRecorder()
				handler.ServeHTTP(rec, req)

				assert.Equal(t, http.StatusForbidden, rec.Code)
				assert.False(t, handlerRan, "a write through the override must not reach the handler")
				assert.Zero(t, ensureCalls, "a write through the override must not reach account resolution")
			})
		}

		t.Run(kind+" write with an ungranted override stays in the home account", func(t *testing.T) {
			var ensureCalls int
			var got *nbauth.UserAuth
			handler := newChildAccountTestMiddleware(&ensureCalls).Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				userAuth, err := nbcontext.GetUserAuthFromRequest(r)
				require.NoError(t, err)
				got = &userAuth
			}))

			req := httptest.NewRequest(http.MethodPost, "http://testing/api/peers?account=not-granted", nil)
			req.Header.Set("Authorization", header)
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)

			assert.Equal(t, http.StatusOK, rec.Code)
			require.NotNil(t, got)
			assert.False(t, got.IsChild)
			assert.Equal(t, accountID, got.AccountId)
			assert.Empty(t, got.HomeAccountId)
		})
	}
}
