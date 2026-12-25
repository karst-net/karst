// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package jwt

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testIssuer   = "https://issuer.example"
	testAudience = "karst-test"
	testKid      = "test-key"
)

func testRSAKey(t *testing.T) (*rsa.PrivateKey, *Jwks) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	jwks := &Jwks{
		Keys: []JSONWebKey{{
			Kty: "RSA",
			Kid: testKid,
			Use: "sig",
			N:   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			E:   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}},
		ExpiresInTime: time.Now().Add(time.Hour),
	}
	return key, jwks
}

func signTestToken(t *testing.T, key *rsa.PrivateKey, claims jwt.MapClaims) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = testKid
	signed, err := token.SignedString(key)
	require.NoError(t, err)
	return signed
}

func baseClaims() jwt.MapClaims {
	now := time.Now()
	return jwt.MapClaims{
		"iss": testIssuer,
		"aud": testAudience,
		"sub": "user-1",
		"iat": now.Add(-time.Minute).Unix(),
	}
}

func TestValidateAndParseRequiresExpiration(t *testing.T) {
	key, jwks := testRSAKey(t)
	v := NewValidatorWithKeyFetcher(testIssuer, []string{testAudience}, func(context.Context) (*Jwks, error) {
		return jwks, nil
	})

	withExp := baseClaims()
	withExp["exp"] = time.Now().Add(time.Hour).Unix()
	_, err := v.ValidateAndParse(context.Background(), signTestToken(t, key, withExp))
	require.NoError(t, err)

	noExp := baseClaims()
	_, err = v.ValidateAndParse(context.Background(), signTestToken(t, key, noExp))
	require.Error(t, err, "a token without exp must be rejected")
	assert.ErrorIs(t, err, errTokenParsing)

	expired := baseClaims()
	expired["exp"] = time.Now().Add(-time.Minute).Unix()
	_, err = v.ValidateAndParse(context.Background(), signTestToken(t, key, expired))
	require.Error(t, err)
}

func TestGetPemKeysRejectsNonOKStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"keys":[]}`, http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := getPemKeys(srv.URL)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "500")
}

func TestGetPemKeysTimesOut(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)

	saved := jwksHTTPClient
	jwksHTTPClient = &http.Client{Timeout: 100 * time.Millisecond}
	defer func() { jwksHTTPClient = saved }()

	start := time.Now()
	_, err := getPemKeys(srv.URL)
	require.Error(t, err)
	assert.Less(t, time.Since(start), 5*time.Second, "a hung JWKS endpoint must not hold the caller")
}

func TestGetPemKeysBoundsBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		// A valid JSON prefix that never closes, longer than the limit.
		_, _ = w.Write([]byte(`{"keys":[{"kid":"`))
		_, _ = w.Write([]byte(strings.Repeat("a", maxJWKSBytes+1024)))
	}))
	defer srv.Close()

	_, err := getPemKeys(srv.URL)
	require.Error(t, err, "a JWKS document over the limit must not decode")
}

// TestKeyRefreshDoesNotRaceValidation runs validations while keys are being
// refreshed. Under -race it fails if key reads are unsynchronized.
func TestKeyRefreshDoesNotRaceValidation(t *testing.T) {
	key, jwks := testRSAKey(t)
	var fetches sync.Mutex
	v := NewValidatorWithKeyFetcher(testIssuer, []string{testAudience}, func(context.Context) (*Jwks, error) {
		fetches.Lock()
		defer fetches.Unlock()
		// Already expired, so every validation tries to refresh.
		return &Jwks{Keys: jwks.Keys, ExpiresInTime: time.Now().Add(-time.Second)}, nil
	})

	claims := baseClaims()
	claims["exp"] = time.Now().Add(time.Hour).Unix()
	token := signTestToken(t, key, claims)

	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 20 {
				_, err := v.ValidateAndParse(context.Background(), token)
				assert.NoError(t, err)
			}
		}()
	}
	wg.Wait()
}
