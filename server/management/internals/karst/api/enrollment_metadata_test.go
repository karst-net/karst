// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/shared/auth"
)

func enrollmentMetadata(t *testing.T, relayCA string) map[string]any {
	t.Helper()
	router := mux.NewRouter()
	RegisterEnrollmentMetadata(router, []byte{0x01, 0x02}, []byte{0x03}, relayCA)
	r := httptest.NewRequest(http.MethodGet, "/karst/v1/me/enrollment", nil)
	r = nbcontext.SetUserAuthInRequest(r, auth.UserAuth{AccountId: "a", UserId: "u"})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	return body
}

// #592: console invitations carry relay_ca when control knows the
// estavelle's self-signed certificate, and omit it otherwise.
func TestEnrollmentMetadataCarriesTheRelayCAOnlyWhenConfigured(t *testing.T) {
	without := enrollmentMetadata(t, "")
	require.Equal(t, "0102", without["server_kem_pin"])
	require.NotContains(t, without, "relay_ca")

	pem := "-----BEGIN CERTIFICATE-----\nfixture\n-----END CERTIFICATE-----\n"
	with := enrollmentMetadata(t, pem)
	require.Equal(t, pem, with["relay_ca"])
}
