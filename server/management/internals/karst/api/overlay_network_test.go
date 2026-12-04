// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	nbcontext "github.com/netbirdio/netbird/management/server/context"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	sharedtypes "github.com/netbirdio/netbird/shared/management/types"
)

// overlayAccountsFake stands in for the account manager. Like the real one it
// applies the operator allow-list inside UpdateAccountSettings.
type overlayAccountsFake struct {
	network  netip.Prefix
	settings types.Settings
	peers    int
	updates  int
}

func (f *overlayAccountsFake) GetAccountSettings(context.Context, string, string) (*types.Settings, error) {
	s := f.settings
	return &s, nil
}

func (f *overlayAccountsFake) UpdateAccountSettings(_ context.Context, _, _ string, s *types.Settings) (*types.Settings, error) {
	if err := types.CheckOverlayIPv4Range(s.NetworkRange); err != nil {
		return nil, err
	}
	f.updates++
	f.settings = *s
	f.network = s.NetworkRange
	return s, nil
}

func (f *overlayAccountsFake) GetPeers(context.Context, string, string, string, string) ([]*nbpeer.Peer, error) {
	return make([]*nbpeer.Peer, f.peers), nil
}

func (f *overlayAccountsFake) GetEffectiveNetworkRanges(context.Context, string) (netip.Prefix, netip.Prefix, error) {
	return f.network, netip.Prefix{}, nil
}

func overlayRouter(t *testing.T, role types.UserRole, fake *overlayAccountsFake, allowed string) func(method, body string) *httptest.ResponseRecorder {
	t.Helper()
	restore := sharedtypes.OverlayIPv4Allowed()
	t.Cleanup(func() { sharedtypes.SetOverlayIPv4Allowed(restore) })
	ranges, err := sharedtypes.ParseIPv4CIDRList(allowed)
	require.NoError(t, err)
	sharedtypes.SetOverlayIPv4Allowed(ranges)

	router := mux.NewRouter()
	RegisterOverlayNetworkEndpoints(router, scanPermissions{role: role}, fake, fake)
	return func(method, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "/karst/v1/overlay-network", strings.NewReader(body))
		req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-1", UserId: "user-1"})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		return response
	}
}

func TestOverlayNetworkReportsTheCurrentNetworkAndWhatMayBeChosen(t *testing.T) {
	fake := &overlayAccountsFake{network: netip.MustParsePrefix("100.73.0.0/16"), peers: 2}
	request := overlayRouter(t, types.UserRoleAdmin, fake, "100.64.0.0/10,10.16.0.0/12")

	get := request(http.MethodGet, "")
	require.Equal(t, http.StatusOK, get.Code, get.Body.String())
	require.Equal(t, "no-store", get.Header().Get("Cache-Control"))
	var view overlayNetworkView
	require.NoError(t, json.Unmarshal(get.Body.Bytes(), &view))
	require.Equal(t, overlayNetworkView{
		IPv4Network:        "100.73.0.0/16",
		AllowedRanges:      []string{"100.64.0.0/10", "10.16.0.0/12"},
		WidestPrefixLen:    10,
		NarrowestPrefixLen: 28,
		PeerCount:          2,
	}, view)
}

func TestAnAdminMovesTheAccountIntoAnAllowedRange(t *testing.T) {
	fake := &overlayAccountsFake{network: netip.MustParsePrefix("100.73.0.0/16"), settings: types.Settings{PeerLoginExpiration: 42}}
	request := overlayRouter(t, types.UserRoleAdmin, fake, "100.64.0.0/10,10.16.0.0/12")

	put := request(http.MethodPut, `{"ipv4_network":"10.16.0.0/16"}`)
	require.Equal(t, http.StatusOK, put.Code, put.Body.String())
	require.Contains(t, put.Body.String(), `"ipv4_network":"10.16.0.0/16"`)
	require.Equal(t, 1, fake.updates)
	require.Equal(t, netip.MustParsePrefix("10.16.0.0/16"), fake.settings.NetworkRange)
	require.Equal(t, int64(42), int64(fake.settings.PeerLoginExpiration), "every other setting is carried over unchanged")
}

func TestOverlayNetworkRefusesWhatItMustNotChange(t *testing.T) {
	for name, tc := range map[string]struct {
		role  types.UserRole
		peers int
		body  string
		code  int
	}{
		"a regular user":            {types.UserRoleUser, 0, `{"ipv4_network":"10.16.0.0/16"}`, http.StatusForbidden},
		"public address space":      {types.UserRoleOwner, 0, `{"ipv4_network":"8.8.0.0/16"}`, http.StatusUnprocessableEntity},
		"wider than allowed":        {types.UserRoleOwner, 0, `{"ipv4_network":"10.0.0.0/8"}`, http.StatusUnprocessableEntity},
		"host bits set":             {types.UserRoleOwner, 0, `{"ipv4_network":"10.16.0.1/16"}`, http.StatusUnprocessableEntity},
		"IPv6":                      {types.UserRoleOwner, 0, `{"ipv4_network":"fd00::/64"}`, http.StatusUnprocessableEntity},
		"narrower than /28":         {types.UserRoleOwner, 0, `{"ipv4_network":"10.16.0.0/29"}`, http.StatusUnprocessableEntity},
		"too small for its devices": {types.UserRoleOwner, 20, `{"ipv4_network":"10.16.0.0/28"}`, http.StatusUnprocessableEntity},
		"not JSON":                  {types.UserRoleOwner, 0, `ipv4_network=10.16.0.0/16`, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			fake := &overlayAccountsFake{network: netip.MustParsePrefix("100.73.0.0/16"), peers: tc.peers}
			request := overlayRouter(t, tc.role, fake, "100.64.0.0/10,10.16.0.0/12")

			put := request(http.MethodPut, tc.body)
			require.Equal(t, tc.code, put.Code, put.Body.String())
			require.Zero(t, fake.updates)
			require.Equal(t, netip.MustParsePrefix("100.73.0.0/16"), fake.network)
		})
	}
}
