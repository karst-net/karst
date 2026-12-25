// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/netbirdio/netbird/management/internals/karst/node"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
)

// #832: the device list's "Last seen" comes from the device's control-channel
// sessions, which advance with every request, not from the peer record's
// status, which a Karst node never updates after enrollment.
func TestLastSeenComesFromControlChannelSessions(t *testing.T) {
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, sqlDB.Close()) })
	nodes, err := node.NewStore(db)
	require.NoError(t, err)

	enrolled := time.Now().UTC().Add(-30 * 24 * time.Hour).Truncate(time.Second)
	require.NoError(t, db.Create(&node.Identity{Handle: "laptop", PublicKey: []byte("identity"), CreatedAt: enrolled}).Error)
	require.NoError(t, db.Create(&node.Identity{Handle: "idle", PublicKey: []byte("identity-2"), CreatedAt: enrolled}).Error)
	started := time.Now().UTC().Add(-4 * time.Hour).Truncate(time.Second)
	session, err := nodes.OpenSession("laptop", "203.0.113.7:1", started)
	require.NoError(t, err)
	request := started.Add(4*time.Hour - time.Minute)
	require.NoError(t, nodes.TouchSession(session, request))

	// Both peer records still carry the enrollment time, as they do on a real
	// stack (the evidence in #832).
	peers := fakePeers{
		{Key: "laptop", Name: "laptop", UserID: "user-a", Status: &peer.PeerStatus{LastSeen: enrolled}},
		{Key: "idle", Name: "idle", UserID: "user-a", Status: &peer.PeerStatus{LastSeen: enrolled}},
	}
	router := mux.NewRouter()
	RegisterEndpoints(nodes, peers, nil, nil, nil, nil, nil, nil, nil, scanPermissions{role: types.UserRoleOwner}, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)

	get := func(path string) []byte {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-a", UserId: "user-a"})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		require.Equal(t, http.StatusOK, response.Code, response.Body.String())
		return response.Body.Bytes()
	}

	var page nodePage
	require.NoError(t, json.Unmarshal(get("/karst/v1/nodes"), &page))
	require.Len(t, page.Items, 2)
	byHandle := map[string]nodeResponse{}
	for _, item := range page.Items {
		byHandle[item.Handle] = item
	}
	require.NotNil(t, byHandle["laptop"].LastSeenAt)
	require.True(t, byHandle["laptop"].LastSeenAt.Equal(request), "last seen %v, want the session's last request %v", byHandle["laptop"].LastSeenAt, request)
	// A device that has never connected has not been seen, whatever its
	// peer record says.
	require.Nil(t, byHandle["idle"].LastSeenAt)

	var devices []struct {
		Handle     string     `json:"handle"`
		LastSeenAt *time.Time `json:"last_seen_at"`
	}
	require.NoError(t, json.Unmarshal(get("/karst/v1/me/devices"), &devices))
	require.Len(t, devices, 2)
	for _, device := range devices {
		if device.Handle == "laptop" {
			require.NotNil(t, device.LastSeenAt)
			require.True(t, device.LastSeenAt.Equal(request), "portal last seen %v, want %v", device.LastSeenAt, request)
		} else {
			require.Nil(t, device.LastSeenAt)
		}
	}
}
