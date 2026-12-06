// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/karst/avenalloc"
	"github.com/netbirdio/netbird/management/internals/karst/infraconnections"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
)

func avenAllocationRouter(t *testing.T, role types.UserRole) (*mux.Router, *avenalloc.Store) {
	t.Helper()
	e := estavelleAllocationFixture(t)
	// An aven needs an EC2-backed AWS connection (GitHub issue #607).
	require.NoError(t, e.db.Model(&infraconnections.Account{}).Where("id = ?", "conn-1").
		Updates(map[string]any{"launch_compute_type": "ec2", "launch_ec2_capacity_provider": "karst-asg"}).Error)
	store, err := avenalloc.NewStore(e.db)
	require.NoError(t, err)
	store.SetMaxConcurrentAllocations(10)
	router := mux.NewRouter()
	RegisterAvenAllocationEndpoints(router, scanPermissions{role: role}, store)
	return router, store
}

func avenRequest(router *mux.Router, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/karst/v1/aven-allocations"+path, strings.NewReader(body))
	r = nbcontext.SetUserAuthInRequest(r, auth.UserAuth{AccountId: "a", UserId: "admin"})
	w := httptest.NewRecorder()
	router.ServeHTTP(w, r)
	return w
}

const avenDraft = `{"name":"oregon","infra_connection_id":"conn-1","location":"us-west-2","exit_v4":true,"permitted_groups":["engineering"],"image":"ghcr.io/karst-net/karstd:v1"}`

func TestAvenAllocationAPICreatesListsAndDeletes(t *testing.T) {
	router, _ := avenAllocationRouter(t, types.UserRoleAdmin)

	w := avenRequest(router, http.MethodPost, "", avenDraft)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var created avenalloc.Allocation
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))
	require.Equal(t, avenalloc.StateRequested, created.State)
	require.True(t, created.ExitV4)

	w = avenRequest(router, http.MethodGet, "", "")
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var rows []avenalloc.Allocation
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &rows))
	require.Len(t, rows, 1)

	w = avenRequest(router, http.MethodPost, "/"+created.ID+"/deprovision", `{"revision":1,"acknowledge_deprovision":true}`)
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, "an in-flight allocation cannot be deprovisioned: %s", w.Body.String())

	w = avenRequest(router, http.MethodDelete, "/"+created.ID+"?revision=1", "")
	require.Equal(t, http.StatusNoContent, w.Code, w.Body.String())
}

func TestAvenAllocationAPIRefusesClientChosenStateAndBadRequests(t *testing.T) {
	router, _ := avenAllocationRouter(t, types.UserRoleAdmin)

	w := avenRequest(router, http.MethodPost, "", strings.Replace(avenDraft, `"exit_v4":true`, `"exit_v4":true,"state":"ready"`, 1))
	require.Equal(t, http.StatusBadRequest, w.Code, "unknown fields such as state are refused: %s", w.Body.String())
	w = avenRequest(router, http.MethodPost, "", strings.Replace(avenDraft, `"exit_v4":true`, `"exit_v4":false`, 1))
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, "no capability chosen: %s", w.Body.String())
	w = avenRequest(router, http.MethodPost, "/x/deprovision", `{"revision":1}`)
	require.Equal(t, http.StatusBadRequest, w.Code, "deprovision needs an acknowledgement: %s", w.Body.String())
}

func TestAvenAllocationAPIIsAdminOnly(t *testing.T) {
	for _, role := range []types.UserRole{types.UserRoleUser, types.UserRoleScaler} {
		t.Run(string(role), func(t *testing.T) {
			router, _ := avenAllocationRouter(t, role)
			for _, call := range []struct{ method, path, body string }{
				{http.MethodPost, "", avenDraft},
				{http.MethodPost, "/x/deprovision", `{"revision":1,"acknowledge_deprovision":true}`},
				{http.MethodDelete, "/x?revision=1", ""},
			} {
				w := avenRequest(router, call.method, call.path, call.body)
				require.Equal(t, http.StatusForbidden, w.Code, "%s %s %s: %s", role, call.method, call.path, w.Body.String())
			}
		})
	}
}
