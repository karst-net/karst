// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/karst/avenalloc"
	"github.com/netbirdio/netbird/management/internals/karst/infraconnections"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
)

func avenAllocationRouter(t *testing.T, role types.UserRole) (*mux.Router, *avenalloc.Store) {
	t.Helper()
	router, store, _ := avenAllocationRouterWithDB(t, role)
	return router, store
}

func avenAllocationRouterWithDB(t *testing.T, role types.UserRole) (*mux.Router, *avenalloc.Store, *gorm.DB) {
	t.Helper()
	e := estavelleAllocationFixture(t)
	// An aven needs an EC2-backed AWS connection (GitHub issue #607).
	require.NoError(t, e.db.Model(&infraconnections.Placement{}).Where("connection_id = ?", "conn-1").
		Updates(map[string]any{"compute_type": "ec2", "ec2_capacity_provider": "karst-asg"}).Error)
	store, err := avenalloc.NewStore(e.db)
	require.NoError(t, err)
	store.SetMaxConcurrentAllocations(10)
	router := mux.NewRouter()
	RegisterAvenAllocationEndpoints(router, scanPermissions{role: role}, store)
	return router, store, e.db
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
				{http.MethodPost, "/x/forget", `{"revision":1,"acknowledge_untracked_cloud_resources":true}`},
				{http.MethodDelete, "/x?revision=1", ""},
				{http.MethodPut, "/x/replace", `{"revision":1,"desired_image":"v2"}`},
				{http.MethodPost, "/x/retry-replacement", `{"revision":1}`},
			} {
				w := avenRequest(router, call.method, call.path, call.body)
				require.Equal(t, http.StatusForbidden, w.Code, "%s %s %s: %s", role, call.method, call.path, w.Body.String())
			}
		})
	}
}

// #687: a ready Aven's version is replaced through the API; one already
// being replaced, or not ready, is refused; a failed one is retried.
func TestAvenAllocationAPIReplacesAReadyAvensVersion(t *testing.T) {
	router, _, db := avenAllocationRouterWithDB(t, types.UserRoleAdmin)
	w := avenRequest(router, http.MethodPost, "", avenDraft)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var created avenalloc.Allocation
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))

	w = avenRequest(router, http.MethodPut, "/"+created.ID+"/replace", fmt.Sprintf(`{"revision":%d,"desired_image":"v2"}`, created.Revision))
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, "not ready yet: %s", w.Body.String())

	require.NoError(t, db.Model(&avenalloc.Allocation{}).Where("id = ?", created.ID).
		Updates(map[string]any{"state": avenalloc.StateReady, "peer_id": "peer-1"}).Error)
	w = avenRequest(router, http.MethodPut, "/"+created.ID+"/replace", fmt.Sprintf(`{"revision":%d}`, created.Revision))
	require.Equal(t, http.StatusBadRequest, w.Code, "no image: %s", w.Body.String())
	w = avenRequest(router, http.MethodPut, "/"+created.ID+"/replace", fmt.Sprintf(`{"revision":%d,"desired_image":"v2"}`, created.Revision))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var replacing avenalloc.Allocation
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &replacing))
	require.Equal(t, avenalloc.ReplacementStateProvisioning, replacing.ReplacementState)
	require.Equal(t, "ghcr.io/karst-net/karstd:v2", replacing.DesiredImage)
	require.NotContains(t, w.Body.String(), "peer_key", "peer keys are never returned")

	w = avenRequest(router, http.MethodPut, "/"+created.ID+"/replace", fmt.Sprintf(`{"revision":%d,"desired_image":"v3"}`, replacing.Revision))
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, "already in progress: %s", w.Body.String())
	w = avenRequest(router, http.MethodPost, "/"+created.ID+"/retry-replacement", fmt.Sprintf(`{"revision":%d}`, replacing.Revision))
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, "nothing failed: %s", w.Body.String())

	require.NoError(t, db.Model(&avenalloc.Allocation{}).Where("id = ?", created.ID).
		Updates(map[string]any{"replacement_state": avenalloc.ReplacementStateFailed, "replacement_failed_step": avenalloc.ReplacementStateAdmitting}).Error)
	w = avenRequest(router, http.MethodPost, "/"+created.ID+"/retry-replacement", fmt.Sprintf(`{"revision":%d}`, replacing.Revision))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var retried avenalloc.Allocation
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &retried))
	require.Equal(t, avenalloc.ReplacementStateAdmitting, retried.ReplacementState)
}

// #771: a failed allocation whose cloud is gone is forgotten through the
// API, which needs an acknowledgement and refuses anything not failed.
func TestAvenAllocationAPIForgetsAFailedAllocation(t *testing.T) {
	router, _, db := avenAllocationRouterWithDB(t, types.UserRoleAdmin)
	w := avenRequest(router, http.MethodPost, "", avenDraft)
	require.Equal(t, http.StatusCreated, w.Code, w.Body.String())
	var created avenalloc.Allocation
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &created))

	w = avenRequest(router, http.MethodPost, "/"+created.ID+"/forget", fmt.Sprintf(`{"revision":%d,"acknowledge_untracked_cloud_resources":true}`, created.Revision))
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, "only a failed allocation: %s", w.Body.String())

	require.NoError(t, db.Model(&avenalloc.Allocation{}).Where("id = ?", created.ID).
		Updates(map[string]any{"state": avenalloc.StateFailed, "failed_step": avenalloc.StateDeprovisioning, "failure_reason": "InvalidClientTokenId"}).Error)
	w = avenRequest(router, http.MethodPost, "/"+created.ID+"/forget", fmt.Sprintf(`{"revision":%d}`, created.Revision))
	require.Equal(t, http.StatusBadRequest, w.Code, "needs an acknowledgement: %s", w.Body.String())
	w = avenRequest(router, http.MethodPost, "/"+created.ID+"/forget", fmt.Sprintf(`{"revision":%d,"acknowledge_untracked_cloud_resources":true}`, created.Revision))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var forgotten avenalloc.Allocation
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &forgotten))
	require.Equal(t, avenalloc.StateRevoking, forgotten.State)
	require.True(t, forgotten.CloudTeardownSkipped)
}
