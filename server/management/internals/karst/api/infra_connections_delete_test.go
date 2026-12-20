// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/karst/infraconnections"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/shared/auth"
)

// referencedConnections refuses every delete the way infraconnections.Store
// does while an allocation still references the connection.
type referencedConnections struct{ infraConnectionReadWriter }

func (referencedConnections) Delete(context.Context, string) error {
	return fmt.Errorf("%w: an estavelle or aven allocation still references this connection; deprovision it first, or forget it if its cloud is gone", infraconnections.ErrInvalid)
}

// #771: refusing to delete a connection an allocation still references is
// the caller's to fix, so it is a 422 carrying the reason, not a 500.
func TestInfraConnectionDeleteStillReferencedIsAnUnprocessableEntity(t *testing.T) {
	h := &handler{infraConnections: referencedConnections{}}
	request := httptest.NewRequest(http.MethodDelete, "/karst/v1/infrastructure-connections/conn-1", nil)
	request = nbcontext.SetUserAuthInRequest(request, auth.UserAuth{AccountId: "a", UserId: "admin"})
	request = request.WithContext(nbcontext.WithRole(request.Context(), "admin"))
	request = mux.SetURLVars(request, map[string]string{"connectionId": "conn-1"})
	w := httptest.NewRecorder()
	h.infraConnectionsDelete(w, request)
	require.Equal(t, http.StatusUnprocessableEntity, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "still references this connection")
}
