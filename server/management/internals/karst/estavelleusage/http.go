// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package estavelleusage

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/mux"
)

// RegisterUploadEndpoint mounts the relay-only endpoint on the outer router,
// beside relay telemetry. It intentionally bypasses user-session middleware;
// the handler requires a managed producer's fresh ML-DSA request signature.
func RegisterUploadEndpoint(router *mux.Router, store *Store) {
	router.Handle(UploadPath, &uploadHandler{store: store, now: time.Now}).Methods(http.MethodPost)
}

// MaxUploadBodyBytes is the largest request body the upload endpoint reads:
// one signed batch at MaxPayloadSize. The router-wide body cap
// (httplimit, wired in bootstrap) raises its limit to this for UploadPath.
const MaxUploadBodyBytes int64 = maxEncodedSize

// APIPrefix is the management server's "/api" subrouter prefix
// (internals/server/boot.go's apiPrefix). Every relay-signed route is
// registered on that subrouter, so a real request arrives as APIPrefix
// followed by the route path, while the signed transcript names the route
// path alone (UploadPath, CreditRequestPath, ...). Relays add it to the
// request line, never to what they sign.
const APIPrefix = "/api"

// RoutedPath is r's escaped path without the APIPrefix the server mounts
// these routes under, for a handler's own exact-path check. Without it the
// check compares "/api/karst/v1/..." against "/karst/v1/..." and rejects
// every real request before its signature is looked at.
func RoutedPath(r *http.Request) string {
	return strings.TrimPrefix(r.URL.EscapedPath(), APIPrefix)
}

type uploadHandler struct {
	store *Store
	now   func() time.Time
}

func (h *uploadHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost || r.URL.RawQuery != "" || RoutedPath(r) != UploadPath {
		http.Error(w, "invalid relay usage request", http.StatusBadRequest)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/octet-stream" {
		http.Error(w, "unsupported relay usage content type", http.StatusUnsupportedMediaType)
		return
	}
	auth, err := ParseUploadAuthorization(r.Header.Get("Authorization"))
	if err != nil {
		http.Error(w, "relay usage upload rejected", http.StatusForbidden)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxUploadBodyBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "relay usage batch too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "could not read relay usage batch", http.StatusBadRequest)
		}
		return
	}
	_, err = h.store.Ingest(r.Context(), r.Method, UploadPath, auth, body, h.now())
	switch {
	case err == nil:
		w.WriteHeader(http.StatusNoContent)
	case errors.Is(err, ErrInvalidBatch), errors.Is(err, ErrInvalidUploadAuth):
		http.Error(w, "invalid relay usage batch", http.StatusBadRequest)
	case errors.Is(err, ErrUnauthorized), errors.Is(err, ErrProducerMissing), errors.Is(err, ErrMappingNotAllowed):
		http.Error(w, "relay usage upload rejected", http.StatusForbidden)
	case errors.Is(err, ErrRequestReplay), errors.Is(err, ErrBatchConflict):
		http.Error(w, "relay usage batch conflict", http.StatusConflict)
	default:
		http.Error(w, "could not persist relay usage batch", http.StatusInternalServerError)
	}
}
