// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/internals/karst/avenalloc"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

type avenAllocationStore interface {
	Create(context.Context, avenalloc.Allocation) (*avenalloc.Allocation, error)
	List(context.Context) ([]avenalloc.Allocation, error)
	RequestDeprovision(ctx context.Context, id string, expectedRevision uint64) (*avenalloc.Allocation, error)
	// RequestForget tears down a failed allocation without calling its
	// cloud (#771); see avenalloc.Store.RequestForget.
	RequestForget(ctx context.Context, id string, expectedRevision uint64) (*avenalloc.Allocation, error)
	Delete(ctx context.Context, id string, expectedRevision uint64) error
	// RequestReplace/RetryReplacement start and resume a make-before-break
	// version replacement (#687); see avenalloc.Store's own doc comments.
	RequestReplace(ctx context.Context, id string, expectedRevision uint64, desiredImage string) (*avenalloc.Allocation, error)
	RetryReplacement(ctx context.Context, id string, expectedRevision uint64) (*avenalloc.Allocation, error)
}

type AvenAllocationOptions struct {
	Audit auditReader
}

// avenAllocationDraft is the console's create request: exactly the fields an
// administrator chooses, so a client can never set state, IDs or anything
// the worker records.
type avenAllocationDraft struct {
	Name              string   `json:"name"`
	InfraConnectionID string   `json:"infra_connection_id"`
	Location          string   `json:"location"`
	ExitV4            bool     `json:"exit_v4"`
	ExitV6            bool     `json:"exit_v6"`
	Subnets           []string `json:"subnets"`
	PermittedGroups   []string `json:"permitted_groups"`
	Image             string   `json:"image"`
}

// RegisterAvenAllocationEndpoints adds ADR-0071's aven allocation workflow
// (issue #592) under the same KarstControl permission gate and audit
// middleware as estavelle allocations. There are no worker-facing routes:
// the in-process worker (avenalloc.RunWorker) drives every step directly.
func RegisterAvenAllocationEndpoints(router *mux.Router, manager permissions.Manager, store avenAllocationStore, options ...AvenAllocationOptions) {
	var config AvenAllocationOptions
	if len(options) > 0 {
		config = options[0]
	}
	routes := router.PathPrefix("/karst/v1/aven-allocations").Subrouter()
	routes.Use((&handler{audit: config.Audit}).auditMutations)
	routes.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if manager == nil {
				util.WriteError(r.Context(), status.Errorf(status.PermissionDenied, "Aven allocation authorization is not configured"), w)
				return
			}
			karstAuthorization(manager)(next).ServeHTTP(w, r)
		})
	})
	handle := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			return
		}
		user, err := nbcontext.GetUserAuthFromContext(r.Context())
		if err != nil {
			util.WriteError(r.Context(), err, w)
			return
		}
		if store == nil {
			util.WriteError(r.Context(), status.Errorf(status.PreconditionFailed, "Aven allocation storage is not configured"), w)
			return
		}
		ctx := avenalloc.WithAccount(r.Context(), user.AccountId)
		switch mux.CurrentRoute(r).GetName() {
		case "aven-allocation-deprovision":
			handleAvenAllocationDeprovision(w, r, ctx, store)
		case "aven-allocation-forget":
			handleAvenAllocationForget(w, r, ctx, store)
		case "aven-allocation-replace":
			handleAvenAllocationReplace(w, r, ctx, store)
		case "aven-allocation-retry-replacement":
			handleAvenAllocationRetryReplacement(w, r, ctx, store)
		default:
			switch r.Method {
			case http.MethodGet:
				rows, err := store.List(ctx)
				if err != nil {
					avenAllocationError(ctx, w, err)
					return
				}
				util.WriteJSONObject(ctx, w, rows)
			case http.MethodPost:
				handleAvenAllocationCreate(w, r, ctx, store)
			case http.MethodDelete:
				revision, ok := parseRelayAllocationRevision(w, r)
				if !ok {
					return
				}
				if err := store.Delete(ctx, mux.Vars(r)["id"], revision); err != nil {
					avenAllocationError(ctx, w, err)
					return
				}
				w.WriteHeader(http.StatusNoContent)
			}
		}
	}
	routes.HandleFunc("", handle).Methods(http.MethodGet, http.MethodPost, http.MethodOptions)
	routes.HandleFunc("/{id}/deprovision", handle).Methods(http.MethodPost, http.MethodOptions).Name("aven-allocation-deprovision")
	routes.HandleFunc("/{id}/forget", handle).Methods(http.MethodPost, http.MethodOptions).Name("aven-allocation-forget")
	routes.HandleFunc("/{id}/replace", handle).Methods(http.MethodPut, http.MethodOptions).Name("aven-allocation-replace")
	routes.HandleFunc("/{id}/retry-replacement", handle).Methods(http.MethodPost, http.MethodOptions).Name("aven-allocation-retry-replacement")
	routes.HandleFunc("/{id}", handle).Methods(http.MethodDelete, http.MethodOptions)
}

func handleAvenAllocationCreate(w http.ResponseWriter, r *http.Request, ctx context.Context, store avenAllocationStore) {
	var draft avenAllocationDraft
	if !decodeRelayAllocationRequest(w, r, 8192, &draft) {
		return
	}
	created, err := store.Create(ctx, avenalloc.Allocation{
		Name:              draft.Name,
		InfraConnectionID: draft.InfraConnectionID,
		Location:          draft.Location,
		ExitV4:            draft.ExitV4,
		ExitV6:            draft.ExitV6,
		Subnets:           draft.Subnets,
		PermittedGroups:   draft.PermittedGroups,
		Image:             draft.Image,
	})
	if err != nil {
		avenAllocationError(ctx, w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=UTF-8")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(created)
}

// handleAvenAllocationDeprovision starts teardown: revision plus an explicit
// acknowledgement, as every destructive estavelle allocation action requires.
func handleAvenAllocationDeprovision(w http.ResponseWriter, r *http.Request, ctx context.Context, store avenAllocationStore) {
	var request struct {
		ExpectedRevision *uint64 `json:"revision"`
		Acknowledge      bool    `json:"acknowledge_deprovision"`
	}
	if !decodeRelayAllocationRequest(w, r, 256, &request) {
		return
	}
	if request.ExpectedRevision == nil {
		util.WriteErrorResponse("revision is required", http.StatusBadRequest, w)
		return
	}
	if !request.Acknowledge {
		util.WriteErrorResponse("review and acknowledge the deprovision request", http.StatusBadRequest, w)
		return
	}
	allocation, err := store.RequestDeprovision(ctx, mux.Vars(r)["id"], *request.ExpectedRevision)
	if err != nil {
		avenAllocationError(ctx, w, err)
		return
	}
	util.WriteJSONObject(ctx, w, allocation)
}

// handleAvenAllocationForget tears down a failed allocation whose cloud is
// out of reach (#771): its routes, key, peer and group are removed, its
// instance and egress address are not. The request must acknowledge that
// anything still running in the cloud is no longer tracked by Karst.
func handleAvenAllocationForget(w http.ResponseWriter, r *http.Request, ctx context.Context, store avenAllocationStore) {
	var request struct {
		ExpectedRevision *uint64 `json:"revision"`
		Acknowledge      bool    `json:"acknowledge_untracked_cloud_resources"`
	}
	if !decodeRelayAllocationRequest(w, r, 256, &request) {
		return
	}
	if request.ExpectedRevision == nil {
		util.WriteErrorResponse("revision is required", http.StatusBadRequest, w)
		return
	}
	if !request.Acknowledge {
		util.WriteErrorResponse("acknowledge that anything still running in the cloud will no longer be tracked", http.StatusBadRequest, w)
		return
	}
	allocation, err := store.RequestForget(ctx, mux.Vars(r)["id"], *request.ExpectedRevision)
	if err != nil {
		avenAllocationError(ctx, w, err)
		return
	}
	util.WriteJSONObject(ctx, w, allocation)
}

// handleAvenAllocationReplace starts moving a ready Aven to desired_image
// make-before-break (#687): the in-process worker launches the new instance
// next to the old one and moves clients over before the old one stops.
// store.RequestReplace enforces state == ready, no replacement already in
// flight, and a real change.
func handleAvenAllocationReplace(w http.ResponseWriter, r *http.Request, ctx context.Context, store avenAllocationStore) {
	var request struct {
		ExpectedRevision *uint64 `json:"revision"`
		DesiredImage     string  `json:"desired_image"`
	}
	if !decodeRelayAllocationRequest(w, r, 1024, &request) {
		return
	}
	if request.ExpectedRevision == nil {
		util.WriteErrorResponse("revision is required", http.StatusBadRequest, w)
		return
	}
	if request.DesiredImage == "" {
		util.WriteErrorResponse("desired_image is required", http.StatusBadRequest, w)
		return
	}
	allocation, err := store.RequestReplace(ctx, mux.Vars(r)["id"], *request.ExpectedRevision, request.DesiredImage)
	if err != nil {
		avenAllocationError(ctx, w, err)
		return
	}
	util.WriteJSONObject(ctx, w, allocation)
}

// handleAvenAllocationRetryReplacement resumes a failed replacement from
// the step it failed at, never launching a second new instance.
func handleAvenAllocationRetryReplacement(w http.ResponseWriter, r *http.Request, ctx context.Context, store avenAllocationStore) {
	var request struct {
		ExpectedRevision *uint64 `json:"revision"`
	}
	if !decodeRelayAllocationRequest(w, r, 256, &request) {
		return
	}
	if request.ExpectedRevision == nil {
		util.WriteErrorResponse("revision is required", http.StatusBadRequest, w)
		return
	}
	allocation, err := store.RetryReplacement(ctx, mux.Vars(r)["id"], *request.ExpectedRevision)
	if err != nil {
		avenAllocationError(ctx, w, err)
		return
	}
	util.WriteJSONObject(ctx, w, allocation)
}

func avenAllocationError(ctx context.Context, w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, avenalloc.ErrInvalid):
		util.WriteError(ctx, status.Errorf(status.InvalidArgument, "%s", err), w)
	case errors.Is(err, avenalloc.ErrExists):
		util.WriteError(ctx, status.Errorf(status.AlreadyExists, "allocation changed; reload before retrying"), w)
	case errors.Is(err, avenalloc.ErrNotFound):
		util.WriteError(ctx, status.Errorf(status.NotFound, "aven allocation not found"), w)
	case errors.Is(err, avenalloc.ErrNoAccount):
		util.WriteError(ctx, status.Errorf(status.PermissionDenied, "account scope required"), w)
	default:
		util.WriteError(ctx, status.Errorf(status.Internal, "aven allocation storage failed"), w)
	}
}
