// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"

	"github.com/gorilla/mux"

	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/types"

	nbcontext "github.com/netbirdio/netbird/management/server/context"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

// overlayNetworkMinBits is the narrowest IPv4 overlay an account may choose,
// matching the inherited account settings API (accounts_handler.go's
// MinNetworkBitsIPv4).
const overlayNetworkMinBits = 28

// overlayNetworkAccounts is the account manager, narrowed to what choosing an
// account's overlay network needs. UpdateAccountSettings does the real work:
// its own permission check, the operator allow-list
// (types.CheckOverlayIPv4Range), re-addressing every existing peer, and
// pushing the new netmap. karstd follows a re-address without a restart.
type overlayNetworkAccounts interface {
	GetAccountSettings(ctx context.Context, accountID, userID string) (*types.Settings, error)
	UpdateAccountSettings(ctx context.Context, accountID, userID string, newSettings *types.Settings) (*types.Settings, error)
	GetPeers(ctx context.Context, accountID, userID, nameFilter, ipFilter string) ([]*nbpeer.Peer, error)
}

// overlayNetworkSource reports the account's allocated network, which
// Settings.NetworkRange leaves empty until someone sets it explicitly.
type overlayNetworkSource interface {
	GetEffectiveNetworkRanges(ctx context.Context, accountID string) (netip.Prefix, netip.Prefix, error)
}

// overlayNetworkView is the wire shape of GET/PUT /karst/v1/overlay-network.
type overlayNetworkView struct {
	IPv4Network   string   `json:"ipv4_network"`
	AllowedRanges []string `json:"allowed_ranges"`
	// WidestPrefixLen is the shortest prefix any allowed range permits;
	// NarrowestPrefixLen the longest the server accepts at all.
	WidestPrefixLen    int `json:"widest_prefix_length"`
	NarrowestPrefixLen int `json:"narrowest_prefix_length"`
	PeerCount          int `json:"peer_count"`
}

type overlayNetworkRequest struct {
	IPv4Network string `json:"ipv4_network"`
}

// RegisterOverlayNetworkEndpoints serves an account's IPv4 overlay network
// (#586): GET reports it with the ranges the operator allows; PUT moves the
// account into a new range, re-addressing any devices already enrolled.
//
// A Karst endpoint rather than the inherited PUT /api/accounts/{id}, which
// replaces every account setting at once: the console would have to
// round-trip settings it does not otherwise understand to change one.
func RegisterOverlayNetworkEndpoints(router *mux.Router, manager permissions.Manager, accounts overlayNetworkAccounts, networks overlayNetworkSource) {
	routes := router.PathPrefix("/karst/v1/overlay-network").Subrouter()
	routes.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if manager == nil || accounts == nil || networks == nil {
				util.WriteError(r.Context(), status.Errorf(status.PreconditionFailed, "overlay network settings are not configured"), w)
				return
			}
			karstAuthorization(manager)(next).ServeHTTP(w, r)
		})
	})
	h := overlayNetworkHandler{accounts: accounts, networks: networks}
	routes.HandleFunc("", h.get).Methods(http.MethodGet, http.MethodOptions)
	routes.HandleFunc("", h.set).Methods(http.MethodPut, http.MethodOptions)
}

type overlayNetworkHandler struct {
	accounts overlayNetworkAccounts
	networks overlayNetworkSource
}

func (h overlayNetworkHandler) get(w http.ResponseWriter, r *http.Request) {
	user, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	view, err := h.view(r.Context(), user.AccountId, user.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, view)
}

func (h overlayNetworkHandler) set(w http.ResponseWriter, r *http.Request) {
	user, err := nbcontext.GetUserAuthFromContext(r.Context())
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	role, ok := nbcontext.RoleFromContext(r.Context())
	if !ok || (types.UserRole(role) != types.UserRoleOwner && types.UserRole(role) != types.UserRoleAdmin) {
		util.WriteError(r.Context(), status.Errorf(status.PermissionDenied, "changing the overlay network requires an account owner or administrator"), w)
		return
	}
	var req overlayNetworkRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		util.WriteErrorResponse("couldn't parse JSON request", http.StatusBadRequest, w)
		return
	}
	prefix, err := parseOverlayNetwork(req.IPv4Network)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	peers, err := h.accounts.GetPeers(r.Context(), user.AccountId, user.UserId, "", "")
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	// Every peer needs an address, and the network and broadcast addresses
	// and the DNS stub are never handed out.
	if hosts := int64(1)<<(32-prefix.Bits()) - 3; hosts < int64(len(peers)) {
		util.WriteError(r.Context(), status.Errorf(status.InvalidArgument, "overlay network %s has room for %d devices, but this account has %d", prefix, hosts, len(peers)), w)
		return
	}
	settings, err := h.accounts.GetAccountSettings(r.Context(), user.AccountId, user.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	updated := settings.Copy()
	updated.NetworkRange = prefix
	if _, err := h.accounts.UpdateAccountSettings(r.Context(), user.AccountId, user.UserId, updated); err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	view, err := h.view(r.Context(), user.AccountId, user.UserId)
	if err != nil {
		util.WriteError(r.Context(), err, w)
		return
	}
	util.WriteJSONObject(r.Context(), w, view)
}

// parseOverlayNetwork validates the shape of a requested range. Whether the
// operator allows it is UpdateAccountSettings' check, so it binds every
// caller; it is repeated here only to fail before reading anything else.
func parseOverlayNetwork(raw string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		return netip.Prefix{}, status.Errorf(status.InvalidArgument, "ipv4_network %q is not a CIDR range", raw)
	}
	if !prefix.Addr().Is4() {
		return netip.Prefix{}, status.Errorf(status.InvalidArgument, "ipv4_network %s is not IPv4", prefix)
	}
	if prefix.Masked() != prefix {
		return netip.Prefix{}, status.Errorf(status.InvalidArgument, "ipv4_network %s has host bits set (did you mean %s?)", prefix, prefix.Masked())
	}
	if prefix.Bits() > overlayNetworkMinBits {
		return netip.Prefix{}, status.Errorf(status.InvalidArgument, "ipv4_network %s is too small: the narrowest allowed is /%d", prefix, overlayNetworkMinBits)
	}
	if err := types.CheckOverlayIPv4Range(prefix); err != nil {
		return netip.Prefix{}, err
	}
	return prefix, nil
}

func (h overlayNetworkHandler) view(ctx context.Context, accountID, userID string) (overlayNetworkView, error) {
	v4, _, err := h.networks.GetEffectiveNetworkRanges(ctx, accountID)
	if err != nil {
		return overlayNetworkView{}, err
	}
	peers, err := h.accounts.GetPeers(ctx, accountID, userID, "", "")
	if err != nil {
		return overlayNetworkView{}, err
	}
	allowed := types.OverlayIPv4AllowedRanges()
	view := overlayNetworkView{
		AllowedRanges:      make([]string, 0, len(allowed)),
		WidestPrefixLen:    overlayNetworkMinBits,
		NarrowestPrefixLen: overlayNetworkMinBits,
		PeerCount:          len(peers),
	}
	if v4.IsValid() {
		view.IPv4Network = v4.String()
	}
	for _, r := range allowed {
		view.AllowedRanges = append(view.AllowedRanges, r.String())
		view.WidestPrefixLen = min(view.WidestPrefixLen, r.Bits())
	}
	return view, nil
}
