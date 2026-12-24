// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package bootstrap

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/gorilla/mux"

	karstapi "github.com/netbirdio/netbird/management/internals/karst/api"
	karstbilling "github.com/netbirdio/netbird/management/internals/karst/billing"
	"github.com/netbirdio/netbird/management/internals/karst/estavelleusage"
	"github.com/netbirdio/netbird/management/server/http/middleware"
	"github.com/netbirdio/netbird/management/server/http/middleware/bypass"
)

// signedRouteTemplates is every route that authenticates by a signature
// rather than an account session, as the router reports it. A route added
// here needs a bypass entry; a route that matches a bypass entry and is not
// here is a session route AuthMiddleware no longer protects.
var signedRouteTemplates = []string{
	"POST,OPTIONS /api/karst/v1/estavelles/enroll",
	"POST /api/karst/v1/webhooks/paddle",
	"POST /api/karst/v1/estavelles/{estavelleId}/telemetry",
	"POST /api/karst/v1/estavelles/{estavelleId}/roster",
	"POST /api/karst/v1/usage/estavelle-batches",
	"POST /api/karst/v1/billing/estavelle-credits",
	"POST /api/karst/v1/billing/estavelle-credits/{grant_id}/surrender",
}

// testAPIRouter builds the management API router the way production does:
// a root router on encoded paths, the "/api" subrouter under it, and the
// real AuthMiddleware on that whole subrouter. With no Authorization header
// AuthMiddleware answers 401 without touching any of its dependencies, so
// they can all be nil. Session routes get nil dependencies too: a request
// that reaches one of their handlers here has already failed the test.
func testAPIRouter(t *testing.T, signed relaySignedEndpoints, withSessionRoutes bool) *mux.Router {
	t.Helper()
	t.Cleanup(func() {
		for _, p := range relaySignedEndpointBypassPaths {
			bypass.RemovePath(p)
		}
	})
	root := mux.NewRouter()
	root.UseEncodedPath()
	api := root.PathPrefix("/api").Subrouter()
	api.Use(middleware.NewAuthMiddleware(nil, nil, nil, nil, nil, nil, nil).Handler)
	if withSessionRoutes {
		// The same registrations, in the same order, as Install's API
		// extension, with nothing behind them.
		karstapi.RegisterEnrollmentMetadata(api, nil, nil, "")
		karstapi.RegisterTrafficAuditEndpoints(api, nil, nil, nil, nil)
		karstapi.RegisterUsageEndpoints(api, nil, nil, nil)
		karstapi.RegisterEstavelleUsageEndpoints(api, nil, nil, nil)
		karstapi.RegisterEstavelleAlertEndpoints(api, nil, nil, nil, nil)
		karstapi.RegisterEstavelleCapEndpoints(api, nil, nil, nil)
		karstapi.RegisterPaymentEndpoints(api, nil, nil, nil, nil, false)
		karstapi.RegisterEndpoints(nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, "", nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, api)
		karstapi.RegisterOverlayNetworkEndpoints(api, nil, nil, nil)
		karstapi.RegisterEstavelleServiceEndpoints(api, nil, nil)
		karstapi.RegisterEstavelleAllocationEndpoints(api, nil, nil, nil, nil)
		karstapi.RegisterAvenAllocationEndpoints(api, nil, nil)
		karstapi.RegisterRolloutEndpoints(api, nil, nil, nil)
	}
	registerRelaySignedEndpoints(api, signed)
	return root
}

type walkedRoute struct {
	r        *mux.Route
	template string
	methods  []string
}

func walkHandlerRoutes(t *testing.T, root *mux.Router) []walkedRoute {
	t.Helper()
	var routes []walkedRoute
	err := root.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		if route.GetHandler() == nil {
			return nil // a PathPrefix subrouter, not an endpoint
		}
		tpl, err := route.GetPathTemplate()
		if err != nil {
			return nil
		}
		methods, _ := route.GetMethods()
		routes = append(routes, walkedRoute{r: route, template: tpl, methods: methods})
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	return routes
}

// samplePath fills every {variable} in a route template with one plain
// segment, the shape a real request to that route has.
func samplePath(template string) string {
	var b strings.Builder
	depth := 0
	for _, c := range template {
		switch {
		case c == '{':
			if depth == 0 {
				b.WriteString("x")
			}
			depth++
		case c == '}':
			depth--
		case depth == 0:
			b.WriteRune(c)
		}
	}
	return b.String()
}

func bypassed(p string) bool {
	for _, pattern := range bypass.GetList() {
		if ok, _ := path.Match(pattern, p); ok {
			return true
		}
	}
	return false
}

func routeKey(r walkedRoute) string {
	return strings.Join(r.methods, ",") + " " + r.template
}

// The finding this guards (Dec 24 review): the Paddle webhook, relay
// telemetry, relay usage batches and relay credits had no bypass entry, so
// AuthMiddleware 401'd every real call before the handler's own signature
// check ran. This walks the whole Karst API router and checks both
// directions: every signed route is bypassed, and nothing else is.
func TestRelaySignedRoutesAreExactlyTheBypassedRoutes(t *testing.T) {
	root := testAPIRouter(t, relaySignedEndpoints{}, true)

	var got []string
	for _, r := range walkHandlerRoutes(t, root) {
		if bypassed(samplePath(r.template)) {
			got = append(got, routeKey(r))
		}
	}
	want := slices.Clone(signedRouteTemplates)
	sort.Strings(got)
	sort.Strings(want)
	if !slices.Equal(got, want) {
		t.Fatalf("routes AuthMiddleware skips:\n got  %q\n want %q", got, want)
	}

	// A bypass entry that matches no route is either dead or mistyped (the
	// way the roster one once dropped "/api"), and its route still 401s.
	for _, pattern := range relaySignedEndpointBypassPaths {
		matched := false
		for _, r := range walkHandlerRoutes(t, root) {
			if ok, _ := path.Match(pattern, samplePath(r.template)); ok {
				matched = true
			}
		}
		if !matched {
			t.Errorf("bypass %q matches no registered route", pattern)
		}
	}
}

// registerRelaySignedEndpoints is the only place a signed route should be
// mounted (enroll aside, which predates it), so every route it mounts must
// have its bypass.
func TestEveryRouteRegisterRelaySignedEndpointsMountsIsBypassed(t *testing.T) {
	root := testAPIRouter(t, relaySignedEndpoints{}, false)
	routes := walkHandlerRoutes(t, root)
	if len(routes) == 0 {
		t.Fatal("registerRelaySignedEndpoints mounted nothing")
	}
	for _, r := range routes {
		if !bypassed(samplePath(r.template)) {
			t.Errorf("%s has no auth bypass; AuthMiddleware 401s it before its own signature check", routeKey(r))
		}
		if !slices.Equal(r.methods, []string{http.MethodPost}) {
			t.Errorf("%s: a signed route is POST only, since its bypass covers the whole path", routeKey(r))
		}
	}
}

// Every session route still gets AuthMiddleware's 401 with no credentials.
// A route wrongly covered by a bypass would instead reach its handler, here
// with nil dependencies, and fail below (or panic, which fails too).
func TestSessionRoutesStillRequireAuthentication(t *testing.T) {
	root := testAPIRouter(t, relaySignedEndpoints{}, true)
	checked := 0
	for _, r := range walkHandlerRoutes(t, root) {
		p := samplePath(r.template)
		if bypassed(p) {
			continue
		}
		method := http.MethodGet
		for _, m := range r.methods {
			if m != http.MethodOptions {
				method = m
				break
			}
		}
		req := httptest.NewRequest(method, p, nil)
		var match mux.RouteMatch
		if !root.Match(req, &match) || match.Route != r.r {
			continue // the "x" sample does not fit this route's own pattern
		}
		rec := httptest.NewRecorder()
		func() {
			defer func() {
				if v := recover(); v != nil {
					t.Errorf("%s %s reached its handler without credentials: %v", method, p, v)
				}
			}()
			root.ServeHTTP(rec, req)
		}()
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without credentials: got %d %q, want 401", method, p, rec.Code, rec.Body.String())
		}
		checked++
	}
	if checked < 50 {
		t.Fatalf("only %d session routes were checked; the walk is not seeing the Karst API", checked)
	}
}

// Each signed route, called with no session and a bad or missing signature,
// is answered by its own handler's rejection, not AuthMiddleware's 401. The
// bypass skips the session check only; the handler's check still decides.
func TestRelaySignedRoutesReachTheirOwnAuthentication(t *testing.T) {
	db := newDB(t)
	verifier, err := karstbilling.NewPaddleWebhookVerifier("pdl_ntfset_test_secret")
	if err != nil {
		t.Fatal(err)
	}
	billingStore, err := karstbilling.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	usageStore, err := estavelleusage.NewStore(db)
	if err != nil {
		t.Fatal(err)
	}
	root := testAPIRouter(t, relaySignedEndpoints{paddleVerifier: verifier, billing: billingStore, usage: usageStore}, true)

	id := "SAvZbeQv8q43VC04qGZLohozu3Sb1-Sf3OUMukqp-XM"
	stale := fmt.Sprintf(`{"estavelle_id":%q,"timestamp":1,"signature":""}`, id)
	for _, tc := range []struct {
		name, path, contentType, authorization, body string
		wantStatus                                   int
		wantBody                                     string
	}{
		{"enroll", "/api" + karstapi.EstavellesEnrollPath, "application/json", "Bearer not-a-real-enroll-token", "{}",
			http.StatusPreconditionFailed, "relay registry is not configured"},
		{"paddle webhook", "/api/karst/v1/webhooks/paddle", "application/json", "", "{}",
			http.StatusBadRequest, "invalid webhook signature"},
		{"telemetry", "/api/karst/v1/estavelles/" + id + "/telemetry", "application/json", "", stale,
			http.StatusForbidden, "telemetry report rejected"},
		{"roster", "/api/karst/v1/estavelles/" + id + "/roster", "application/json", "", stale,
			http.StatusForbidden, "roster request rejected"},
		{"usage batch", "/api" + estavelleusage.UploadPath, "application/octet-stream", "KarstUsage forged", "batch",
			http.StatusForbidden, "relay usage upload rejected"},
		{"credit request", "/api" + estavelleusage.CreditRequestPath, "application/json", "", "{}",
			http.StatusBadRequest, "invalid relay cap request"},
		{"credit surrender", "/api" + estavelleusage.CreditSurrenderPath + "grant/surrender", "application/json", "", "{}",
			http.StatusBadRequest, "invalid relay cap surrender"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", tc.contentType)
			if tc.authorization != "" {
				req.Header.Set("Authorization", tc.authorization)
			}
			rec := httptest.NewRecorder()
			root.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus || !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Fatalf("got %d %q, want %d containing %q", rec.Code, rec.Body.String(), tc.wantStatus, tc.wantBody)
			}
		})
	}
}
