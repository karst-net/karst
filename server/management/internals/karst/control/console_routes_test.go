// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package control_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	karstapi "github.com/netbirdio/netbird/management/internals/karst/api"
	"github.com/netbirdio/netbird/management/internals/karst/audit"
	"github.com/netbirdio/netbird/management/internals/karst/bedrock"
	"github.com/netbirdio/netbird/management/internals/karst/cplocation"
	"github.com/netbirdio/netbird/management/internals/karst/ephemeralanchor"
	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/firstrun"
	"github.com/netbirdio/netbird/management/internals/karst/grouplocation"
	"github.com/netbirdio/netbird/management/internals/karst/infraconnections"
	"github.com/netbirdio/netbird/management/internals/karst/knownevents"
	"github.com/netbirdio/netbird/management/internals/karst/locationreg"
	"github.com/netbirdio/netbird/management/internals/karst/node"
	karstpolicy "github.com/netbirdio/netbird/management/internals/karst/policy"
	"github.com/netbirdio/netbird/management/internals/karst/regionallow"
	"github.com/netbirdio/netbird/management/internals/karst/routetelemetry"
	"github.com/netbirdio/netbird/management/internals/karst/scalingmode"
	"github.com/netbirdio/netbird/management/internals/karst/tutorialmode"
	"github.com/netbirdio/netbird/management/internals/modules/meshdomain"
	meshdomainmanager "github.com/netbirdio/netbird/management/internals/modules/meshdomain/manager"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/util/crypt"
)

// Every mutating console route, driven against the real account manager, the
// real permissions manager and the real Karst stores.
//
// # Why this is separate from the handler tests
//
// The tests in karst/api drive the same routes against one-method doubles.
// They prove the handler's own logic and they are fast, and neither of those
// is the question here. This asks whether the console's writes reach a real
// database through the real authorization middleware — the middleware that
// decides from a role in a store rather than from a struct field a test set.
//
// plans/phase-5/03-control-api.md's re-baseline names this as the remaining
// control-API work: "broader real-server authorization and mutation coverage
// for every console route".
//
// # Why it walks the router
//
// The table below is checked *against the route table* — every mutating admin
// route the router serves must appear in it. A route added later without a
// case here fails this test rather than quietly shipping unexercised, which is
// the only version of "coverage for every console route" that stays true after
// the day it is written.

const (
	consoleAccountID = "bf1c8084-ba50-4ce7-9439-34653001fc3b"
	consoleAdminID   = "edafee4e-63fb-11ec-90d6-0242ac120003"
	// A role-`user` row in the same account, from upstream's own fixture. Using
	// it rather than minting a member through an IdP mock keeps this test about
	// authorization instead of about user creation.
	consoleMemberID = "f4f6d672-63fb-11ec-90d6-0242ac120003"

	// Mesh-domain fixture rows (ADR-0032), seeded by consoleRouter and
	// referenced by consoleMutations -- see the comment there for why these
	// must already exist rather than being "unknown-*" placeholders.
	consoleFixtureDomainID       = "console-domain"
	consoleFixtureDoomedDomainID = "console-domain-doomed"
	consoleFixtureBindingID      = "console-binding"

	// A device invitation, for the same reason: revoking it needs a row
	// that already exists (see the comment on consoleMutations).
	consoleFixtureInvitationID = "console-invitation"
)

type consoleCase struct {
	name   string
	method string
	// path is the route template with its parameters filled in.
	path string
	body string
	// headers the console sends. Policy writes are optimiztic-concurrency
	// controlled, so If-Match is part of the request rather than optional.
	headers map[string]string
	// want is the status an administrator should get. Not always 2xx: a
	// mutation whose precondition is absent in a fresh account still proves the
	// route reached a real store and was authorized, and pretending otherwise
	// would mean seeding Bedrock ceremonies to assert a 409.
	want []int
	// template is the mux path template this case covers, for the completeness
	// check below.
	template string
	// skipRoleChecks is set for a route whose authorization is not
	// session/role-based at all -- "enroll a relay with a token" below.
	// TestConsoleMutationsAreAuthorizedForAnAdministrator and
	// TestConsoleMutationsAreRefusedForAMember's own "every mutating route
	// is admin-usable, member-forbidden" premise does not hold for a route
	// whose entire authentication is a bearer token neither an admin nor a
	// member session has anything to do with (ADR-0045 §6's relay-enroll
	// endpoint is deliberately outside karstAuthorization -- see its own
	// doc comment). It still needs an entry here, for
	// TestEveryMutatingConsoleRouteHasRealServerCoverage.
	skipRoleChecks bool
}

func consoleMutations() []consoleCase {
	return []consoleCase{
		{
			name: "issue a device invitation", method: http.MethodPost,
			path: "/karst/v1/invitations", body: `{"name":"Laptop","groups":["console-invited"],"for_user_id":"` + consoleAdminID + `"}`,
			want: []int{http.StatusOK}, template: "/karst/v1/invitations",
		},
		{
			// Not "unknown-invitation": /karst/v1/invitations* is exempt
			// from the blanket KarstControl gate (ADR-0032, so a
			// domain-delegated admin can reach it), so a member's request
			// reaches RevokeDeviceInvitation's own existence lookup before
			// its permission check runs -- same reasoning as the mesh-domain
			// fixtures above, and an unknown id would 404 a member here
			// instead of the 403 TestConsoleMutationsAreRefusedForAMember
			// requires.
			name: "revoke a device invitation", method: http.MethodPost,
			path: "/karst/v1/invitations/" + consoleFixtureInvitationID + "/revoke", body: "",
			want: []int{http.StatusOK}, template: "/karst/v1/invitations/{id}/revoke",
		},
		{
			name: "rename a node", method: http.MethodPatch,
			path: "/karst/v1/nodes/unknown-handle", body: `{"name":"renamed"}`,
			want: []int{http.StatusNotFound}, template: "/karst/v1/nodes/{handle}",
		},
		{
			name: "delete a node", method: http.MethodDelete,
			path: "/karst/v1/nodes/unknown-handle", body: "",
			want: []int{http.StatusNotFound}, template: "/karst/v1/nodes/{handle}",
		},
		{
			name: "write the access policy", method: http.MethodPut,
			path: "/karst/v1/policy",
			body: `{"document":"{\"acls\":[{\"action\":\"accept\",\"src\":[\"*\"],\"dst\":[\"*:*\"]}]}"}`,
			// Version 0: the account has no policy yet, and that is the write
			// the console's first-run flow makes.
			headers: map[string]string{"If-Match": `"0"`},
			want:    []int{http.StatusOK}, template: "/karst/v1/policy",
		},
		{
			name: "validate a policy document", method: http.MethodPost,
			path: "/karst/v1/policy/validate", body: `{"document":"{\"acls\":[]}"}`,
			want: []int{http.StatusOK}, template: "/karst/v1/policy/validate",
		},
		{
			name: "preview a policy change", method: http.MethodPost,
			path: "/karst/v1/policy/preview", body: `{"document":"{\"acls\":[]}"}`,
			want: []int{http.StatusOK}, template: "/karst/v1/policy/preview",
		},
		{
			name: "test a policy expectation", method: http.MethodPost,
			path: "/karst/v1/policy/test",
			body: `{"document":"{\"acls\":[]}","expectations":[]}`,
			want: []int{http.StatusOK}, template: "/karst/v1/policy/test",
		},
		{
			name: "roll a policy back", method: http.MethodPost,
			path: "/karst/v1/policy/rollback/1", body: "",
			headers: map[string]string{"If-Match": `"1"`},
			// 404 when nothing has been written yet, which is the state a
			// fresh account is in and a perfectly good answer.
			want: []int{http.StatusOK, http.StatusNotFound}, template: "/karst/v1/policy/rollback/{version}",
		},
		{
			name: "write a compliance guardrail draft", method: http.MethodPut,
			path: "/karst/v1/compliance/draft",
			body: `{"requirement_sets":{},"guardrails":[],"remediation":[]}`,
			// Version 0: the account has no compliance draft yet, and that is
			// the write a first-run configuration flow would make.
			headers: map[string]string{"If-Match": `"0"`},
			want:    []int{http.StatusOK}, template: "/karst/v1/compliance/draft",
		},
		{
			name: "validate a compliance guardrail draft", method: http.MethodPost,
			path: "/karst/v1/compliance/draft/validate",
			body: `{"requirement_sets":{},"guardrails":[],"remediation":[]}`,
			want: []int{http.StatusOK}, template: "/karst/v1/compliance/draft/validate",
		},
		{
			name: "preview a compliance guardrail draft change", method: http.MethodPost,
			path: "/karst/v1/compliance/draft/preview",
			body: `{"requirement_sets":{},"guardrails":[],"remediation":[]}`,
			want: []int{http.StatusOK}, template: "/karst/v1/compliance/draft/preview",
		},
		{
			name: "test a compliance guardrail draft expectation", method: http.MethodPost,
			path: "/karst/v1/compliance/draft/test",
			body: `{"requirement_sets":{},"guardrails":[],"remediation":[]}`,
			want: []int{http.StatusOK}, template: "/karst/v1/compliance/draft/test",
		},
		{
			name: "roll a compliance guardrail draft back", method: http.MethodPost,
			path: "/karst/v1/compliance/draft/rollback/1", body: "",
			headers: map[string]string{"If-Match": `"1"`},
			// 404 when nothing has been written yet, same as the policy
			// rollback case above.
			want: []int{http.StatusOK, http.StatusNotFound}, template: "/karst/v1/compliance/draft/rollback/{version}",
		},
		{
			name: "register a relay", method: http.MethodPost,
			path: "/karst/v1/estavelles",
			body: `{"address":"198.51.100.9:443","tls_server_name":"relay.example.test","region":"eu","identity_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"}`,
			want: []int{http.StatusCreated, http.StatusOK}, template: "/karst/v1/estavelles",
		},
		{
			name: "remove a relay", method: http.MethodDelete,
			path: "/karst/v1/estavelles/unknown-relay", body: "",
			want: []int{http.StatusNoContent, http.StatusNotFound}, template: "/karst/v1/estavelles/{estavelleId}",
		},
		{
			name: "mint a relay enroll token", method: http.MethodPost,
			path: "/karst/v1/estavelles/enroll-tokens", body: `{"pool_id":"console-test-pool"}`,
			want: []int{http.StatusCreated}, template: "/karst/v1/estavelles/enroll-tokens",
		},
		{
			name: "de-enroll a relay", method: http.MethodPost,
			path: "/karst/v1/estavelles/deenroll",
			body: `{"address":"203.0.113.9:443"}`,
			want: []int{http.StatusNoContent, http.StatusNotFound}, template: "/karst/v1/estavelles/deenroll",
		},
		{
			// No real token is minted for this case (see skipRoleChecks's
			// own doc comment) -- without one, both an admin and a member
			// session get the same answer a relay with no token at all
			// would: 401. ADR-0045 §7 Phase 2 PR 4's own integration test
			// (a real driver actually minting and redeeming one of these)
			// is where this endpoint's happy path is exercised end to end.
			name: "enroll a relay with a token", method: http.MethodPost,
			path: "/karst/v1/estavelles/enroll",
			body: `{"address":"198.51.100.11:443","tls_server_name":"relay-enroll.example.test","region":"eu","identity_key":"unused"}`,
			want: []int{http.StatusUnauthorized}, template: "/karst/v1/estavelles/enroll",
			skipRoleChecks: true,
		},
		{
			name: "register an authorized location", method: http.MethodPost,
			path: "/karst/v1/locations",
			body: `{"lat":51.5072,"lon":-0.1276,"label":"London","kind":"datacenter"}`,
			want: []int{http.StatusCreated, http.StatusOK}, template: "/karst/v1/locations",
		},
		{
			name: "remove an authorized location", method: http.MethodDelete,
			path: "/karst/v1/locations/unknown-location", body: "",
			want: []int{http.StatusNoContent, http.StatusNotFound}, template: "/karst/v1/locations/{locationId}",
		},
		{
			name: "declare a gateway group's location", method: http.MethodPut,
			path: "/karst/v1/group-locations/unknown-group",
			body: `{"lat":51.5072,"lon":-0.1276,"label":"London"}`,
			want: []int{http.StatusOK}, template: "/karst/v1/group-locations/{groupId}",
		},
		{
			name: "remove a gateway group's declared location", method: http.MethodDelete,
			path: "/karst/v1/group-locations/unknown-group", body: "",
			want: []int{http.StatusNoContent, http.StatusNotFound}, template: "/karst/v1/group-locations/{groupId}",
		},
		{
			name: "allow a region", method: http.MethodPost,
			path: "/karst/v1/regions",
			body: `{"provider":"aws","region":"us-east-1"}`,
			want: []int{http.StatusCreated, http.StatusOK}, template: "/karst/v1/regions",
		},
		{
			name: "revoke a region", method: http.MethodDelete,
			path: "/karst/v1/regions/aws/unknown-region", body: "",
			want: []int{http.StatusNoContent, http.StatusNotFound}, template: "/karst/v1/regions/{provider}/{region}",
		},
		{
			name: "add an ephemeral anchor", method: http.MethodPost,
			path: "/karst/v1/ephemeral-anchors",
			body: `{"label":"aws:us-west-2-den-1a","region":"us-west-2","instance_id":"i-0123456789abcdef0","address":"10.0.0.1","port":22}`,
			want: []int{http.StatusCreated, http.StatusOK}, template: "/karst/v1/ephemeral-anchors",
		},
		{
			name: "set the ephemeral anchor duty-cycle schedule", method: http.MethodPut,
			path: "/karst/v1/ephemeral-anchors/schedule",
			body: `{"window_period_seconds":900,"duty_cycle_seconds":300}`,
			want: []int{http.StatusOK}, template: "/karst/v1/ephemeral-anchors/schedule",
		},
		{
			name: "revoke an ephemeral anchor", method: http.MethodDelete,
			path: "/karst/v1/ephemeral-anchors/unknown-label", body: "",
			want: []int{http.StatusNoContent, http.StatusNotFound}, template: "/karst/v1/ephemeral-anchors/{label}",
		},
		{
			name: "set the geo-scaling mode", method: http.MethodPut,
			path: "/karst/v1/scaling/mode", body: `{"mode":"manual"}`,
			want: []int{http.StatusOK}, template: "/karst/v1/scaling/mode",
		},
		{
			name: "declare the control plane's location", method: http.MethodPut,
			path: "/karst/v1/control-plane/location",
			body: `{"lat":37.7749,"lon":-122.4194,"label":"Control room"}`,
			want: []int{http.StatusOK}, template: "/karst/v1/control-plane/location",
		},
		{
			name: "declare Bedrock's location", method: http.MethodPut,
			path: "/karst/v1/bedrock/location",
			body: `{"lat":37.7749,"lon":-122.4194,"label":"Signer room"}`,
			want: []int{http.StatusOK}, template: "/karst/v1/bedrock/location",
		},
		{
			name: "record a known event", method: http.MethodPost,
			path: "/karst/v1/known-events",
			body: `{"label":"company all-hands","starts_at":"2026-03-01T00:00:00Z","ends_at":"2026-03-02T00:00:00Z"}`,
			want: []int{http.StatusCreated}, template: "/karst/v1/known-events",
		},
		{
			name: "remove a known event", method: http.MethodDelete,
			path: "/karst/v1/known-events/unknown-event", body: "",
			want: []int{http.StatusNoContent, http.StatusNotFound}, template: "/karst/v1/known-events/{eventId}",
		},
		{
			name: "configure an audit sink", method: http.MethodPost,
			path: "/karst/v1/audit/sinks",
			body: `{"kind":"webhook","endpoint":"https://siem.example.test/karst"}`,
			want: []int{http.StatusCreated, http.StatusOK}, template: "/karst/v1/audit/sinks",
		},
		{
			// Idempotent by design (audit.RemoveSink), so a missing id is
			// still success, unlike the relay delete above.
			name: "remove an audit sink", method: http.MethodDelete,
			path: "/karst/v1/audit/sinks/unknown-sink", body: "",
			want: []int{http.StatusNoContent}, template: "/karst/v1/audit/sinks/{sinkId}",
		},
		{
			name: "set the Bedrock mode", method: http.MethodPut,
			path: "/karst/v1/bedrock/mode", body: `{"mode":"advisory"}`,
			want: []int{http.StatusOK, http.StatusConflict}, template: "/karst/v1/bedrock/mode",
		},
		{
			name: "import a Bedrock bootstrap", method: http.MethodPost,
			path: "/karst/v1/bedrock/bootstrap/import", body: `{"payload":""}`,
			want: []int{http.StatusBadRequest}, template: "/karst/v1/bedrock/bootstrap/import",
		},
		{
			name: "export Bedrock signing requests", method: http.MethodPost,
			path: "/karst/v1/bedrock/requests/export", body: `{}`,
			// 412 until a genesis log is imported. That is the correct answer
			// for a fresh account and it is the *sibling* of the anchor export
			// below, which is how finding 66 was noticed.
			want: []int{http.StatusOK, http.StatusPreconditionFailed}, template: "/karst/v1/bedrock/requests/export",
		},
		{
			name: "import Bedrock responses", method: http.MethodPost,
			path: "/karst/v1/bedrock/responses/import", body: `{"payload":""}`,
			want: []int{http.StatusBadRequest}, template: "/karst/v1/bedrock/responses/import",
		},
		{
			name: "export an audit anchor request", method: http.MethodPost,
			path: "/karst/v1/bedrock/audit-anchor/export", body: `{}`,
			// 412, like every other missing-precondition on this surface.
			// It answered 500 before finding 66.
			want: []int{http.StatusOK, http.StatusPreconditionFailed}, template: "/karst/v1/bedrock/audit-anchor/export",
		},
		{
			name: "preview root rename", method: http.MethodPost,
			path: "/karst/v1/domains/root/rename/preview", body: `{"dns_suffix":"corp.example"}`,
			want: []int{http.StatusOK}, template: "/karst/v1/domains/root/rename/preview",
		},
		{
			name: "refuse stale root rename", method: http.MethodPost,
			path: "/karst/v1/domains/root/rename/commit", body: `{"dns_suffix":"corp.example","revision":"stale","confirm_no_aliases":true}`,
			want: []int{http.StatusPreconditionFailed}, template: "/karst/v1/domains/root/rename/commit",
		},
		// Mesh domains (ADR-0032). Deliberately exercised against fixture
		// rows that already exist (consoleFixtureDomainID,
		// consoleFixtureDoomedDomainID, consoleFixtureBindingID, seeded by
		// consoleRouter) rather than "unknown-*" placeholders: these routes
		// are exempt from the blanket KarstControl gate (see
		// karstAuthorization), so a member's request reaches the handler's
		// own store lookup before its permission check. An unknown ID would
		// 404 a member here instead of the 403
		// TestConsoleMutationsAreRefusedForAMember requires -- correct
		// per-route behavior, but the wrong fixture for proving a member is
		// refused rather than merely missing something that isn't there.
		{
			name: "create a mesh domain", method: http.MethodPost,
			path: "/karst/v1/domains", body: `{"label":"engineering"}`,
			want: []int{http.StatusOK}, template: "/karst/v1/domains",
		},
		{
			name: "delete a mesh domain", method: http.MethodDelete,
			path: "/karst/v1/domains/" + consoleFixtureDoomedDomainID, body: "",
			want: []int{http.StatusNoContent}, template: "/karst/v1/domains/{id}",
		},
		{
			name: "delegate mesh domain admin", method: http.MethodPost,
			path: "/karst/v1/domains/" + consoleFixtureDomainID + "/delegations", body: `{"user_id":"` + consoleMemberID + `"}`,
			want: []int{http.StatusOK}, template: "/karst/v1/domains/{id}/delegations",
		},
		{
			name: "revoke a mesh domain delegation", method: http.MethodDelete,
			path: "/karst/v1/domains/delegations/" + consoleFixtureBindingID, body: "",
			want: []int{http.StatusNoContent}, template: "/karst/v1/domains/delegations/{bindingId}",
		},
		{
			name: "complete first-run setup", method: http.MethodPost,
			path: "/karst/v1/firstrun/complete", body: "",
			want: []int{http.StatusOK}, template: "/karst/v1/firstrun/complete",
		},
		{
			name: "set tutorial mode", method: http.MethodPut,
			path: "/karst/v1/tutorial-mode", body: `{"enabled":false}`,
			want: []int{http.StatusOK}, template: "/karst/v1/tutorial-mode",
		},
		{
			name: "create a cloud account credential", method: http.MethodPost,
			path: "/karst/v1/cloud-accounts",
			body: `{"provider":"aws","mode":"read_only","label":"test","secret":{"access_key_id":"AKIAEXAMPLE","secret_access_key":"shh"}}`,
			want: []int{http.StatusCreated}, template: "/karst/v1/cloud-accounts",
		},
		{
			// Same "unknown-*" 404 shape as "delete a node" above: this
			// route's own CRUD round-trip is covered at the unit level in
			// infraconnections_test.go, so real-server coverage here only
			// needs to prove the route is wired and account-scoped.
			name: "delete a cloud account credential", method: http.MethodDelete,
			path: "/karst/v1/cloud-accounts/unknown-cloud-account-id", body: "",
			want: []int{http.StatusNotFound}, template: "/karst/v1/cloud-accounts/{cloudAccountId}",
		},
		{
			// Same "unknown-*" 404 shape as "delete a cloud account
			// credential" above: EnableLocalZone's own mode/provider gating
			// and the real AWS call it makes are covered at the unit level
			// (infraconnections' aws_test.go), so real-server coverage here
			// only needs to prove the route is wired and account-scoped --
			// Store.get (ErrNotFound) runs, and this never reaches AWS,
			// before EnableLocalZone's own gating would.
			name: "enable an AWS local zone", method: http.MethodPost,
			path: "/karst/v1/cloud-accounts/unknown-cloud-account-id/regions/us-east-1-bos-1/enable",
			body: `{"parent_region":"us-east-1"}`,
			want: []int{http.StatusNotFound}, template: "/karst/v1/cloud-accounts/{cloudAccountId}/regions/{code}/enable",
		},
		{
			// The generalized sibling of "create a cloud account
			// credential" above -- proves /infrastructure-connections is
			// wired and accepts a kubernetes-typed connection, which the
			// legacy /cloud-accounts route refuses. Deep CRUD coverage
			// (including a real discover call) stays at the unit level in
			// infraconnections_test.go/kubernetes_test.go.
			name: "create an infrastructure connection", method: http.MethodPost,
			path: "/karst/v1/infrastructure-connections",
			body: `{"type":"kubernetes","mode":"read_only","label":"test","secret":{"kubeconfig":"apiVersion: v1\nkind: Config\ncurrent-context: test\nclusters:\n- name: c\n  cluster:\n    server: https://127.0.0.1:1\nusers:\n- name: u\n  user:\n    token: fake\ncontexts:\n- name: test\n  context:\n    cluster: c\n    user: u\n"}}`,
			want: []int{http.StatusCreated}, template: "/karst/v1/infrastructure-connections",
		},
		{
			// Same "unknown-*" 404 shape as the legacy delete case above.
			name: "delete an infrastructure connection", method: http.MethodDelete,
			path: "/karst/v1/infrastructure-connections/unknown-connection-id", body: "",
			want: []int{http.StatusNotFound}, template: "/karst/v1/infrastructure-connections/{connectionId}",
		},
		{
			// ADR-0045's 2026-11-04 addendum. Same "unknown-*" 404 shape as
			// the cases above: proves the route is wired and account-scoped;
			// deep coverage (type/mode gating, the actual field round trip)
			// stays at the unit level in infraconnections_test.go.
			name: "update an infrastructure connection's AWS launch defaults", method: http.MethodPut,
			path: "/karst/v1/infrastructure-connections/unknown-connection-id/launch-defaults",
			body: `{"region":"us-east-1","ami_id":"ami-0123456789abcdef0","instance_type":"t3.micro","subnet_id":"subnet-0123456789abcdef0","security_group_ids":["sg-0123456789abcdef0"]}`,
			want: []int{http.StatusNotFound}, template: "/karst/v1/infrastructure-connections/{connectionId}/launch-defaults",
		},
		{
			// ADR-0067's Nomad analog of the AWS launch-defaults case
			// above -- same "unknown-*" 404 shape and same division of
			// coverage (deep gating stays at the unit level in
			// infraconnections_test.go).
			name: "update an infrastructure connection's Nomad launch defaults", method: http.MethodPut,
			path: "/karst/v1/infrastructure-connections/unknown-connection-id/nomad-launch-defaults",
			body: `{"job_id":"karst-relay","datacenter":"dc1"}`,
			want: []int{http.StatusNotFound}, template: "/karst/v1/infrastructure-connections/{connectionId}/nomad-launch-defaults",
		},
		{
			// ADR-0067's Kubernetes analog of the AWS/Nomad launch-defaults
			// cases above -- same "unknown-*" 404 shape and same division of
			// coverage (deep gating stays at the unit level in
			// infraconnections_test.go).
			name: "update an infrastructure connection's Kubernetes launch defaults", method: http.MethodPut,
			path: "/karst/v1/infrastructure-connections/unknown-connection-id/kubernetes-launch-defaults",
			body: `{"namespace":"default","image":"ghcr.io/karst-net/karst-relay:dev","cpu":"250m","memory":"256Mi"}`,
			want: []int{http.StatusNotFound}, template: "/karst/v1/infrastructure-connections/{connectionId}/kubernetes-launch-defaults",
		},
		{
			// GitHub issue #527's Azure analog of the cases above.
			name: "update an infrastructure connection's Azure launch defaults", method: http.MethodPut,
			path: "/karst/v1/infrastructure-connections/unknown-connection-id/azure-launch-defaults",
			body: `{"resource_group":"karst","location":"eastus","vm_size":"Standard_B1s","subnet_id":"/subscriptions/s/resourceGroups/karst/providers/Microsoft.Network/virtualNetworks/v/subnets/default"}`,
			want: []int{http.StatusNotFound}, template: "/karst/v1/infrastructure-connections/{connectionId}/azure-launch-defaults",
		},
		{
			// GitHub issue #528's GCP analog.
			name: "update an infrastructure connection's GCP launch defaults", method: http.MethodPut,
			path: "/karst/v1/infrastructure-connections/unknown-connection-id/gcp-launch-defaults",
			body: `{"zone":"us-central1-a","machine_type":"e2-small"}`,
			want: []int{http.StatusNotFound}, template: "/karst/v1/infrastructure-connections/{connectionId}/gcp-launch-defaults",
		},
		{
			// ADR-0072: an AWS connection's placements -- same "unknown-*"
			// 404 shape; placement rules are covered in infraconnections'
			// placement_test.go.
			name: "add an infrastructure connection placement", method: http.MethodPost,
			path: "/karst/v1/infrastructure-connections/unknown-connection-id/placements",
			body: `{"region":"us-west-2","cluster_arn":"c","execution_role_arn":"r","cpu":"256","memory":"512","log_group":"l","subnet_id":"subnet-1","security_group_ids":["sg-1"],"compute_type":"ec2","ec2_capacity_provider":"asg"}`,
			want: []int{http.StatusNotFound}, template: "/karst/v1/infrastructure-connections/{connectionId}/placements",
		},
		{
			name: "remove an infrastructure connection placement", method: http.MethodDelete,
			path: "/karst/v1/infrastructure-connections/unknown-connection-id/placements/us-west-2",
			want: []int{http.StatusNotFound}, template: "/karst/v1/infrastructure-connections/{connectionId}/placements/{location}",
		},
		{
			// ADR-0077/issue #561: an approved-image registry entry --
			// same "unknown-*" 404 shape as the placement cases above;
			// registry rules are covered in infraconnections'
			// approvedimages_test.go.
			name: "approve an infrastructure connection image", method: http.MethodPost,
			path: "/karst/v1/infrastructure-connections/unknown-connection-id/approved-images",
			body: `{"image":"ghcr.io/karst-net/karst-estavelle:v1.4.0","label":"v1.4.0"}`,
			want: []int{http.StatusNotFound}, template: "/karst/v1/infrastructure-connections/{connectionId}/approved-images",
		},
		{
			name: "retire an infrastructure connection approved image", method: http.MethodDelete,
			path: "/karst/v1/infrastructure-connections/unknown-connection-id/approved-images/unknown-image-id",
			want: []int{http.StatusNotFound}, template: "/karst/v1/infrastructure-connections/{connectionId}/approved-images/{imageId}",
		},
	}
}

// consoleRouter wires the API the way bootstrap does: real account manager,
// real permissions manager, real Karst stores. The only fake is the clock.
func consoleRouter(t *testing.T) *mux.Router {
	t.Helper()
	am, s, _ := realAccountManager(t)
	if err := s.CreateGroup(context.Background(), &types.Group{ID: "console-invited", AccountID: consoleAccountID, Name: "Invited devices", Issued: "api"}); err != nil {
		t.Fatalf("invitation group: %v", err)
	}
	if err := s.CreateDomain(context.Background(), &meshdomain.Domain{ID: consoleFixtureDomainID, AccountID: consoleAccountID, Label: consoleFixtureDomainID, Path: consoleFixtureDomainID}); err != nil {
		t.Fatalf("fixture domain: %v", err)
	}
	if err := s.CreateDomain(context.Background(), &meshdomain.Domain{ID: consoleFixtureDoomedDomainID, AccountID: consoleAccountID, Label: consoleFixtureDoomedDomainID, Path: consoleFixtureDoomedDomainID}); err != nil {
		t.Fatalf("fixture doomed domain: %v", err)
	}
	// Deliberately bound to the admin identity, not consoleMemberID: this
	// fixture exists so a delete/revoke case has a real row to act on (see
	// the comment on consoleMutations), not to give the ordinary member any
	// standing of their own -- that would make
	// TestConsoleMutationsAreRefusedForAMember pass by accident, for the
	// wrong reason (a real delegation) instead of proving an undelegated
	// member is refused.
	if err := s.CreateDomainRoleBinding(context.Background(), &meshdomain.DomainRoleBinding{ID: consoleFixtureBindingID, AccountID: consoleAccountID, DomainID: consoleFixtureDomainID, DomainPath: consoleFixtureDomainID, UserID: consoleAdminID}); err != nil {
		t.Fatalf("fixture domain binding: %v", err)
	}
	expiresAt := time.Now().UTC().Add(24 * time.Hour)
	if err := s.SaveSetupKey(context.Background(), &types.SetupKey{
		Id: consoleFixtureInvitationID, AccountID: consoleAccountID, InvitationIssuerID: consoleAdminID,
		Key: "console-invitation-fixture-secret", KeySecret: "cnsl", Name: "console-fixture-device",
		Type: types.SetupKeyOneOff, UsageLimit: 1, AutoGroups: []string{"console-invited"},
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(), ExpiresAt: &expiresAt,
	}); err != nil {
		t.Fatalf("fixture invitation: %v", err)
	}

	// A private DSN per test: the shared in-memory name is process-wide, and a
	// policy row left by one test changes the version another test rolls back
	// to.
	db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:karstconsole%d?mode=memory&cache=shared", t.Name()[len(t.Name())-1])),
		&gorm.Config{Logger: logger.Discard})
	if err != nil {
		t.Fatalf("karst db: %v", err)
	}
	for _, table := range []string{
		"karst_node_identities", "karst_device_sessions", "karst_policy_versions",
		"karst_compliance_draft_versions",
		"karst_relays", "karst_audit_entries", "karst_audit_sinks",
		"karst_locations", "karst_group_locations", "karst_control_plane_location",
		"karst_allowed_regions", "karst_ephemeral_anchors", "karst_ephemeral_anchor_schedule",
		"karst_ephemeral_anchor_rtt_histogram", "karst_route_telemetry",
	} {
		_ = db.Exec("DROP TABLE IF EXISTS " + table).Error
	}

	nodes, err := node.NewStore(db)
	if err != nil {
		t.Fatalf("node store: %v", err)
	}
	auditLog, err := audit.New(db)
	if err != nil {
		t.Fatalf("audit log: %v", err)
	}
	policyStore, err := karstpolicy.NewStore(db)
	if err != nil {
		t.Fatalf("policy store: %v", err)
	}
	complianceDraftStore, err := karstpolicy.NewComplianceDraftStore(db)
	if err != nil {
		t.Fatalf("compliance draft store: %v", err)
	}
	relayStore, err := estavellereg.NewStore(db)
	if err != nil {
		t.Fatalf("relay store: %v", err)
	}
	bedrockStore, err := bedrock.NewStore(db)
	if err != nil {
		t.Fatalf("bedrock store: %v", err)
	}
	bedrockLog, err := bedrock.NewLog(db)
	if err != nil {
		t.Fatalf("bedrock log: %v", err)
	}
	knownEventsStore, err := knownevents.NewStore(db)
	if err != nil {
		t.Fatalf("known events store: %v", err)
	}
	locationStore, err := locationreg.NewStore(db)
	if err != nil {
		t.Fatalf("location registry: %v", err)
	}
	groupLocationStore, err := grouplocation.NewStore(db)
	if err != nil {
		t.Fatalf("group location store: %v", err)
	}
	controlPlaneLocationStore, err := cplocation.NewStore(db)
	if err != nil {
		t.Fatalf("control plane location store: %v", err)
	}
	regionAllowStore, err := regionallow.NewStore(db)
	if err != nil {
		t.Fatalf("region allowlist store: %v", err)
	}
	ephemeralAnchorStore, err := ephemeralanchor.NewStore(db)
	if err != nil {
		t.Fatalf("ephemeral anchor store: %v", err)
	}
	routeTelemetryStore, err := routetelemetry.NewStore(db)
	if err != nil {
		t.Fatalf("route telemetry store: %v", err)
	}
	scalingModeStore, err := scalingmode.NewStore(db)
	if err != nil {
		t.Fatalf("scaling mode store: %v", err)
	}
	firstRunStore, err := firstrun.NewStore(db)
	if err != nil {
		t.Fatalf("first-run store: %v", err)
	}
	tutorialModeStore, err := tutorialmode.NewStore(db)
	if err != nil {
		t.Fatalf("tutorial mode store: %v", err)
	}
	infraConnectionKey, err := crypt.GenerateKey()
	if err != nil {
		t.Fatalf("infra connection key: %v", err)
	}
	infraConnectionEncrypt, err := crypt.NewFieldEncrypt(infraConnectionKey)
	if err != nil {
		t.Fatalf("infra connection field encrypt: %v", err)
	}
	infraConnectionStore, err := infraconnections.NewStore(db, infraConnectionEncrypt)
	if err != nil {
		t.Fatalf("infra connection store: %v", err)
	}

	permissionsManager := permissions.NewManager(s)
	domainManager := meshdomainmanager.NewManager(s, am, permissionsManager)

	// The fixture account operates the deployment, so its administrator may
	// also change the deployment-wide settings (regions, ephemeral anchors,
	// scaling mode). A tenant admin's refusal is covered in
	// karstapi's operator_test.go.
	karstapi.SetOperatorAccounts([]string{consoleAccountID})
	t.Cleanup(func() { karstapi.SetOperatorAccounts(nil) })

	router := mux.NewRouter()
	karstapi.RegisterEndpoints(nodes, am, am, auditLog, policyStore, relayStore,
		bedrockStore, bedrockLog, am, permissionsManager, domainManager, nil, nil, "", knownEventsStore,
		locationStore, groupLocationStore, controlPlaneLocationStore, am, regionAllowStore, ephemeralAnchorStore, routeTelemetryStore, scalingModeStore, firstRunStore, tutorialModeStore, infraConnectionStore, nodes, nil, complianceDraftStore, router)
	return router
}

func consoleRequest(t *testing.T, router *mux.Router, userID string, c consoleCase) *httptest.ResponseRecorder {
	t.Helper()
	var body *strings.Reader
	if c.body == "" {
		body = strings.NewReader("")
	} else {
		body = strings.NewReader(c.body)
	}
	req := httptest.NewRequest(c.method, c.path, body)
	req.Header.Set("content-type", "application/json")
	for name, value := range c.headers {
		req.Header.Set(name, value)
	}
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: consoleAccountID, UserId: userID})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	return response
}

// An administrator's writes reach the real stack and are authorized by it.
func TestConsoleMutationsAreAuthorizedForAnAdministrator(t *testing.T) {
	router := consoleRouter(t)
	for _, c := range consoleMutations() {
		t.Run(c.name, func(t *testing.T) {
			if c.skipRoleChecks {
				t.Skip("not a role/session-authorized route -- see consoleCase.skipRoleChecks")
			}
			response := consoleRequest(t, router, consoleAdminID, c)
			// The assertion that matters is that it is *not* a refusal. A
			// route that 403s here is one the real permissions manager
			// declines for an administrator, which is a broken console
			// whatever the handler's own tests say.
			if response.Code == http.StatusForbidden || response.Code == http.StatusUnauthorized {
				t.Fatalf("an administrator was refused: %s %s -> %d %s",
					c.method, c.path, response.Code, response.Body.String())
			}
			for _, want := range c.want {
				if response.Code == want {
					return
				}
			}
			t.Fatalf("%s %s -> %d (want one of %v) %s",
				c.method, c.path, response.Code, c.want, response.Body.String())
		})
	}
}

// The same routes, as a member of the same account. This is the half that
// needs the real permissions manager: the role comes out of the store.
func TestConsoleMutationsAreRefusedForAMember(t *testing.T) {
	router := consoleRouter(t)
	for _, c := range consoleMutations() {
		t.Run(c.name, func(t *testing.T) {
			if c.skipRoleChecks {
				t.Skip("not a role/session-authorized route -- see consoleCase.skipRoleChecks")
			}
			response := consoleRequest(t, router, consoleMemberID, c)
			if response.Code != http.StatusForbidden {
				t.Fatalf("a member was not refused: %s %s -> %d %s",
					c.method, c.path, response.Code, response.Body.String())
			}
		})
	}
}

// The gate that keeps the two tests above honest as the surface grows.
func TestEveryMutatingConsoleRouteHasRealServerCoverage(t *testing.T) {
	covered := make(map[string]struct{})
	for _, c := range consoleMutations() {
		covered[c.method+" "+c.template] = struct{}{}
	}

	router := consoleRouter(t)
	var missing []string
	err := router.Walk(func(route *mux.Route, _ *mux.Router, _ []*mux.Route) error {
		template, err := route.GetPathTemplate()
		if err != nil || !strings.HasPrefix(template, "/karst/v1/") || strings.HasPrefix(template, "/karst/v1/me/") {
			return nil
		}
		methods, err := route.GetMethods()
		if err != nil {
			return nil // the subrouter prefix itself carries no methods
		}
		for _, method := range methods {
			// GET is read-only and covered by the role matrix and the
			// no-secrets scan; OPTIONS is CORS.
			if method == http.MethodGet || method == http.MethodOptions {
				continue
			}
			if _, ok := covered[method+" "+template]; !ok {
				missing = append(missing, method+" "+template)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
	if len(missing) > 0 {
		t.Fatalf("mutating console routes with no real-server coverage:\n  %s\n"+
			"Add a case to consoleMutations().", strings.Join(missing, "\n  "))
	}
}
