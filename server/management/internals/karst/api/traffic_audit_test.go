// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/karst/audit"
	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/trafficaudit"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/management/server/permissions/roles"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
)

// rolePermissions resolves the module it is asked about the way the real
// manager does, which scanPermissions deliberately does not.
type rolePermissions struct{ scanPermissions }

func (p rolePermissions) ValidateUserPermissions(ctx context.Context, account, _ string, module modules.Module, operation operations.Operation) (bool, context.Context, error) {
	return permissions.NewManager(nil).ValidateRoleModuleAccess(ctx, account, roles.RolesMap[p.role], module, operation), ctx, nil
}

type trafficAuditStub struct {
	account  string
	queries  int
	failFrom int
	dnsName  string
	last     trafficaudit.Query
}

func (s *trafficAuditStub) Normalize(q trafficaudit.Query) (trafficaudit.Query, error) {
	if !q.End.After(q.Start) {
		return q, trafficaudit.ErrQuery
	}
	return q, nil
}

func (s *trafficAuditStub) List(_ context.Context, q trafficaudit.Query) ([]trafficaudit.Sample, string, error) {
	s.account = q.AccountID
	s.last = q
	s.queries++
	if s.failFrom != 0 && s.queries >= s.failFrom {
		return nil, "", errors.New("database is down")
	}
	sample := trafficaudit.Sample{
		ID: 987654, Kind: trafficaudit.KindEstavelleUsage, ReporterID: "relay", SourceNodeID: "+node=",
		BytesIn: 1 << 60, BytesOut: 2, WindowStart: q.Start, WindowEnd: q.End, ReceivedAt: q.End,
	}
	if q.Cursor == "" {
		return []trafficaudit.Sample{sample}, "1.1", nil
	}
	sample.Kind, sample.DestinationIP, sample.DestinationPort, sample.Protocol = trafficaudit.KindAvenExitFlow, "10.0.0.5", 443, 6
	sample.SNIHost = "a.example"
	if s.dnsName != "" {
		sample.Kind, sample.DestinationPort, sample.Protocol, sample.SNIHost = trafficaudit.KindAvenSubnetFlow, 53, 17, ""
		sample.DNSName = s.dnsName
	}
	sample.FirstSeen, sample.LastSeen = &q.Start, &q.End
	return []trafficaudit.Sample{sample}, "", nil
}

func (s *trafficAuditStub) Coverage(_ context.Context, q trafficaudit.Query, registered []string) ([]trafficaudit.Coverage, error) {
	return []trafficaudit.Coverage{
		{Reporter: trafficaudit.Reporter{Type: trafficaudit.Estavelle, ID: registered[0]}, FirstWindowStart: &q.Start, LastWindowEnd: &q.End, Gaps: []trafficaudit.Gap{{Start: q.Start, End: q.End, Reasons: []string{"clock"}}}},
		{Reporter: trafficaudit.Reporter{Type: trafficaudit.Aven, ID: "silent"}},
	}, nil
}

type registeredStub struct{}

func (registeredStub) List(context.Context) ([]estavellereg.StoredEstavelle, error) {
	return []estavellereg.StoredEstavelle{{ID: "relay"}}, nil
}

type trafficAuditLog struct {
	scanAudit
	entries []string
	err     error
}

func (a *trafficAuditLog) Append(_ context.Context, userID, action, _, detail string) (*audit.Entry, error) {
	if a.err != nil {
		return nil, a.err
	}
	a.entries = append(a.entries, userID+" "+action+" "+detail)
	return &audit.Entry{}, nil
}

const trafficAuditPeriod = "start=2026-10-01T00:00:00Z&end=2026-10-02T00:00:00Z"

func getTrafficAudit(role types.UserRole, store *trafficAuditStub, auditLog auditReader, path string) *httptest.ResponseRecorder {
	router := mux.NewRouter()
	RegisterTrafficAuditEndpoints(router, rolePermissions{scanPermissions{role: role}}, store, registeredStub{}, auditLog)
	req := httptest.NewRequest(http.MethodGet, "/karst/v1/traffic-audit"+path, nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: "account-1", UserId: "viewer"})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	return response
}

func TestOnlyOwnersAndAdminsReadTrafficAudit(t *testing.T) {
	for role := range roles.RolesMap {
		for _, path := range []string{"?" + trafficAuditPeriod, "/export?format=csv&" + trafficAuditPeriod} {
			t.Run(string(role)+path, func(t *testing.T) {
				store, auditLog := &trafficAuditStub{}, &trafficAuditLog{}
				response := getTrafficAudit(role, store, auditLog, path)
				require.Equal(t, "no-store", response.Header().Get("Cache-Control"))
				if role == types.UserRoleOwner || role == types.UserRoleAdmin {
					require.Equal(t, http.StatusOK, response.Code, response.Body.String())
					require.Equal(t, "account-1", store.account)
					require.Len(t, auditLog.entries, 1)
				} else {
					require.Equal(t, http.StatusForbidden, response.Code)
					require.Zero(t, store.queries)
					require.Empty(t, auditLog.entries)
				}
			})
		}
	}
}

func TestTrafficAuditListIsDescribedByTheSpecAndRecorded(t *testing.T) {
	auditLog := &trafficAuditLog{}
	response := getTrafficAudit(types.UserRoleOwner, &trafficAuditStub{}, auditLog, "?account=other&reporter_id=relay&"+trafficAuditPeriod)
	require.Equal(t, http.StatusOK, response.Code)
	require.NotContains(t, response.Body.String(), "987654", "row IDs are shared by all accounts")
	var body map[string]any
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
	spec := loadKarstOpenAPISchemas(t)
	schema := responseSchema(spec, "/traffic-audit", "GET", "200")
	assertDeclaredResponseFields(t, spec, schema, body, "traffic audit")
	records := body["records"].([]any)
	require.Equal(t, "estavelle", records[0].(map[string]any)["reporter_type"])
	require.Equal(t, "aven", body["reporters"].([]any)[1].(map[string]any)["reporter_type"])
	require.Equal(t, "1152921504606846976", records[0].(map[string]any)["bytes_in"])
	require.Equal(t, "1.1", body["next_cursor"])
	require.Equal(t, []string{`viewer traffic_audit.query start=2026-10-01T00:00:00Z end=2026-10-02T00:00:00Z node_id="" reporter_id="relay" kind="" destination_ip="" destination_port=0 sni_host="" dns_name=""`}, auditLog.entries)
	require.NotContains(t, records[0], "destination_ip", "a usage record has no destination")

	response = getTrafficAudit(types.UserRoleOwner, &trafficAuditStub{}, auditLog, "?cursor=1.1&kind=aven_exit_flow&destination_ip=::ffff:10.0.0.5&destination_port=443&sni_host=A.example.&"+trafficAuditPeriod)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	body = nil
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
	assertDeclaredResponseFields(t, spec, schema, body, "traffic audit")
	record := body["records"].([]any)[0].(map[string]any)
	require.Equal(t, "10.0.0.5", record["destination_ip"])
	require.EqualValues(t, 443, record["destination_port"])
	require.Equal(t, "a.example", record["sni_host"])
	require.Equal(t, "2026-10-01T00:00:00Z", record["first_seen"])
	require.Contains(t, auditLog.entries[1], `kind="aven_exit_flow" destination_ip="10.0.0.5" destination_port=443 sni_host="a.example" dns_name=""`)

	stub := &trafficAuditStub{dnsName: "payroll.internal"}
	response = getTrafficAudit(types.UserRoleOwner, stub, auditLog, "?cursor=1.1&dns_name=Payroll.Internal.&"+trafficAuditPeriod)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	body = nil
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body))
	assertDeclaredResponseFields(t, spec, schema, body, "traffic audit")
	require.Equal(t, "payroll.internal", body["records"].([]any)[0].(map[string]any)["dns_name"])
	require.Equal(t, "payroll.internal", stub.last.DNSName)
	require.Contains(t, auditLog.entries[2], `dns_name="payroll.internal"`)
}

func TestTrafficAuditExportsEveryPage(t *testing.T) {
	auditLog := &trafficAuditLog{}
	response := getTrafficAudit(types.UserRoleOwner, &trafficAuditStub{}, auditLog, "/export?format=json&"+trafficAuditPeriod)
	require.Equal(t, http.StatusOK, response.Code)
	var body struct{ Records, Reporters []map[string]any }
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &body), response.Body.String())
	require.Len(t, body.Records, 2)
	require.Len(t, body.Reporters, 2)

	response = getTrafficAudit(types.UserRoleOwner, &trafficAuditStub{}, auditLog, "/export?format=csv&"+trafficAuditPeriod)
	require.Equal(t, "text/csv; charset=utf-8", response.Header().Get("Content-Type"))
	rows, err := csv.NewReader(response.Body).ReadAll()
	require.NoError(t, err)
	require.Len(t, rows, 3)
	require.Equal(t, "+node=", rows[1][3])
	require.Equal(t, []string{"", "", "", "", "", "", ""}, rows[1][9:])
	require.Equal(t, []string{"10.0.0.5", "443", "6", "2026-10-01T00:00:00Z", "2026-10-02T00:00:00Z", "a.example", ""}, rows[2][9:])
	require.Len(t, auditLog.entries, 2)
	require.True(t, strings.HasSuffix(auditLog.entries[1], "format=csv"))
}

func TestAnInterruptedTrafficAuditExportDoesNotLookComplete(t *testing.T) {
	require.PanicsWithValue(t, http.ErrAbortHandler, func() {
		getTrafficAudit(types.UserRoleOwner, &trafficAuditStub{failFrom: 2}, &trafficAuditLog{}, "/export?format=csv&"+trafficAuditPeriod)
	})
	response := getTrafficAudit(types.UserRoleOwner, &trafficAuditStub{failFrom: 1}, &trafficAuditLog{}, "/export?format=csv&"+trafficAuditPeriod)
	require.Equal(t, http.StatusInternalServerError, response.Code)
}

func TestATrafficAuditReadThatCannotBeRecordedIsRefused(t *testing.T) {
	for _, path := range []string{"?" + trafficAuditPeriod, "/export?format=json&" + trafficAuditPeriod} {
		response := getTrafficAudit(types.UserRoleOwner, &trafficAuditStub{}, &trafficAuditLog{err: errors.New("full")}, path)
		require.Equal(t, http.StatusInternalServerError, response.Code)
		require.NotContains(t, response.Body.String(), "+node=")
	}
}

func TestTrafficAuditRejectsBadQueries(t *testing.T) {
	for _, path := range []string{"", "?start=x&end=y", "?start=2026-10-02T00:00:00Z&end=2026-10-01T00:00:00Z", "?limit=0&" + trafficAuditPeriod, "?limit=1001&" + trafficAuditPeriod, "/export?" + trafficAuditPeriod, "?kind=dns&" + trafficAuditPeriod, "?destination_ip=10.0.0.0/8&" + trafficAuditPeriod, "?destination_port=0&" + trafficAuditPeriod, "?destination_port=65536&" + trafficAuditPeriod} {
		response := getTrafficAudit(types.UserRoleOwner, &trafficAuditStub{}, &trafficAuditLog{}, path)
		require.Equal(t, http.StatusUnprocessableEntity, response.Code, path)
	}
}
