// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package audit_test

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/karst/audit"
	"github.com/netbirdio/netbird/management/internals/karst/egress"
)

var testEntry = audit.Entry{Seq: 1, CreatedAt: time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC), Actor: "admin", Action: "karst.post", Target: "audit/sinks", Hash: "head"}

// netip.Addr.IsGlobalUnicast is true for RFC 1918 and CGNAT space, which is
// what the old check used, so these all used to be accepted.
func TestAddSinkRefusesLiteralPrivateAddresses(t *testing.T) {
	l, _ := newLog(t)
	ctx := audit.WithAccount(context.Background(), "account-a")
	for _, endpoint := range []string{
		"https://10.0.0.5/ingest",
		"https://192.168.1.10/ingest",
		"https://100.64.0.1/ingest", // Karst's default overlay pool
		"https://169.254.169.254/latest/meta-data/",
		"https://[fd00::1]/ingest",
		"https://[::ffff:127.0.0.1]/ingest",
		"tls://172.16.0.9:6514",
	} {
		kind := "webhook"
		if endpoint[:4] == "tls:" {
			kind = "syslog"
		}
		_, err := l.AddSink(ctx, kind, endpoint)
		require.Error(t, err, endpoint)
	}
	_, err := l.AddSink(ctx, "webhook", "https://93.184.216.34/ingest")
	require.NoError(t, err)
}

func TestAddSinkAcceptsAnOperatorAllowedPrivateAddress(t *testing.T) {
	l, _ := newLog(t)
	policy, err := egress.ParseAllowPrivate("10.0.0.0/24")
	require.NoError(t, err)
	l.SetEgressPolicy(policy)
	ctx := audit.WithAccount(context.Background(), "account-a")
	_, err = l.AddSink(ctx, "syslog", "tls://10.0.0.5:6514")
	require.NoError(t, err)
	_, err = l.AddSink(ctx, "syslog", "tls://10.0.1.5:6514")
	require.Error(t, err)
}

// A hostname passes AddSink; the production transport must still refuse it
// when it resolves somewhere private. localhost resolves to loopback from
// the hosts file, so this needs no DNS.
func TestProductionTransportRefusesAHostnameThatResolvesPrivate(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	_, port, _ := net.SplitHostPort(listener.Addr().String())

	transport := audit.NewTransport(nil)
	err = transport.Deliver(context.Background(), audit.Sink{Kind: "webhook", Endpoint: "https://localhost:" + port + "/ingest"}, testEntry)
	require.ErrorIs(t, err, egress.ErrBlocked)
	require.NotContains(t, err.Error(), "127.0.0.1")

	err = transport.Deliver(context.Background(), audit.Sink{Kind: "syslog", Endpoint: "tls://localhost:" + port}, testEntry)
	require.ErrorIs(t, err, egress.ErrBlocked)
	require.NotContains(t, err.Error(), "127.0.0.1")
}

func TestProductionTransportRefusesPlainHTTPWebhooks(t *testing.T) {
	err := audit.NewTransport(nil).Deliver(context.Background(), audit.Sink{Kind: "webhook", Endpoint: "http://93.184.216.34/ingest"}, testEntry)
	require.ErrorIs(t, err, egress.ErrNotHTTPS)
}

// The receiver's body is not the tenant's to read: the endpoint may be a
// service that answers anything, and the error is stored as last_error.
func TestWebhookErrorDoesNotCarryTheResponseBody(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("internal-only: db password hunter2"))
	}))
	defer server.Close()
	err := (&audit.Transport{HTTPClient: guardedClientFor(t, server)}).Deliver(context.Background(), audit.Sink{Kind: "webhook", Endpoint: server.URL + "/ingest"}, testEntry)
	require.Error(t, err)
	require.Contains(t, err.Error(), "403")
	require.NotContains(t, err.Error(), "hunter2")
}

func TestWebhookDoesNotFollowRedirects(t *testing.T) {
	redirected := make(chan struct{}, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal" {
			redirected <- struct{}{}
			return
		}
		http.Redirect(w, r, "/internal", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	err := (&audit.Transport{HTTPClient: guardedClientFor(t, server)}).Deliver(context.Background(), audit.Sink{Kind: "webhook", Endpoint: server.URL + "/ingest"}, testEntry)
	require.ErrorContains(t, err, "307")
	select {
	case <-redirected:
		t.Fatal("the webhook followed the redirect")
	default:
	}
}

// guardedClientFor is the client NewTransport builds, with loopback allowed
// and the test server's certificate trusted, so the HTTP behavior under
// test is the production client's.
func guardedClientFor(t *testing.T, server *httptest.Server) *http.Client {
	t.Helper()
	policy, err := egress.ParseAllowPrivate("127.0.0.1")
	require.NoError(t, err)
	tlsConfig := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	tlsConfig.MinVersion = tls.VersionTLS12
	return policy.HTTPClient(tlsConfig, 5*time.Second)
}
