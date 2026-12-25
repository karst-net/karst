// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraconnections

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/netbirdio/netbird/management/internals/karst/egress"
)

func TestValidateNomadSecretRequiresAPlainHTTPSAddress(t *testing.T) {
	for _, address := range []string{
		"http://nomad.example:4646",
		"nomad.example:4646",
		"https://user:pass@nomad.example:4646",
		"https://nomad.example:4646/v1",
		"https://nomad.example:4646?region=x",
		"unix:///var/run/nomad.sock",
	} {
		secret, _ := json.Marshal(nomadSecret{Address: address})
		if err := validateNomadSecret(secret); err == nil {
			t.Errorf("%q: want an error", address)
		}
	}
	secret, _ := json.Marshal(nomadSecret{Address: "https://nomad.example:4646/"})
	if err := validateNomadSecret(secret); err != nil {
		t.Fatalf("trailing slash: %v", err)
	}
}

// nomadTestServer is a TLS server standing in for Nomad's HTTP API, with a
// secret that trusts its certificate through ca_cert.
func nomadTestServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	secret, _ := json.Marshal(nomadSecret{Address: server.URL, Token: "tenant-token", CACert: string(certPEM)})
	return server, string(secret)
}

func nomadAPI(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/v1/status/leader":
		_, _ = w.Write([]byte(`"10.0.0.1:4647"`))
	case "/v1/nodes":
		_, _ = w.Write([]byte(`[{"ID":"a","Datacenter":"dc1"},{"ID":"b","Datacenter":"dc1"},{"ID":"c","Datacenter":"dc2"}]`))
	default:
		http.NotFound(w, r)
	}
}

func TestDiscoverNomadRefusesAPrivateAddressByDefault(t *testing.T) {
	var reached bool
	_, secret := nomadTestServer(t, func(w http.ResponseWriter, r *http.Request) { reached = true })
	_, err := discoverNomad(context.Background(), secret, nil)
	if !errors.Is(err, egress.ErrBlocked) {
		t.Fatalf("got %v, want egress.ErrBlocked", err)
	}
	if reached {
		t.Fatal("the request reached the loopback server")
	}
}

func TestDiscoverNomadRefusesAHostnameThatResolvesPrivate(t *testing.T) {
	server, _ := nomadTestServer(t, func(w http.ResponseWriter, r *http.Request) {})
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	secret, _ := json.Marshal(nomadSecret{Address: "https://localhost:" + port})
	if err := validateNomadSecret(secret); err != nil {
		t.Fatalf("validate: %v", err)
	}
	_, err := discoverNomad(context.Background(), string(secret), nil)
	if !errors.Is(err, egress.ErrBlocked) {
		t.Fatalf("got %v, want egress.ErrBlocked", err)
	}
	if strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "::1") {
		t.Fatalf("error %q names the resolved address", err)
	}
}

func TestDiscoverNomadRefusesAPlainHTTPAddressSavedBeforeValidation(t *testing.T) {
	_, err := discoverNomad(context.Background(), `{"address":"http://93.184.216.34:4646"}`, nil)
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("got %v, want an https error", err)
	}
}

func TestDiscoverNomadWorksAgainstAnOperatorAllowedAddress(t *testing.T) {
	var token string
	_, secret := nomadTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		token = r.Header.Get("X-Nomad-Token")
		nomadAPI(w, r)
	})
	resources, err := discoverNomad(context.Background(), secret, allowLoopback(t))
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(resources) != 2 || resources[0].Code != "dc1" || resources[1].Code != "dc2" {
		t.Fatalf("got %+v, want dc1 and dc2", resources)
	}
	if token != "tenant-token" {
		t.Fatalf("token %q, want the connection's own", token)
	}
}

// The Nomad library copies the response body into its error, which is
// stored as the connection's last_error and returned to the tenant.
func TestDiscoverNomadErrorDoesNotCarryTheResponseBody(t *testing.T) {
	_, secret := nomadTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`internal-only: hunter2`))
	})
	_, err := discoverNomad(context.Background(), secret, allowLoopback(t))
	if err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("got %v, want a 403 error without the body", err)
	}
}

func TestDiscoverNomadDoesNotFollowRedirects(t *testing.T) {
	var redirected bool
	_, secret := nomadTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/status/leader" {
			redirected = true
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	_, err := discoverNomad(context.Background(), secret, allowLoopback(t))
	if err == nil || !strings.Contains(err.Error(), "302") || redirected {
		t.Fatalf("got %v (followed: %v), want the 302 reported and not followed", err, redirected)
	}
}

func TestStoreDiscoverNomadUsesItsEgressPolicyAndStoresAStatusOnlyError(t *testing.T) {
	_, secret := nomadTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal-only: hunter2"))
	})
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	created, err := s.Create(ctx, CreateRequest{Type: TypeNomad, Mode: ModeReadOnly, Secret: json.RawMessage(secret)})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if _, err := s.Discover(ctx, created.ID); !errors.Is(err, egress.ErrBlocked) {
		t.Fatalf("default policy: got %v, want egress.ErrBlocked", err)
	}
	s.SetEgressPolicy(allowLoopback(t))
	if _, err := s.Discover(ctx, created.ID); err == nil {
		t.Fatal("want the 500 reported")
	}
	list, err := s.List(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("list: %v, %v", list, err)
	}
	lastError := list[0].ToResponse().LastError
	if !strings.Contains(lastError, "500") || strings.Contains(lastError, "hunter2") {
		t.Fatalf("last_error = %q, want a status-only error", lastError)
	}
}
