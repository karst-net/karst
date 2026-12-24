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

	"github.com/netbirdio/netbird/management/internals/karst/cloudcatalog"
	"github.com/netbirdio/netbird/management/internals/karst/egress"
)

func TestValidateLXDSecretRejectsEmptyAddress(t *testing.T) {
	secret, _ := json.Marshal(lxdSecret{Address: ""})
	if err := validateLXDSecret(secret); err == nil {
		t.Fatal("want an error for an empty address")
	}
}

func TestValidateLXDSecretRequiresBothHalvesOfClientCert(t *testing.T) {
	secret, _ := json.Marshal(lxdSecret{Address: "https://lxd.internal:8443", ClientCert: "cert-only"})
	if err := validateLXDSecret(secret); err == nil {
		t.Fatal("want an error for client_cert without client_key")
	}
}

func TestValidateLXDSecretAcceptsAddressOnly(t *testing.T) {
	secret, _ := json.Marshal(lxdSecret{Address: "https://lxd.internal:8443"})
	if err := validateLXDSecret(secret); err != nil {
		t.Fatalf("want a bare address to validate, got %v", err)
	}
}

func TestValidateLXDSecretAcceptsFullTLSConfig(t *testing.T) {
	secret, _ := json.Marshal(lxdSecret{
		Address: "https://lxd.internal:8443", Project: "default",
		ServerCert: "server-cert-pem", ClientCert: "cert-pem", ClientKey: "key-pem",
	})
	if err := validateLXDSecret(secret); err != nil {
		t.Fatalf("want a fully-populated secret to validate, got %v", err)
	}
}

// TestClusterMemberResourceNeverGetsCatalogCoordinates mirrors
// TestDatacenterResourceNeverGetsCatalogCoordinates in nomad_test.go:
// documents that discoverLXD builds DiscoveredResource directly, bypassing
// enrich(), so a cluster member never gets a catalog lookup.
func TestClusterMemberResourceNeverGetsCatalogCoordinates(t *testing.T) {
	got := DiscoveredResource{Code: "node1", Kind: cloudcatalog.KindClusterMember}
	if got.Lat != nil || got.Lon != nil {
		t.Fatalf("got %+v, want no coordinates on a cluster member resource", got)
	}
}

func TestValidateLXDSecretRequiresAPlainHTTPSAddress(t *testing.T) {
	for _, address := range []string{
		"http://lxd.internal:8443",
		"lxd.internal:8443",
		"unix:///var/snap/lxd/common/lxd/unix.socket",
		"https://user:pass@lxd.internal:8443",
		"https://lxd.internal:8443/1.0?project=x",
		"https://lxd.internal:8443/anything",
		"https://lxd.internal:8443#frag",
		"https://:8443",
	} {
		secret, _ := json.Marshal(lxdSecret{Address: address})
		if err := validateLXDSecret(secret); err == nil {
			t.Errorf("%q: want an error", address)
		}
	}
	for _, address := range []string{"https://lxd.internal:8443", "https://lxd.internal:8443/", "https://[2001:db8::1]:8443"} {
		secret, _ := json.Marshal(lxdSecret{Address: address})
		if err := validateLXDSecret(secret); err != nil {
			t.Errorf("%q: %v", address, err)
		}
	}
}

// lxdTestServer is a TLS server standing in for LXD, with a secret that
// pins its certificate the way a real connection's server_cert does.
func lxdTestServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	secret, _ := json.Marshal(lxdSecret{Address: server.URL, ServerCert: string(certPEM)})
	return server, string(secret)
}

func allowLoopback(t *testing.T) *egress.Policy {
	t.Helper()
	policy, err := egress.ParseAllowPrivate("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	return policy
}

func TestDiscoverLXDRefusesAPrivateAddressByDefault(t *testing.T) {
	var reached bool
	_, secret := lxdTestServer(t, func(w http.ResponseWriter, r *http.Request) { reached = true })
	_, err := discoverLXD(context.Background(), secret, nil)
	if !errors.Is(err, egress.ErrBlocked) {
		t.Fatalf("got %v, want egress.ErrBlocked", err)
	}
	if reached {
		t.Fatal("the request reached the loopback server")
	}
}

// localhost resolves to loopback from the hosts file: a name that passes
// validation must still be refused when it connects.
func TestDiscoverLXDRefusesAHostnameThatResolvesPrivate(t *testing.T) {
	server, _ := lxdTestServer(t, func(w http.ResponseWriter, r *http.Request) {})
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	secret, _ := json.Marshal(lxdSecret{Address: "https://localhost:" + port})
	if err := validateLXDSecret(secret); err != nil {
		t.Fatalf("validate: %v", err)
	}
	_, err := discoverLXD(context.Background(), string(secret), nil)
	if !errors.Is(err, egress.ErrBlocked) {
		t.Fatalf("got %v, want egress.ErrBlocked", err)
	}
	if strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "::1") {
		t.Fatalf("error %q names the resolved address", err)
	}
}

func TestDiscoverLXDRefusesAPlainHTTPAddressSavedBeforeValidation(t *testing.T) {
	_, err := discoverLXD(context.Background(), `{"address":"http://93.184.216.34:8443"}`, nil)
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("got %v, want an https error", err)
	}
}

func TestDiscoverLXDWorksAgainstAnOperatorAllowedAddress(t *testing.T) {
	_, secret := lxdTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"type":"sync","metadata":{"environment":{"server_clustered":false}}}`))
	})
	resources, err := discoverLXD(context.Background(), secret, allowLoopback(t))
	if err != nil || len(resources) != 0 {
		t.Fatalf("got %v, %v; want a reachable standalone server", resources, err)
	}
}

// The body of a non-200 answer used to be copied into the error, which is
// stored as the connection's last_error and returned to the tenant.
func TestDiscoverLXDErrorDoesNotCarryTheResponseBody(t *testing.T) {
	_, secret := lxdTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"internal-only: hunter2"}`))
	})
	_, err := discoverLXD(context.Background(), secret, allowLoopback(t))
	if err == nil || !strings.Contains(err.Error(), "403") || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("got %v, want a 403 error without the body", err)
	}

	_, secret = lxdTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`internal-only: hunter2 is not JSON`))
	})
	_, err = discoverLXD(context.Background(), secret, allowLoopback(t))
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("got %v, want a decode error without the body", err)
	}
}

func TestDiscoverLXDDoesNotFollowRedirects(t *testing.T) {
	var redirected bool
	_, secret := lxdTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/1.0" {
			redirected = true
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	_, err := discoverLXD(context.Background(), secret, allowLoopback(t))
	if err == nil || !strings.Contains(err.Error(), "302") || redirected {
		t.Fatalf("got %v (followed: %v), want the 302 reported and not followed", err, redirected)
	}
}

// Store.Discover is where a discovery error becomes last_error in the API
// response: check the two are wired together with the Store's policy.
func TestStoreDiscoverUsesItsEgressPolicyAndStoresAStatusOnlyError(t *testing.T) {
	_, secret := lxdTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal-only: hunter2"))
	})
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	created, err := s.Create(ctx, CreateRequest{Type: TypeLXD, Mode: ModeReadOnly, Secret: json.RawMessage(secret)})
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
