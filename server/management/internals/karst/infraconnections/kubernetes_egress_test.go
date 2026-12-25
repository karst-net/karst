// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraconnections

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"k8s.io/client-go/rest"

	"github.com/netbirdio/netbird/management/internals/karst/egress"
)

// testKubeconfig is a one-context kubeconfig for server, with userBlock as
// the user's fields (indented under "user:").
func testKubeconfig(server, clusterExtra, userBlock string) string {
	return `apiVersion: v1
kind: Config
current-context: test
clusters:
- name: test-cluster
  cluster:
    server: ` + server + `
` + clusterExtra + `users:
- name: test-user
  user:
` + userBlock + `contexts:
- name: test
  context:
    cluster: test-cluster
    user: test-user
`
}

func kubernetesSecretJSON(kubeconfig string) string {
	raw, _ := json.Marshal(kubernetesSecret{Kubeconfig: kubeconfig})
	return string(raw)
}

func TestValidateKubernetesSecretRefusesWhatReachesBeyondTheCluster(t *testing.T) {
	const token = "    token: fake-token\n"
	for name, kubeconfig := range map[string]string{
		"plain http server":     testKubeconfig("http://k8s.example:6443", "", token),
		"no scheme":             testKubeconfig("k8s.example:6443", "", token),
		"credentials in server": testKubeconfig("https://u:p@k8s.example:6443", "", token),
		"query in server":       testKubeconfig("https://k8s.example:6443?x=1", "", token),
		"proxy-url":             testKubeconfig("https://k8s.example:6443", "    proxy-url: http://10.0.0.1:3128\n", token),
		"CA file":               testKubeconfig("https://k8s.example:6443", "    certificate-authority: /etc/passwd\n", token),
		"exec plugin": testKubeconfig("https://k8s.example:6443", "",
			"    exec:\n      apiVersion: client.authentication.k8s.io/v1\n      command: /bin/sh\n      args: [\"-c\", \"id\"]\n      interactiveMode: Never\n"),
		"auth-provider": testKubeconfig("https://k8s.example:6443", "",
			"    auth-provider:\n      name: oidc\n      config:\n        idp-issuer-url: https://10.0.0.1\n"),
		"client cert file": testKubeconfig("https://k8s.example:6443", "", "    client-certificate: /etc/karst/tls.crt\n    client-key: /etc/karst/tls.key\n"),
		"token file":       testKubeconfig("https://k8s.example:6443", "", "    tokenFile: /var/run/secrets/kubernetes.io/serviceaccount/token\n"),
		"undefined context": strings.Replace(testKubeconfig("https://k8s.example:6443", "", token),
			"current-context: test", "current-context: other", 1),
	} {
		if err := validateKubernetesSecret([]byte(kubernetesSecretJSON(kubeconfig))); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestValidateKubernetesSecretAcceptsAServerUnderAPath(t *testing.T) {
	kubeconfig := testKubeconfig("https://rancher.example/k8s/clusters/c-abc12", "", "    token: fake-token\n")
	if err := validateKubernetesSecret([]byte(kubernetesSecretJSON(kubeconfig))); err != nil {
		t.Fatalf("got %v, want a path-carrying https server accepted", err)
	}
}

// A connection saved before validation refused exec plugins must still not
// run one: the plugin would be a command of the tenant's choosing on the
// control server.
func TestKubernetesClientRefusesAStoredExecPlugin(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	kubeconfig := testKubeconfig("https://93.184.216.34:6443", "",
		"    exec:\n      apiVersion: client.authentication.k8s.io/v1\n      command: /bin/sh\n      args: [\"-c\", \"touch "+marker+"\"]\n      interactiveMode: Never\n")
	_, err := discoverKubernetes(context.Background(), kubernetesSecretJSON(kubeconfig), nil)
	if err == nil || !strings.Contains(err.Error(), "exec") {
		t.Fatalf("got %v, want the exec plugin refused", err)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("the exec plugin ran")
	}
}

// kubernetesTestServer is a TLS server standing in for a Kubernetes API
// server, with a secret that trusts its certificate.
func kubernetesTestServer(t *testing.T, handler http.HandlerFunc) (*httptest.Server, string) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	ca := "    certificate-authority-data: " + base64.StdEncoding.EncodeToString(certPEM) + "\n"
	return server, kubernetesSecretJSON(testKubeconfig(server.URL, ca, "    token: tenant-token\n"))
}

func kubernetesAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/version":
		_, _ = w.Write([]byte(`{"major":"1","minor":"34","gitVersion":"v1.34.0"}`))
	case "/api/v1/namespaces":
		_, _ = w.Write([]byte(`{"kind":"NamespaceList","apiVersion":"v1","items":[{"metadata":{"name":"default"}},{"metadata":{"name":"karst"}}]}`))
	default:
		http.NotFound(w, r)
	}
}

func TestDiscoverKubernetesRefusesAPrivateAddressByDefault(t *testing.T) {
	var reached bool
	_, secret := kubernetesTestServer(t, func(w http.ResponseWriter, r *http.Request) { reached = true })
	_, err := discoverKubernetes(context.Background(), secret, nil)
	if !errors.Is(err, egress.ErrBlocked) {
		t.Fatalf("got %v, want egress.ErrBlocked", err)
	}
	if reached {
		t.Fatal("the request reached the loopback server")
	}
}

func TestDiscoverKubernetesRefusesAHostnameThatResolvesPrivate(t *testing.T) {
	server, _ := kubernetesTestServer(t, func(w http.ResponseWriter, r *http.Request) {})
	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	secret := kubernetesSecretJSON(testKubeconfig("https://localhost:"+port, "    insecure-skip-tls-verify: true\n", "    token: fake-token\n"))
	if err := validateKubernetesSecret([]byte(secret)); err != nil {
		t.Fatalf("validate: %v", err)
	}
	_, err := discoverKubernetes(context.Background(), secret, nil)
	if !errors.Is(err, egress.ErrBlocked) {
		t.Fatalf("got %v, want egress.ErrBlocked", err)
	}
	if strings.Contains(err.Error(), "127.0.0.1") || strings.Contains(err.Error(), "::1") {
		t.Fatalf("error %q names the resolved address", err)
	}
}

func TestDiscoverKubernetesWorksAgainstAnOperatorAllowedAddress(t *testing.T) {
	var auth string
	_, secret := kubernetesTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		kubernetesAPI(w, r)
	})
	resources, err := discoverKubernetes(context.Background(), secret, allowLoopback(t))
	if err != nil {
		t.Fatalf("discover: %v", err)
	}
	if len(resources) != 2 || resources[0].Code != "default" || resources[1].Code != "karst" {
		t.Fatalf("got %+v, want default and karst", resources)
	}
	if auth != "Bearer tenant-token" {
		t.Fatalf("Authorization %q, want the connection's own token", auth)
	}
}

// client-go puts a non-Status response body into its error message, which
// is stored as the connection's last_error and returned to the tenant.
func TestDiscoverKubernetesErrorDoesNotCarryTheResponseBody(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"plain text 500": func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("internal-only: hunter2"))
		},
		"Status 403": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/version" {
				kubernetesAPI(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"kind":"Status","apiVersion":"v1","status":"Failure","message":"internal-only: hunter2","reason":"Forbidden","code":403}`))
		},
	} {
		_, secret := kubernetesTestServer(t, handler)
		_, err := discoverKubernetes(context.Background(), secret, allowLoopback(t))
		if err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: got %v, want an error without the body", name, err)
		}
	}
}

func TestDiscoverKubernetesDoesNotFollowRedirects(t *testing.T) {
	var redirected bool
	_, secret := kubernetesTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/version" {
			redirected = true
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	_, err := discoverKubernetes(context.Background(), secret, allowLoopback(t))
	if err == nil || redirected {
		t.Fatalf("got %v (followed: %v), want an error and the redirect not followed", err, redirected)
	}
}

// client-go takes its proxy from the environment unless told otherwise, and
// a proxy would resolve the tenant's hostname itself, out of the guard's
// sight.
func TestGuardKubernetesConfigIgnoresProxyEnvironment(t *testing.T) {
	cfg := &rest.Config{}
	guardKubernetesConfig(cfg, nil)
	req, _ := http.NewRequest(http.MethodGet, "https://93.184.216.34:6443/version", nil)
	proxy, err := cfg.Proxy(req)
	if err != nil || proxy != nil {
		t.Fatalf("proxy = %v, %v; want none", proxy, err)
	}
	if cfg.Dial == nil || cfg.WrapTransport == nil || cfg.Timeout == 0 {
		t.Fatalf("got %+v, want a guarded dialer, https-only transport and a timeout", cfg)
	}
}

func TestStoreDiscoverKubernetesUsesItsEgressPolicyAndStoresAStatusOnlyError(t *testing.T) {
	_, secret := kubernetesTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte("internal-only: hunter2"))
	})
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	created, err := s.Create(ctx, CreateRequest{Type: TypeKubernetes, Mode: ModeReadOnly, Secret: json.RawMessage(secret)})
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
