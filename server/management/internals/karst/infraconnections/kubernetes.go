// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraconnections

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	k8serrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"

	"github.com/netbirdio/netbird/management/internals/karst/cloudcatalog"
	"github.com/netbirdio/netbird/management/internals/karst/egress"
)

// kubernetesSecret is the admin-entered credential shape for Type
// "kubernetes" -- a pasted kubeconfig, the same "paste the exact file
// contents" UX this package already uses for a GCP service account key.
//
// Only the kubeconfig's current-context cluster/user/namespace is used;
// every other context in a multi-context kubeconfig is ignored. The
// kubeconfig is tenant-supplied and is read on the control server, so the
// current context's cluster and user may only use what is in the pasted
// text itself (see checkKubeconfig): an https server URL, inline
// certificate data, and a token, client certificate or username/password.
// An exec credential plugin (a cloud provider's "get-token" helper, as
// EKS/GKE/AKS's generated kubeconfigs commonly use) is refused, because it
// would run a command of the tenant's choosing on the control server; so is
// a legacy auth-provider, a proxy-url, and any field that names a file.
// Use a service account token for those clusters instead.
type kubernetesSecret struct {
	Kubeconfig string `json:"kubeconfig"`
}

func validateKubernetesSecret(raw []byte) error {
	var s kubernetesSecret
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("kubernetes secret: %w", err)
	}
	_, err := loadKubeconfig(s.Kubeconfig)
	return err
}

// loadKubeconfig parses a stored kubeconfig and checks its current context
// (see checkKubeconfig).
func loadKubeconfig(kubeconfig string) (*clientcmdapi.Config, error) {
	if kubeconfig == "" {
		return nil, fmt.Errorf("kubernetes secret: kubeconfig is required")
	}
	cfg, err := clientcmd.Load([]byte(kubeconfig))
	if err != nil {
		return nil, fmt.Errorf("kubernetes secret: invalid kubeconfig: %w", err)
	}
	if cfg.CurrentContext == "" {
		return nil, fmt.Errorf("kubernetes secret: kubeconfig has no current-context")
	}
	if err := checkKubeconfig(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}

// checkKubeconfig refuses the parts of a kubeconfig that would make the
// control server do something other than send https requests to the
// cluster's own address: run a command (exec), call a token endpoint
// (auth-provider), go through a proxy of the tenant's choosing, or read a
// file from the control server's disk. Only the current context matters,
// since it is the only one a client is built from.
func checkKubeconfig(cfg *clientcmdapi.Config) error {
	kctx, ok := cfg.Contexts[cfg.CurrentContext]
	if !ok || kctx == nil {
		return fmt.Errorf("kubernetes secret: current-context %q is not defined", cfg.CurrentContext)
	}
	cluster, ok := cfg.Clusters[kctx.Cluster]
	if !ok || cluster == nil {
		return fmt.Errorf("kubernetes secret: the current context's cluster %q is not defined", kctx.Cluster)
	}
	if err := checkKubernetesServer(cluster.Server); err != nil {
		return err
	}
	if cluster.ProxyURL != "" {
		return fmt.Errorf("kubernetes secret: proxy-url is not supported")
	}
	if cluster.CertificateAuthority != "" {
		return fmt.Errorf("kubernetes secret: certificate-authority names a file; paste it as certificate-authority-data instead")
	}
	user := cfg.AuthInfos[kctx.AuthInfo]
	if user == nil {
		return nil
	}
	switch {
	case user.Exec != nil:
		return fmt.Errorf("kubernetes secret: exec credential plugins are not supported, since they would run a command on the control server; use a service account token")
	case user.AuthProvider != nil:
		return fmt.Errorf("kubernetes secret: auth-provider is not supported; use a service account token")
	case user.ClientCertificate != "" || user.ClientKey != "":
		return fmt.Errorf("kubernetes secret: client-certificate and client-key name files; paste them as client-certificate-data and client-key-data instead")
	case user.TokenFile != "":
		return fmt.Errorf("kubernetes secret: tokenFile names a file; paste the token as token instead")
	}
	return nil
}

// checkKubernetesServer requires the cluster's address to be an https URL
// that names a host. A path is allowed, since some clusters are served
// under one (a Rancher-managed cluster, for one); credentials, a query or a
// fragment are not.
func checkKubernetesServer(server string) error {
	u, err := url.Parse(server)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("kubernetes secret: the cluster's server must be an https URL such as https://k8s.example:6443")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return fmt.Errorf("kubernetes secret: the cluster's server must not carry credentials, a query or a fragment")
	}
	return nil
}

// kubernetesTimeout bounds one request to the cluster. Discovery runs
// inside an API call, and none of this package's Kubernetes calls is a
// watch.
const kubernetesTimeout = 30 * time.Second

// kubernetesClient builds a real client from this connection's own stored
// kubeconfig -- shared by discoverKubernetes (read-only),
// kubernetesActuationDriver (actuation.go, ADR-0067) and KubernetesNetworks
// (clusternetworks.go), so there is exactly one place that turns the pasted
// kubeconfig text into a *kubernetes.Clientset.
//
// The kubeconfig is checked again here, not only at validation, because a
// connection saved before that check existed may still hold an exec plugin
// or a plain-http server. The client dials through policy (see package
// egress): the resolved address is checked when each connection is made,
// proxy environment variables are ignored, only https is sent and redirects
// are not followed.
func kubernetesClient(rawSecret string, policy *egress.Policy) (*kubernetes.Clientset, error) {
	var s kubernetesSecret
	if err := json.Unmarshal([]byte(rawSecret), &s); err != nil {
		return nil, fmt.Errorf("kubernetes secret: %w", err)
	}
	cfg, err := loadKubeconfig(s.Kubeconfig)
	if err != nil {
		return nil, err
	}
	restCfg, err := clientcmd.NewNonInteractiveClientConfig(*cfg, cfg.CurrentContext, &clientcmd.ConfigOverrides{}, nil).ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("kubernetes: build config: %w", err)
	}
	guardKubernetesConfig(restCfg, policy)
	httpClient, err := rest.HTTPClientFor(restCfg)
	if err != nil {
		return nil, fmt.Errorf("kubernetes: build client: %w", err)
	}
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	clientset, err := kubernetes.NewForConfigAndClient(restCfg, httpClient)
	if err != nil {
		return nil, fmt.Errorf("kubernetes: build client: %w", err)
	}
	return clientset, nil
}

// guardKubernetesConfig points a rest.Config's dialing at policy and turns
// off what would get around it: client-go otherwise takes its proxy from the
// environment, and the proxy would resolve the tenant's hostname itself.
func guardKubernetesConfig(restCfg *rest.Config, policy *egress.Policy) {
	restCfg.Dial = policy.DialContext(kubernetesTimeout)
	restCfg.Proxy = func(*http.Request) (*url.URL, error) { return nil, nil }
	restCfg.Timeout = kubernetesTimeout
	restCfg.WrapTransport = egress.HTTPSOnly
}

// kubernetesError keeps an error from the cluster to its status code and
// reason. client-go puts the response body in the message when the answer
// is not a Kubernetes Status, and these errors are stored as the
// connection's last_error and shown to the tenant, while the server that
// answered may not be the one the tenant meant to reach.
func kubernetesError(op string, err error) error {
	var status k8serrors.APIStatus
	if errors.As(err, &status) {
		code := status.Status().Code
		reason := string(status.Status().Reason)
		if reason == "" {
			reason = http.StatusText(int(code))
		}
		return fmt.Errorf("kubernetes: %s: server answered %d %s", op, code, reason)
	}
	return fmt.Errorf("kubernetes: %s: %w", op, err)
}

// discoverKubernetes proves the stored kubeconfig is reachable
// (Discovery().ServerVersion()) and lists the namespaces the credential's
// RBAC grant can see -- the "permissions" surfaced to the operator. This is
// discovery-only: no workload, secret, configmap, or pod access, and no
// watch/reconcile loop. ModeReadWrite carries no different behavior than
// ModeReadOnly here, the same unbuilt-Phase-2 posture as the AWS/Azure/GCP
// credentials (see the package doc comment's ADR-0045 §6 addenda).
func discoverKubernetes(ctx context.Context, rawSecret string, policy *egress.Policy) ([]DiscoveredResource, error) {
	clientset, err := kubernetesClient(rawSecret, policy)
	if err != nil {
		return nil, err
	}
	if _, err := clientset.Discovery().ServerVersion(); err != nil {
		return nil, kubernetesError("server version (reachability check)", err)
	}
	list, err := clientset.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, kubernetesError("list namespaces", err)
	}
	out := make([]DiscoveredResource, 0, len(list.Items))
	for _, ns := range list.Items {
		out = append(out, DiscoveredResource{Code: ns.Name, Kind: cloudcatalog.KindNamespace})
	}
	return out, nil
}
