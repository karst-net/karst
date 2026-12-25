// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraconnections

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	nomadapi "github.com/hashicorp/nomad/api"

	"github.com/netbirdio/netbird/management/internals/karst/cloudcatalog"
	"github.com/netbirdio/netbird/management/internals/karst/egress"
)

// nomadSecret is the admin-entered credential shape for Type "nomad" -- a
// Nomad API environment's address plus optional scope/auth, matching the
// fields Nomad's own client Config/TLSConfig already model rather than a
// pasted blob (Nomad has no single "config file" the way a kubeconfig is).
// Region scopes which Nomad region this connection talks to -- a scheduler/
// control concept, not a geographic one (see cloudcatalog's doc comment);
// Namespace scopes queries to one Nomad namespace, if the token is scoped
// to one. CACert/ClientCert/ClientKey are PEM contents, pasted the same way
// Kubernetes's kubeconfig is, not file paths.
type nomadSecret struct {
	Address    string `json:"address"`
	Region     string `json:"region,omitempty"`
	Namespace  string `json:"namespace,omitempty"`
	Token      string `json:"token,omitempty"`
	CACert     string `json:"ca_cert,omitempty"`
	ClientCert string `json:"client_cert,omitempty"`
	ClientKey  string `json:"client_key,omitempty"`
}

func validateNomadSecret(raw []byte) error {
	var s nomadSecret
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("nomad secret: %w", err)
	}
	if s.Address == "" {
		return fmt.Errorf("nomad secret: address is required")
	}
	if _, err := nomadBaseURL(s.Address); err != nil {
		return err
	}
	if (s.ClientCert == "") != (s.ClientKey == "") {
		return fmt.Errorf("nomad secret: client_cert and client_key must both be set or both omitted")
	}
	return nil
}

// nomadBaseURL checks a connection's address the same way an LXD one is
// checked (see httpsHostURL): it is tenant-supplied, and the token goes to
// whatever it names, so it must be https and only https://host[:port].
func nomadBaseURL(address string) (string, error) {
	return httpsHostURL("nomad secret", "https://nomad.example:4646", address)
}

// nomadTimeout bounds one Nomad API request. Discovery runs inside an API
// call, and none of this package's Nomad calls is a blocking query.
const nomadTimeout = 30 * time.Second

// nomadClient builds a client for the connection's stored secret, shared by
// discoverNomad and nomadActuationDriver (actuation.go). The HTTP client is
// policy's guarded client (see package egress): the address is
// tenant-supplied, so the resolved address is checked when each connection
// is made, proxy environment variables are ignored and redirects are not
// followed. Passing it as HttpClient also keeps the Nomad library from
// building its own transport, and the TLS settings are applied here instead.
//
// The address is checked again here, not only at validation, because a
// connection saved before that check existed may still hold a plain-http or
// path-carrying address.
func nomadClient(rawSecret string, policy *egress.Policy) (*nomadapi.Client, nomadSecret, error) {
	var s nomadSecret
	if err := json.Unmarshal([]byte(rawSecret), &s); err != nil {
		return nil, s, fmt.Errorf("nomad secret: %w", err)
	}
	base, err := nomadBaseURL(s.Address)
	if err != nil {
		return nil, s, err
	}
	tlsCfg := &tls.Config{}
	if s.CACert != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(s.CACert)) {
			return nil, s, fmt.Errorf("nomad: ca_cert is not a valid PEM certificate")
		}
		tlsCfg.RootCAs = pool
	}
	if s.ClientCert != "" || s.ClientKey != "" {
		cert, err := tls.X509KeyPair([]byte(s.ClientCert), []byte(s.ClientKey))
		if err != nil {
			return nil, s, fmt.Errorf("nomad: client_cert/client_key: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	cfg := &nomadapi.Config{
		Address:    base,
		Region:     s.Region,
		Namespace:  s.Namespace,
		SecretID:   s.Token,
		HttpClient: policy.HTTPClient(tlsCfg, nomadTimeout),
	}
	client, err := nomadapi.NewClient(cfg)
	if err != nil {
		return nil, s, fmt.Errorf("nomad: build client: %w", err)
	}
	return client, s, nil
}

// nomadError keeps a Nomad API error to its status code. The library's own
// error carries the response body, and these errors are stored as the
// connection's last_error and shown to the tenant, while the server that
// answered may not be the one the tenant meant to reach.
func nomadError(op string, err error) error {
	var unexpected nomadapi.UnexpectedResponseError
	if errors.As(err, &unexpected) {
		if unexpected.HasStatusCode() {
			return fmt.Errorf("nomad: %s: unexpected status %d", op, unexpected.StatusCode())
		}
		return fmt.Errorf("nomad: %s: unexpected response", op)
	}
	return fmt.Errorf("nomad: %s: %w", op, err)
}

// discoverNomad proves the connection is reachable (Status().Leader()) and
// lists the datacenters its nodes report -- the "permissions" surfaced to
// the operator as discovered resources, and the closest Nomad analog to a
// Kubernetes namespace or cloud region for Authorized Locations purposes.
// This is discovery-only: no job, allocation, or variable access, and no
// watch/blocking-query loop. Nomad has no "list datacenters" endpoint, so
// this is derived by deduping Nodes().List()'s own Datacenter field --
// Nomad regions (see nomadSecret.Region) are a separate, operator-
// configured scope, not something this call enumerates.
func discoverNomad(ctx context.Context, rawSecret string, policy *egress.Policy) ([]DiscoveredResource, error) {
	client, _, err := nomadClient(rawSecret, policy)
	if err != nil {
		return nil, err
	}
	if _, err := client.Status().Leader(); err != nil {
		return nil, nomadError("leader (reachability check)", err)
	}
	nodes, _, err := client.Nodes().List((&nomadapi.QueryOptions{}).WithContext(ctx))
	if err != nil {
		return nil, nomadError("list nodes", err)
	}
	seen := map[string]bool{}
	out := make([]DiscoveredResource, 0, len(nodes))
	for _, node := range nodes {
		if node.Datacenter == "" || seen[node.Datacenter] {
			continue
		}
		seen[node.Datacenter] = true
		out = append(out, DiscoveredResource{Code: node.Datacenter, Kind: cloudcatalog.KindDatacenter})
	}
	return out, nil
}
