// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package egress guards the outbound connections karst-control makes to
// addresses a tenant typed in: audit sinks and infrastructure connections.
//
// A tenant admin who can make the control server connect somewhere of their
// choosing can otherwise reach what the server can reach and they cannot:
// loopback services, the cloud metadata endpoint, the deployment's private
// network, other tenants' overlay addresses. Checking the hostname when the
// setting is saved is not enough on its own, because DNS can answer
// differently at connect time (rebinding). So the check here runs in the
// dialer's Control hook, against the address the socket is about to connect
// to, after resolution, for every connection attempt.
//
// Public unicast addresses are allowed. Everything else is refused unless the
// operator lists it in KARST_EGRESS_ALLOW_PRIVATE, which only the operator
// can set (it is an environment variable on karst-control, not an API
// setting). That covers the common self-hosted case of an LXD server or a
// syslog collector on the operator's own LAN.
package egress

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// AllowPrivateEnv names the operator setting that lists non-public ranges
// tenant-configured connections may still reach.
const AllowPrivateEnv = "KARST_EGRESS_ALLOW_PRIVATE"

var (
	// ErrBlocked means a connection was refused because of where it would go.
	// Its message deliberately does not include the resolved address: a
	// tenant could otherwise use it to read the deployment's internal DNS.
	ErrBlocked = errors.New("egress: destination is not a public address")
	// ErrNotHTTPS means a request was not https.
	ErrNotHTTPS = errors.New("egress: only https is allowed")
)

// Policy decides which addresses a tenant-configured connection may reach.
// The nil *Policy is valid and allows public unicast addresses only.
type Policy struct {
	allow []netip.Prefix
}

// Strict returns a policy that allows public unicast addresses only.
func Strict() *Policy { return &Policy{} }

// ParseAllowPrivate builds a policy from KARST_EGRESS_ALLOW_PRIVATE's value:
// comma-separated CIDR prefixes (a bare address means just that address).
// Empty means public addresses only. A prefix that covers every address
// (0.0.0.0/0, ::/0) is refused, since it would switch the guard off.
func ParseAllowPrivate(raw string) (*Policy, error) {
	p := &Policy{}
	for _, field := range strings.Split(raw, ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		var prefix netip.Prefix
		var err error
		if strings.Contains(field, "/") {
			prefix, err = netip.ParsePrefix(field)
		} else {
			var addr netip.Addr
			addr, err = netip.ParseAddr(field)
			if err == nil {
				addr = addr.Unmap()
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not a CIDR prefix or address", AllowPrivateEnv, field)
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				return nil, fmt.Errorf("%s: %q is wider than the IPv4-mapped range", AllowPrivateEnv, field)
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefix = prefix.Masked()
		if prefix.Bits() == 0 {
			return nil, fmt.Errorf("%s: %q would allow every address", AllowPrivateEnv, field)
		}
		p.allow = append(p.allow, prefix)
	}
	return p, nil
}

// Allowed reports whether a connection to ip is permitted.
func (p *Policy) Allowed(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap().WithZone("")
	if p != nil {
		for _, prefix := range p.allow {
			if prefix.Contains(ip) {
				return true
			}
		}
	}
	return isPublic(ip)
}

// nonPublic lists special-purpose ranges (RFC 6890 and successors) that
// netip's predicates do not already cover but that a tenant must not reach
// by default: shared CGNAT space (also Karst's default overlay pool),
// benchmarking and documentation ranges, reserved space, and IPv6
// transition prefixes that embed an IPv4 address the guard could not see.
var nonPublic = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8",
		"100.64.0.0/10",
		"192.0.0.0/24",
		"192.0.2.0/24",
		"192.88.99.0/24",
		"198.18.0.0/15",
		"198.51.100.0/24",
		"203.0.113.0/24",
		"240.0.0.0/4",
		"::/96",
		"64:ff9b::/96",
		"64:ff9b:1::/48",
		"100::/64",
		"2001::/23",
		"2001:db8::/32",
		"2002::/16",
		"fec0::/10",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func isPublic(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsMulticast() {
		return false
	}
	for _, prefix := range nonPublic {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

// control is a net.Dialer ControlContext hook. address is the literal
// ip:port the socket is about to connect to, after DNS resolution, so this
// sees exactly what the kernel will be asked for, once per attempt.
func (p *Policy) control(_ context.Context, network, address string, _ syscall.RawConn) error {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return fmt.Errorf("%w (network %s)", ErrBlocked, network)
	}
	addrPort, err := netip.ParseAddrPort(address)
	if err != nil || !p.Allowed(addrPort.Addr()) {
		return ErrBlocked
	}
	return nil
}

// Dialer returns a net.Dialer that refuses non-allowed destinations at
// connect time. Its errors name the address it refused; use DialContext
// where the error can reach a tenant.
func (p *Policy) Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second, ControlContext: p.control}
}

// DialContext dials through Dialer(timeout). A refused destination comes
// back as plain ErrBlocked, without the *net.OpError that would name the
// address the tenant's hostname resolved to.
func (p *Policy) DialContext(timeout time.Duration) func(ctx context.Context, network, address string) (net.Conn, error) {
	dialer := p.Dialer(timeout)
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, address)
		if errors.Is(err, ErrBlocked) {
			return nil, ErrBlocked
		}
		return conn, err
	}
}

// HTTPClient returns a client for tenant-supplied https URLs. It dials
// through DialContext, ignores proxy environment variables (a proxy would resolve
// the tenant's hostname itself, out of the guard's sight), refuses anything
// but https, and does not follow redirects: a 3xx comes back to the caller
// as the response, so a public endpoint cannot bounce the request somewhere
// private. tlsConfig may be nil.
func (p *Policy) HTTPClient(tlsConfig *tls.Config, timeout time.Duration) *http.Client {
	transport := &http.Transport{
		Proxy:                 nil,
		DialContext:           p.DialContext(timeout),
		TLSClientConfig:       tlsConfig,
		ForceAttemptHTTP2:     true,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		MaxIdleConns:          16,
		IdleConnTimeout:       90 * time.Second,
	}
	return &http.Client{
		Transport: httpsOnly{transport},
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// HTTPSOnly wraps next so that it refuses any request that is not https,
// for clients that are built elsewhere (client-go builds its own transport)
// but should keep HTTPClient's https-only rule.
func HTTPSOnly(next http.RoundTripper) http.RoundTripper { return httpsOnly{next} }

type httpsOnly struct{ next http.RoundTripper }

func (h httpsOnly) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL == nil || req.URL.Scheme != "https" {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, ErrNotHTTPS
	}
	return h.next.RoundTrip(req)
}
