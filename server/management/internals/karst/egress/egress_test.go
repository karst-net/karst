// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package egress

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestStrictPolicyRefusesNonPublicAddresses(t *testing.T) {
	for _, s := range []string{
		"127.0.0.1", "::1", "0.0.0.0", "::",
		"10.1.2.3", "172.16.0.1", "192.168.1.1", "fd00::1", "fd00:ec2::254",
		"169.254.169.254", "fe80::1",
		"100.64.0.1", "100.127.255.254", // shared CGNAT space and Karst's default overlay pool
		"192.0.2.1", "198.18.0.1", "203.0.113.9", "240.0.0.1", "255.255.255.255",
		"224.0.0.1", "ff02::1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", // IPv4-mapped forms of the above
		"64:ff9b::a00:1", "2002:a00:1::1", // NAT64 and 6to4 wrapping 10.0.0.1
		"2001:db8::1",
	} {
		ip := netip.MustParseAddr(s)
		if Strict().Allowed(ip) {
			t.Errorf("%s: allowed, want refused", s)
		}
		var nilPolicy *Policy
		if nilPolicy.Allowed(ip) {
			t.Errorf("%s: nil policy allowed it, want refused", s)
		}
	}
}

func TestStrictPolicyAllowsPublicUnicast(t *testing.T) {
	for _, s := range []string{"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111", "::ffff:1.1.1.1"} {
		if !Strict().Allowed(netip.MustParseAddr(s)) {
			t.Errorf("%s: refused, want allowed", s)
		}
	}
}

func TestAllowPrivateOpensOnlyTheListedRanges(t *testing.T) {
	p, err := ParseAllowPrivate(" 192.168.10.0/24, 10.0.0.5 ,fd12::/64,::ffff:172.16.0.0/116")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"192.168.10.7", "10.0.0.5", "fd12::9", "172.16.0.1", "::ffff:192.168.10.7"} {
		if !p.Allowed(netip.MustParseAddr(s)) {
			t.Errorf("%s: refused, want allowed by the operator list", s)
		}
	}
	for _, s := range []string{"192.168.11.7", "10.0.0.6", "127.0.0.1", "169.254.169.254", "fd13::9", "172.16.16.1"} {
		if p.Allowed(netip.MustParseAddr(s)) {
			t.Errorf("%s: allowed, want refused (not on the operator list)", s)
		}
	}
}

func TestParseAllowPrivateRejectsBadAndUnboundedEntries(t *testing.T) {
	for _, raw := range []string{"0.0.0.0/0", "::/0", "not-an-address", "10.0.0.0/33", "::ffff:0:0/90"} {
		if _, err := ParseAllowPrivate(raw); err == nil {
			t.Errorf("%q: want an error", raw)
		}
	}
	p, err := ParseAllowPrivate("")
	if err != nil || len(p.allow) != 0 {
		t.Fatalf("empty value: got %v, %v; want a strict policy", p, err)
	}
}

// TestDialerChecksTheResolvedAddressAtConnectTime is the DNS-rebinding
// case: the name resolves (here, via a resolver the test controls) to
// loopback only when the connection is made, so a check of the name or of
// an earlier lookup would not have caught it. The dialer must refuse it
// anyway, and must do so without leaking the address it resolved to.
func TestDialerChecksTheResolvedAddressAtConnectTime(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(listener.Addr().String())

	dialer := Strict().Dialer(2 * time.Second)
	dialer.Resolver = &net.Resolver{PreferGo: true, Dial: fakeDNS(t, "127.0.0.1")}
	_, err = sanitized(dialer)(context.Background(), "tcp", net.JoinHostPort("rebind.example.test", port))
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("got %v, want ErrBlocked", err)
	}
	if strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("error %q names the resolved address", err)
	}

	allowLoopback, _ := ParseAllowPrivate("127.0.0.1")
	dialer = allowLoopback.Dialer(2 * time.Second)
	dialer.Resolver = &net.Resolver{PreferGo: true, Dial: fakeDNS(t, "127.0.0.1")}
	conn, err := dialer.DialContext(context.Background(), "tcp", net.JoinHostPort("rebind.example.test", port))
	if err != nil {
		t.Fatalf("operator-allowed address: %v", err)
	}
	_ = conn.Close()
}

func TestHTTPClientRefusesPlainHTTPAndDoesNotFollowRedirects(t *testing.T) {
	var landed bool
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/internal" {
			landed = true
		}
		w.Header().Set("Location", "/internal")
		w.WriteHeader(http.StatusFound)
	}))
	defer target.Close()

	allow, _ := ParseAllowPrivate("127.0.0.1")
	client := allow.HTTPClient(target.Client().Transport.(*http.Transport).TLSClientConfig, 2*time.Second)
	resp, err := client.Get(target.URL + "/start")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound || landed {
		t.Fatalf("status %d, landed on redirect target %v; want the 302 back and no second request", resp.StatusCode, landed)
	}

	if _, err := client.Get("http://127.0.0.1:1/"); !errors.Is(err, ErrNotHTTPS) {
		t.Fatalf("plain http: got %v, want ErrNotHTTPS", err)
	}

	strict := Strict().HTTPClient(target.Client().Transport.(*http.Transport).TLSClientConfig, 2*time.Second)
	if _, err := strict.Get(target.URL + "/start"); !errors.Is(err, ErrBlocked) {
		t.Fatalf("loopback under the strict policy: got %v, want ErrBlocked", err)
	}
}

func TestHTTPClientIgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	client := Strict().HTTPClient(nil, time.Second)
	inner := client.Transport.(httpsOnly).next.(*http.Transport)
	if inner.Proxy != nil {
		t.Fatal("want no proxy: a proxy would resolve the tenant's host out of the guard's sight")
	}
}

// sanitized mirrors Policy.DialContext for a dialer whose resolver the test
// has replaced.
func sanitized(dialer *net.Dialer) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dialer.DialContext(ctx, network, address)
		if errors.Is(err, ErrBlocked) {
			return nil, ErrBlocked
		}
		return conn, err
	}
}

func TestPolicyDialContextDoesNotNameTheRefusedAddress(t *testing.T) {
	_, err := Strict().DialContext(time.Second)(context.Background(), "tcp", "127.0.0.1:9")
	if !errors.Is(err, ErrBlocked) || strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("got %v, want bare ErrBlocked", err)
	}
}

// fakeDNS answers every A query with answer and every other query with no
// records, over the in-memory "connection" the Go resolver dials.
func fakeDNS(t *testing.T, answer string) func(context.Context, string, string) (net.Conn, error) {
	t.Helper()
	ip := netip.MustParseAddr(answer).As4()
	return func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			for {
				var lenBuf [2]byte
				if _, err := io.ReadFull(server, lenBuf[:]); err != nil {
					return
				}
				query := make([]byte, int(lenBuf[0])<<8|int(lenBuf[1]))
				if _, err := io.ReadFull(server, query); err != nil {
					return
				}
				// Header: same id, response + recursion available, one
				// question copied back, and one answer for an A query.
				qEnd := 12
				for query[qEnd] != 0 {
					qEnd += int(query[qEnd]) + 1
				}
				qEnd += 5 // root label, qtype, qclass
				isA := query[qEnd-4] == 0 && query[qEnd-3] == 1
				resp := append([]byte{}, query[:2]...)
				resp = append(resp, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0)
				resp = append(resp, query[12:qEnd]...)
				if isA {
					resp[7] = 1
					resp = append(resp, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4)
					resp = append(resp, ip[:]...)
				}
				out := append([]byte{byte(len(resp) >> 8), byte(len(resp))}, resp...)
				if _, err := server.Write(out); err != nil {
					return
				}
			}
		}()
		return dnsStreamConn{client}, nil
	}
}

// dnsStreamConn makes net.Pipe look like a TCP connection to the Go
// resolver, which then uses the length-prefixed stream framing above.
type dnsStreamConn struct{ net.Conn }

func (dnsStreamConn) LocalAddr() net.Addr  { return &net.TCPAddr{} }
func (dnsStreamConn) RemoteAddr() net.Addr { return &net.TCPAddr{} }
