// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package karstmcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// endpoint is one management API path this connector may read. The set is
// closed: a tool can only reach the control plane through a value declared
// here, so adding a read is a reviewed change to this list and a write cannot
// be added by accident (issue #851: "a deliberate allowlist, not arbitrary
// OpenAPI calls").
//
// A template's "{}" placeholders are filled, in order, with path-escaped
// arguments that have already passed validID or validHandle.
type endpoint string

const (
	epCurrentUser      endpoint = "/api/users/current"
	epPeers            endpoint = "/api/peers"
	epPeer             endpoint = "/api/peers/{}"
	epAccessiblePeers  endpoint = "/api/peers/{}/accessible-peers"
	epGroups           endpoint = "/api/groups"
	epRoutes           endpoint = "/api/routes"
	epNameservers      endpoint = "/api/dns/nameservers"
	epDNSZones         endpoint = "/api/dns/zones"
	epDNSZoneRecords   endpoint = "/api/dns/zones/{}/records"
	epKarstVersions    endpoint = "/api/karst/v1/versions"
	epKarstNodes       endpoint = "/api/karst/v1/nodes"
	epKarstDomains     endpoint = "/api/karst/v1/domains"
	epKarstNodePaths   endpoint = "/api/karst/v1/nodes/{}/paths"
	epKarstPolicy      endpoint = "/api/karst/v1/policy"
	epKarstEstavelles  endpoint = "/api/karst/v1/estavelles"
	epKarstAvenAllocs  endpoint = "/api/karst/v1/aven-allocations"
	epKarstEstAllocs   endpoint = "/api/karst/v1/estavelle-allocations"
	epKarstComponents  endpoint = "/api/karst/v1/noc/components"
	epKarstInfraConns  endpoint = "/api/karst/v1/infrastructure-connections"
	epKarstAuditEvents endpoint = "/api/karst/v1/audit"
)

// readEndpoints is the allowlist the transport checks a second time, after
// URL construction, so a bug in path building cannot reach a path outside it.
var readEndpoints = []endpoint{
	epCurrentUser, epPeers, epPeer, epAccessiblePeers, epGroups, epRoutes,
	epNameservers, epDNSZones, epDNSZoneRecords, epKarstVersions,
	epKarstNodes, epKarstDomains, epKarstNodePaths, epKarstPolicy, epKarstEstavelles,
	epKarstAvenAllocs, epKarstEstAllocs, epKarstComponents, epKarstInfraConns,
	epKarstAuditEvents,
}

var endpointPatterns = func() []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(readEndpoints))
	for _, ep := range readEndpoints {
		quoted := regexp.QuoteMeta(string(ep))
		// One escaped path segment per placeholder: no raw "/" can appear.
		quoted = strings.ReplaceAll(quoted, `\{\}`, `[A-Za-z0-9._~%:+=-]+`)
		out = append(out, regexp.MustCompile("^"+quoted+"$"))
	}
	return out
}()

func allowedPath(escapedPath string) bool {
	for _, re := range endpointPatterns {
		if re.MatchString(escapedPath) {
			return true
		}
	}
	return false
}

// readOnlyTransport refuses any request that is not a GET to an allowlisted
// path on the configured control plane. It is defence in depth: the client
// above it only ever builds such requests, and this keeps a later change from
// quietly turning the connector into a write path.
type readOnlyTransport struct {
	host string
	next http.RoundTripper
}

var errNotReadOnly = errors.New("karst-mcp: refused a request outside the read-only allowlist")

func (t readOnlyTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return nil, errNotReadOnly
	}
	if r.URL.Host != t.host || !allowedPath(r.URL.EscapedPath()) {
		return nil, errNotReadOnly
	}
	return t.next.RoundTrip(r)
}

// controlClient talks to karst-control's management HTTP API as the caller.
// It holds no credential of its own: every request carries the credential the
// MCP client presented, so authorization, account isolation and revocation
// are whatever karst-control already enforces for that credential.
type controlClient struct {
	base      *url.URL
	http      *http.Client
	maxBody   int64
	userAgent string
}

func newControlClient(cfg Config) (*controlClient, error) {
	base, err := url.Parse(strings.TrimRight(cfg.ControlURL, "/"))
	if err != nil {
		return nil, fmt.Errorf("control URL: %w", err)
	}
	if base.Scheme != "https" && !(base.Scheme == "http" && cfg.AllowInsecureControl) {
		return nil, fmt.Errorf("control URL must use https (set AllowInsecureControl only for a loopback test control plane)")
	}
	if base.Host == "" {
		return nil, fmt.Errorf("control URL has no host")
	}
	base.Path, base.RawPath, base.RawQuery, base.Fragment = "", "", "", ""

	next := cfg.Transport
	if next == nil {
		next = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: cfg.requestTimeout(),
			MaxIdleConnsPerHost:   8,
		}
	}
	return &controlClient{
		base: base,
		http: &http.Client{
			Transport: readOnlyTransport{host: base.Host, next: next},
			Timeout:   cfg.requestTimeout(),
			// A redirect could move the caller's credential to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		maxBody:   cfg.maxResponseBytes(),
		userAgent: "karst-mcp/" + cfg.version(),
	}, nil
}

// path fills ep's placeholders with escaped arguments.
func (c *controlClient) path(ep endpoint, args ...string) (string, error) {
	tmpl := string(ep)
	for _, a := range args {
		i := strings.Index(tmpl, "{}")
		if i < 0 {
			return "", fmt.Errorf("karst-mcp: too many path arguments for %s", ep)
		}
		tmpl = tmpl[:i] + url.PathEscape(a) + tmpl[i+2:]
	}
	if strings.Contains(tmpl, "{}") {
		return "", fmt.Errorf("karst-mcp: missing path argument for %s", ep)
	}
	return tmpl, nil
}

// get reads ep as cred and decodes the JSON body into out.
func (c *controlClient) get(ctx context.Context, cred credential, ep endpoint, args []string, query url.Values, out any) error {
	p, err := c.path(ep, args...)
	if err != nil {
		return err
	}
	u := *c.base
	u.RawPath = p
	u.Path, _ = url.PathUnescape(p)
	u.RawQuery = query.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+cred.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if id := correlationIDFrom(ctx); id != "" {
		req.Header.Set("X-Request-Id", id)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, errNotReadOnly) {
			return &ToolError{Code: CodeInternal, Message: "the connector refused to make a non-read-only request"}
		}
		if ctx.Err() != nil || isTimeout(err) {
			return &ToolError{Code: CodeUnavailable, Message: "the Karst control plane did not answer in time; it may be down or overloaded, so try again shortly"}
		}
		return &ToolError{Code: CodeUnavailable, Message: "the Karst control plane could not be reached; check that karst-control is running and that KARST_MCP_CONTROL_URL is right"}
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBody+1))
	if err != nil {
		return &ToolError{Code: CodeUnavailable, Message: "the control plane's response was cut off; try again"}
	}
	if int64(len(body)) > c.maxBody {
		return &ToolError{Code: CodeTooLarge, Message: "the control plane's response is larger than this connector returns; narrow the query with a filter or a smaller limit"}
	}
	if resp.StatusCode/100 != 2 {
		return upstreamError(resp.StatusCode, body)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return &ToolError{Code: CodeUpstream, Message: "the control plane returned a response this connector does not understand; karst-mcp and karst-control may be different versions"}
	}
	return nil
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// upstreamError turns a management API failure into an actionable tool
// error. It never echoes the response body verbatim beyond the server's own
// short message, and that message is scrubbed like any other free text.
func upstreamError(status int, body []byte) *ToolError {
	var parsed struct {
		Message string `json:"message"`
		Code    any    `json:"code"`
	}
	_ = json.Unmarshal(body, &parsed)
	detail := truncate(scrubText(parsed.Message), 200)

	switch {
	case status == http.StatusUnauthorized:
		return &ToolError{Code: CodeUnauthorized, Message: "Karst rejected the credential: it is invalid, expired or has been revoked. Create a new personal access token and reconnect."}
	case status == http.StatusForbidden:
		msg := "this credential's role does not allow this read"
		if detail != "" {
			msg += " (" + detail + ")"
		}
		return &ToolError{Code: CodeForbidden, Message: msg + ". Ask an owner or admin for a role that grants it, such as auditor or noc."}
	case status == http.StatusNotFound:
		return &ToolError{Code: CodeNotFound, Message: "nothing with that identifier exists in this account; list the resources first to get a current ID"}
	case status == http.StatusTooManyRequests:
		return &ToolError{Code: CodeRateLimited, Message: "the control plane is rate limiting this credential; wait a little before the next call"}
	case status == http.StatusBadRequest || status == http.StatusUnprocessableEntity:
		msg := "the control plane rejected the query"
		if detail != "" {
			msg += ": " + detail
		}
		return &ToolError{Code: CodeInvalidInput, Message: msg}
	case status >= 500:
		return &ToolError{Code: CodeUnavailable, Message: fmt.Sprintf("the control plane failed with HTTP %d; try again, and check karst-control's logs if it persists", status)}
	default:
		return &ToolError{Code: CodeUpstream, Message: fmt.Sprintf("the control plane answered HTTP %d", status)}
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
