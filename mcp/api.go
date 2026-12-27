// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/time/rate"
)

const maxResponseBytes = 4 << 20

type controlAPI struct {
	origin  string
	auth    string
	client  *http.Client
	log     *slog.Logger
	limiter *rate.Limiter
}

func newAPI(origin, scheme, token string, log *slog.Logger) (*controlAPI, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("KARST_MCP_CONTROL_URL must be an HTTPS origin (no credentials, path, query or fragment)")
	}
	if (scheme != "Token" && scheme != "Bearer") || token == "" || strings.ContainsAny(token, " \t\r\n") {
		return nil, errors.New("invalid Karst credential or authentication scheme")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.MaxConnsPerHost = 4
	return &controlAPI{
		origin: strings.TrimSuffix(u.String(), "/"),
		auth:   scheme + " " + token,
		client: &http.Client{
			Transport: transport,
			Timeout:   15 * time.Second,
			// Never forward a credential to a different origin or route.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		log:     log,
		limiter: rate.NewLimiter(5, 5),
	}, nil
}

// The caller cannot supply a method, hostname, or arbitrary API path.
func (a *controlAPI) get(ctx context.Context, operation, path string, query url.Values, out any) (err error) {
	id := rand.Text()
	start := time.Now()
	var status int
	defer func() {
		a.log.Info("karst_mcp_read", "operation", operation, "correlation_id", id,
			"http_status", status, "success", err == nil, "duration_ms", time.Since(start).Milliseconds())
	}()
	if !a.limiter.Allow() {
		return errors.New("connector rate limit reached; retry later")
	}
	endpoint := a.origin + path
	if len(query) != 0 {
		endpoint += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return errors.New("cannot construct Karst request")
	}
	req.Header.Set("Authorization", a.auth)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Request-ID", id)
	resp, err := a.client.Do(req)
	if err != nil {
		// The underlying error may include URLs or other private data.
		return errors.New("Karst control plane unavailable; check connectivity, TLS trust and timeout")
	}
	defer resp.Body.Close()
	status = resp.StatusCode
	switch status {
	case http.StatusOK:
	case http.StatusUnauthorized:
		return errors.New("Karst authentication failed; credential may be expired or revoked")
	case http.StatusForbidden:
		return errors.New("Karst denied access; check the caller's role and permissions")
	case http.StatusNotFound:
		return errors.New("Karst resource not found or not visible to this caller")
	case http.StatusTooManyRequests:
		return errors.New("Karst rate limit reached; retry later")
	default:
		return fmt.Errorf("Karst request failed (HTTP %d)", status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return errors.New("cannot read Karst response")
	}
	if len(body) > maxResponseBytes {
		return errors.New("Karst response exceeded connector limit; narrow the query")
	}
	if bytes.Equal(bytes.TrimSpace(body), []byte("null")) {
		return errors.New("Karst returned an invalid response")
	}
	if err := json.Unmarshal(body, out); err != nil {
		// Don't send response diagnostics or unprojected fields to the model.
		return errors.New("Karst returned an invalid response")
	}
	return nil
}

func nodePath(handle string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(handle)
	if err != nil || len(raw) != 32 || base64.StdEncoding.EncodeToString(raw) != handle {
		return "", errors.New("handle must be a canonical Karst node handle")
	}
	return "/api/karst/v1/nodes/" + url.PathEscape(handle), nil
}

type listNodesInput struct {
	Cursor  string `json:"cursor,omitempty" jsonschema:"Opaque next_cursor returned by a previous list_nodes call"`
	Limit   *int   `json:"limit,omitempty" jsonschema:"Page size, 1–200 (default 50)"`
	Posture string `json:"posture,omitempty" jsonschema:"Optional cryptographic posture: pq, lattice_only, stale, unknown"`
}

func (in listNodesInput) query() (url.Values, error) {
	q := url.Values{}
	if in.Limit != nil && (*in.Limit < 1 || *in.Limit > 200) {
		return nil, errors.New("limit must be between 1 and 200, or omitted")
	}
	if in.Limit != nil {
		q.Set("limit", strconv.Itoa(*in.Limit))
	}
	if in.Cursor != "" {
		if len(in.Cursor) > 128 {
			return nil, errors.New("cursor is too long")
		}
		q.Set("cursor", in.Cursor)
	}
	switch in.Posture {
	case "":
	case "pq", "lattice_only", "stale", "unknown":
		q.Set("posture", in.Posture)
	default:
		return nil, errors.New("invalid posture filter")
	}
	return q, nil
}
