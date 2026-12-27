// SPDX-License-Identifier: AGPL-3.0-or-later
package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/time/rate"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
func response(code int, text string) *http.Response {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(text)), Header: make(http.Header)}
}
func apiForTest(t *testing.T, credential string, f roundTripFunc) *controlAPI {
	t.Helper()
	a, err := newAPI("https://control.example", "Token", credential, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.client.Transport = f
	a.limiter = rate.NewLimiter(rate.Inf, 1)
	return a
}

func connect(t *testing.T, api *controlAPI) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	ct, st := mcp.NewInMemoryTransports()
	ss, err := newServer(api).Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "karst-test", Version: "1"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}
func call(t *testing.T, cs *mcp.ClientSession, name string, arguments map[string]any) *mcp.CallToolResult {
	t.Helper()
	r, err := cs.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: arguments})
	if err != nil {
		t.Fatal(err)
	}
	return r
}
func encoded(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestDiscoveryPaginationProjectionAndScope(t *testing.T) {
	f := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method != http.MethodGet || r.URL.Host != "control.example" || r.URL.Path != "/api/karst/v1/nodes" {
			t.Errorf("unexpected request: %s %s", r.Method, r.URL)
		}
		if r.URL.Query().Get("cursor") != "5" || r.URL.Query().Get("limit") != "10" || r.URL.Query().Get("posture") != "pq" {
			t.Errorf("bad query %s", r.URL.RawQuery)
		}
		if r.Header.Get("X-Request-ID") == "" {
			t.Error("missing correlation ID")
		}
		switch r.Header.Get("Authorization") {
		case "Token account-a":
			return response(200, `{"items":[{"handle":"node-a","name":"alpha","platform":"linux","enabled":true,"posture":{"status":"pq","observed_at":null,"private_key":"secret-a"},"private_key":"secret-b","enrollment_token":"secret-c"}],"next_cursor":"15"}`), nil
		case "Token account-b":
			return response(200, `{"items":[{"handle":"node-b","name":"beta","posture":{"status":"unknown","observed_at":null}}],"next_cursor":null}`), nil
		default:
			return response(401, `{"error":"secret-d"}`), nil
		}
	})
	a := connect(t, apiForTest(t, "account-a", f))
	b := connect(t, apiForTest(t, "account-b", f))
	discovered, err := a.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(discovered.Tools) != 5 {
		t.Fatalf("tool count %d", len(discovered.Tools))
	}
	for _, tool := range discovered.Tools {
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Errorf("not read-only: %s", tool.Name)
		}
		if tool.OutputSchema == nil {
			t.Errorf("missing output schema: %s", tool.Name)
		}
	}
	args := map[string]any{"cursor": "5", "limit": 10, "posture": "pq"}
	for _, tt := range []struct {
		cs          *mcp.ClientSession
		want, other string
	}{{a, "alpha", "beta"}, {b, "beta", "alpha"}} {
		r := call(t, tt.cs, "karst_list_nodes", args)
		data := encoded(t, r)
		if r.IsError || !strings.Contains(data, tt.want) || strings.Contains(data, tt.other) || strings.Contains(data, "secret-") {
			t.Errorf("wrong or unredacted result: %s", data)
		}
	}
}

func TestPathHandleEscapingAndErrors(t *testing.T) {
	handle := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{255}, 32))
	var calls int
	api := apiForTest(t, "test", func(r *http.Request) (*http.Response, error) {
		calls++
		if !strings.Contains(r.URL.EscapedPath(), "%2F") || !strings.HasSuffix(r.URL.EscapedPath(), "/paths") {
			t.Errorf("incorrect escaped path: %s", r.URL.EscapedPath())
		}
		return response(403, `{"error":"private-token-value"}`), nil
	})
	cs := connect(t, api)
	r := call(t, cs, "karst_get_node_paths", map[string]any{"handle": handle})
	s := encoded(t, r)
	if !r.IsError || !strings.Contains(s, "denied access") || strings.Contains(s, "private-token-value") {
		t.Fatalf("unsafe error: %s", s)
	}
	r = call(t, cs, "karst_get_node_paths", map[string]any{"handle": "../../invitations"})
	if !r.IsError || calls != 1 {
		t.Fatalf("invalid handle reached upstream: %d", calls)
	}
	r = call(t, cs, "karst_list_nodes", map[string]any{"limit": 201})
	if !r.IsError || calls != 1 {
		t.Fatalf("invalid limit reached upstream: %d", calls)
	}
}

func TestUpstreamFailuresAndRevocation(t *testing.T) {
	code := 200
	var fail bool
	api := apiForTest(t, "test", func(*http.Request) (*http.Response, error) {
		if fail {
			return nil, fmt.Errorf("private URL containing secret")
		}
		return response(code, `{"items":[],"next_cursor":null,"secret":"private"}`), nil
	})
	cs := connect(t, api)
	if r := call(t, cs, "karst_list_nodes", nil); r.IsError {
		t.Fatal(encoded(t, r))
	}
	code = 401 // Revocation at the origin takes effect on the very next call.
	if r := call(t, cs, "karst_list_nodes", nil); !r.IsError || !strings.Contains(encoded(t, r), "revoked") {
		t.Fatal(encoded(t, r))
	}
	fail = true
	if r := call(t, cs, "karst_list_nodes", nil); !r.IsError || strings.Contains(encoded(t, r), "secret") {
		t.Fatal(encoded(t, r))
	}
}
func TestConfigAndResponseLimit(t *testing.T) {
	for _, url := range []string{"http://control.example", "https://user@control.example", "https://control.example/api", "https://control.example?x=y"} {
		if _, err := newAPI(url, "Token", "test", slog.Default()); err == nil {
			t.Errorf("accepted %s", url)
		}
	}
	api := apiForTest(t, "test", func(*http.Request) (*http.Response, error) {
		return response(200, strings.Repeat("x", maxResponseBytes+1)), nil
	})
	var out nodePage
	if err := api.get(context.Background(), "listNodes", "/api/karst/v1/nodes", nil, &out); err == nil || !strings.Contains(err.Error(), "exceeded") {
		t.Fatalf("bad size result: %v", err)
	}
}
