// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// A fixed low-entropy token, built at run time so no literal in the tree
// looks like a credential to a secret scanner.
var testToken = strings.Repeat("t", 40)

// fakeRunner records every command and answers from a script.
type fakeRunner struct {
	mu    sync.Mutex
	calls [][]string
	reply func(name string, args []string) (string, error)
}

func (f *fakeRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{name}, args...))
	f.mu.Unlock()
	if f.reply != nil {
		return f.reply(name, args)
	}
	return "", nil
}

func (f *fakeRunner) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		out = append(out, strings.Join(c, " "))
	}
	return out
}

func init() {
	restartSettle = 0
	journalLag = 0
}

func testConfig() config {
	return config{
		rcUnit:         "claude-rc@adrian.service",
		karstdUnit:     "karstd.service",
		statusUnit:     "karst-mcp-karst-status.service",
		dnsRevertUnit:  "karst-mcp-dns-revert.service",
		writesPerHour:  2,
		readsPerMinute: 30,
		allowOrigins:   map[string]bool{},
	}
}

func newTestServer(t *testing.T, cfg config, r runner) *server {
	t.Helper()
	if r == nil {
		r = &fakeRunner{}
	}
	return newServer(cfg, []byte(testToken), r, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func post(t *testing.T, s http.Handler, body string, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.RemoteAddr = "127.0.0.1:50000"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testToken)
	for k, v := range hdr {
		if v == "" {
			req.Header.Del(k)
		} else {
			req.Header.Set(k, v)
		}
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func decode(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("response is not JSON (%d): %q", rec.Code, rec.Body.String())
	}
	return m
}

func callTool(t *testing.T, s http.Handler, name string, args string) (text string, isError bool) {
	t.Helper()
	if args == "" {
		args = "{}"
	}
	rec := post(t, s, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"`+name+`","arguments":`+args+`}}`, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("tools/call %s: HTTP %d %s", name, rec.Code, rec.Body.String())
	}
	m := decode(t, rec)
	res, ok := m["result"].(map[string]any)
	if !ok {
		t.Fatalf("tools/call %s: no result: %v", name, m)
	}
	content := res["content"].([]any)
	return content[0].(map[string]any)["text"].(string), res["isError"].(bool)
}

func TestAuth(t *testing.T) {
	s := newTestServer(t, testConfig(), nil)
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`

	for name, hdr := range map[string]map[string]string{
		"missing": {"Authorization": ""},
		"wrong":   {"Authorization": "Bearer " + strings.Repeat("x", len(testToken))},
		"basic":   {"Authorization": "Basic " + testToken},
		"empty":   {"Authorization": "Bearer "},
	} {
		rec := post(t, s, ping, hdr)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s token: got %d, want 401", name, rec.Code)
		}
		if !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Bearer") {
			t.Errorf("%s token: no WWW-Authenticate challenge", name)
		}
	}
	if rec := post(t, s, ping, nil); rec.Code != http.StatusOK {
		t.Errorf("right token: got %d, want 200", rec.Code)
	}
	if rec := post(t, s, ping, map[string]string{"Authorization": "bearer " + testToken}); rec.Code != http.StatusOK {
		t.Errorf("lower-case scheme: got %d, want 200", rec.Code)
	}
}

func TestRoutingAndMethods(t *testing.T) {
	s := newTestServer(t, testConfig(), nil)

	req := httptest.NewRequest(http.MethodPost, "/other", nil)
	req.RemoteAddr = "127.0.0.1:1"
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("other path: got %d, want 404", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/mcp", nil)
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Authorization", "Bearer "+testToken)
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != http.MethodPost {
		t.Errorf("GET: got %d Allow=%q, want 405 Allow=POST", rec.Code, rec.Header().Get("Allow"))
	}
}

func TestOrigin(t *testing.T) {
	cfg := testConfig()
	cfg.allowOrigins = map[string]bool{"https://claude.ai": true}
	s := newTestServer(t, cfg, nil)
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`

	if rec := post(t, s, ping, map[string]string{"Origin": "https://evil.example"}); rec.Code != http.StatusForbidden {
		t.Errorf("foreign origin: got %d, want 403", rec.Code)
	}
	if rec := post(t, s, ping, map[string]string{"Origin": "https://claude.ai"}); rec.Code != http.StatusOK {
		t.Errorf("allowed origin: got %d, want 200", rec.Code)
	}
	if rec := post(t, s, ping, nil); rec.Code != http.StatusOK {
		t.Errorf("no origin: got %d, want 200", rec.Code)
	}
}

func TestClientAllowlist(t *testing.T) {
	cfg := testConfig()
	cfg.allowCIDRs = []netip.Prefix{netip.MustParsePrefix("160.79.104.0/21")}
	ping := `{"jsonrpc":"2.0","id":1,"method":"ping"}`

	direct := newTestServer(t, cfg, nil)
	if rec := post(t, direct, ping, nil); rec.Code != http.StatusForbidden {
		t.Errorf("loopback peer outside allowlist: got %d, want 403", rec.Code)
	}
	// Without -trust-forwarded-for a forged header changes nothing.
	if rec := post(t, direct, ping, map[string]string{"X-Forwarded-For": "160.79.104.9"}); rec.Code != http.StatusForbidden {
		t.Errorf("untrusted X-Forwarded-For: got %d, want 403", rec.Code)
	}

	cfg.trustForwarded = true
	proxied := newTestServer(t, cfg, nil)
	if rec := post(t, proxied, ping, map[string]string{"X-Forwarded-For": "160.79.104.9"}); rec.Code != http.StatusOK {
		t.Errorf("allowed client: got %d, want 200", rec.Code)
	}
	// The proxy appends the real client last; an entry the caller put first
	// must not count.
	if rec := post(t, proxied, ping, map[string]string{"X-Forwarded-For": "160.79.104.9, 203.0.113.5"}); rec.Code != http.StatusForbidden {
		t.Errorf("spoofed first entry: got %d, want 403", rec.Code)
	}
	if rec := post(t, proxied, ping, nil); rec.Code != http.StatusForbidden {
		t.Errorf("no forwarded client: got %d, want 403", rec.Code)
	}
}

func TestInitializeAndList(t *testing.T) {
	s := newTestServer(t, testConfig(), nil)

	rec := post(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`, nil)
	m := decode(t, rec)
	res := m["result"].(map[string]any)
	if res["protocolVersion"] != "2025-03-26" {
		t.Errorf("protocol version: got %v, want the client's 2025-03-26", res["protocolVersion"])
	}
	if res["serverInfo"].(map[string]any)["name"] != serverName {
		t.Errorf("serverInfo: %v", res["serverInfo"])
	}

	rec = post(t, s, `{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}`, nil)
	if got := decode(t, rec)["result"].(map[string]any)["protocolVersion"]; got != latestProtocol {
		t.Errorf("unknown client version: got %v, want %s", got, latestProtocol)
	}

	rec = post(t, s, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, nil)
	if rec.Code != http.StatusAccepted || rec.Body.Len() != 0 {
		t.Errorf("notification: got %d %q, want 202 and no body", rec.Code, rec.Body.String())
	}

	rec = post(t, s, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, nil)
	tools := decode(t, rec)["result"].(map[string]any)["tools"].([]any)
	want := map[string]bool{
		"host_status": false, "rc_log": false, "net_check": false, "tailscale_status": false,
		"karst_status": false, "restart_remote_control": true, "restart_karstd": true, "karst_dns_revert": true,
	}
	if len(tools) != len(want) {
		t.Fatalf("tools/list: %d tools, want %d", len(tools), len(want))
	}
	for _, raw := range tools {
		td := raw.(map[string]any)
		name := td["name"].(string)
		write, ok := want[name]
		if !ok {
			t.Errorf("unexpected tool %s", name)
			continue
		}
		ann := td["annotations"].(map[string]any)
		if ann["readOnlyHint"] != !write {
			t.Errorf("%s readOnlyHint = %v", name, ann["readOnlyHint"])
		}
		schema := td["inputSchema"].(map[string]any)
		if schema["type"] != "object" || schema["additionalProperties"] != false {
			t.Errorf("%s schema must be a closed object: %v", name, schema)
		}
	}
}

func TestProtocolErrors(t *testing.T) {
	s := newTestServer(t, testConfig(), nil)
	cases := map[string]struct {
		body string
		code float64
	}{
		"parse":          {`{"jsonrpc":`, errParse},
		"batch":          {`[{"jsonrpc":"2.0","id":1,"method":"ping"}]`, errInvalidRequest},
		"unknown method": {`{"jsonrpc":"2.0","id":1,"method":"resources/list"}`, errMethodNotFound},
		"unknown tool":   {`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"exec","arguments":{}}}`, errInvalidParams},
	}
	for name, c := range cases {
		m := decode(t, post(t, s, c.body, nil))
		e, ok := m["error"].(map[string]any)
		if !ok || e["code"] != c.code {
			t.Errorf("%s: got %v, want error code %v", name, m, c.code)
		}
	}
}

func TestBodyLimit(t *testing.T) {
	s := newTestServer(t, testConfig(), nil)
	big := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{"pad":"` + strings.Repeat("a", maxBodyBytes) + `"}}`
	if rec := post(t, s, big, nil); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized body: got %d, want 413", rec.Code)
	}
}

func TestToolArguments(t *testing.T) {
	f := &fakeRunner{}
	s := newTestServer(t, testConfig(), f)

	if _, isErr := callTool(t, s, "host_status", `{"unit":"sshd.service"}`); !isErr {
		t.Error("host_status accepted an unknown argument")
	}
	for _, bad := range []string{`{"lines":0}`, `{"lines":201}`, `{"lines":"80; rm -rf /"}`, `{"unit":"x"}`} {
		if _, isErr := callTool(t, s, "rc_log", bad); !isErr {
			t.Errorf("rc_log accepted %s", bad)
		}
	}
	if _, isErr := callTool(t, s, "rc_log", `{"lines":5}`); isErr {
		t.Error("rc_log refused lines=5")
	}
	got := f.commands()
	last := got[len(got)-1]
	if last != "journalctl --no-pager -o short-iso -n 5 -u claude-rc@adrian.service" {
		t.Errorf("rc_log ran %q", last)
	}
}

func TestRestartAndRateLimit(t *testing.T) {
	f := &fakeRunner{}
	s := newTestServer(t, testConfig(), f) // two writes per hour

	if text, isErr := callTool(t, s, "restart_remote_control", ""); isErr {
		t.Fatalf("restart_remote_control: %s", text)
	}
	if text, isErr := callTool(t, s, "restart_karstd", ""); isErr {
		t.Fatalf("restart_karstd: %s", text)
	}
	text, isErr := callTool(t, s, "restart_remote_control", "")
	if !isErr || !strings.Contains(text, "Rate limit") {
		t.Errorf("third write in an hour: got %q, want a rate-limit error", text)
	}
	// Reads have their own budget.
	if _, isErr := callTool(t, s, "host_status", ""); isErr {
		t.Error("read refused after the write budget ran out")
	}

	var restarts []string
	for _, c := range f.commands() {
		if strings.HasPrefix(c, "systemctl restart") {
			restarts = append(restarts, c)
		}
	}
	want := []string{
		"systemctl restart --no-block -- claude-rc@adrian.service",
		"systemctl restart --no-block -- karstd.service",
	}
	if strings.Join(restarts, "\n") != strings.Join(want, "\n") {
		t.Errorf("restarts:\n%s\nwant:\n%s", strings.Join(restarts, "\n"), strings.Join(want, "\n"))
	}
}

func TestDNSRevertRefusesWhileKarstdRuns(t *testing.T) {
	state := "active"
	f := &fakeRunner{reply: func(name string, args []string) (string, error) {
		joined := strings.Join(args, " ")
		switch {
		case name == "systemctl" && strings.Contains(joined, "ActiveState --value"):
			return state + "\n", nil
		case name == "systemctl" && strings.Contains(joined, "InvocationID"):
			return "0123456789abcdef0123456789abcdef\n", nil
		case name == "journalctl":
			return "reverted resolver for wg-karst\n", nil
		}
		return "", nil
	}}
	cfg := testConfig()
	cfg.writesPerHour = 5
	s := newTestServer(t, cfg, f)

	text, isErr := callTool(t, s, "karst_dns_revert", "")
	if !isErr || !strings.Contains(text, "Restart karstd instead") {
		t.Errorf("revert under a running karstd: got %q", text)
	}
	for _, c := range f.commands() {
		if strings.Contains(c, "systemctl start") {
			t.Fatalf("started a unit while karstd was active: %s", c)
		}
	}

	state = "failed"
	text, isErr = callTool(t, s, "karst_dns_revert", "")
	if isErr || !strings.Contains(text, "reverted resolver") {
		t.Errorf("revert with karstd stopped: got %q (error %v)", text, isErr)
	}
	cmds := f.commands()
	if !contains(cmds, "systemctl start --wait -- karst-mcp-dns-revert.service") ||
		!contains(cmds, "journalctl --no-pager -o cat _SYSTEMD_INVOCATION_ID=0123456789abcdef0123456789abcdef") {
		t.Errorf("revert ran:\n%s", strings.Join(cmds, "\n"))
	}
}

func TestOneshotRejectsOddInvocationID(t *testing.T) {
	f := &fakeRunner{reply: func(name string, args []string) (string, error) {
		if name == "systemctl" && strings.Contains(strings.Join(args, " "), "InvocationID") {
			return "../../etc\n", nil
		}
		return "", nil
	}}
	s := newTestServer(t, testConfig(), f)
	if _, isErr := callTool(t, s, "karst_status", ""); !isErr {
		t.Error("karst_status accepted a malformed invocation id")
	}
	for _, c := range f.commands() {
		if strings.HasPrefix(c, "journalctl") {
			t.Errorf("read the journal with a malformed id: %s", c)
		}
	}
}

func TestToolErrorsAreRedacted(t *testing.T) {
	f := &fakeRunner{reply: func(name string, args []string) (string, error) {
		return "visit https://claude.ai/code/session_01AbCdEf?token=zzz to continue", errors.New("exit status 1")
	}}
	s := newTestServer(t, testConfig(), f)
	text, isErr := callTool(t, s, "rc_log", "")
	if !isErr {
		t.Error("runner error not reported")
	}
	if strings.Contains(text, "session_01AbCdEf") || strings.Contains(text, "token=zzz") {
		t.Errorf("output not redacted: %q", text)
	}
}

func TestRedact(t *testing.T) {
	cases := map[string]string{
		"key sk-ant-api03-AbC_d-ef end":                          "key [redacted] end",
		"open https://claude.ai/code/session_01XYZ?x=1 now":      "open https://claude.ai/[redacted] now",
		"bearer " + strings.Repeat("Ab3", 20):                    "bearer [redacted]",
		"Remote Control disconnected after 3 retries (HTTP 403)": "Remote Control disconnected after 3 retries (HTTP 403)",
	}
	for in, want := range cases {
		if got := redact(in); got != want {
			t.Errorf("redact(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestValidUnitName(t *testing.T) {
	for _, ok := range []string{"karstd.service", "claude-rc@adrian.service", "karst-mcp-dns-revert.service"} {
		if !validUnitName(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", "karstd", "--all.service", "a b.service", "*.service", "x;y.service", "karstd.socket", "../x.service"} {
		if validUnitName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestReadToken(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := readToken(write("open", testToken, 0o644)); err == nil {
		t.Error("world-readable token file accepted")
	}
	if _, err := readToken(write("short", "short", 0o600)); err == nil {
		t.Error("short token accepted")
	}
	tok, err := readToken(write("good", testToken+"\n", 0o600))
	if err != nil || !bytes.Equal(tok, []byte(testToken)) {
		t.Errorf("good token: %q, %v", tok, err)
	}
}

func TestParseFlags(t *testing.T) {
	base := []string{"-token-file", "/run/credentials/karst-mcp.service/token", "-rc-unit", "claude-rc@adrian.service"}
	cfg, err := parseFlags(append(base, "-allow-cidr", "160.79.104.0/21, 153.61.208.0/20", "-allow-origin", "https://claude.ai"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.allowCIDRs) != 2 || !cfg.allowOrigins["https://claude.ai"] || cfg.listen != "127.0.0.1:8765" {
		t.Errorf("parsed %+v", cfg)
	}
	for name, args := range map[string][]string{
		"no token":  {"-rc-unit", "claude-rc@adrian.service"},
		"no unit":   {"-token-file", "/x"},
		"bad unit":  append(append([]string{}, base...), "-karstd-unit", "--all"),
		"bad cidr":  append(append([]string{}, base...), "-allow-cidr", "not-a-prefix"),
		"bad limit": append(append([]string{}, base...), "-reads-per-minute", "0"),
	} {
		if _, err := parseFlags(args); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
