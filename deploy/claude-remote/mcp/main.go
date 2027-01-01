// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

// karst-mcp is a deliberately small remote MCP server for reaching a
// self-hosted Karst host from Claude when the host's own Claude Code
// Remote Control session has dropped.
//
// It speaks the MCP streamable-HTTP transport statelessly: every request is a
// single JSON-RPC message POSTed to /mcp, answered with application/json. It
// never opens a server-sent event stream and never issues a session id.
//
// The security model assumes the caller can be tricked, not only
// impersonated: anyone signed in to the operator's Claude account, or a prompt
// injection in something one of their chats reads, can reach these tools. So
// the tool list is fixed, no tool takes free-form text, nothing runs a shell,
// writes are rate-limited, and privileged work happens only by starting or
// restarting systemd units that a polkit rule names. The bearer token is
// defence in depth, not the main control.
//
// It depends only on the Go standard library.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	serverName    = "karst-mcp"
	serverVersion = "0.1.0"
	maxBodyBytes  = 64 << 10
	// The newest protocol revision this server was written against. A client
	// asking for one of supportedProtocols gets it echoed back; anything else
	// gets this one, and the client decides whether it can continue.
	latestProtocol = "2025-06-18"
)

var supportedProtocols = map[string]bool{
	"2024-11-05": true,
	"2025-03-26": true,
	"2025-06-18": true,
	"2025-11-25": true,
}

type config struct {
	listen         string
	tokenFile      string
	allowCIDRs     []netip.Prefix
	trustForwarded bool
	allowOrigins   map[string]bool
	rcUnit         string
	karstdUnit     string
	statusUnit     string
	dnsRevertUnit  string
	writesPerHour  int
	readsPerMinute int
}

func main() {
	cfg, err := parseFlags(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))

	token, err := readToken(cfg.tokenFile)
	if err != nil {
		logger.Error("token", "err", err)
		os.Exit(1)
	}

	srv := newServer(cfg, token, systemRunner{}, logger)
	httpSrv := &http.Server{
		Addr:              cfg.listen,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdown)
	}()

	logger.Info("listening", "addr", cfg.listen, "allow_cidrs", len(cfg.allowCIDRs), "trust_forwarded", cfg.trustForwarded)
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("serve", "err", err)
		os.Exit(1)
	}
}

func parseFlags(args []string) (config, error) {
	fs := flag.NewFlagSet(serverName, flag.ContinueOnError)
	var cfg config
	var cidrs, origins string
	fs.StringVar(&cfg.listen, "listen", "127.0.0.1:8765", "address to listen on; keep it on loopback and let the tunnel reach it")
	fs.StringVar(&cfg.tokenFile, "token-file", "", "file holding the bearer token (required; under systemd use $CREDENTIALS_DIRECTORY/token)")
	fs.StringVar(&cidrs, "allow-cidr", "", "comma-separated client prefixes to accept, for example Anthropic's 160.79.104.0/21,153.61.208.0/20; empty accepts any")
	fs.BoolVar(&cfg.trustForwarded, "trust-forwarded-for", false, "take the client address from the last X-Forwarded-For entry (only behind a proxy that sets it)")
	fs.StringVar(&origins, "allow-origin", "", "comma-separated Origin values to accept; requests carrying any other Origin are refused")
	fs.StringVar(&cfg.rcUnit, "rc-unit", "", "systemd unit running claude remote-control, for example claude-rc@adrian.service (required)")
	fs.StringVar(&cfg.karstdUnit, "karstd-unit", "karstd.service", "systemd unit running karstd")
	fs.StringVar(&cfg.statusUnit, "karst-status-unit", "karst-mcp-karst-status.service", "oneshot unit that runs the karst status commands as root")
	fs.StringVar(&cfg.dnsRevertUnit, "dns-revert-unit", "karst-mcp-dns-revert.service", "oneshot unit that runs karst dns revert as root")
	fs.IntVar(&cfg.writesPerHour, "writes-per-hour", 3, "write tool calls allowed per rolling hour, across all write tools")
	fs.IntVar(&cfg.readsPerMinute, "reads-per-minute", 30, "read tool calls allowed per rolling minute")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	if cfg.tokenFile == "" {
		return config{}, errors.New("-token-file is required")
	}
	if cfg.rcUnit == "" {
		return config{}, errors.New("-rc-unit is required")
	}
	for _, u := range []string{cfg.rcUnit, cfg.karstdUnit, cfg.statusUnit, cfg.dnsRevertUnit} {
		if !validUnitName(u) {
			return config{}, fmt.Errorf("not a plain .service unit name: %q", u)
		}
	}
	for _, c := range splitList(cidrs) {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return config{}, fmt.Errorf("-allow-cidr %q: %w", c, err)
		}
		cfg.allowCIDRs = append(cfg.allowCIDRs, p.Masked())
	}
	cfg.allowOrigins = map[string]bool{}
	for _, o := range splitList(origins) {
		cfg.allowOrigins[o] = true
	}
	if cfg.writesPerHour < 0 || cfg.readsPerMinute < 1 {
		return config{}, errors.New("rate limits must be non-negative, and reads at least 1")
	}
	return cfg, nil
}

func splitList(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// validUnitName accepts names like karstd.service and claude-rc@adrian.service
// and nothing that systemctl could read as an option or a glob.
func validUnitName(u string) bool {
	if !strings.HasSuffix(u, ".service") || len(u) > 128 || strings.HasPrefix(u, "-") {
		return false
	}
	for _, r := range u {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.' || r == '@':
		default:
			return false
		}
	}
	return true
}

// readToken refuses a token file anyone but its owner can read, and a token
// too short to be a random secret.
func readToken(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s is mode %o; make it 0600 or 0400", path, info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	tok := []byte(strings.TrimSpace(string(raw)))
	if len(tok) < 32 {
		return nil, fmt.Errorf("%s holds %d bytes; use at least 32 random characters (openssl rand -base64 32)", path, len(tok))
	}
	return tok, nil
}

type server struct {
	cfg       config
	tokenHash [32]byte
	runner    runner
	log       *slog.Logger
	tools     []tool
	byName    map[string]*tool
	writes    *window
	reads     *window
}

func newServer(cfg config, token []byte, r runner, logger *slog.Logger) *server {
	s := &server{
		cfg:       cfg,
		tokenHash: sha256.Sum256(token),
		runner:    r,
		log:       logger,
		writes:    newWindow(cfg.writesPerHour, time.Hour),
		reads:     newWindow(cfg.readsPerMinute, time.Minute),
	}
	s.tools = s.toolset()
	s.byName = make(map[string]*tool, len(s.tools))
	for i := range s.tools {
		s.byName[s.tools[i].Name] = &s.tools[i]
	}
	return s
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	client, ok := s.clientAddr(r)
	if !ok {
		s.log.Warn("refused", "reason", "client address not allowed", "client", client.String(), "path", r.URL.Path)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.URL.Path != "/mcp" {
		http.NotFound(w, r)
		return
	}
	// DNS-rebinding guard, as the transport spec asks: a browser always sends
	// Origin, a server-side MCP client normally does not.
	if o := r.Header.Get("Origin"); o != "" && !s.cfg.allowOrigins[o] {
		s.log.Warn("refused", "reason", "origin", "origin", o, "client", client.String())
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !s.authorized(r) {
		s.log.Warn("refused", "reason", "token", "client", client.String())
		w.Header().Set("WWW-Authenticate", `Bearer realm="karst-mcp"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.Method != http.MethodPost {
		// No server-sent event stream and no sessions to delete.
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBodyBytes))
	if err != nil {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	resp, notify := s.handle(r.Context(), body, client)
	if notify {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *server) authorized(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return false
	}
	got := sha256.Sum256([]byte(strings.TrimSpace(h[len(prefix):])))
	return subtle.ConstantTimeCompare(got[:], s.tokenHash[:]) == 1
}

// clientAddr returns the address to check against -allow-cidr. Behind a
// tunnel the TCP peer is the tunnel's own loopback hop, so with
// -trust-forwarded-for it uses the last X-Forwarded-For entry, the one the
// proxy itself appended. With an allowlist set, a request whose client cannot
// be determined is refused.
func (s *server) clientAddr(r *http.Request) (netip.Addr, bool) {
	var addr netip.Addr
	if s.cfg.trustForwarded {
		if xff := r.Header.Values("X-Forwarded-For"); len(xff) > 0 {
			entries := strings.Split(xff[len(xff)-1], ",")
			addr, _ = netip.ParseAddr(strings.TrimSpace(entries[len(entries)-1]))
		}
	} else if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		addr, _ = netip.ParseAddr(host)
	}
	addr = addr.Unmap()
	if len(s.cfg.allowCIDRs) == 0 {
		return addr, true
	}
	if !addr.IsValid() {
		return addr, false
	}
	for _, p := range s.cfg.allowCIDRs {
		if p.Contains(addr) {
			return addr, true
		}
	}
	return addr, false
}

// ── JSON-RPC ────────────────────────────────────────────────────────────────

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

const (
	errParse          = -32700
	errInvalidRequest = -32600
	errMethodNotFound = -32601
	errInvalidParams  = -32602
)

// handle answers one JSON-RPC message. notify is true for a notification or
// a client response, which get 202 and no body.
func (s *server) handle(ctx context.Context, body []byte, client netip.Addr) (resp rpcResponse, notify bool) {
	resp.JSONRPC = "2.0"
	resp.ID = json.RawMessage("null")
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "[") {
		resp.Error = &rpcError{errInvalidRequest, "batches are not supported"}
		return resp, false
	}
	var req rpcRequest
	if err := json.Unmarshal(body, &req); err != nil {
		resp.Error = &rpcError{errParse, "parse error"}
		return resp, false
	}
	if req.JSONRPC != "2.0" {
		resp.Error = &rpcError{errInvalidRequest, "jsonrpc must be 2.0"}
		return resp, false
	}
	if len(req.ID) == 0 || string(req.ID) == "null" {
		// Notifications (notifications/initialized, cancelled) and responses
		// to server requests, which this server never makes.
		return resp, true
	}
	resp.ID = req.ID

	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		version := latestProtocol
		if supportedProtocols[p.ProtocolVersion] {
			version = p.ProtocolVersion
		}
		resp.Result = map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": serverName, "version": serverVersion},
			"instructions": "Status checks and a few fixed restarts for one self-hosted Karst host. " +
				"Start with host_status and net_check. Write tools are rate-limited; " +
				"ask the operator before calling one.",
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		list := make([]map[string]any, 0, len(s.tools))
		for _, t := range s.tools {
			list = append(list, t.descriptor())
		}
		resp.Result = map[string]any{"tools": list}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			resp.Error = &rpcError{errInvalidParams, "invalid params"}
			return resp, false
		}
		result, rerr := s.call(ctx, p.Name, p.Arguments, client)
		if rerr != nil {
			resp.Error = rerr
			return resp, false
		}
		resp.Result = result
	default:
		resp.Error = &rpcError{errMethodNotFound, "method not found"}
	}
	return resp, false
}

func (s *server) call(ctx context.Context, name string, args json.RawMessage, client netip.Addr) (map[string]any, *rpcError) {
	t, ok := s.byName[name]
	if !ok {
		return nil, &rpcError{errInvalidParams, "unknown tool"}
	}
	limit := s.reads
	if t.Write {
		limit = s.writes
	}
	if !limit.allow(time.Now()) {
		s.log.Warn("tool", "tool", name, "client", client.String(), "outcome", "rate limited")
		return toolText("Rate limit reached for "+name+"; try again later.", true), nil
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	text, err := t.Run(ctx, args)
	outcome := "ok"
	if err != nil {
		outcome = "error: " + err.Error()
		text = strings.TrimSpace(text + "\n\n" + err.Error())
	}
	// The audit record: which tool, what it was asked, from where, and how it
	// ended. Output stays out of the log; the caller already has it.
	s.log.Info("tool", "tool", name, "write", t.Write, "args", string(args), "client", client.String(), "outcome", outcome)
	return toolText(redact(text), err != nil), nil
}

func toolText(text string, isError bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isError,
	}
}

// window is a rolling-window counter shared by every caller.
type window struct {
	mu     sync.Mutex
	limit  int
	period time.Duration
	hits   []time.Time
}

func newWindow(limit int, period time.Duration) *window {
	return &window{limit: limit, period: period}
}

func (w *window) allow(now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	cutoff := now.Add(-w.period)
	kept := w.hits[:0]
	for _, t := range w.hits {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	w.hits = kept
	if len(w.hits) >= w.limit {
		return false
	}
	w.hits = append(w.hits, now)
	return true
}
