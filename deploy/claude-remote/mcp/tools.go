// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright the Karst contributors.

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"
)

// tool is one fixed action. Run gets the raw arguments and validates them
// itself; no tool accepts a string that reaches a command line.
type tool struct {
	Name        string
	Title       string
	Description string
	Schema      map[string]any
	Write       bool
	Destructive bool
	Run         func(ctx context.Context, args json.RawMessage) (string, error)
}

func (t tool) descriptor() map[string]any {
	return map[string]any{
		"name":        t.Name,
		"title":       t.Title,
		"description": t.Description,
		"inputSchema": t.Schema,
		"annotations": map[string]any{
			"title":           t.Title,
			"readOnlyHint":    !t.Write,
			"destructiveHint": t.Destructive,
			"idempotentHint":  !t.Write,
			"openWorldHint":   false,
		},
	}
}

var noArgs = map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}

const tailscaledUnit = "tailscaled.service"

// How long restart waits before reading the unit back, and how long
// runOneshot waits for the journal to catch up. Tests set both to zero.
var (
	restartSettle = 5 * time.Second
	journalLag    = 500 * time.Millisecond
)

func (s *server) toolset() []tool {
	return []tool{
		{
			Name:  "host_status",
			Title: "Host status",
			Description: "Uptime, load, memory and root-disk use, plus the state and restart count of the " +
				"Remote Control, karstd and tailscaled units. Read-only.",
			Schema: noArgs,
			Run:    s.noArgs(s.hostStatus),
		},
		{
			Name:  "rc_log",
			Title: "Remote Control log",
			Description: "The last lines of the Claude Code Remote Control unit's journal, with URLs and " +
				"token-like strings redacted. Read-only.",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"lines": map[string]any{"type": "integer", "minimum": 1, "maximum": 200, "default": 80,
						"description": "How many journal lines to return."},
				},
				"additionalProperties": false,
			},
			Run: s.rcLog,
		},
		{
			Name:  "net_check",
			Title: "Network check",
			Description: "Whether this host can resolve and reach Anthropic's API over HTTPS, its default " +
				"routes, and which nameservers /etc/resolv.conf points at and who wrote it. Read-only.",
			Schema: noArgs,
			Run:    s.noArgs(s.netCheck),
		},
		{
			Name:        "tailscale_status",
			Title:       "Tailscale status",
			Description: "This node's own Tailscale status and its Funnel configuration. Read-only.",
			Schema:      noArgs,
			Run:         s.noArgs(s.tailscaleStatus),
		},
		{
			Name:  "karst_status",
			Title: "Karst status",
			Description: "karstd's status, DNS status and Aven status, from `karst status`, `karst dns status` " +
				"and `karst aven status` run by a fixed root oneshot unit. Read-only.",
			Schema: noArgs,
			Run:    s.noArgs(s.karstStatus),
		},
		{
			Name:  "restart_remote_control",
			Title: "Restart Remote Control",
			Description: "Restart the Claude Code Remote Control unit. Its sessions come back after about " +
				"30 seconds. Rate-limited; ask the operator first.",
			Schema: noArgs,
			Write:  true,
			Run:    s.noArgs(func(ctx context.Context) (string, error) { return s.restart(ctx, s.cfg.rcUnit) }),
		},
		{
			Name:  "restart_karstd",
			Title: "Restart karstd",
			Description: "Restart the Karst node agent. The host leaves the Karst mesh for a few seconds; " +
				"this connection runs over Tailscale and is not affected. Rate-limited; ask the operator first.",
			Schema:      noArgs,
			Write:       true,
			Destructive: true,
			Run:         s.noArgs(func(ctx context.Context) (string, error) { return s.restart(ctx, s.cfg.karstdUnit) }),
		},
		{
			Name:  "karst_dns_revert",
			Title: "Revert Karst DNS",
			Description: "Run `karst dns revert` to undo a host DNS change that a stopped or crashed karstd left " +
				"behind. Refuses while karstd is running; restart karstd instead. Rate-limited; ask the operator first.",
			Schema:      noArgs,
			Write:       true,
			Destructive: true,
			Run:         s.noArgs(s.dnsRevert),
		},
	}
}

// noArgs wraps a tool that takes no arguments and rejects any it is given.
func (s *server) noArgs(f func(context.Context) (string, error)) func(context.Context, json.RawMessage) (string, error) {
	return func(ctx context.Context, args json.RawMessage) (string, error) {
		if err := decodeArgs(args, &struct{}{}); err != nil {
			return "", err
		}
		return f(ctx)
	}
}

func decodeArgs(args json.RawMessage, into any) error {
	if len(bytes.TrimSpace(args)) == 0 || string(bytes.TrimSpace(args)) == "null" {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(args))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

// ── Read tools ──────────────────────────────────────────────────────────────

func (s *server) hostStatus(ctx context.Context) (string, error) {
	var b strings.Builder
	if raw, err := os.ReadFile("/proc/uptime"); err == nil {
		var up float64
		fmt.Sscanf(string(raw), "%f", &up)
		fmt.Fprintf(&b, "uptime: %s\n", (time.Duration(up) * time.Second).Round(time.Minute))
	}
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		f := strings.Fields(string(raw))
		if len(f) >= 3 {
			fmt.Fprintf(&b, "load: %s %s %s\n", f[0], f[1], f[2])
		}
	}
	if total, avail, ok := meminfo(); ok {
		fmt.Fprintf(&b, "memory: %d MiB available of %d MiB\n", avail>>10, total>>10)
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil {
		size := st.Blocks * uint64(st.Bsize)
		free := st.Bavail * uint64(st.Bsize)
		fmt.Fprintf(&b, "root disk: %.1f GiB free of %.1f GiB\n", float64(free)/(1<<30), float64(size)/(1<<30))
	}
	b.WriteString("\n")
	for _, u := range []string{s.cfg.rcUnit, s.cfg.karstdUnit, tailscaledUnit} {
		out, err := s.runner.Run(ctx, "systemctl", "show", "--no-pager",
			"-p", "ActiveState,SubState,NRestarts,ActiveEnterTimestamp,Result", "--", u)
		fmt.Fprintf(&b, "[%s]\n%s", u, out)
		if err != nil {
			fmt.Fprintf(&b, "(systemctl: %v)\n", err)
		}
		b.WriteString("\n")
	}
	return strings.TrimSpace(b.String()), nil
}

func meminfo() (total, avail uint64, ok bool) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var key string
		var kb uint64
		if n, _ := fmt.Sscanf(sc.Text(), "%s %d", &key, &kb); n == 2 {
			switch key {
			case "MemTotal:":
				total = kb
			case "MemAvailable:":
				avail = kb
			}
		}
	}
	return total, avail, total > 0
}

func (s *server) rcLog(ctx context.Context, args json.RawMessage) (string, error) {
	p := struct {
		Lines *int `json:"lines"`
	}{}
	if err := decodeArgs(args, &p); err != nil {
		return "", err
	}
	n := 80
	if p.Lines != nil {
		n = *p.Lines
	}
	if n < 1 || n > 200 {
		return "", errors.New("lines must be between 1 and 200")
	}
	return s.runner.Run(ctx, "journalctl", "--no-pager", "-o", "short-iso", "-n", fmt.Sprint(n), "-u", s.cfg.rcUnit)
}

const probeHost = "api.anthropic.com"

func (s *server) netCheck(ctx context.Context) (string, error) {
	var b strings.Builder

	lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
	addrs, err := net.DefaultResolver.LookupHost(lookup, probeHost)
	cancel()
	if err != nil {
		fmt.Fprintf(&b, "dns %s: FAILED (%v)\n", probeHost, err)
	} else {
		fmt.Fprintf(&b, "dns %s: ok (%d addresses)\n", probeHost, len(addrs))
	}

	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+probeHost+"/", nil)
	start := time.Now()
	if resp, err := client.Do(req); err != nil {
		fmt.Fprintf(&b, "https %s: FAILED (%v)\n", probeHost, err)
	} else {
		resp.Body.Close()
		fmt.Fprintf(&b, "https %s: ok (HTTP %d in %s)\n", probeHost, resp.StatusCode, time.Since(start).Round(time.Millisecond))
	}

	for _, fam := range []string{"-4", "-6"} {
		out, err := s.runner.Run(ctx, "ip", fam, "route", "show", "default")
		if err != nil {
			fmt.Fprintf(&b, "default route %s: (ip: %v)\n", fam, err)
			continue
		}
		out = strings.TrimSpace(out)
		if out == "" {
			out = "none"
		}
		fmt.Fprintf(&b, "default route %s: %s\n", fam, out)
	}

	b.WriteString("\n/etc/resolv.conf:\n")
	b.WriteString(resolvSummary("/etc/resolv.conf"))
	if target, err := os.Readlink("/etc/resolv.conf"); err == nil {
		fmt.Fprintf(&b, "(symlink to %s)\n", target)
	}
	return strings.TrimSpace(b.String()), nil
}

// resolvSummary keeps the comments (which say which agent wrote the file:
// systemd-resolved, Tailscale and karstd each sign theirs) and the
// nameserver, search and options lines.
func resolvSummary(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Sprintf("(unreadable: %v)\n", err)
	}
	var b strings.Builder
	comments := 0
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "#"):
			if comments < 6 {
				b.WriteString(line + "\n")
			}
			comments++
		case strings.HasPrefix(line, "nameserver"), strings.HasPrefix(line, "search"), strings.HasPrefix(line, "options"):
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

func (s *server) tailscaleStatus(ctx context.Context) (string, error) {
	self, err1 := s.runner.Run(ctx, "tailscale", "status", "--self=true", "--peers=false")
	funnel, err2 := s.runner.Run(ctx, "tailscale", "funnel", "status")
	out := "tailscale status:\n" + strings.TrimSpace(self) + "\n\ntailscale funnel status:\n" + strings.TrimSpace(funnel)
	return out, errors.Join(err1, err2)
}

func (s *server) karstStatus(ctx context.Context) (string, error) {
	return s.runOneshot(ctx, s.cfg.statusUnit)
}

// ── Write tools ─────────────────────────────────────────────────────────────

func (s *server) restart(ctx context.Context, unit string) (string, error) {
	if _, err := s.runner.Run(ctx, "systemctl", "restart", "--no-block", "--", unit); err != nil {
		return "", fmt.Errorf("restart %s: %w", unit, err)
	}
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-time.After(restartSettle):
	}
	state, _ := s.runner.Run(ctx, "systemctl", "show", "--no-pager", "-p", "ActiveState,SubState,NRestarts", "--", unit)
	return fmt.Sprintf("Restart of %s queued. Five seconds later:\n%s", unit, strings.TrimSpace(state)), nil
}

func (s *server) dnsRevert(ctx context.Context) (string, error) {
	state, err := s.runner.Run(ctx, "systemctl", "show", "--no-pager", "-p", "ActiveState", "--value", "--", s.cfg.karstdUnit)
	if err != nil {
		return "", fmt.Errorf("check %s: %w", s.cfg.karstdUnit, err)
	}
	switch strings.TrimSpace(state) {
	case "active", "activating", "reloading":
		return "", fmt.Errorf("%s is %s; reverting its DNS under it would break name resolution for the mesh. Restart karstd instead", s.cfg.karstdUnit, strings.TrimSpace(state))
	}
	return s.runOneshot(ctx, s.cfg.dnsRevertUnit)
}

var invocationID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// runOneshot starts a fixed root oneshot unit, waits for it, and returns what
// that one run wrote to the journal. The polkit rule lets this server start
// exactly these units and nothing else.
func (s *server) runOneshot(ctx context.Context, unit string) (string, error) {
	_, startErr := s.runner.Run(ctx, "systemctl", "start", "--wait", "--", unit)
	id, err := s.runner.Run(ctx, "systemctl", "show", "--no-pager", "-p", "InvocationID", "--value", "--", unit)
	if err != nil {
		return "", errors.Join(startErr, fmt.Errorf("invocation id: %w", err))
	}
	id = strings.TrimSpace(id)
	if !invocationID.MatchString(id) {
		return "", errors.Join(startErr, fmt.Errorf("%s has no invocation to read", unit))
	}
	var out string
	// The journal can lag the unit's exit by a moment.
	for i := 0; i < 3; i++ {
		out, err = s.runner.Run(ctx, "journalctl", "--no-pager", "-o", "cat", "_SYSTEMD_INVOCATION_ID="+id)
		if err == nil && strings.TrimSpace(out) != "" {
			break
		}
		time.Sleep(journalLag)
	}
	if startErr != nil {
		return out, fmt.Errorf("%s failed: %w", unit, startErr)
	}
	return out, err
}

// ── Redaction ───────────────────────────────────────────────────────────────

var (
	reURL     = regexp.MustCompile(`(https?)://([A-Za-z0-9.\-]+(?::[0-9]+)?)[^\s"'<>)\]]*`)
	reAPIKey  = regexp.MustCompile(`sk-ant-[A-Za-z0-9_\-]+`)
	reLongTok = regexp.MustCompile(`[A-Za-z0-9_\-+/=]{40,}`)
)

// redact removes what a log line could carry that should not leave the host:
// session and sign-in URLs (kept down to scheme and host), API keys, and long
// token-like strings.
func redact(s string) string {
	s = reAPIKey.ReplaceAllString(s, "[redacted]")
	s = reURL.ReplaceAllString(s, "$1://$2/[redacted]")
	s = reLongTok.ReplaceAllString(s, "[redacted]")
	return s
}
