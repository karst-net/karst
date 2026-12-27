// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package karstmcp

import (
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Config is everything karst-mcp needs. The command fills it from flags and
// environment; tests fill it directly.
type Config struct {
	// ControlURL is karst-control's HTTPS origin, for example
	// https://control.example.com. The connector reads only the management
	// API under it.
	ControlURL string
	// AllowInsecureControl permits an http:// ControlURL. For tests and a
	// control plane on the same host only.
	AllowInsecureControl bool

	// Tools, when non-empty, is the operator's allowlist of tool names this
	// instance exposes. Empty means every read-only tool. Unknown names are an
	// error, so a typo cannot silently expose nothing or everything.
	Tools []string

	// RequestTimeout bounds one management API request. Default 10s.
	RequestTimeout time.Duration
	// MaxResponseBytes caps one management API response body. Default 4 MiB.
	MaxResponseBytes int64
	// RatePerSecond and RateBurst bound tool calls per credential. Defaults
	// 5/s with a burst of 20.
	RatePerSecond float64
	RateBurst     int

	// HTTPRatePerSecond and HTTPRateBurst bound every /mcp request before
	// credential verification. HTTPMaxInFlight caps simultaneous requests
	// (including SSE streams); HTTPMaxSessions caps live SDK sessions.
	// Zero values use defaults: 30/s, burst 60, 64 requests, 16 sessions.
	HTTPRatePerSecond float64
	HTTPRateBurst     int
	HTTPMaxInFlight   int
	HTTPMaxSessions   int

	// BehindProxy says a reverse proxy terminates TLS in front of the HTTP
	// transport, so requests arrive on loopback with a public Host header.
	// It turns off the SDK's localhost DNS-rebinding check, which would
	// otherwise refuse them. Every request still needs a bearer token.
	BehindProxy bool

	// Version is reported to MCP clients and in the User-Agent.
	Version string

	// Transport overrides the HTTP transport to the control plane (tests).
	Transport http.RoundTripper
}

func (c Config) requestTimeout() time.Duration {
	if c.RequestTimeout > 0 {
		return c.RequestTimeout
	}
	return 10 * time.Second
}

func (c Config) maxResponseBytes() int64 {
	if c.MaxResponseBytes > 0 {
		return c.MaxResponseBytes
	}
	return 4 << 20
}

func (c Config) ratePerSecond() float64 {
	if c.RatePerSecond > 0 {
		return c.RatePerSecond
	}
	return 5
}

func (c Config) rateBurst() int {
	if c.RateBurst > 0 {
		return c.RateBurst
	}
	return 20
}

func (c Config) httpRatePerSecond() float64 {
	if c.HTTPRatePerSecond > 0 {
		return c.HTTPRatePerSecond
	}
	return 30
}

func (c Config) httpRateBurst() int {
	if c.HTTPRateBurst > 0 {
		return c.HTTPRateBurst
	}
	return 60
}
func (c Config) httpMaxInFlight() int {
	if c.HTTPMaxInFlight > 0 {
		return c.HTTPMaxInFlight
	}
	return 64
}
func (c Config) httpMaxSessions() int {
	if c.HTTPMaxSessions > 0 {
		return c.HTTPMaxSessions
	}
	return 16
}

func (c Config) version() string {
	if c.Version != "" {
		return c.Version
	}
	return "dev"
}

// enabledTools resolves the operator's allowlist against the tool catalogue.
func (c Config) enabledTools() (map[string]bool, error) {
	all := map[string]bool{}
	for _, name := range ToolNames() {
		all[name] = true
	}
	if len(c.Tools) == 0 {
		return all, nil
	}
	out := map[string]bool{}
	var unknown []string
	for _, raw := range c.Tools {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		if !all[name] {
			unknown = append(unknown, name)
			continue
		}
		out[name] = true
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("unknown tool name(s) in the allowlist: %s (known: %s)", strings.Join(unknown, ", "), strings.Join(ToolNames(), ", "))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the tool allowlist names no tools")
	}
	return out, nil
}
