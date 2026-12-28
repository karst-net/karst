// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package karstmcp

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// auditRecord is one tool call. Each is written as a single structured log
// line (event "karst.mcp.tool_call") that an operator ships with the rest of
// karst-mcp's logs. The correlation ID is also sent to karst-control as
// X-Request-Id, so the two sides' logs can be joined.
//
// It never carries the credential, the response, or free-text arguments:
// only the tool, the identifiers and filters it was called with, who called
// it and how it ended.
type auditRecord struct {
	CorrelationID string
	Tool          string
	Client        string
	Actor         string
	Credential    string
	Target        map[string]string
	Outcome       string
	Duration      time.Duration
}

func (r auditRecord) log(l *slog.Logger) {
	attrs := []any{
		slog.String("event", "karst.mcp.tool_call"),
		slog.String("correlation_id", r.CorrelationID),
		slog.String("tool", r.Tool),
		slog.String("client", r.Client),
		slog.String("actor", r.Actor),
		slog.String("credential", r.Credential),
		slog.String("outcome", r.Outcome),
		slog.Int64("duration_ms", r.Duration.Milliseconds()),
	}
	// A rejected input is not a validated target. Omit it entirely rather than
	// logging attacker-chosen identifiers, filters or pasted credentials.
	if r.Outcome == "ok" && len(r.Target) > 0 {
		group := make([]any, 0, len(r.Target))
		for k, v := range r.Target {
			if v != "" {
				// Free-text filters may contain unrecognizable secrets, so
				// record their presence, not the supplied text. Other
				// target values are scrubbed before truncating.
				switch k {
				case "group", "tag", "user", "actor", "action":
					v = "[filtered]"
				default:
					v = truncate(scrubText(v), 128)
				}
				group = append(group, slog.String(k, v))
			}
		}
		if len(group) > 0 {
			attrs = append(attrs, slog.Group("target", group...))
		}
	}
	level := slog.LevelInfo
	if r.Outcome != "ok" {
		level = slog.LevelWarn
	}
	l.Log(context.Background(), level, "mcp tool call", attrs...)
}

// actorCache remembers which Karst user a credential belongs to, for the
// audit line only. It is never consulted for authorization: every tool call
// still sends the credential to karst-control, which decides. A revoked
// credential therefore fails on its next call even while its actor is cached.
type actorCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]actorEntry
}

type actorEntry struct {
	actor   string
	expires time.Time
}

func newActorCache(ttl time.Duration) *actorCache {
	return &actorCache{ttl: ttl, entries: map[string]actorEntry{}}
}

func (c *actorCache) get(fp string, now time.Time) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[fp]
	if !ok || now.After(e.expires) {
		delete(c.entries, fp)
		return "", false
	}
	return e.actor, true
}

func (c *actorCache) put(fp, actor string, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= 10_000 {
		for k, e := range c.entries {
			if now.After(e.expires) {
				delete(c.entries, k)
			}
		}
	}
	if _, exists := c.entries[fp]; !exists && len(c.entries) >= 10_000 {
		return
	}
	c.entries[fp] = actorEntry{actor: actor, expires: now.Add(c.ttl)}
}

// limiter bounds tool calls per credential, so one runaway agent loop cannot
// turn into a flood of management API reads.
type limiter struct {
	mu      sync.Mutex
	perSec  rate.Limit
	burst   int
	buckets map[string]*bucket
}

type bucket struct {
	lim  *rate.Limiter
	seen time.Time
}

func newLimiter(perSec float64, burst int) *limiter {
	return &limiter{perSec: rate.Limit(perSec), burst: burst, buckets: map[string]*bucket{}}
}

func (l *limiter) allow(fp string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[fp]
	if !ok {
		if len(l.buckets) >= 10_000 {
			for k, old := range l.buckets {
				if now.Sub(old.seen) > 10*time.Minute {
					delete(l.buckets, k)
				}
			}
		}
		if len(l.buckets) >= 10_000 {
			return false
		}
		b = &bucket{lim: rate.NewLimiter(l.perSec, l.burst)}
		l.buckets[fp] = b
	}
	b.seen = now
	return b.lim.AllowN(now, 1)
}
