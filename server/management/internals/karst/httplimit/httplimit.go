// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package httplimit caps the request body any management API handler can
// read.
//
// The NetBird handlers decode JSON straight from r.Body, and some of them
// (instance setup, the proxy OAuth callback) are reachable without a
// session. Karst's own handlers set per-route caps, but a single router-wide
// cap means no handler, present or future, reads an unbounded body. A route
// whose payload is legitimately larger gets its own cap here; the handler
// behind it still applies that cap itself.
package httplimit

import (
	"fmt"
	"net/http"
)

// DefaultBodyLimit is the cap for any API request without its own entry.
// No control-plane JSON request needs more.
const DefaultBodyLimit int64 = 1 << 20

// BodyLimit wraps request bodies in http.MaxBytesReader.
type BodyLimit struct {
	defaultLimit int64
	pathLimits   map[string]int64
}

// NewBodyLimit returns a BodyLimit that caps every body at defaultLimit,
// except requests whose URL path is a key of pathLimits (exact match, full
// path including the /api prefix), which get that entry's cap instead.
func NewBodyLimit(defaultLimit int64, pathLimits map[string]int64) (*BodyLimit, error) {
	if defaultLimit <= 0 {
		return nil, fmt.Errorf("httplimit: invalid default body limit %d", defaultLimit)
	}
	limits := make(map[string]int64, len(pathLimits))
	for p, l := range pathLimits {
		if l <= 0 {
			return nil, fmt.Errorf("httplimit: invalid body limit %d for %q", l, p)
		}
		limits[p] = l
	}
	return &BodyLimit{defaultLimit: defaultLimit, pathLimits: limits}, nil
}

// LimitFor returns the body cap for a request path.
func (b *BodyLimit) LimitFor(path string) int64 {
	if l, ok := b.pathLimits[path]; ok {
		return l
	}
	return b.defaultLimit
}

// Middleware applies the cap. A read past it fails with *http.MaxBytesError,
// which the handlers' JSON decoding reports as a bad request, and the server
// closes the connection rather than draining the rest.
func (b *BodyLimit) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = http.MaxBytesReader(w, r.Body, b.LimitFor(r.URL.Path))
		}
		next.ServeHTTP(w, r)
	})
}
