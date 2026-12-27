// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package karstmcp

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

// Redaction works in two layers.
//
// The first is projection: every tool decodes the management API's response
// into the generated types and copies out only the fields its output type
// declares. Credentials, enrollment key IDs, provider ARNs, instance IDs and
// identity keys are simply never copied, so a field the control plane adds
// later cannot leak through this connector without a code change here.
//
// The second is scrubText, applied to every free-text field that does get
// copied (names, descriptions, failure reasons, audit details). Those are
// written by people and by provider error messages, and either can contain a
// pasted secret.

const redacted = "[redacted]"

var secretPatterns = []*regexp.Regexp{
	// Karst/NetBird personal access tokens.
	regexp.MustCompile(`nbp_[A-Za-z0-9]{20,}`),
	// PEM blocks of any kind of private key.
	regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`),
	// AWS access key IDs.
	regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{16}\b`),
	// Bearer credentials in pasted headers.
	regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{16,}`),
	// JWTs.
	regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`),
}

// keyValueSecret catches "password=...", "secret: ...", "psk=..." and the
// like, keeping the key so the reader still knows something was there.
var keyValueSecret = regexp.MustCompile(`(?i)\b([a-z0-9_-]*(password|passwd|secret|token|psk|private[_-]?key|api[_-]?key|credential)[a-z0-9_-]*)(\s*[:=]\s*)("[^"]*"|'[^']*'|\S+)`)

func scrubText(s string) string {
	if s == "" {
		return s
	}
	for _, re := range secretPatterns {
		s = re.ReplaceAllString(s, redacted)
	}
	return keyValueSecret.ReplaceAllString(s, "${1}${3}"+redacted)
}

func scrubPtr(s *string) string {
	if s == nil {
		return ""
	}
	return scrubText(*s)
}

func scrubAll(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, scrubText(s))
	}
	return out
}

// credential is the caller's own Karst credential. Its String form never
// shows the token, so it cannot end up in a log line by accident.
type credential struct {
	token string
}

func (c credential) String() string   { return "credential(" + c.fingerprint() + ")" }
func (c credential) GoString() string { return c.String() }

// fingerprint identifies a credential in logs and rate-limit buckets without
// revealing it.
func (c credential) fingerprint() string {
	sum := sha256.Sum256([]byte("karst-mcp credential\x00" + c.token))
	return hex.EncodeToString(sum[:8])
}

func (c credential) empty() bool { return strings.TrimSpace(c.token) == "" }
