// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package karstmcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
)

// Error codes a tool can fail with. They are stable so a client (or a model)
// can branch on them; the message says what to do next.
const (
	CodeInvalidInput = "invalid_input"
	CodeUnauthorized = "unauthorized"
	CodeForbidden    = "forbidden"
	CodeNotFound     = "not_found"
	CodeRateLimited  = "rate_limited"
	CodeUnavailable  = "control_plane_unavailable"
	CodeTooLarge     = "response_too_large"
	CodeUpstream     = "upstream_error"
	CodeInternal     = "internal"
)

// ToolError is a tool failure the caller can act on. The MCP SDK returns it
// to the client as a tool result with isError set, not as a protocol error.
type ToolError struct {
	Code    string
	Message string
}

func (e *ToolError) Error() string { return e.Code + ": " + e.Message }

func invalid(format string) *ToolError {
	return &ToolError{Code: CodeInvalidInput, Message: format}
}

type correlationKey struct{}

func withCorrelationID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, correlationKey{}, id)
}

func correlationIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(correlationKey{}).(string)
	return id
}

func newCorrelationID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "unavailable"
	}
	return hex.EncodeToString(b[:])
}
