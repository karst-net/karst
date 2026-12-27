// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package karstmcp

import (
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// toolEnv is what every tool handler shares.
type toolEnv struct {
	client  *controlClient
	audit   *slog.Logger
	actors  *actorCache
	limiter *limiter
	timeout time.Duration
	// stdioCred is the credential for a local stdio session. HTTP sessions
	// carry their own credential on every request instead.
	stdioCred credential
	now       func() time.Time
}

// toolSpec is one entry in the catalogue. Every tool is read-only; the
// annotations say so to the client, and the transport enforces it.
type toolSpec struct {
	name     string
	title    string
	describe string
	register func(s *mcp.Server, env *toolEnv, t *mcp.Tool)
}

var catalogue []toolSpec

// ToolNames lists every tool this build can expose, sorted.
func ToolNames() []string {
	out := make([]string, 0, len(catalogue))
	for _, t := range catalogue {
		out = append(out, t.name)
	}
	sort.Strings(out)
	return out
}

func addTools(s *mcp.Server, env *toolEnv, enabled map[string]bool) {
	no := false
	for _, spec := range catalogue {
		if !enabled[spec.name] {
			continue
		}
		t := &mcp.Tool{
			Name:        spec.name,
			Title:       spec.title,
			Description: spec.describe,
			Annotations: &mcp.ToolAnnotations{
				Title:           spec.title,
				ReadOnlyHint:    true,
				IdempotentHint:  true,
				DestructiveHint: &no,
				// The connector talks only to the operator's own control plane.
				OpenWorldHint: &no,
			},
		}
		spec.register(s, env, t)
	}
}

// define adds a read-only tool to the catalogue. target picks the
// identifiers and filters from the input that the audit line records; it
// must never return free text the caller typed beyond those.
func define[In, Out any](name, title, describe string, target func(In) map[string]string, run func(ctx context.Context, env *toolEnv, cred credential, in In) (Out, error)) {
	catalogue = append(catalogue, toolSpec{
		name: name, title: title, describe: describe,
		register: func(s *mcp.Server, env *toolEnv, t *mcp.Tool) {
			mcp.AddTool(s, t, func(ctx context.Context, req *mcp.CallToolRequest, in In) (*mcp.CallToolResult, Out, error) {
				return invoke(ctx, env, req, name, target(in), func(ctx context.Context, cred credential) (Out, error) {
					if p, ok := any(in).(pagedInput); ok {
						if err := validPage(p.pageArgs()); err != nil {
							var zero Out
							return zero, err
						}
					}
					return run(ctx, env, cred, in)
				})
			})
		},
	})
}

// invoke is the wrapper every tool runs through: credential, rate limit,
// correlation ID, timeout and the audit line.
func invoke[Out any](ctx context.Context, env *toolEnv, req *mcp.CallToolRequest, tool string, target map[string]string, run func(context.Context, credential) (Out, error)) (*mcp.CallToolResult, Out, error) {
	var zero Out
	start := env.now()
	id := newCorrelationID()
	rec := auditRecord{CorrelationID: id, Tool: tool, Client: clientName(req), Target: target, Actor: "unknown"}
	finish := func(err error) {
		rec.Duration = env.now().Sub(start)
		rec.Outcome = "ok"
		if err != nil {
			var te *ToolError
			if errors.As(err, &te) {
				rec.Outcome = te.Code
			} else {
				rec.Outcome = CodeInternal
			}
		}
		rec.log(env.audit)
	}

	cred := credentialFor(req, env)
	if cred.empty() {
		err := &ToolError{Code: CodeUnauthorized, Message: "no Karst credential was presented; configure the client with a personal access token"}
		finish(err)
		return nil, zero, err
	}
	fp := cred.fingerprint()
	rec.Credential = fp
	if !env.limiter.allow(fp, start) {
		err := &ToolError{Code: CodeRateLimited, Message: "too many calls with this credential; wait a few seconds before the next one"}
		finish(err)
		return nil, zero, err
	}

	ctx = withCorrelationID(ctx, id)
	ctx, cancel := context.WithTimeout(ctx, env.timeout)
	defer cancel()

	out, err := run(ctx, cred)
	var te *ToolError
	if !errors.As(err, &te) || te.Code != CodeInvalidInput {
		// Input that failed validation never reached the control plane;
		// don't make a call just to name the actor.
		rec.Actor = env.actor(ctx, cred, fp)
	}
	finish(err)
	if err != nil {
		if !errors.As(err, &te) {
			// Never surface an internal error's text: it can carry a URL.
			env.audit.Error("mcp tool internal error", slog.String("correlation_id", id), slog.String("tool", tool), slog.String("error", err.Error()))
			err = &ToolError{Code: CodeInternal, Message: "the connector failed unexpectedly (correlation ID " + id + ")"}
		}
		return nil, zero, err
	}
	return nil, out, nil
}

// credentialFor returns the caller's credential: the one the HTTP layer
// verified for this request, or the stdio session's configured one.
func credentialFor(req *mcp.CallToolRequest, env *toolEnv) credential {
	if req != nil && req.Extra != nil && req.Extra.TokenInfo != nil {
		if c, ok := req.Extra.TokenInfo.Extra[tokenInfoCredentialKey].(credential); ok {
			return c
		}
		return credential{}
	}
	return env.stdioCred
}

// actor resolves who the credential belongs to, for the audit line only.
func (env *toolEnv) actor(ctx context.Context, cred credential, fp string) string {
	now := env.now()
	if a, ok := env.actors.get(fp, now); ok {
		return a
	}
	var me struct {
		ID string `json:"id"`
	}
	lookup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := env.client.get(lookup, cred, epCurrentUser, nil, nil, &me); err != nil || me.ID == "" {
		return "unknown"
	}
	a := "user:" + scrubText(truncate(me.ID, 64))
	env.actors.put(fp, a, now)
	return a
}

func clientName(req *mcp.CallToolRequest) string {
	if req == nil || req.Session == nil {
		return "unknown"
	}
	p := req.Session.InitializeParams()
	if p == nil || p.ClientInfo == nil {
		return "unknown"
	}
	name := truncate(scrubText(p.ClientInfo.Name), 64)
	if v := truncate(scrubText(p.ClientInfo.Version), 32); v != "" {
		name += "/" + v
	}
	return name
}

// ── Input validation ────────────────────────────────────────────────────

var (
	idPattern     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	handlePattern = regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`)
)

func validID(field, v string) error {
	if !idPattern.MatchString(v) || strings.Contains(v, "..") {
		return invalid(field + " must be an identifier returned by one of the list tools")
	}
	return nil
}

func validHandle(field, v string) error {
	if !handlePattern.MatchString(v) {
		return invalid(field + " must be a 44-character node handle as returned by karst_list_nodes")
	}
	return nil
}

func validFilter(field, v string, max int) error {
	if len(v) > max {
		return invalid(field + " is too long")
	}
	for _, r := range v {
		if r < 0x20 || r == 0x7f {
			return invalid(field + " must not contain control characters")
		}
	}
	return nil
}

func oneOf(field, v string, allowed ...string) error {
	if v == "" {
		return nil
	}
	for _, a := range allowed {
		if v == a {
			return nil
		}
	}
	return invalid(field + " must be one of: " + strings.Join(allowed, ", "))
}

// ── Pagination ──────────────────────────────────────────────────────────

const (
	defaultLimit = 50
	maxLimit     = 100
)

func clampLimit(n int) (int, error) {
	switch {
	case n == 0:
		return defaultLimit, nil
	case n < 0 || n > maxLimit:
		return 0, invalid("limit must be between 1 and " + strconv.Itoa(maxLimit))
	}
	return n, nil
}

// pagedInput is implemented by the inputs of tools that page in memory, so
// a bad cursor or limit is refused before the control plane is asked.
type pagedInput interface{ pageArgs() (string, int) }

func (in listDevicesIn) pageArgs() (string, int)    { return in.Cursor, in.Limit }
func (in listGroupsIn) pageArgs() (string, int)     { return in.Cursor, in.Limit }
func (in pageIn) pageArgs() (string, int)           { return in.Cursor, in.Limit }
func (in dnsRecordsIn) pageArgs() (string, int)     { return in.Cursor, in.Limit }
func (in listAvensIn) pageArgs() (string, int)      { return in.Cursor, in.Limit }
func (in listComponentsIn) pageArgs() (string, int) { return in.Cursor, in.Limit }

func validPage(cursor string, limit int) error {
	if _, err := clampLimit(limit); err != nil {
		return err
	}
	_, err := cursorOffset(cursor)
	return err
}

func cursorOffset(cursor string) (int, error) {
	if cursor == "" {
		return 0, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil || !strings.HasPrefix(string(raw), "o:") {
		return 0, invalid("cursor is not one this connector issued; start again without it")
	}
	offset, err := strconv.Atoi(strings.TrimPrefix(string(raw), "o:"))
	if err != nil || offset < 0 {
		return 0, invalid("cursor is not one this connector issued; start again without it")
	}
	return offset, nil
}

// pageOf slices an in-memory list for endpoints the control plane returns
// whole. The cursor is opaque to the caller.
func pageOf[T any](items []T, cursor string, limit int) ([]T, string, error) {
	limit, err := clampLimit(limit)
	if err != nil {
		return nil, "", err
	}
	offset, err := cursorOffset(cursor)
	if err != nil {
		return nil, "", err
	}
	if offset >= len(items) {
		return []T{}, "", nil
	}
	end := offset + limit
	next := ""
	if end < len(items) {
		next = base64.RawURLEncoding.EncodeToString([]byte("o:" + strconv.Itoa(end)))
	} else {
		end = len(items)
	}
	return items[offset:end], next, nil
}

// ── Small conversions ───────────────────────────────────────────────────

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func enum[T ~string](p *T) string {
	if p == nil {
		return ""
	}
	return string(*p)
}

func ts(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func tsp(t *time.Time) string {
	if t == nil {
		return ""
	}
	return ts(*t)
}

func boolp(p *bool) bool { return p != nil && *p }

func strs(p *[]string) []string {
	if p == nil {
		return []string{}
	}
	return append([]string{}, *p...)
}

func containsFold(haystack, needle string) bool {
	return needle == "" || strings.Contains(strings.ToLower(haystack), strings.ToLower(needle))
}
