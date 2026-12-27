// SPDX-License-Identifier: AGPL-3.0-or-later
// karst-mcp is an optional, local, read-only management API adapter.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func run(ctx context.Context) error {
	// Credentials are provisioned outside the model and never become tool arguments.
	path := os.Getenv("KARST_MCP_TOKEN_FILE")
	if path == "" {
		return errors.New("KARST_MCP_TOKEN_FILE is required")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return errors.New("cannot read configured Karst credential file")
	}
	scheme := os.Getenv("KARST_MCP_AUTH_SCHEME")
	if scheme == "" {
		scheme = "Token"
	}
	api, err := newAPI(os.Getenv("KARST_MCP_CONTROL_URL"), scheme, strings.TrimSpace(string(raw)), slog.Default())
	if err != nil {
		return err
	}
	return newServer(api).Run(ctx, &mcp.StdioTransport{})
}

func main() {
	// stdout belongs exclusively to the MCP protocol.
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	if err := run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "karst-mcp:", err)
		os.Exit(1)
	}
}
