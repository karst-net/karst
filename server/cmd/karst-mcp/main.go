// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Command karst-mcp is Karst's read-only Model Context Protocol server
// (ADR-0083, #851). It gives AI assistants a small set of typed, read-only
// tools over one Karst account, acting with the caller's own personal
// access token so the control plane's roles, account scoping and
// revocation apply unchanged.
//
// It is a separate process from karst-control and is off unless an operator
// runs it. Two transports:
//
//	stdio  one local assistant launches it; the token comes from
//	       KARST_MCP_TOKEN or KARST_MCP_TOKEN_FILE.
//	http   Streamable HTTP at /mcp for remote assistants; every request
//	       carries the caller's own token as "Authorization: Bearer nbp_...".
//	       /healthz answers "ok" for load balancers.
//
// Audit lines (one JSON object per tool call) and diagnostics go to stderr.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/netbirdio/netbird/management/internals/karst/buildinfo"
	karstmcp "github.com/netbirdio/netbird/management/internals/karst/mcp"
)

const (
	envControlURL      = "KARST_MCP_CONTROL_URL"
	envTransport       = "KARST_MCP_TRANSPORT"
	envToken           = "KARST_MCP_TOKEN"      // #nosec G101 -- env var name, not a credential
	envTokenFile       = "KARST_MCP_TOKEN_FILE" // #nosec G101 -- env var name, not a credential
	envListen          = "KARST_MCP_LISTEN"
	envTLSCert         = "KARST_MCP_TLS_CERT"
	envTLSKey          = "KARST_MCP_TLS_KEY"
	envBehindTLS       = "KARST_MCP_BEHIND_TLS_PROXY"
	envTools           = "KARST_MCP_TOOLS"
	envInsecure        = "KARST_MCP_ALLOW_INSECURE_CONTROL"
	envTimeout         = "KARST_MCP_REQUEST_TIMEOUT"
	envRatePerSecond   = "KARST_MCP_RATE_PER_SECOND"
	envRateBurst       = "KARST_MCP_RATE_BURST"
	envHTTPRate        = "KARST_MCP_HTTP_RATE_PER_SECOND"
	envHTTPBurst       = "KARST_MCP_HTTP_RATE_BURST"
	envHTTPMaxInFlight = "KARST_MCP_HTTP_MAX_IN_FLIGHT"
	envHTTPMaxSessions = "KARST_MCP_HTTP_MAX_SESSIONS"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(os.Args[1:], logger); err != nil {
		logger.Error("karst-mcp stopped", slog.String("error", err.Error()))
		os.Exit(1)
	}
}

func run(args []string, logger *slog.Logger) error {
	fs := flag.NewFlagSet("karst-mcp", flag.ContinueOnError)
	controlURL := fs.String("control-url", os.Getenv(envControlURL), "karst-control HTTPS origin ($"+envControlURL+")")
	transport := fs.String("transport", envOr(envTransport, "stdio"), "stdio or http ($"+envTransport+")")
	listen := fs.String("listen", envOr(envListen, "127.0.0.1:8090"), "http listen address ($"+envListen+")")
	tlsCert := fs.String("tls-cert", os.Getenv(envTLSCert), "TLS certificate for http ($"+envTLSCert+")")
	tlsKey := fs.String("tls-key", os.Getenv(envTLSKey), "TLS key for http ($"+envTLSKey+")")
	behindTLS := fs.Bool("behind-tls-proxy", envBool(envBehindTLS), "allow plain http on a non-loopback address because a TLS proxy terminates in front ($"+envBehindTLS+")")
	tools := fs.String("tools", os.Getenv(envTools), "comma-separated allowlist of tools; empty exposes all read-only tools ($"+envTools+")")
	insecure := fs.Bool("allow-insecure-control", envBool(envInsecure), "allow an http:// control URL ($"+envInsecure+")")
	listTools := fs.Bool("list-tools", false, "print the tool names and exit")
	showVersion := fs.Bool("version", false, "print the version and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *showVersion {
		fmt.Println(buildinfo.Version)
		return nil
	}
	if *listTools {
		for _, n := range karstmcp.ToolNames() {
			fmt.Println(n)
		}
		return nil
	}

	cfg := karstmcp.Config{
		ControlURL:           *controlURL,
		AllowInsecureControl: *insecure,
		Tools:                splitList(*tools),
		BehindProxy:          *behindTLS,
		Version:              buildinfo.Version,
	}
	var err error
	if cfg.RequestTimeout, err = envDuration(envTimeout); err != nil {
		return err
	}
	if cfg.RatePerSecond, err = envFloat(envRatePerSecond); err != nil {
		return err
	}
	if cfg.RateBurst, err = envInt(envRateBurst); err != nil {
		return err
	}
	if cfg.HTTPRatePerSecond, err = envFloat(envHTTPRate); err != nil {
		return err
	}
	if cfg.HTTPRateBurst, err = envInt(envHTTPBurst); err != nil {
		return err
	}
	if cfg.HTTPMaxInFlight, err = envInt(envHTTPMaxInFlight); err != nil {
		return err
	}
	if cfg.HTTPMaxSessions, err = envInt(envHTTPMaxSessions); err != nil {
		return err
	}
	srv, err := karstmcp.New(cfg, logger)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch *transport {
	case "stdio":
		token, err := readToken()
		if err != nil {
			return err
		}
		return srv.RunStdio(ctx, token)
	case "http":
		if os.Getenv(envToken) != "" || os.Getenv(envTokenFile) != "" {
			return errors.New("http transport uses each caller's own token; unset " + envToken + " and " + envTokenFile)
		}
		return serveHTTP(ctx, srv.Handler(), *listen, *tlsCert, *tlsKey, *behindTLS, logger)
	default:
		return fmt.Errorf("unknown transport %q: use stdio or http", *transport)
	}
}

func serveHTTP(ctx context.Context, h http.Handler, listen, cert, key string, behindTLS bool, logger *slog.Logger) error {
	useTLS := cert != "" || key != ""
	if useTLS && (cert == "" || key == "") {
		return errors.New("set both the TLS certificate and key")
	}
	if !useTLS && !behindTLS && !isLoopback(listen) {
		// Callers send their Karst token on every request.
		return fmt.Errorf("refusing plain HTTP on %s: set a TLS certificate and key, or %s=true if a TLS proxy terminates in front", listen, envBehindTLS)
	}
	server := &http.Server{
		Addr:              listen,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	errc := make(chan error, 1)
	go func() {
		logger.Info("karst-mcp listening", slog.String("addr", listen), slog.Bool("tls", useTLS))
		if useTLS {
			errc <- server.ListenAndServeTLS(cert, key)
		} else {
			errc <- server.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
}

func readToken() (string, error) {
	if path := os.Getenv(envTokenFile); path != "" {
		b, err := os.ReadFile(path) // #nosec G304 -- operator-chosen path
		if err != nil {
			return "", fmt.Errorf("read %s: %w", envTokenFile, err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	if t := os.Getenv(envToken); t != "" {
		return t, nil
	}
	return "", errors.New("stdio transport needs a Karst personal access token in " + envToken + " or " + envTokenFile)
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func envBool(k string) bool {
	b, _ := strconv.ParseBool(os.Getenv(k))
	return b
}

func envDuration(k string) (time.Duration, error) {
	v := os.Getenv(k)
	if v == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s: want a positive duration such as 10s", k)
	}
	return d, nil
}

func envFloat(k string) (float64, error) {
	v := os.Getenv(k)
	if v == "" {
		return 0, nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f <= 0 || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, fmt.Errorf("%s: want a positive number", k)
	}
	return f, nil
}

func envInt(k string) (int, error) {
	v := os.Getenv(k)
	if v == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%s: want a positive whole number", k)
	}
	return n, nil
}
