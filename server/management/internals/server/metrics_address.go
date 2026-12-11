package server

import (
	"net"
	"strconv"
)

// defaultMetricsHost is where the metrics listener binds unless told
// otherwise. The endpoint is plain, unauthenticated HTTP, so it stays on this
// host by default: a scraper elsewhere — another host, or another container
// on a bridge network — needs --metrics-address set to reach it, which makes
// exposing it a deliberate choice (GitHub issue #660). TLS is not offered
// here; remote scraping goes through a local agent or proxy, as it does for
// karstd, karst-scaler and karst-estavelle (docs/observability.md §1).
const defaultMetricsHost = "127.0.0.1"

// metricsListenAddress joins the configured host (loopback when empty) and
// port. JoinHostPort brackets an IPv6 host, so "::1" works as written.
func metricsListenAddress(host string, port int) string {
	if host == "" {
		host = defaultMetricsHost
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}
