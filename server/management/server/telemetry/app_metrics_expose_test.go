package telemetry

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
)

// Expose binds exactly the address it is given — loopback stays loopback —
// and listens on "tcp", so IPv6 loopback works too (GitHub issue #660; it
// used to be "tcp4" on every interface).
func TestExposeBindsTheGivenAddress(t *testing.T) {
	for _, address := range []string{"127.0.0.1:0", "[::1]:0"} {
		t.Run(address, func(t *testing.T) {
			if address == "[::1]:0" {
				probe, err := net.Listen("tcp6", address)
				if err != nil {
					t.Skip("no IPv6 loopback on this host")
				}
				_ = probe.Close()
			}
			metrics := &defaultAppMetrics{}
			if err := metrics.Expose(context.Background(), address, "/metrics"); err != nil {
				t.Fatalf("Expose(%q): %v", address, err)
			}
			defer metrics.listener.Close()

			bound := metrics.listener.Addr().(*net.TCPAddr)
			if !bound.IP.IsLoopback() {
				t.Fatalf("bound %s, want a loopback address", bound)
			}
			resp, err := http.Get("http://" + bound.String() + "/metrics")
			if err != nil {
				t.Fatalf("scrape: %v", err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("scrape status %d", resp.StatusCode)
			}
		})
	}
}
