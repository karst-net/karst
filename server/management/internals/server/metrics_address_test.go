package server

import "testing"

func TestMetricsListenAddress(t *testing.T) {
	cases := []struct {
		host string
		want string
	}{
		{"", "127.0.0.1:9090"},
		{"127.0.0.1", "127.0.0.1:9090"},
		{"::1", "[::1]:9090"},
		{"0.0.0.0", "0.0.0.0:9090"},
	}
	for _, c := range cases {
		if got := metricsListenAddress(c.host, 9090); got != c.want {
			t.Errorf("metricsListenAddress(%q, 9090) = %q, want %q", c.host, got, c.want)
		}
	}
}
