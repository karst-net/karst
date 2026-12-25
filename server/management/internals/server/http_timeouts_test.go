// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package server

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	//lint:ignore SA1019 the server uses it, see serveGRPCWithHTTP
	"golang.org/x/net/http2/h2c"
)

// The shared port carries gRPC streams and WebSockets, so it must bound
// header reads and idle connections but never whole requests or responses.
func TestManagementHTTPServerTimeouts(t *testing.T) {
	srv := newManagementHTTPServer(http.NotFoundHandler())
	assert.Equal(t, managementReadHeaderTimeout, srv.ReadHeaderTimeout)
	assert.Equal(t, managementIdleTimeout, srv.IdleTimeout)
	assert.Zero(t, srv.ReadTimeout, "ReadTimeout would cut long-lived gRPC streams")
	assert.Zero(t, srv.WriteTimeout, "WriteTimeout would cut long-lived gRPC streams")

	require.NotNil(t, srv.HTTP2)
	assert.Equal(t, managementPingAfter, srv.HTTP2.SendPingTimeout)
	assert.Equal(t, managementPingTimeout, srv.HTTP2.PingTimeout)

	challenge := newChallengeHTTPServer(http.NotFoundHandler())
	assert.Equal(t, managementReadHeaderTimeout, challenge.ReadHeaderTimeout)
	assert.Equal(t, challengeServerTimeout, challenge.ReadTimeout)
	assert.Equal(t, challengeServerTimeout, challenge.WriteTimeout)
}

// A client that never finishes its headers is disconnected.
func TestManagementHTTPServerDropsSlowHeaders(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := newManagementHTTPServer(http.NotFoundHandler())
	srv.ReadHeaderTimeout = 200 * time.Millisecond
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(func() { _ = srv.Close() })

	conn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n"))
	require.NoError(t, err)

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, err = bufio.NewReader(conn).ReadString('\n')
	require.ErrorIs(t, err, io.EOF, "the server should close the connection before our 5s deadline")
}

// A client that vanishes with a stream open sends nothing at all, not even the
// end of its connection. This one stops reading, so it answers no ping.
func TestManagementHTTPServerEndsTheStreamsOfAVanishedClient(t *testing.T) {
	for _, vanished := range []bool{true, false} {
		ended := make(chan struct{})
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_ = http.NewResponseController(w).Flush()
			<-r.Context().Done()
			close(ended)
		})
		srv := newManagementHTTPServer(h2c.NewHandler(handler, &http2.Server{}))
		srv.HTTP2.SendPingTimeout = 100 * time.Millisecond
		srv.HTTP2.PingTimeout = 100 * time.Millisecond
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		go func() { _ = srv.Serve(listener) }()
		t.Cleanup(func() { _ = srv.Close() })

		var conn *mutableConn
		client := &http.Client{Transport: &http2.Transport{AllowHTTP: true, DialTLS: func(network, addr string, _ *tls.Config) (net.Conn, error) {
			c, err := net.Dial(network, addr)
			conn = &mutableConn{Conn: c, muted: make(chan struct{})}
			return conn, err
		}}}
		resp, err := client.Get("http://" + listener.Addr().String())
		require.NoError(t, err)
		defer resp.Body.Close()
		defer conn.Close()

		if vanished {
			close(conn.muted)
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
				t.Fatal("the stream of a vanished client was still open after 5s")
			}
			continue
		}
		select {
		case <-ended:
			t.Fatal("a quiet client that answers pings lost its stream")
		case <-time.After(time.Second):
		}
	}
}

// mutableConn drops everything written once muted is closed.
type mutableConn struct {
	net.Conn
	muted chan struct{}
}

func (c *mutableConn) Write(b []byte) (int, error) {
	select {
	case <-c.muted:
		return len(b), nil
	default:
		return c.Conn.Write(b)
	}
}
