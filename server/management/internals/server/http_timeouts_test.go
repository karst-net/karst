// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package server

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The shared port carries gRPC streams and WebSockets, so it must bound
// header reads and idle connections but never whole requests or responses.
func TestManagementHTTPServerTimeouts(t *testing.T) {
	srv := newManagementHTTPServer(http.NotFoundHandler())
	assert.Equal(t, managementReadHeaderTimeout, srv.ReadHeaderTimeout)
	assert.Equal(t, managementIdleTimeout, srv.IdleTimeout)
	assert.Zero(t, srv.ReadTimeout, "ReadTimeout would cut long-lived gRPC streams")
	assert.Zero(t, srv.WriteTimeout, "WriteTimeout would cut long-lived gRPC streams")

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
