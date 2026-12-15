// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package estavelleprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/identity"
	"github.com/netbirdio/netbird/management/internals/karst/psk"
)

func newProber(t *testing.T, caPEM string) *Prober {
	t.Helper()
	db, err := gorm.Open(sqlite.Open("file:"+t.Name()+"?mode=memory&cache=shared"), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	master, err := psk.NewSoftwareMaster(bytes.Repeat([]byte{7}, psk.MasterSize))
	require.NoError(t, err)
	p, err := New(db, master, caPEM)
	require.NoError(t, err)
	return p
}

func selfSigned(t *testing.T, name string) (tls.Certificate, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv},
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// fakeRelay plays the relay side of spec/ponor-v1.md §7.1 once.
type fakeRelay struct {
	key      *identity.Key // what it signs with
	admit    []byte        // the client key it admits; nil admits nobody
	reflect  bool          // send a ReflectOffer before the Pong
	addr     string
	certPEM  string
	listener net.Listener
}

func startRelay(t *testing.T, r *fakeRelay) *fakeRelay {
	t.Helper()
	cert, certPEM := selfSigned(t, "relay.test")
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13})
	require.NoError(t, err)
	r.addr, r.certPEM, r.listener = l.Addr().String(), certPEM, l
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r.serve(conn)
	}()
	return r
}

func (r *fakeRelay) serve(conn net.Conn) {
	br := bufio.NewReader(conn)
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if line == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: ponor\r\n\r\n")
	relayID := EstavelleID(r.key.Public())
	relayRandom := bytes.Repeat([]byte{0x5a}, randomLen)
	_ = writeFrame(conn, frameRelayHello, append(append([]byte{ponorVersion}, relayID...), relayRandom...))
	typ, auth, err := readFrame(br)
	if err != nil || typ != frameClientAuth || len(auth) < 2+idLen+randomLen {
		return
	}
	peerID, clientRandom, sig := auth[2:2+idLen], auth[2+idLen:2+idLen+randomLen], auth[2+idLen+randomLen:]
	if r.admit == nil || !bytes.Equal(peerID, NodeID(r.admit)) ||
		!identity.Verify(r.admit, []byte(ponorContext), Transcript(clientAuthLabel, relayID, relayRandom, clientRandom, peerID, roleClient), sig) {
		_ = writeFrame(conn, frameClose, []byte{0x02})
		return
	}
	relaySig, err := r.key.Sign([]byte(ponorContext), Transcript(relayAuthLabel, relayID, relayRandom, clientRandom, peerID, roleClient))
	if err != nil {
		return
	}
	_ = writeFrame(conn, frameRelayAuth, append([]byte{ponorVersion}, relaySig...))
	if r.reflect {
		_ = writeFrame(conn, 0x0d, make([]byte, 51))
	}
	typ, token, err := readFrame(br)
	if err != nil || typ != framePing {
		return
	}
	_ = writeFrame(conn, framePong, token)
}

func registered(r *fakeRelay, key *identity.Key) estavellereg.StoredEstavelle {
	return estavellereg.StoredEstavelle{
		ID:            base64.RawURLEncoding.EncodeToString(EstavelleID(key.Public())),
		Address:       r.addr,
		TLSServerName: "relay.test",
		IdentityKey:   base64.StdEncoding.EncodeToString(key.Public()),
	}
}

func relayKey(t *testing.T) *identity.Key {
	t.Helper()
	k, err := identity.Generate()
	require.NoError(t, err)
	return k
}

// #686: a relay that is reachable, presents a certificate clients trust,
// admits the probe and proves the registered identity key passes.
func TestAProbeThroughAWorkingEstavelleSucceeds(t *testing.T) {
	key := relayKey(t)
	relay := &fakeRelay{key: key, reflect: true}
	startRelay(t, relay)
	p := newProber(t, relay.certPEM)
	relay.admit = p.PublicKey()
	require.NoError(t, p.Probe(context.Background(), registered(relay, key)))
}

func TestAProbeFailsWhenTheRelayIsNotTheRegisteredOne(t *testing.T) {
	impostor := relayKey(t)
	relay := &fakeRelay{key: impostor}
	startRelay(t, relay)
	p := newProber(t, relay.certPEM)
	relay.admit = p.PublicKey()
	err := p.Probe(context.Background(), registered(relay, relayKey(t)))
	require.ErrorContains(t, err, "different Estavelle")
}

func TestAProbeFailsWhenTheRelayDoesNotAdmitIt(t *testing.T) {
	key := relayKey(t)
	relay := startRelay(t, &fakeRelay{key: key})
	p := newProber(t, relay.certPEM)
	require.ErrorContains(t, p.Probe(context.Background(), registered(relay, key)), "refused the probe")
}

// The certificate is validated as a client validates it: one no client
// trusts fails the probe, which is one of the misconfigurations #686 is for.
func TestAProbeFailsOnACertificateClientsWouldNotTrust(t *testing.T) {
	key := relayKey(t)
	relay := startRelay(t, &fakeRelay{key: key})
	p := newProber(t, "")
	relay.admit = p.PublicKey()
	require.ErrorContains(t, p.Probe(context.Background(), registered(relay, key)), "TLS")
}

func TestAProbeFailsWhenNothingListens(t *testing.T) {
	key := relayKey(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())
	p := newProber(t, "")
	e := registered(&fakeRelay{addr: addr}, key)
	require.ErrorContains(t, p.Probe(context.Background(), e), "dial")
}

// The probe is on a relay's roster only between Admit and Revoke, never
// past its expiry, and always in its own aquifer.
func TestTheProbeIsOnARosterOnlyWhileAdmitted(t *testing.T) {
	p := newProber(t, "")
	ctx := context.Background()
	entries, err := p.RosterEntries("relay-2")
	require.NoError(t, err)
	require.Empty(t, entries)

	require.NoError(t, p.Admit(ctx, "relay-2", time.Now().Add(time.Hour)))
	entries, err = p.RosterEntries("relay-2")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	require.Equal(t, Aquifer, entries[0].AccountID)
	require.Equal(t, p.PublicKey(), entries[0].PublicKey)
	require.False(t, strings.Contains(entries[0].AccountID, " "))
	other, err := p.RosterEntries("relay-1")
	require.NoError(t, err)
	require.Empty(t, other, "only the Estavelle being probed admits it")

	require.NoError(t, p.Revoke(ctx, "relay-2"))
	entries, err = p.RosterEntries("relay-2")
	require.NoError(t, err)
	require.Empty(t, entries)

	require.NoError(t, p.Admit(ctx, "relay-2", time.Now().Add(-time.Second)))
	entries, err = p.RosterEntries("relay-2")
	require.NoError(t, err)
	require.Empty(t, entries, "an expired admission admits nothing")
}

// Every replica derives the same probe identity from the same master.
func TestTheProbeIdentityIsTheSameOnEveryReplica(t *testing.T) {
	require.Equal(t, newProber(t, "").PublicKey(), newProber(t, "").PublicKey())
}
