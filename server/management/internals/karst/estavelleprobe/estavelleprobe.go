// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package estavelleprobe checks, from outside an Estavelle's own host, that
// a client can really connect through it before a replacement is admitted
// (ADR-0080, GitHub issue #686).
//
// # Why a real connection
//
// A replacement that is registered, self-reporting and picked up by the
// roster producer proves the process runs and can reach control. It does
// not prove that clients can reach it: a wrong security group, port mapping
// or certificate passes all of that and fails only after cutover. The probe
// does what a client does: TLS 1.3 with X25519MLKEM768 against the
// advertised address, validating the certificate as karstd does, the Ponor
// upgrade, the signed handshake (spec/ponor-v1.md §7.1) checked against the
// registry's identity_key, and a Ping answered by a Pong.
//
// # The probe identity
//
// Ponor admission is structural (§5.3): a relay verifies ClientAuth only
// against a key in its roster, and authenticates itself only to a client
// it has admitted. So the probe has an identity of its own, which appears
// in exactly one roster, that of an Estavelle whose admission is being
// probed, and only until that admission ends or a bounded expiry passes. It
// is placed in an aquifer no account can have, so §5.4's aquifer scoping
// leaves it able to reach no device at all.
//
// The key is derived from the PSK master rather than stored, so every
// control replica holds the same one without a new secret to manage: the
// replica serving a relay's roster and the one probing it need not be the
// same process.
package estavelleprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/identity"
	"github.com/netbirdio/netbird/management/internals/karst/node"
	"github.com/netbirdio/netbird/management/internals/karst/roster"
)

// Aquifer is the probe identity's aquifer: never an account ID, which are
// colon-free, so §5.4 keeps the probe from reaching any device.
const Aquifer = "karst:estavelle-probe"

// DefaultTimeout bounds one probe end to end.
const DefaultTimeout = 15 * time.Second

// seedInfo is the probe identity's derivation label under the PSK master.
const seedInfo = "karst-estavelle-probe-identity-v1"

// Deriver is the slice of psk.Custodian the probe key needs.
type Deriver interface {
	Derive(info []byte, n int) ([]byte, error)
}

// Admission lets the probe identity onto one Estavelle's roster until Until.
type Admission struct {
	EstavelleID string    `gorm:"primaryKey;size:64"`
	Until       time.Time `gorm:"not null"`
}

func (Admission) TableName() string { return "karst_estavelle_probe_admissions" }

// Prober probes Estavelles and owns the probe identity's roster admission.
type Prober struct {
	db    *gorm.DB
	key   *identity.Key
	roots *x509.CertPool
	// Timeout bounds one probe; zero means DefaultTimeout.
	Timeout time.Duration
	now     func() time.Time
}

// New derives the probe identity from master and trusts the system roots
// plus caPEM, if any: the same trust karstd places in a relay's certificate
// (its estavelle_ca_file), so a certificate no client would accept fails
// the probe too.
func New(db *gorm.DB, master Deriver, caPEM string) (*Prober, error) {
	if err := db.AutoMigrate(&Admission{}); err != nil {
		return nil, fmt.Errorf("estavelleprobe: migrate: %w", err)
	}
	seed, err := master.Derive([]byte(seedInfo), identity.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("estavelleprobe: derive identity: %w", err)
	}
	key, err := identity.FromSeed(seed)
	if err != nil {
		return nil, fmt.Errorf("estavelleprobe: identity: %w", err)
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if caPEM != "" && !roots.AppendCertsFromPEM([]byte(caPEM)) {
		return nil, errors.New("estavelleprobe: the probe CA bundle holds no certificate")
	}
	return &Prober{db: db, key: key, roots: roots, now: time.Now}, nil
}

// PublicKey is the probe identity's ML-DSA-87 public key.
func (p *Prober) PublicKey() []byte { return p.key.Public() }

// Admit puts the probe identity on estavelleID's roster until until.
func (p *Prober) Admit(ctx context.Context, estavelleID string, until time.Time) error {
	row := Admission{EstavelleID: estavelleID, Until: until.UTC()}
	err := p.db.WithContext(ctx).Clauses(clause.OnConflict{
		Columns:   []clause.Column{{Name: "estavelle_id"}},
		DoUpdates: clause.AssignmentColumns([]string{"until"}),
	}).Create(&row).Error
	if err != nil {
		return fmt.Errorf("estavelleprobe: admit: %w", err)
	}
	return nil
}

// Revoke takes the probe identity off estavelleID's roster. Revoking one
// that was never admitted is not an error.
func (p *Prober) Revoke(ctx context.Context, estavelleID string) error {
	if err := p.db.WithContext(ctx).Where("estavelle_id = ?", estavelleID).Delete(&Admission{}).Error; err != nil {
		return fmt.Errorf("estavelleprobe: revoke: %w", err)
	}
	return nil
}

// RosterEntries is what the probe adds to estavelleID's roster: its own
// entry while an unexpired admission stands, and nothing otherwise.
func (p *Prober) RosterEntries(estavelleID string) ([]roster.Entry, error) {
	var count int64
	if err := p.db.Model(&Admission{}).
		Where("estavelle_id = ? AND until > ?", estavelleID, p.now().UTC()).
		Count(&count).Error; err != nil {
		return nil, fmt.Errorf("estavelleprobe: admission: %w", err)
	}
	if count == 0 {
		return nil, nil
	}
	pub := p.key.Public()
	return []roster.Entry{{
		Identity:  node.Identity{Handle: node.Handle(pub), PublicKey: pub},
		AccountID: Aquifer,
	}}, nil
}

// Probe connects to e as a client would and returns nil only once the
// relay has authenticated itself by e's identity_key and answered a Ping.
func (p *Prober) Probe(ctx context.Context, e estavellereg.StoredEstavelle) error {
	identityKey, err := base64.StdEncoding.DecodeString(e.IdentityKey)
	if err != nil || len(identityKey) != identity.PublicKeySize {
		return fmt.Errorf("estavelleprobe: %s has no usable identity_key", e.ID)
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", e.Address)
	if err != nil {
		return fmt.Errorf("estavelleprobe: dial %s: %w", e.Address, err)
	}
	defer raw.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(deadline)
	}
	conn := tls.Client(raw, &tls.Config{
		ServerName:       e.TLSServerName,
		RootCAs:          p.roots,
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	})
	if err := conn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("estavelleprobe: TLS with %s: %w", e.Address, err)
	}
	if got := conn.ConnectionState().CurveID; got != tls.X25519MLKEM768 {
		return fmt.Errorf("estavelleprobe: %s negotiated %v, not X25519MLKEM768", e.Address, got)
	}
	return handshake(conn, p.key, identityKey)
}

// Ponor v1 (spec/ponor-v1.md §6).
const (
	frameRelayHello  = 0x01
	frameClientAuth  = 0x02
	frameRelayAuth   = 0x03
	framePing        = 0x07
	framePong        = 0x08
	frameRestarting  = 0x09
	frameClose       = 0x0a
	ponorVersion     = 0x01
	roleClient       = 0x01
	idLen            = 32
	randomLen        = 32
	maxFramePayload  = 8192
	pongWaitFrames   = 16
	ponorContext     = "ponor-v1"
	clientAuthLabel  = "ponor-client-auth-v1"
	relayAuthLabel   = "ponor-relay-auth-v1"
	estavelleIDLabel = "karst-estavelle-id-v1"
	upgradeRequest   = "GET /ponor HTTP/1.1\r\nConnection: Upgrade\r\nUpgrade: ponor\r\nPonor-Version: 1\r\n\r\n"
)

func handshake(conn io.ReadWriter, key *identity.Key, relayKey []byte) error {
	if _, err := io.WriteString(conn, upgradeRequest); err != nil {
		return fmt.Errorf("estavelleprobe: upgrade: %w", err)
	}
	r := bufio.NewReader(conn)
	status, err := r.ReadString('\n')
	if err != nil {
		return fmt.Errorf("estavelleprobe: upgrade: %w", err)
	}
	if len(status) < 13 || status[:13] != "HTTP/1.1 101 " {
		return fmt.Errorf("estavelleprobe: upgrade refused: %q", trimLine(status))
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return fmt.Errorf("estavelleprobe: upgrade: %w", err)
		}
		if line == "\r\n" {
			break
		}
	}

	typ, hello, err := readFrame(r)
	if err != nil {
		return err
	}
	if typ != frameRelayHello || len(hello) != 1+idLen+randomLen || hello[0] != ponorVersion {
		return fmt.Errorf("estavelleprobe: expected RelayHello, got frame 0x%02x", typ)
	}
	estavelleID := EstavelleID(relayKey)
	if !bytes.Equal(hello[1:1+idLen], estavelleID) {
		return errors.New("estavelleprobe: the relay answered as a different Estavelle")
	}
	relayRandom := hello[1+idLen:]

	clientRandom := make([]byte, randomLen)
	if _, err := rand.Read(clientRandom); err != nil {
		return err
	}
	nodeID := NodeID(key.Public())
	sig, err := key.Sign([]byte(ponorContext), Transcript(clientAuthLabel, estavelleID, relayRandom, clientRandom, nodeID, roleClient))
	if err != nil {
		return err
	}
	auth := make([]byte, 0, 2+idLen+randomLen+len(sig))
	auth = append(auth, ponorVersion, roleClient)
	auth = append(auth, nodeID...)
	auth = append(auth, clientRandom...)
	auth = append(auth, sig...)
	if err := writeFrame(conn, frameClientAuth, auth); err != nil {
		return err
	}

	typ, relayAuth, err := readFrame(r)
	if err != nil {
		return fmt.Errorf("%w (not admitted? the probe identity may not be on its roster yet)", err)
	}
	if typ == frameClose {
		return errors.New("estavelleprobe: the relay refused the probe (not on its roster yet?)")
	}
	if typ != frameRelayAuth || len(relayAuth) < 1 || relayAuth[0] != ponorVersion {
		return fmt.Errorf("estavelleprobe: expected RelayAuth, got frame 0x%02x", typ)
	}
	if !identity.Verify(relayKey, []byte(ponorContext), Transcript(relayAuthLabel, estavelleID, relayRandom, clientRandom, nodeID, roleClient), relayAuth[1:]) {
		return errors.New("estavelleprobe: the relay's signature does not verify against its registered identity_key")
	}

	token := make([]byte, 8)
	if _, err := rand.Read(token); err != nil {
		return err
	}
	if err := writeFrame(conn, framePing, token); err != nil {
		return err
	}
	for i := 0; i < pongWaitFrames; i++ {
		typ, payload, err := readFrame(r)
		if err != nil {
			return err
		}
		switch typ {
		case framePong:
			if bytes.Equal(payload, token) {
				return nil
			}
		case frameRestarting, frameClose:
			return fmt.Errorf("estavelleprobe: the relay closed the probe (frame 0x%02x)", typ)
		}
		// ReflectOffer and the like: not what is being waited for.
	}
	return errors.New("estavelleprobe: the relay never answered the Ping")
}

// EstavelleID is §5.2's relay identifier for an identity key.
func EstavelleID(identityKey []byte) []byte {
	h := sha256.New()
	h.Write([]byte(estavelleIDLabel))
	h.Write(identityKey)
	return h.Sum(nil)
}

// NodeID is a node's Ponor identifier: the raw bytes behind its handle.
func NodeID(identityKey []byte) []byte {
	id, _ := base64.StdEncoding.DecodeString(node.Handle(identityKey))
	return id
}

// Transcript is §5.5's signed digest, byte for byte what
// karst-estavelle-proto's handshake.rs computes.
func Transcript(label string, estavelleID, relayRandom, clientRandom, peerID []byte, role byte) []byte {
	h := sha512.New()
	h.Write([]byte(label))
	for _, field := range [][]byte{estavelleID, relayRandom, clientRandom, peerID, {role}} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(field)))
		h.Write(n[:])
		h.Write(field)
	}
	return h.Sum(nil)
}

func writeFrame(w io.Writer, typ byte, payload []byte) error {
	header := []byte{typ, byte(len(payload) >> 16), byte(len(payload) >> 8), byte(len(payload))}
	if _, err := w.Write(append(header, payload...)); err != nil {
		return fmt.Errorf("estavelleprobe: write: %w", err)
	}
	return nil
}

func readFrame(r io.Reader) (byte, []byte, error) {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, fmt.Errorf("estavelleprobe: read: %w", err)
	}
	n := int(header[1])<<16 | int(header[2])<<8 | int(header[3])
	if n > maxFramePayload {
		return 0, nil, fmt.Errorf("estavelleprobe: frame of %d bytes", n)
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, fmt.Errorf("estavelleprobe: read: %w", err)
	}
	return header[0], payload, nil
}

func trimLine(s string) string {
	if len(s) > 80 {
		s = s[:80]
	}
	return string(bytes.TrimRight([]byte(s), "\r\n"))
}
