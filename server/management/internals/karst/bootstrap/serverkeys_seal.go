// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package bootstrap

import (
	"errors"
	"fmt"
	"strings"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/karst/identity"
	"github.com/netbirdio/netbird/management/internals/karst/psk"
	"github.com/netbirdio/netbird/util/crypt"
)

// Sealing karst_server_keys at rest.
//
// The row holds the three most valuable secrets in a deployment (THREAT-MODEL
// assets A3 and A4), so with a data-store encryption key configured each one
// is stored as an AES-256-GCM ciphertext under that key, the same
// util/crypt.FieldEncrypt every other encrypted column in the store uses. A
// database dump, a backup or a read-only SQL credential then no longer yields
// the PSK master or the server's private keys on its own.
//
// FieldEncrypt takes no associated data, so each plaintext starts with a
// label naming its column. Without it, the identity seed and the PSK master
// (both 32 bytes) could be swapped between columns by anyone with write
// access, and the server would start with each in the other's place.
//
// A row written before this existed is plaintext. Refusing to start on it
// would take down every existing deployment on upgrade, and the only way out
// would be an operator hand-editing the most sensitive row in the database,
// so instead the first start with a key seals that row in place. The public
// halves nodes pin are unchanged by sealing, so no node notices.

// serverKeySizes are the plaintext sizes of the three secrets. A plaintext
// row must match them exactly; anything else is refused rather than trusted.
var serverKeySizes = struct{ kem, identity, master int }{64, identity.SeedSize, psk.MasterSize}

const (
	sealLabelKEM      = "karst server keys v1 kem_seed"
	sealLabelIdentity = "karst server keys v1 identity_seed"
	sealLabelMaster   = "karst server keys v1 psk_master"
)

// errSealedWithoutKey is returned when the row is sealed but this process has
// no data-store encryption key to open it with.
var errSealedWithoutKey = errors.New("karst: the server keys are encrypted, but no DataStoreEncryptionKey is configured; " +
	"start with the same DataStoreEncryptionKey that sealed them (every replica must share one)")

func sealServerKey(enc *crypt.FieldEncrypt, label string, raw []byte) ([]byte, error) {
	ct, err := enc.Encrypt(label + "\x00" + string(raw))
	if err != nil {
		return nil, fmt.Errorf("karst: seal %s: %w", label, err)
	}
	return []byte(ct), nil
}

func openServerKey(enc *crypt.FieldEncrypt, label string, stored []byte, size int) ([]byte, error) {
	pt, err := enc.Decrypt(string(stored))
	if err != nil {
		return nil, fmt.Errorf("karst: decrypt the server keys (%s): %w; "+
			"is this the DataStoreEncryptionKey that sealed them? Every replica must share one", label, err)
	}
	raw, ok := strings.CutPrefix(pt, label+"\x00")
	if !ok {
		return nil, fmt.Errorf("karst: the stored %s is labelled for another column; refusing to use it", label)
	}
	if len(raw) != size {
		return nil, fmt.Errorf("karst: the stored %s is %d bytes, want %d", label, len(raw), size)
	}
	return []byte(raw), nil
}

// sealServerKeys returns the stored form of plaintext keys.
func sealServerKeys(enc *crypt.FieldEncrypt, k *ServerKeys) (*ServerKeys, error) {
	kem, err := sealServerKey(enc, sealLabelKEM, k.KemSeed)
	if err != nil {
		return nil, err
	}
	id, err := sealServerKey(enc, sealLabelIdentity, k.IdentitySeed)
	if err != nil {
		return nil, err
	}
	master, err := sealServerKey(enc, sealLabelMaster, k.PSKMaster)
	if err != nil {
		return nil, err
	}
	return &ServerKeys{
		ID:           k.ID,
		KemSeed:      kem,
		IdentitySeed: id,
		PSKMaster:    master,
		Sealed:       true,
		CreatedAt:    k.CreatedAt,
	}, nil
}

// openServerKeys turns a stored row into plaintext keys. A sealed row needs
// enc; a plaintext row must have exactly the expected sizes.
func openServerKeys(enc *crypt.FieldEncrypt, row *ServerKeys) (*ServerKeys, error) {
	if !row.Sealed {
		for _, c := range []struct {
			name string
			got  []byte
			want int
		}{
			{"KEM seed", row.KemSeed, serverKeySizes.kem},
			{"identity seed", row.IdentitySeed, serverKeySizes.identity},
			{"PSK master", row.PSKMaster, serverKeySizes.master},
		} {
			if len(c.got) != c.want {
				return nil, fmt.Errorf("karst: the stored %s is %d bytes, want %d; refusing to use a malformed server key row", c.name, len(c.got), c.want)
			}
		}
		return row, nil
	}
	if enc == nil {
		return nil, errSealedWithoutKey
	}
	kem, err := openServerKey(enc, sealLabelKEM, row.KemSeed, serverKeySizes.kem)
	if err != nil {
		return nil, err
	}
	id, err := openServerKey(enc, sealLabelIdentity, row.IdentitySeed, serverKeySizes.identity)
	if err != nil {
		return nil, err
	}
	master, err := openServerKey(enc, sealLabelMaster, row.PSKMaster, serverKeySizes.master)
	if err != nil {
		return nil, err
	}
	return &ServerKeys{
		ID:           row.ID,
		KemSeed:      kem,
		IdentitySeed: id,
		PSKMaster:    master,
		Sealed:       true,
		CreatedAt:    row.CreatedAt,
	}, nil
}

// warnPlaintextServerKeys is logged on every start that finds the row in the
// clear with no key to seal it with.
func warnPlaintextServerKeys() {
	log.Warn("karst: the server keys (KEM seed, identity seed, PSK master) are stored unencrypted because no " +
		"DataStoreEncryptionKey is configured; set one and restart to seal them")
}
