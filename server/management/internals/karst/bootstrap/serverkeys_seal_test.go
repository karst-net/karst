// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package bootstrap

import (
	"bytes"
	"errors"
	"testing"

	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/karst/channel"
	"github.com/netbirdio/netbird/management/internals/karst/identity"
	"github.com/netbirdio/netbird/util/crypt"
)

func newFieldEncrypt(t *testing.T) *crypt.FieldEncrypt {
	t.Helper()
	key, err := crypt.GenerateKey()
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	enc, err := crypt.NewFieldEncrypt(key)
	if err != nil {
		t.Fatalf("field encrypt: %v", err)
	}
	return enc
}

// rawRow reads the row as stored, bypassing openServerKeys.
func rawRow(t *testing.T, db *gorm.DB) ServerKeys {
	t.Helper()
	var row ServerKeys
	if err := db.Where("id = ?", 1).First(&row).Error; err != nil {
		t.Fatalf("raw read: %v", err)
	}
	return row
}

func requireSameKeys(t *testing.T, what string, a, b *ServerKeys) {
	t.Helper()
	if !bytes.Equal(a.KemSeed, b.KemSeed) || !bytes.Equal(a.IdentitySeed, b.IdentitySeed) || !bytes.Equal(a.PSKMaster, b.PSKMaster) {
		t.Fatalf("%s: the server keys changed; every pinned node would break", what)
	}
}

// requireNotStoredInTheClear checks that no stored column contains any of the
// seeds, in any column, which is what a database dump would show.
func requireNotStoredInTheClear(t *testing.T, row ServerKeys, keys *ServerKeys) {
	t.Helper()
	if !row.Sealed {
		t.Fatal("the row is not marked sealed")
	}
	for _, col := range [][]byte{row.KemSeed, row.IdentitySeed, row.PSKMaster} {
		for _, secret := range [][]byte{keys.KemSeed, keys.IdentitySeed, keys.PSKMaster} {
			if bytes.Contains(col, secret) {
				t.Fatal("a server key is stored in the clear")
			}
		}
	}
}

func TestServerKeysAreSealedWhenAKeyIsConfigured(t *testing.T) {
	db := newDB(t)
	enc := newFieldEncrypt(t)

	first, err := loadOrCreateKeys(db, enc)
	if err != nil {
		t.Fatalf("first start: %v", err)
	}
	requireNotStoredInTheClear(t, rawRow(t, db), first)

	second, err := loadOrCreateKeys(db, enc)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	requireSameKeys(t, "restart", first, second)

	// The opened seeds are usable, and give the same pin after a restart.
	a, err := channel.NewStaticFromSeed(first.KemSeed)
	if err != nil {
		t.Fatalf("static key: %v", err)
	}
	b, err := channel.NewStaticFromSeed(second.KemSeed)
	if err != nil {
		t.Fatalf("static key after restart: %v", err)
	}
	if !bytes.Equal(a.PublicKey(), b.PublicKey()) {
		t.Fatal("the KEM pin changed across a restart")
	}
}

// An existing deployment upgrading with a key configured: its plaintext row
// is sealed in place, and the seeds, and so every pin, stay the same.
func TestPlaintextServerKeysAreSealedOnUpgrade(t *testing.T) {
	db := newDB(t)
	before, err := loadOrCreateKeys(db, nil)
	if err != nil {
		t.Fatalf("pre-upgrade start: %v", err)
	}
	if rawRow(t, db).Sealed {
		t.Fatal("a row written without a key is marked sealed")
	}

	enc := newFieldEncrypt(t)
	after, err := loadOrCreateKeys(db, enc)
	if err != nil {
		t.Fatalf("upgrade start: %v", err)
	}
	requireSameKeys(t, "upgrade", before, after)
	requireNotStoredInTheClear(t, rawRow(t, db), before)

	again, err := loadOrCreateKeys(db, enc)
	if err != nil {
		t.Fatalf("restart after upgrade: %v", err)
	}
	requireSameKeys(t, "restart after upgrade", before, again)
}

// A row written by a version before the sealed column existed: AutoMigrate
// must add the column as false, not leave it unreadable.
func TestRowFromBeforeTheSealedColumnIsSealed(t *testing.T) {
	db := newDB(t)
	if err := db.Exec(`CREATE TABLE karst_server_keys (id integer PRIMARY KEY, kem_seed blob NOT NULL,
		identity_seed blob NOT NULL, psk_master blob NOT NULL, created_at datetime)`).Error; err != nil {
		t.Fatalf("old schema: %v", err)
	}
	old := &ServerKeys{
		KemSeed:      bytes.Repeat([]byte{1}, serverKeySizes.kem),
		IdentitySeed: bytes.Repeat([]byte{2}, serverKeySizes.identity),
		PSKMaster:    bytes.Repeat([]byte{3}, serverKeySizes.master),
	}
	if err := db.Exec(`INSERT INTO karst_server_keys (id, kem_seed, identity_seed, psk_master) VALUES (1, ?, ?, ?)`,
		old.KemSeed, old.IdentitySeed, old.PSKMaster).Error; err != nil {
		t.Fatalf("old row: %v", err)
	}

	got, err := loadOrCreateKeys(db, newFieldEncrypt(t))
	if err != nil {
		t.Fatalf("upgrade start: %v", err)
	}
	requireSameKeys(t, "upgrade from the old schema", old, got)
	requireNotStoredInTheClear(t, rawRow(t, db), old)
}

// Without the key, a sealed row is a startup error, and the row is left alone.
// Generating new keys instead would break every enrolled node.
func TestSealedServerKeysWithoutAKeyRefuseToStart(t *testing.T) {
	db := newDB(t)
	if _, err := loadOrCreateKeys(db, newFieldEncrypt(t)); err != nil {
		t.Fatalf("first start: %v", err)
	}
	before := rawRow(t, db)

	_, err := loadOrCreateKeys(db, nil)
	if !errors.Is(err, errSealedWithoutKey) {
		t.Fatalf("got %v, want errSealedWithoutKey", err)
	}
	if !bytes.Equal(before.PSKMaster, rawRow(t, db).PSKMaster) {
		t.Fatal("the stored row changed")
	}
}

func TestSealedServerKeysWithTheWrongKeyRefuseToStart(t *testing.T) {
	db := newDB(t)
	if _, err := loadOrCreateKeys(db, newFieldEncrypt(t)); err != nil {
		t.Fatalf("first start: %v", err)
	}
	before := rawRow(t, db)

	if _, err := loadOrCreateKeys(db, newFieldEncrypt(t)); !errors.Is(err, errUnusableServerKeys) {
		t.Fatalf("got %v, want errUnusableServerKeys", err)
	}
	if !bytes.Equal(before.PSKMaster, rawRow(t, db).PSKMaster) {
		t.Fatal("the stored row changed")
	}
}

// The identity seed and the PSK master are both 32 bytes, so a swap of their
// ciphertexts would otherwise decrypt cleanly with each in the other's place.
func TestSwappedSealedColumnsAreRefused(t *testing.T) {
	db := newDB(t)
	enc := newFieldEncrypt(t)
	if _, err := loadOrCreateKeys(db, enc); err != nil {
		t.Fatalf("first start: %v", err)
	}
	row := rawRow(t, db)
	if err := db.Model(&ServerKeys{}).Where("id = ?", 1).
		Updates(map[string]any{"identity_seed": row.PSKMaster, "psk_master": row.IdentitySeed}).Error; err != nil {
		t.Fatalf("swap: %v", err)
	}

	if _, err := loadOrCreateKeys(db, enc); !errors.Is(err, errUnusableServerKeys) {
		t.Fatalf("got %v, want errUnusableServerKeys", err)
	}
}

// A plaintext row of the wrong size is refused, not sealed and not replaced.
func TestMalformedPlaintextServerKeysAreRefused(t *testing.T) {
	db := newDB(t)
	if _, err := loadOrCreateKeys(db, nil); err != nil {
		t.Fatalf("first start: %v", err)
	}
	if err := db.Model(&ServerKeys{}).Where("id = ?", 1).
		Update("psk_master", []byte("short")).Error; err != nil {
		t.Fatalf("truncate: %v", err)
	}

	for _, enc := range []*crypt.FieldEncrypt{nil, newFieldEncrypt(t)} {
		if _, err := loadOrCreateKeys(db, enc); !errors.Is(err, errUnusableServerKeys) {
			t.Fatalf("got %v, want errUnusableServerKeys", err)
		}
	}
	if rawRow(t, db).Sealed {
		t.Fatal("a malformed row was sealed")
	}
}

// Two replicas upgrading against one database: the second's conditional
// update matches nothing, and it reads the first one's sealed row.
func TestSecondReplicaSealingFindsTheRowSealed(t *testing.T) {
	db := newDB(t)
	plain, err := loadOrCreateKeys(db, nil)
	if err != nil {
		t.Fatalf("pre-upgrade start: %v", err)
	}
	enc := newFieldEncrypt(t)
	if _, err := sealExistingServerKeys(db, enc, plain); err != nil {
		t.Fatalf("first replica: %v", err)
	}
	sealed := rawRow(t, db)

	got, err := sealExistingServerKeys(db, enc, plain)
	if err != nil {
		t.Fatalf("second replica: %v", err)
	}
	requireSameKeys(t, "second replica", plain, got)
	if !bytes.Equal(sealed.PSKMaster, rawRow(t, db).PSKMaster) {
		t.Fatal("the second replica sealed the row again")
	}
}

// A binary from before this change, started against a sealed row, must fail
// rather than run with ciphertext as its seeds. It passes the stored columns
// straight to these constructors, which reject anything but the exact size.
func TestSealedColumnsAreRejectedByTheSeedConstructors(t *testing.T) {
	db := newDB(t)
	if _, err := loadOrCreateKeys(db, newFieldEncrypt(t)); err != nil {
		t.Fatalf("first start: %v", err)
	}
	row := rawRow(t, db)
	if _, err := channel.NewStaticFromSeed(row.KemSeed); err == nil {
		t.Fatal("a sealed KEM seed was accepted as a seed")
	}
	if _, err := identity.FromSeed(row.IdentitySeed); err == nil {
		t.Fatal("a sealed identity seed was accepted as a seed")
	}
}
