// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package main

import (
	"context"
	"testing"
	"time"

	"gorm.io/gorm"
)

type memoryDBRow struct {
	ID     uint
	Handle string
}

// A transaction whose context ends before it does costs the pool its only
// connection. Without openMemoryDB's pinned connection that frees the whole
// in-memory database, and every later lookup finds no table at all: the
// shard 3 failure where a restarted node was refused by the control server
// because, to the server, no node existed any more.
func TestMemoryDBSurvivesATransactionWhoseContextEnds(t *testing.T) {
	db, err := openMemoryDB("memorydb-" + t.Name())
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&memoryDBRow{}); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&memoryDBRow{Handle: "node-b"}).Error; err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	inside := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			tx.Model(&memoryDBRow{}).Where("handle = ?", "node-b").Update("handle", "changed")
			close(inside)
			// The stream's context ends here, as it does when a node is
			// killed in the middle of a netmap request.
			<-ctx.Done()
			time.Sleep(50 * time.Millisecond)
			return nil
		})
	}()
	<-inside
	cancel()
	<-done

	var row memoryDBRow
	if err := db.Where("handle = ?", "node-b").First(&row).Error; err != nil {
		t.Fatalf("the database did not survive a cancelled transaction: %v", err)
	}
}
