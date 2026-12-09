// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraconnections

import (
	"context"
	"errors"
	"testing"
)

func TestApproveListRetireImageRoundTrip(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	connection, err := s.Create(ctx, awsRequest(t, ModeReadWrite))
	if err != nil {
		t.Fatalf("create connection: %v", err)
	}

	approved, err := s.ApproveImage(ctx, connection.ID, "  ghcr.io/karst-net/karst-estavelle:v1.4.0  ", "  v1.4.0  ")
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if approved.Image != "ghcr.io/karst-net/karst-estavelle:v1.4.0" || approved.Label != "v1.4.0" || approved.RetiredAt != nil {
		t.Fatalf("got %+v, want trimmed fields and no retired_at", approved)
	}

	images, err := s.ListApprovedImages(ctx, connection.ID)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(images) != 1 || images[0].ID != approved.ID {
		t.Fatalf("got %+v, want the one approved image", images)
	}

	if err := s.RetireImage(ctx, connection.ID, approved.ID); err != nil {
		t.Fatalf("retire: %v", err)
	}
	images, err = s.ListApprovedImages(ctx, connection.ID)
	if err != nil {
		t.Fatalf("list after retire: %v", err)
	}
	if len(images) != 1 || images[0].RetiredAt == nil {
		t.Fatalf("got %+v, want the row kept with retired_at set, not removed", images)
	}

	if err := s.RetireImage(ctx, connection.ID, approved.ID); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid retiring an already-retired image", err)
	}
	if err := s.RetireImage(ctx, connection.ID, "no-such-id"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound for an unknown image id", err)
	}
}

func TestApproveImageRejectsBlankAndDuplicateActiveEntries(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	connection, err := s.Create(ctx, awsRequest(t, ModeReadWrite))
	if err != nil {
		t.Fatalf("create connection: %v", err)
	}
	if _, err := s.ApproveImage(ctx, connection.ID, "   ", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid for a blank image", err)
	}
	approved, err := s.ApproveImage(ctx, connection.ID, "ghcr.io/karst-net/karst-estavelle:v1.4.0", "")
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if _, err := s.ApproveImage(ctx, connection.ID, "ghcr.io/karst-net/karst-estavelle:v1.4.0", ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid approving the same active image twice", err)
	}
	// Retiring it frees the string up to be re-approved.
	if err := s.RetireImage(ctx, connection.ID, approved.ID); err != nil {
		t.Fatalf("retire: %v", err)
	}
	if _, err := s.ApproveImage(ctx, connection.ID, "ghcr.io/karst-net/karst-estavelle:v1.4.0", ""); err != nil {
		t.Fatalf("re-approve after retiring: %v", err)
	}
}

func TestApprovedImagesAreIsolatedPerConnection(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	a, err := s.Create(ctx, awsRequest(t, ModeReadWrite))
	if err != nil {
		t.Fatalf("create a: %v", err)
	}
	b, err := s.Create(ctx, awsRequest(t, ModeReadWrite))
	if err != nil {
		t.Fatalf("create b: %v", err)
	}
	if _, err := s.ApproveImage(ctx, a.ID, "ghcr.io/karst-net/karst-estavelle:v1.4.0", ""); err != nil {
		t.Fatalf("approve on a: %v", err)
	}
	imagesOnB, err := s.ListApprovedImages(ctx, b.ID)
	if err != nil {
		t.Fatalf("list b: %v", err)
	}
	if len(imagesOnB) != 0 {
		t.Fatalf("got %+v on connection b, want none -- approval does not cross connections", imagesOnB)
	}
	connectionA := Account{ID: a.ID, AccountID: "acct-a"}
	connectionB := Account{ID: b.ID, AccountID: "acct-a"}
	if err := CheckApprovedImage(s.db, connectionA, "ghcr.io/karst-net/karst-estavelle:v1.4.0"); err != nil {
		t.Fatalf("CheckApprovedImage on a: %v", err)
	}
	if err := CheckApprovedImage(s.db, connectionB, "ghcr.io/karst-net/karst-estavelle:v1.4.0"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid on b for an image only approved on a", err)
	}
}

func TestCheckApprovedImage(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	connection, err := s.Create(ctx, awsRequest(t, ModeReadWrite))
	if err != nil {
		t.Fatalf("create connection: %v", err)
	}
	account := Account{ID: connection.ID, AccountID: "acct-a"}

	if err := CheckApprovedImage(s.db, account, ""); err != nil {
		t.Fatalf("got %v, want empty image always allowed", err)
	}
	if err := CheckApprovedImage(s.db, account, "ghcr.io/karst-net/karst-estavelle:v1.4.0"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid before anything is approved", err)
	}
	approved, err := s.ApproveImage(ctx, connection.ID, "ghcr.io/karst-net/karst-estavelle:v1.4.0", "v1.4.0")
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if err := CheckApprovedImage(s.db, account, "ghcr.io/karst-net/karst-estavelle:v1.4.0"); err != nil {
		t.Fatalf("got %v, want the approved image to pass", err)
	}
	if err := s.RetireImage(ctx, connection.ID, approved.ID); err != nil {
		t.Fatalf("retire: %v", err)
	}
	if err := CheckApprovedImage(s.db, account, "ghcr.io/karst-net/karst-estavelle:v1.4.0"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid once retired", err)
	}
}
