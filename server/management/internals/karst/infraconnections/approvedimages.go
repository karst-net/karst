// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraconnections

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rs/xid"
	"gorm.io/gorm"
)

// ApprovedImage is one image/version an admin has approved a connection to
// launch (ADR-0077/GitHub issue #561): the exact string handed to
// infraprovision.CreateRequest.Image, curated per connection the same way a
// Placement (ADR-0072) is -- a connection's own cluster/job template/ECR
// access is specific to it, so an image approved for one connection says
// nothing about another. Approving is the whole workflow step, the same
// shape every other admin-curated list in this codebase uses (locationreg,
// regionallow): there is no separate draft/review state. Retiring is a
// one-way transition -- RetiredAt is set once and never cleared, the same
// "we don't remove them for tracking purposes" precedent setup keys use --
// so the record of what a still-running allocation was approved against is
// never lost.
type ApprovedImage struct {
	ID           string `gorm:"primaryKey"`
	AccountID    string `gorm:"index;not null"`
	ConnectionID string `gorm:"not null;index"`
	Image        string `gorm:"not null"`
	Label        string
	CreatedAt    time.Time
	RetiredAt    *time.Time
}

func (ApprovedImage) TableName() string { return "karst_connection_approved_images" }

// ApprovedImageResponse is an approved image on the wire.
type ApprovedImageResponse struct {
	ID        string     `json:"id"`
	Image     string     `json:"image"`
	Label     string     `json:"label,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	RetiredAt *time.Time `json:"retired_at,omitempty"`
}

func (a ApprovedImage) ToResponse() ApprovedImageResponse {
	return ApprovedImageResponse{ID: a.ID, Image: a.Image, Label: a.Label, CreatedAt: a.CreatedAt, RetiredAt: a.RetiredAt}
}

// connection loads a connection scoped to the caller's account, with no
// decryption -- unlike awsConnection/get, every connection type can have
// approved images, and nothing here needs the secret.
func (s *Store) connection(ctx context.Context, id string) (*Account, error) {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	var record Account
	err = s.db.WithContext(ctx).Where("account_id = ? AND id = ?", accountID, id).First(&record).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("cloud accounts: get: %w", err)
	}
	return &record, nil
}

// ListApprovedImages returns a connection's approved images, newest first,
// including retired ones -- the console shows history and filters for
// "active" itself, the same way rollout status is derived client-side.
func (s *Store) ListApprovedImages(ctx context.Context, connectionID string) ([]ApprovedImage, error) {
	record, err := s.connection(ctx, connectionID)
	if err != nil {
		return nil, err
	}
	var images []ApprovedImage
	err = s.db.WithContext(ctx).Where("account_id = ? AND connection_id = ?", record.AccountID, record.ID).
		Order("created_at DESC").Find(&images).Error
	return images, err
}

// ApproveImage adds image as approved for connectionID. Approving a string
// already approved and still active is refused -- rather than silently
// deduping or creating a second row for the same string, the caller is
// told outright so two admins racing to approve the same image see a clear
// error, not a confusing duplicate.
func (s *Store) ApproveImage(ctx context.Context, connectionID, image, label string) (*ApprovedImage, error) {
	record, err := s.connection(ctx, connectionID)
	if err != nil {
		return nil, err
	}
	image = strings.TrimSpace(image)
	if image == "" {
		return nil, fmt.Errorf("%w: image is required", ErrInvalid)
	}
	approved := ApprovedImage{
		ID: xid.New().String(), AccountID: record.AccountID, ConnectionID: record.ID,
		Image: image, Label: strings.TrimSpace(label), CreatedAt: time.Now().UTC(),
	}
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var existing int64
		if err := tx.Model(&ApprovedImage{}).Where("connection_id = ? AND image = ? AND retired_at IS NULL", record.ID, image).Count(&existing).Error; err != nil {
			return err
		}
		if existing > 0 {
			return fmt.Errorf("%w: %q is already approved for this connection", ErrInvalid, image)
		}
		return tx.Create(&approved).Error
	})
	if err != nil {
		return nil, err
	}
	return &approved, nil
}

// RetireImage marks an approved image retired. One-way, like a setup key's
// Revoked: retiring an already-retired image is refused rather than a
// silent no-op, matching ADR-0077's "never cleared" doc comment above.
func (s *Store) RetireImage(ctx context.Context, connectionID, imageID string) error {
	record, err := s.connection(ctx, connectionID)
	if err != nil {
		return err
	}
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var approved ApprovedImage
		err := tx.Where("account_id = ? AND connection_id = ? AND id = ?", record.AccountID, record.ID, imageID).First(&approved).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if approved.RetiredAt != nil {
			return fmt.Errorf("%w: this image is already retired", ErrInvalid)
		}
		now := time.Now().UTC()
		return tx.Model(&approved).Update("retired_at", &now).Error
	})
}

// CheckApprovedImage rejects an image the connection's own registry has not
// approved -- the request-time check RequestReplace and Create make inside
// their own transaction, before anything is provisioned (ADR-0077,
// mirroring CheckPlacement's shape exactly). Empty image is always allowed:
// infraprovision.CreateRequest.Image's own contract already treats "" as
// "use the connection's launch defaults," which an admin already controls
// directly in Settings -- this only bounds the one case where a request
// supplies an override.
func CheckApprovedImage(tx *gorm.DB, connection Account, image string) error {
	if image == "" {
		return nil
	}
	var approved []ApprovedImage
	if err := tx.Where("account_id = ? AND connection_id = ? AND image = ? AND retired_at IS NULL", connection.AccountID, connection.ID, image).Find(&approved).Error; err != nil {
		return err
	}
	if len(approved) == 0 {
		return fmt.Errorf("%w: image %q is not approved for this connection -- approve it in Settings first", ErrInvalid, image)
	}
	return nil
}
