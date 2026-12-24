// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package estavelleservice stores an explicit, operator-selected Ponor
// association (ADR-0056). It does not infer associations from endpoints,
// regions, or providers and does not copy credentials or identity keys into
// the service record.
package estavelleservice

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/server/migration"
)

var (
	ErrNoAccount = errors.New("relay service: account scope missing")
	ErrInvalid   = errors.New("relay service: invalid association")
	ErrExists    = errors.New("relay service: service already exists")
	ErrNotFound  = errors.New("relay service: service not found")
)

type accountKey struct{}

func WithAccount(ctx context.Context, account string) context.Context {
	return context.WithValue(ctx, accountKey{}, account)
}

func accountFromContext(ctx context.Context) (string, error) {
	account, _ := ctx.Value(accountKey{}).(string)
	if strings.TrimSpace(account) == "" {
		return "", ErrNoAccount
	}
	return account, nil
}

// Service has its own stable operator-selected ID, independent of the
// Ponor relay's own identity.
type Service struct {
	Revision      uint64   `gorm:"not null;default:0" json:"revision,omitempty"`
	AccessManaged bool     `gorm:"not null;default:false" json:"access_managed,omitempty"`
	AllowedGroups []string `gorm:"serializer:json" json:"allowed_groups,omitempty"`
	AvenHandle    string   `json:"aven_handle,omitempty"`
	ExitIPv4      bool     `json:"exit_ipv4,omitempty"`
	ExitIPv6      bool     `json:"exit_ipv6,omitempty"`
	Metric        int      `json:"metric,omitempty"`

	AccountID     string `gorm:"primaryKey;size:64" json:"-"`
	ID            string `gorm:"primaryKey;size:64" json:"id"`
	PonorID       string `gorm:"not null" json:"ponor_id"`
	PonorDisabled bool   `gorm:"not null;default:false" json:"ponor_disabled,omitempty"`
}

func (Service) TableName() string { return "karst_estavelle_services" }

// View keeps configuration availability separate from the record itself.
// Present means the referenced registry record exists, not that a health
// probe passed. Legacy registry deletion can leave an association dangling;
// retain it for diagnosis instead of silently reassigning the service to a
// different backend.
type View struct {
	Service
	PonorPresent bool `json:"ponor_present"`
}

type Store struct {
	db              *gorm.DB
	LifecycleAgents interface {
		CheckEstavelleLifecycle(context.Context, string, *gorm.DB) error
	}
	// OnChange is optional and is called with the account after a committed
	// change to which Estavelles its nodes are offered or may use, so they
	// can be told to re-fetch their netmap (GitHub issue #681). It must not
	// block.
	OnChange func(accountID string)
}

func (s *Store) changed(accountID string) {
	if s.OnChange != nil {
		s.OnChange(accountID)
	}
}

func NewStore(db *gorm.DB) (*Store, error) {
	if db == nil {
		return nil, fmt.Errorf("relay service: nil database")
	}
	ctx := context.Background()
	// ADR-0069's clean-break Relay->Estavelle rename: idempotent, no-op once
	// the rename has happened.
	if err := migration.RenameTable[Service](ctx, db, "karst_relay_services"); err != nil {
		return nil, err
	}
	if err := migration.RenameTable[Publication](ctx, db, "karst_relay_publication"); err != nil {
		return nil, err
	}
	if err := migration.RenameTable[AdmissionLease](ctx, db, "karst_relay_admission_leases"); err != nil {
		return nil, err
	}
	if err := migration.RenameTable[BackendAccess](ctx, db, "karst_relay_backend_access"); err != nil {
		return nil, err
	}
	if err := db.AutoMigrate(&Service{}, &Publication{}, &AdmissionLease{}, &BackendAccess{}); err != nil {
		return nil, err
	}
	return &Store{db: db}, nil
}

var validID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)

func validate(service Service) error {
	if !service.AccessManaged && (len(service.AllowedGroups) > 0 || service.AvenHandle != "" || service.ExitIPv4 || service.ExitIPv6) {
		return fmt.Errorf("%w: access settings require managed admission", ErrInvalid)
	}
	if !validID.MatchString(service.ID) || service.PonorID == "" {
		return fmt.Errorf("%w: id must be 1-64 letters, digits, underscores or hyphens and ponor_id is required", ErrInvalid)
	}
	return nil
}

// Create validates references in the caller's account. In service publication
// mode the association contributes endpoints to future netmaps. Credentials
// are minted separately and no backend process is changed.
func (s *Store) Create(ctx context.Context, service Service) (*Service, error) {
	account, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	// Never accept account ownership from a caller-supplied record.
	service.AccountID = account
	service.Revision = 1
	if !service.AccessManaged {
		return nil, fmt.Errorf("%w: access_managed must be true and at least one allowed group selected", ErrInvalid)
	}
	if err := validate(service); err != nil {
		return nil, err
	}
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var count int64
		if err := tx.Model(&estavellereg.StoredEstavelle{}).Where("account_id = ? AND id = ?", account, service.PonorID).Count(&count).Error; err != nil {
			return err
		}
		if count != 1 {
			return fmt.Errorf("%w: ponor_id is not registered in this account", ErrInvalid)
		}
		if err := s.configureAccess(ctx, tx, service, false); err != nil {
			return err
		}
		result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&service)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			return ErrExists
		}
		mode, err := publication(tx, account)
		if err != nil {
			return err
		}
		if mode.Mode == "services" {
			_, _, err = project(tx, account, service.ID)
		}
		if err != nil {
			return err
		}
		return s.protectModeSchema(ctx, tx, account, mode)
	})
	if err != nil {
		return nil, err
	}
	s.changed(account)
	return &service, nil
}

func (s *Store) List(ctx context.Context) ([]View, error) {
	account, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	views := make([]View, 0)
	// Account equality is part of the join, even when protocol IDs happen to
	// be identical across tenants. No telemetry or credentials are joined.
	err = s.db.WithContext(ctx).Table("karst_estavelle_services AS service").
		Select("service.*, ponor.id IS NOT NULL AS ponor_present").
		Joins("LEFT JOIN karst_estavelles AS ponor ON ponor.account_id = service.account_id AND ponor.id = service.ponor_id").
		Where("service.account_id = ?", account).Order("service.id").Scan(&views).Error
	if err != nil {
		return nil, err
	}
	return views, nil
}

// Delete removes only the association. In particular it cannot delete a
// shared backend's legacy registry record.
func (s *Store) Delete(ctx context.Context, id string) error {
	account, err := accountFromContext(ctx)
	if err != nil {
		return err
	}
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var current Service
		if err := tx.Where("account_id = ? AND id = ?", account, id).First(&current).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				return ErrNotFound
			}
			return err
		}
		if _, err := clearManagedExit(tx, current); err != nil {
			return err
		}
		if current.AccessManaged {
			access := BackendAccess{AccountID: account, EstavelleID: current.PonorID, Groups: []string{}}
			if err := tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(&access).Error; err != nil {
				return err
			}
		}
		return tx.Where("account_id = ? AND id = ?", account, id).Delete(&Service{}).Error
	})
	if err == nil {
		s.changed(account)
	}
	return err
}

// Retarget moves service id onto the Estavelle that service interimID
// covers, then removes interimID, in one transaction: the replacement
// cutover of an Estavelle allocation (#560), whose new instance has a new
// Estavelle ID while the allocation's grant must keep its ID, groups and
// exit settings.
//
// The Estavelle id leaves is withdrawn exactly as Delete withdraws it (an
// empty BackendAccess row, never a return to unmanaged admission), and the
// one it arrives at is never uncovered: interimID's row goes in the same
// transaction that writes id's access for it, so no roster built in between
// can see that Estavelle as unmanaged and admit every account's devices.
//
// Idempotent for a cutover retried after it committed: with interimID gone
// and id already on targetPonorID, it returns nil.
func (s *Store) Retarget(ctx context.Context, id, interimID, targetPonorID string) error {
	account, err := accountFromContext(ctx)
	if err != nil {
		return err
	}
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var current Service
		if err := tx.Where("account_id = ? AND id = ?", account, id).First(&current).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				return ErrNotFound
			}
			return err
		}
		var interim Service
		err := tx.Where("account_id = ? AND id = ?", account, interimID).First(&interim).Error
		if err == gorm.ErrRecordNotFound {
			if current.PonorID == targetPonorID {
				return nil
			}
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if interim.PonorID != targetPonorID {
			return fmt.Errorf("%w: service %s does not cover Estavelle %s", ErrInvalid, interimID, targetPonorID)
		}
		if !current.AccessManaged {
			return fmt.Errorf("%w: only a managed service can be retargeted", ErrInvalid)
		}
		// interim's row goes first: configureAccess refuses a backend another
		// service still claims. Its access is not withdrawn: current takes it
		// over below, in this same transaction.
		if _, err := clearManagedExit(tx, interim); err != nil {
			return err
		}
		if err := tx.Where("account_id = ? AND id = ?", account, interimID).Delete(&Service{}).Error; err != nil {
			return err
		}
		audit, err := clearManagedExit(tx, current)
		if err != nil {
			return err
		}
		withdrawn := BackendAccess{AccountID: account, EstavelleID: current.PonorID, Groups: []string{}}
		if err := tx.Clauses(clause.OnConflict{UpdateAll: true}).Create(&withdrawn).Error; err != nil {
			return err
		}
		expected := current.Revision
		current.PonorID = targetPonorID
		current.Revision++
		if err := s.configureAccess(ctx, tx, current, audit); err != nil {
			return err
		}
		result := tx.Model(&Service{}).Where("account_id = ? AND id = ? AND revision = ?", account, id, expected).
			Select("ponor_id", "revision").Updates(&current)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected != 1 {
			return ErrExists
		}
		mode, err := publication(tx, account)
		if err != nil {
			return err
		}
		if mode.Mode == "services" {
			if _, _, err := project(tx, account, id); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		// The account's nodes are offered the new Estavelle in place of the
		// old one (#681): push now, not at their next poll.
		s.changed(account)
	}
	return err
}
