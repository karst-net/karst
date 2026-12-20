// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package estavelleservice

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/shared/management/proto"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Publication is a durable account-level authority choice. An absent record
// preserves legacy behavior; an explicitly empty service set never does.
type Publication struct {
	AccountID     string `gorm:"primaryKey;size:64" json:"-"`
	Mode          string `gorm:"not null" json:"mode"`
	SchemaVersion int    `gorm:"-" json:"schema_version,omitempty"`
}

func (Publication) TableName() string { return "karst_estavelle_publication" }

func publication(tx *gorm.DB, account string) (Publication, error) {
	value := Publication{AccountID: account, Mode: "legacy"}
	err := tx.Where("account_id = ?", account).First(&value).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return value, nil
	}
	if err != nil {
		return Publication{}, err
	}
	if value.Mode == "legacy-v3" || value.Mode == "services-v3" {
		value.Mode = strings.TrimSuffix(value.Mode, "-v3")
		value.SchemaVersion = 3
	}
	if value.Mode == "legacy-v2" || value.Mode == "services-v2" {
		value.Mode = strings.TrimSuffix(value.Mode, "-v2")
		value.SchemaVersion = 2
	}
	if value.Mode != "legacy" && value.Mode != "services" {
		return Publication{}, fmt.Errorf("%w: unknown publication mode", ErrInvalid)
	}
	return value, nil
}

func (s *Store) Publication(ctx context.Context) (Publication, error) {
	account, err := accountFromContext(ctx)
	if err != nil {
		return Publication{}, err
	}
	return publication(s.db.WithContext(ctx), account)
}

// Preview validates every selected backend without mutating configuration.
// It returns only association metadata; credentials and public identity keys
// stay in their protocol-specific stores and projections.
func (s *Store) Preview(ctx context.Context) ([]Service, error) {
	account, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	var services []Service
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var err error
		services, _, err = project(tx, account, allServices)
		return err
	})
	return services, err
}

func (s *Store) SetPublication(ctx context.Context, mode string) (Publication, error) {
	account, err := accountFromContext(ctx)
	if err != nil {
		return Publication{}, err
	}
	if mode != "legacy" && mode != "services" {
		return Publication{}, fmt.Errorf("%w: mode must be legacy or services", ErrInvalid)
	}
	value := Publication{AccountID: account, Mode: mode}
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if mode == "services" {
			if _, _, err := project(tx, account, allServices); err != nil {
				return err
			}
		}
		var disabled int64
		if err := tx.Model(&Service{}).Where("account_id = ? AND ponor_disabled = ?", account, true).Count(&disabled).Error; err != nil {
			return err
		}
		if disabled > 0 {
			if mode == "services" {
				if err := s.requireLifecycle(ctx, account, tx); err != nil {
					return err
				}
			}
			value.Mode += "-v2"
		}
		var scoped int64
		if err := tx.Model(&BackendAccess{}).Where("account_id = ?", account).Count(&scoped).Error; err != nil {
			return err
		}
		if scoped > 0 {
			value.Mode = mode + "-v3"
			value.SchemaVersion = 3
		}
		return tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "account_id"}}, DoUpdates: clause.AssignmentColumns([]string{"mode"})}).Create(&value).Error
	})
	if err == nil {
		s.changed(account)
	}
	if strings.HasSuffix(value.Mode, "-v3") {
		value.Mode = strings.TrimSuffix(value.Mode, "-v3")
		value.SchemaVersion = 3
	}
	if strings.HasSuffix(value.Mode, "-v2") {
		value.Mode = strings.TrimSuffix(value.Mode, "-v2")
		value.SchemaVersion = 2
	}
	return value, err
}

// Version the authority marker before writing mode semantics that older
// service-aware control cannot honor. Those versions reject unknown markers
// instead of silently republishing a disabled endpoint. Explicit publication
// selection can clear the marker after all mode flags have been reset.
func (s *Store) protectModeSchema(ctx context.Context, tx *gorm.DB, account string, current Publication) error {
	if current.SchemaVersion == 3 {
		return nil
	}
	var disabled int64
	if err := tx.Model(&Service{}).Where("account_id = ? AND ponor_disabled = ?", account, true).Count(&disabled).Error; err != nil {
		return err
	}
	if disabled > 0 && current.Mode == "services" {
		if err := s.requireLifecycle(ctx, account, tx); err != nil {
			return err
		}
	}
	if disabled == 0 || current.SchemaVersion == 2 {
		return nil
	}
	record := Publication{AccountID: account, Mode: current.Mode + "-v2"}
	return tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "account_id"}}, DoUpdates: clause.AssignmentColumns([]string{"mode"})}).Create(&record).Error
}

// Netmap projects the service model into existing authenticated wire fields.
// The boolean distinguishes legacy authority from an empty service projection.
func (s *Store) Netmap(ctx context.Context) (bool, []*proto.KarstEstavelle, error) {
	account, err := accountFromContext(ctx)
	if err != nil {
		return false, nil, err
	}
	active := false
	var relays []*proto.KarstEstavelle
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		value, err := publication(tx, account)
		if err != nil {
			return err
		}
		active = value.Mode == "services"
		if !active {
			return nil
		}
		_, relays, err = project(tx, account, "")
		return err
	})
	return active, relays, err
}

// allServices asks project to strictly validate every one of the account's
// services, rather than only the one named by a bare service ID. No service
// ID can equal it: validID's regexp excludes "*".
const allServices = "*"

// project reads the account's services and, for the ones that remain
// published, their live Estavelle backends. strict names which services
// must themselves resolve to a present, valid backend or fail the whole
// projection: allServices for all of them (Preview and an activation check
// before switching to "services" mode: issue #764's "Expected" wants an
// unrelated stale service to never block those), a single service's own ID
// when only that service's write is being validated (Create, Retarget,
// SetModes -- the stale-but-unrelated row must be tolerated, not refused,
// so an operator can still grant or retarget around it), or "" when no
// service need resolve at all (Netmap, which already withdraws a missing
// backend's mode without failing). A service that is not required to
// resolve, and does not, has its mode withdrawn the same way Netmap always
// has: it stays out of relays, but never fails the projection.
func project(tx *gorm.DB, account string, strict string) ([]Service, []*proto.KarstEstavelle, error) {
	services := make([]Service, 0)
	if err := tx.Where("account_id = ?", account).Order("id").Find(&services).Error; err != nil {
		return nil, nil, err
	}
	relays := make([]*proto.KarstEstavelle, 0)
	seenPonor := map[string]bool{}
	for _, service := range services {
		if err := validate(service); err != nil {
			return nil, nil, err
		}
		if service.PonorDisabled || seenPonor[service.PonorID] {
			continue
		}
		var backend estavellereg.StoredEstavelle
		lookup := tx.Where("account_id = ? AND id = ?", account, service.PonorID).First(&backend).Error
		required := strict == allServices || strict == service.ID
		if errors.Is(lookup, gorm.ErrRecordNotFound) && !required {
			// Withdraw this mode only; never replace it with a global entry.
		} else if lookup != nil {
			return nil, nil, fmt.Errorf("%w: service %s Ponor backend unavailable", ErrInvalid, service.ID)
		} else {
			entry := estavellereg.Entry{Address: backend.Address, TLSServerName: backend.TLSServerName, IdentityKey: backend.IdentityKey, Region: backend.Region}
			if backend.LocationLat != nil && backend.LocationLon != nil {
				entry.Location = &estavellereg.Location{Lat: *backend.LocationLat, Lon: *backend.LocationLon, Label: backend.LocationLabel}
			}
			relay, err := estavellereg.Compile(entry)
			if err != nil {
				return nil, nil, fmt.Errorf("%w: service %s Ponor configuration invalid", ErrInvalid, service.ID)
			}
			if base64.RawURLEncoding.EncodeToString(relay.EstavelleId) != service.PonorID {
				return nil, nil, fmt.Errorf("%w: service %s Ponor identity changed", ErrInvalid, service.ID)
			}
			relay.Retiring = backend.Retiring
			relays = append(relays, relay)
		}
		seenPonor[service.PonorID] = true
	}
	return services, relays, nil
}
