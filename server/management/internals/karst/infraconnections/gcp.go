// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraconnections

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	compute "cloud.google.com/go/compute/apiv1"
	"cloud.google.com/go/compute/apiv1/computepb"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/karst/cloudcatalog"
	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
	"github.com/netbirdio/netbird/management/internals/karst/infraprovision/gcpdriver"
)

// gcpSecret is the admin-entered credential shape for Type "gcp" -- a
// service account key, in the exact JSON form the GCP console issues it in
// (so the admin can paste the downloaded key file's contents verbatim).
type gcpSecret struct {
	ProjectID         string          `json:"project_id"`
	ServiceAccountKey json.RawMessage `json:"service_account_key"`
}

func validateGCPSecret(raw []byte) error {
	var s gcpSecret
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("gcp secret: %w", err)
	}
	if s.ProjectID == "" || len(s.ServiceAccountKey) == 0 {
		return fmt.Errorf("gcp secret: project_id and service_account_key are both required")
	}
	return nil
}

func discoverGCP(ctx context.Context, rawSecret string) ([]DiscoveredRegion, error) {
	var s gcpSecret
	if err := json.Unmarshal([]byte(rawSecret), &s); err != nil {
		return nil, fmt.Errorf("gcp secret: %w", err)
	}
	client, err := compute.NewRegionsRESTClient(ctx, option.WithAuthCredentialsJSON(option.ServiceAccount, s.ServiceAccountKey))
	if err != nil {
		return nil, fmt.Errorf("gcp: build client: %w", err)
	}
	defer client.Close()

	var out []DiscoveredRegion
	it := client.List(ctx, &computepb.ListRegionsRequest{Project: s.ProjectID})
	for {
		region, err := it.Next()
		if errors.Is(err, iterator.Done) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("gcp: list regions: %w", err)
		}
		if region.GetName() == "" {
			continue
		}
		out = append(out, enrich(TypeGCP, region.GetName(), region.GetName(), cloudcatalog.KindRegion, true, ""))
	}
	return out, nil
}

// UpdateGCPLaunchDefaultsRequest is Settings' way to set or change the
// Compute Engine instance shape (GitHub issue #528) estavelle and aven
// allocations launch with -- same full-replace semantics as the other
// providers' requests.
type UpdateGCPLaunchDefaultsRequest struct {
	Zone        string `json:"zone,omitempty"`
	MachineType string `json:"machine_type,omitempty"`
	Image       string `json:"image,omitempty"`
	Network     string `json:"network,omitempty"`
	Subnetwork  string `json:"subnetwork,omitempty"`
}

func (r *UpdateGCPLaunchDefaultsRequest) normalize() error {
	for _, f := range []*string{&r.Zone, &r.MachineType, &r.Image, &r.Network, &r.Subnetwork} {
		*f = strings.TrimSpace(*f)
	}
	r.Zone, r.MachineType = strings.ToLower(r.Zone), strings.ToLower(r.MachineType)
	checks := []struct {
		value string
		check func(string) error
	}{
		{r.Zone, gcpdriver.ValidateZone},
		{r.MachineType, gcpdriver.ValidateMachineType},
		{r.Image, gcpdriver.ValidateImage},
		{r.Network, gcpdriver.ValidateNetwork},
		{r.Subnetwork, gcpdriver.ValidateSubnetwork},
	}
	for _, c := range checks {
		if c.value == "" {
			continue
		}
		if err := c.check(c.value); err != nil {
			return fmt.Errorf("%w: %s", ErrInvalid, err)
		}
	}
	return nil
}

// gcpLaunchDefaultsComplete reports whether every field gcpdriver needs to
// create an instance is set.
func (a *Account) gcpLaunchDefaultsComplete() bool {
	return a.LaunchGCPZone != "" && a.LaunchGCPMachineType != ""
}

// UpdateGCPLaunchDefaults sets this connection's GCP launch shape. Refused
// for any connection that is not currently a read-write GCP connection;
// ActuationDriver re-validates both anyway.
func (s *Store) UpdateGCPLaunchDefaults(ctx context.Context, id string, req UpdateGCPLaunchDefaultsRequest) (*Account, error) {
	accountID, err := accountFromContext(ctx)
	if err != nil {
		return nil, err
	}
	if err := req.normalize(); err != nil {
		return nil, err
	}
	var record Account
	if err := s.db.WithContext(ctx).Where("account_id = ? AND id = ?", accountID, id).First(&record).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("cloud accounts: get: %w", err)
	}
	if record.Type != TypeGCP || record.Mode != ModeReadWrite {
		return nil, fmt.Errorf("%w: launch defaults only apply to a read-write GCP connection", ErrInvalid)
	}
	update := Account{
		LaunchGCPZone: req.Zone, LaunchGCPMachineType: req.MachineType, LaunchGCPImage: req.Image,
		LaunchGCPNetwork: req.Network, LaunchGCPSubnetwork: req.Subnetwork,
	}
	err = s.db.WithContext(ctx).Model(&record).
		Select("LaunchGCPZone", "LaunchGCPMachineType", "LaunchGCPImage", "LaunchGCPNetwork", "LaunchGCPSubnetwork").
		Updates(update).Error
	if err != nil {
		return nil, fmt.Errorf("cloud accounts: update gcp launch defaults: %w", err)
	}
	record.LaunchGCPZone, record.LaunchGCPMachineType, record.LaunchGCPImage = update.LaunchGCPZone, update.LaunchGCPMachineType, update.LaunchGCPImage
	record.LaunchGCPNetwork, record.LaunchGCPSubnetwork = update.LaunchGCPNetwork, update.LaunchGCPSubnetwork
	return &record, nil
}

// gcpActuationDriver needs no launch defaults: an instance ID carries its
// zone, and the project is the secret's, so teardown works whatever the
// launch defaults say now. Create checks them when it launches.
func (s *Store) gcpActuationDriver(ctx context.Context, record *Account) (infraprovision.Driver, error) {
	var secret gcpSecret
	if err := json.Unmarshal([]byte(record.Secret), &secret); err != nil {
		return nil, fmt.Errorf("gcp secret: %w", err)
	}
	// Never closed: a REST client's Close only drops its HTTP client, which
	// the garbage collector does as well once the driver is dropped.
	instances, err := compute.NewInstancesRESTClient(ctx, option.WithAuthCredentialsJSON(option.ServiceAccount, secret.ServiceAccountKey))
	if err != nil {
		return nil, fmt.Errorf("gcp: build client: %w", err)
	}
	return gcpdriver.New(instances, gcpdriver.LaunchDefaults{
		Project:     secret.ProjectID,
		Zone:        record.LaunchGCPZone,
		MachineType: record.LaunchGCPMachineType,
		Image:       record.LaunchGCPImage,
		Network:     record.LaunchGCPNetwork,
		Subnetwork:  record.LaunchGCPSubnetwork,
	}), nil
}
