// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraconnections

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/arm"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/resources/armsubscriptions"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/karst/cloudcatalog"
	"github.com/netbirdio/netbird/management/internals/karst/infraprovision/azuredriver"
)

// azureSecret is the admin-entered credential shape for Type "azure" --
// an app registration (service principal) scoped to one subscription.
// Cloud is optional: "public" (the default) or "usgovernment" for Azure
// Government, whose sign-in and management endpoints are its own.
type azureSecret struct {
	TenantID       string `json:"tenant_id"`
	ClientID       string `json:"client_id"`
	ClientSecret   string `json:"client_secret"`
	SubscriptionID string `json:"subscription_id"`
	Cloud          string `json:"cloud,omitempty"`
}

var azureClouds = map[string]cloud.Configuration{
	"":             cloud.AzurePublic,
	"public":       cloud.AzurePublic,
	"usgovernment": cloud.AzureGovernment,
}

// azureClient is s's credential and the client options every ARM client
// built from it takes, both pointed at s's cloud.
func azureClient(s azureSecret) (azcore.TokenCredential, *arm.ClientOptions, error) {
	cfg, ok := azureClouds[s.Cloud]
	if !ok {
		return nil, nil, fmt.Errorf("azure secret: cloud must be \"public\" or \"usgovernment\"")
	}
	cred, err := azidentity.NewClientSecretCredential(s.TenantID, s.ClientID, s.ClientSecret,
		&azidentity.ClientSecretCredentialOptions{ClientOptions: azcore.ClientOptions{Cloud: cfg}})
	if err != nil {
		return nil, nil, fmt.Errorf("azure: build credential: %w", err)
	}
	return cred, &arm.ClientOptions{ClientOptions: azcore.ClientOptions{Cloud: cfg}}, nil
}

func validateAzureSecret(raw []byte) error {
	var s azureSecret
	if err := json.Unmarshal(raw, &s); err != nil {
		return fmt.Errorf("azure secret: %w", err)
	}
	if s.TenantID == "" || s.ClientID == "" || s.ClientSecret == "" || s.SubscriptionID == "" {
		return fmt.Errorf("azure secret: tenant_id, client_id, client_secret, and subscription_id are all required")
	}
	if _, ok := azureClouds[s.Cloud]; !ok {
		return fmt.Errorf("azure secret: cloud must be \"public\" or \"usgovernment\"")
	}
	return nil
}

func discoverAzure(ctx context.Context, rawSecret string) ([]DiscoveredRegion, error) {
	var s azureSecret
	if err := json.Unmarshal([]byte(rawSecret), &s); err != nil {
		return nil, fmt.Errorf("azure secret: %w", err)
	}
	cred, opts, err := azureClient(s)
	if err != nil {
		return nil, err
	}
	client, err := armsubscriptions.NewClient(cred, opts)
	if err != nil {
		return nil, fmt.Errorf("azure: build client: %w", err)
	}

	var out []DiscoveredRegion
	pager := client.NewListLocationsPager(s.SubscriptionID, nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, fmt.Errorf("azure: list locations: %w", err)
		}
		for _, loc := range page.Value {
			if loc == nil || loc.Name == nil {
				continue
			}
			out = append(out, azureRegion(*loc))
		}
	}
	return out, nil
}

// azureRegion prefers Azure's own reported lat/long (LocationMetadata) over
// the static catalog -- Azure's API actually returns coordinates, unlike
// AWS/GCP's "list regions" calls, so it is the more current source here.
func azureRegion(loc armsubscriptions.Location) DiscoveredRegion {
	code := *loc.Name
	name := code
	if loc.DisplayName != nil {
		name = *loc.DisplayName
	}
	if loc.Metadata != nil && loc.Metadata.Latitude != nil && loc.Metadata.Longitude != nil {
		if lat, err := strconv.ParseFloat(*loc.Metadata.Latitude, 64); err == nil {
			if lon, err := strconv.ParseFloat(*loc.Metadata.Longitude, 64); err == nil {
				return DiscoveredRegion{Code: code, Name: name, Kind: cloudcatalog.KindRegion, Lat: &lat, Lon: &lon, Enabled: true}
			}
		}
	}
	return enrich(TypeAzure, code, name, cloudcatalog.KindRegion, true, "")
}

// UpdateAzureLaunchDefaultsRequest is Settings' way to set or change the
// Azure VM shape (GitHub issue #527) estavelle and aven allocations launch
// with -- same full-replace semantics as the other providers' requests.
type UpdateAzureLaunchDefaultsRequest struct {
	ResourceGroup          string `json:"resource_group,omitempty"`
	Location               string `json:"location,omitempty"`
	VMSize                 string `json:"vm_size,omitempty"`
	Image                  string `json:"image,omitempty"`
	SubnetID               string `json:"subnet_id,omitempty"`
	NetworkSecurityGroupID string `json:"network_security_group_id,omitempty"`
	SSHPublicKey           string `json:"ssh_public_key,omitempty"`
}

func (r *UpdateAzureLaunchDefaultsRequest) normalize() error {
	for _, f := range []*string{&r.ResourceGroup, &r.Location, &r.VMSize, &r.Image, &r.SubnetID, &r.NetworkSecurityGroupID, &r.SSHPublicKey} {
		*f = strings.TrimSpace(*f)
	}
	r.Location = strings.ToLower(r.Location)
	if strings.ContainsAny(r.Location, " \t") {
		return fmt.Errorf("%w: location is an Azure region name such as eastus, not a display name", ErrInvalid)
	}
	for name, id := range map[string]string{"subnet_id": r.SubnetID, "network_security_group_id": r.NetworkSecurityGroupID} {
		if id != "" && !strings.HasPrefix(strings.ToLower(id), "/subscriptions/") {
			return fmt.Errorf("%w: %s must be a full Azure resource ID (/subscriptions/...)", ErrInvalid, name)
		}
	}
	if r.Image != "" {
		if err := azuredriver.ValidateImage(r.Image); err != nil {
			return fmt.Errorf("%w: %s", ErrInvalid, err)
		}
	}
	if r.SSHPublicKey != "" && strings.ContainsAny(r.SSHPublicKey, "\r\n") {
		return fmt.Errorf("%w: ssh_public_key must be a single authorized_keys line", ErrInvalid)
	}
	return nil
}

// azureLaunchDefaultsComplete reports whether every field azuredriver needs
// to create a VM is set.
func (a *Account) azureLaunchDefaultsComplete() bool {
	return a.LaunchAzureResourceGroup != "" && a.LaunchAzureLocation != "" && a.LaunchAzureVMSize != "" && a.LaunchAzureSubnetID != ""
}

// UpdateAzureLaunchDefaults sets this connection's Azure launch shape.
// Refused for any connection that is not currently a read-write Azure
// connection; ActuationDriver re-validates both anyway.
func (s *Store) UpdateAzureLaunchDefaults(ctx context.Context, id string, req UpdateAzureLaunchDefaultsRequest) (*Account, error) {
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
	if record.Type != TypeAzure || record.Mode != ModeReadWrite {
		return nil, fmt.Errorf("%w: launch defaults only apply to a read-write Azure connection", ErrInvalid)
	}
	update := Account{
		LaunchAzureResourceGroup: req.ResourceGroup, LaunchAzureLocation: req.Location,
		LaunchAzureVMSize: req.VMSize, LaunchAzureImage: req.Image,
		LaunchAzureSubnetID: req.SubnetID, LaunchAzureNetworkSecurityGroupID: req.NetworkSecurityGroupID,
		LaunchAzureSSHPublicKey: req.SSHPublicKey,
	}
	err = s.db.WithContext(ctx).Model(&record).
		Select("LaunchAzureResourceGroup", "LaunchAzureLocation", "LaunchAzureVMSize", "LaunchAzureImage",
			"LaunchAzureSubnetID", "LaunchAzureNetworkSecurityGroupID", "LaunchAzureSSHPublicKey").
		Updates(update).Error
	if err != nil {
		return nil, fmt.Errorf("cloud accounts: update azure launch defaults: %w", err)
	}
	record.LaunchAzureResourceGroup, record.LaunchAzureLocation = update.LaunchAzureResourceGroup, update.LaunchAzureLocation
	record.LaunchAzureVMSize, record.LaunchAzureImage = update.LaunchAzureVMSize, update.LaunchAzureImage
	record.LaunchAzureSubnetID, record.LaunchAzureNetworkSecurityGroupID = update.LaunchAzureSubnetID, update.LaunchAzureNetworkSecurityGroupID
	record.LaunchAzureSSHPublicKey = update.LaunchAzureSSHPublicKey
	return &record, nil
}
