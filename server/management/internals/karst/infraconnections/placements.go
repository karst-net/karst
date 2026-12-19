// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraconnections

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/rs/xid"
	log "github.com/sirupsen/logrus"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/karst/infraprovision/gcpdriver"
)

// Placement is one location an AWS connection launches allocations in
// (ADR-0072): a launch-defaults stack's outputs, keyed by where its subnet
// is. A connection has one per location; its credentials stay on the
// connection. Location is derived from the subnet, never set by hand, and
// is empty only for a placement migrated or saved through the legacy
// launch-defaults endpoint whose subnet could not be looked up yet. That
// unkeyed placement then serves any location, as every connection did
// before GitHub issue #607.
type Placement struct {
	ID                       string `gorm:"primaryKey"`
	AccountID                string `gorm:"index;not null"`
	ConnectionID             string `gorm:"not null;uniqueIndex:idx_karst_placement_location"`
	Location                 string `gorm:"not null;default:'';uniqueIndex:idx_karst_placement_location"`
	Region                   string `gorm:"not null"`
	ClusterARN               string `gorm:"column:cluster_arn"`
	ExecutionRoleARN         string `gorm:"column:execution_role_arn"`
	CPU                      string `gorm:"column:cpu"`
	Memory                   string
	LogGroup                 string
	SubnetID                 string   `gorm:"column:subnet_id"`
	SecurityGroupIDs         []string `gorm:"column:security_group_ids;serializer:json"`
	PullCredentialsSecretARN string   `gorm:"column:pull_credentials_secret_arn"`
	ComputeType              string
	Ec2CapacityProvider      string `gorm:"column:ec2_capacity_provider"`
	CreatedAt                time.Time
	UpdatedAt                time.Time
}

func (Placement) TableName() string { return "karst_connection_placements" }

// UnresolvedPlacement is how the API addresses the unkeyed placement in a
// path: an empty path segment cannot be routed.
const UnresolvedPlacement = "unresolved"

// AvenCapable reports whether an aven can run here: always, since #768. An
// aven is an EC2 instance of its own (deploy/aws/scaler/aven-instance.yaml)
// in the placement's subnet, behind its security groups, both of which
// validate requires; it uses neither the placement's ECS cluster nor its
// compute type, so a Fargate placement takes one as well as an ec2 one.
// Kept so the API's aven_capable field keeps its meaning.
func (Placement) AvenCapable() bool { return true }

// validate is the completeness check the actuation driver needs, made when
// a placement is saved so a gap fails at Settings rather than at the first
// allocation.
func (p Placement) validate() error {
	if p.Region == "" || p.ClusterARN == "" || p.ExecutionRoleARN == "" || p.CPU == "" || p.Memory == "" ||
		p.LogGroup == "" || p.SubnetID == "" || len(p.SecurityGroupIDs) == 0 {
		return fmt.Errorf("%w: region, cluster_arn, execution_role_arn, cpu, memory, log_group, subnet_id and security_group_ids are all required", ErrInvalid)
	}
	switch p.ComputeType {
	case "", "fargate":
	case "ec2":
		if p.Ec2CapacityProvider == "" {
			return fmt.Errorf("%w: compute_type is ec2 but ec2_capacity_provider is not set", ErrInvalid)
		}
	default:
		return fmt.Errorf("%w: compute_type must be fargate or ec2", ErrInvalid)
	}
	return nil
}

// isLocalZone reports whether location is a Local Zone group
// (us-west-2-den-1) rather than a region (us-west-2).
func isLocalZone(location string) bool { return strings.Count(location, "-") > 2 }

func placementFromRequest(req UpdateLaunchDefaultsRequest) Placement {
	return Placement{
		Region: req.Region, ClusterARN: req.ClusterARN, ExecutionRoleARN: req.ExecutionRoleARN,
		CPU: req.CPU, Memory: req.Memory, LogGroup: req.LogGroup,
		SubnetID: req.SubnetID, SecurityGroupIDs: req.SecurityGroupIDs,
		PullCredentialsSecretARN: req.PullCredentialsSecretARN,
		ComputeType:              req.ComputeType, Ec2CapacityProvider: req.EC2CapacityProvider,
	}
}

// PlacementResponse is a placement on the wire.
type PlacementResponse struct {
	Location                 string    `json:"location"`
	Region                   string    `json:"region"`
	ClusterARN               string    `json:"cluster_arn"`
	ExecutionRoleARN         string    `json:"execution_role_arn"`
	CPU                      string    `json:"cpu"`
	Memory                   string    `json:"memory"`
	LogGroup                 string    `json:"log_group"`
	SubnetID                 string    `json:"subnet_id"`
	SecurityGroupIDs         []string  `json:"security_group_ids"`
	PullCredentialsSecretARN string    `json:"pull_credentials_secret_arn,omitempty"`
	ComputeType              string    `json:"compute_type"`
	EC2CapacityProvider      string    `json:"ec2_capacity_provider,omitempty"`
	AvenCapable              bool      `json:"aven_capable"`
	CreatedAt                time.Time `json:"created_at"`
}

func (p Placement) ToResponse() PlacementResponse {
	computeType := p.ComputeType
	if computeType == "" {
		computeType = "fargate"
	}
	return PlacementResponse{
		Location: p.Location, Region: p.Region, ClusterARN: p.ClusterARN, ExecutionRoleARN: p.ExecutionRoleARN,
		CPU: p.CPU, Memory: p.Memory, LogGroup: p.LogGroup, SubnetID: p.SubnetID, SecurityGroupIDs: p.SecurityGroupIDs,
		PullCredentialsSecretARN: p.PullCredentialsSecretARN, ComputeType: computeType,
		EC2CapacityProvider: p.Ec2CapacityProvider, AvenCapable: p.AvenCapable(), CreatedAt: p.CreatedAt,
	}
}

// choosePlacement picks the placement for location: an exact match, else
// the unkeyed placement, if there is one.
func choosePlacement(placements []Placement, location string) (*Placement, bool) {
	var unkeyed *Placement
	for i := range placements {
		if placements[i].Location == location {
			return &placements[i], true
		}
		if placements[i].Location == "" {
			unkeyed = &placements[i]
		}
	}
	return unkeyed, unkeyed != nil
}

func placementLocations(placements []Placement) string {
	locations := make([]string, 0, len(placements))
	for _, p := range placements {
		if p.Location != "" {
			locations = append(locations, p.Location)
		}
	}
	sort.Strings(locations)
	return strings.Join(locations, ", ")
}

// CheckPlacement is the request-time check an allocation's connection must
// pass, inside the allocation's own Create transaction (tx), before
// anything is persisted (ADR-0072). Only AWS connections have placements;
// every other type passes.
func CheckPlacement(tx *gorm.DB, connection Account, location string, aven bool) error {
	switch connection.Type {
	case TypeAzure:
		return checkAzureLocation(connection, location)
	case TypeGCP:
		return checkGCPLocation(connection, location)
	}
	if connection.Type != TypeAWS {
		return nil
	}
	var placements []Placement
	if err := tx.Where("account_id = ? AND connection_id = ?", connection.AccountID, connection.ID).Find(&placements).Error; err != nil {
		return err
	}
	if len(placements) == 0 {
		return fmt.Errorf("%w: this connection has no placement yet -- add one in Settings before allocating against it", ErrInvalid)
	}
	placement, ok := choosePlacement(placements, location)
	if !ok {
		return fmt.Errorf("%w: this connection has no placement in %s (it launches in: %s) -- add one in Settings", ErrInvalid, location, placementLocations(placements))
	}
	if aven && !placement.AvenCapable() {
		return fmt.Errorf("%w: this connection's placement in %s cannot take an aven", ErrInvalid, location)
	}
	return nil
}

// checkAzureLocation is CheckPlacement for an Azure connection, which
// launches in exactly one location -- its launch defaults' (GitHub issue
// #527) -- so an allocation elsewhere is refused now rather than quietly
// created in that one.
func checkAzureLocation(connection Account, location string) error {
	if !connection.azureLaunchDefaultsComplete() {
		return fmt.Errorf("%w: this Azure connection's launch defaults need a resource group, location, VM size and subnet -- set them in Settings before allocating against it", ErrInvalid)
	}
	if location != connection.LaunchAzureLocation {
		return fmt.Errorf("%w: this Azure connection launches in %s, not %s -- pick %s, or change its launch defaults in Settings", ErrInvalid, connection.LaunchAzureLocation, location, connection.LaunchAzureLocation)
	}
	return nil
}

// checkGCPLocation is CheckPlacement for a GCP connection, which launches
// in exactly one zone -- its launch defaults' (GitHub issue #528) -- so an
// allocation in any region but that zone's is refused now.
func checkGCPLocation(connection Account, location string) error {
	if !connection.gcpLaunchDefaultsComplete() {
		return fmt.Errorf("%w: this GCP connection's launch defaults need a zone and machine type -- set them in Settings before allocating against it", ErrInvalid)
	}
	if region := gcpdriver.RegionOf(connection.LaunchGCPZone); location != region {
		return fmt.Errorf("%w: this GCP connection launches in %s (zone %s), not %s -- pick %s, or change its launch defaults in Settings", ErrInvalid, region, connection.LaunchGCPZone, location, region)
	}
	return nil
}

// PlacementReferenceChecker is what DeletePlacement asks before removing a
// placement: whether an allocation that is not yet deprovisioned still
// runs in location on connectionID. Implemented by the allocation stores
// alongside AllocationReferenceChecker.
type PlacementReferenceChecker interface {
	HasNonTerminalAllocationsAt(ctx context.Context, accountID, connectionID, location string) (bool, error)
}

// awsConnection loads a read-write AWS connection, secret decrypted.
func (s *Store) awsConnection(ctx context.Context, id string) (*Account, error) {
	record, err := s.get(ctx, id)
	if err != nil {
		return nil, err
	}
	if record.Type != TypeAWS || record.Mode != ModeReadWrite {
		return nil, fmt.Errorf("%w: placements only apply to a read-write AWS connection", ErrInvalid)
	}
	return record, nil
}

// ListPlacements returns a connection's placements, by location.
func (s *Store) ListPlacements(ctx context.Context, connectionID string) ([]Placement, error) {
	record, err := s.awsConnection(ctx, connectionID)
	if err != nil {
		return nil, err
	}
	var placements []Placement
	err = s.db.WithContext(ctx).Where("account_id = ? AND connection_id = ?", record.AccountID, record.ID).
		Order("location").Find(&placements).Error
	return placements, err
}

// PutPlacement adds the placement req describes, or replaces the one
// already at its location. The location comes from the subnet, so the
// lookup must succeed: a placement nobody can key would serve every
// location.
func (s *Store) PutPlacement(ctx context.Context, connectionID string, req UpdateLaunchDefaultsRequest) (*Placement, error) {
	record, err := s.awsConnection(ctx, connectionID)
	if err != nil {
		return nil, err
	}
	placement := placementFromRequest(req)
	if err := placement.validate(); err != nil {
		return nil, err
	}
	zone, err := s.subnetZone(ctx, record.Secret, placement.Region, placement.SubnetID)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot look up subnet %s in %s with this connection's credentials: %v", ErrInvalid, placement.SubnetID, placement.Region, err)
	}
	placement.Location = launchLocationFromZone(zone)
	if placement.Location == "" {
		return nil, fmt.Errorf("%w: subnet %s reports an unrecognized availability zone %q", ErrInvalid, placement.SubnetID, zone)
	}
	if isLocalZone(placement.Location) && placement.ComputeType != "ec2" {
		return nil, fmt.Errorf("%w: subnet %s is in the %s Local Zone, where Fargate does not run -- deploy the stack with ComputeType=ec2", ErrInvalid, placement.SubnetID, placement.Location)
	}
	placement.AccountID, placement.ConnectionID = record.AccountID, record.ID
	err = s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var existing Placement
		err := tx.Where("connection_id = ? AND location = ?", record.ID, placement.Location).First(&existing).Error
		switch {
		case err == nil:
			placement.ID, placement.CreatedAt = existing.ID, existing.CreatedAt
		case errors.Is(err, gorm.ErrRecordNotFound):
			placement.ID = xid.New().String()
		default:
			return err
		}
		// The unkeyed placement for this same subnet is this one, now
		// resolved.
		if err := tx.Where("connection_id = ? AND location = '' AND subnet_id = ?", record.ID, placement.SubnetID).
			Delete(&Placement{}).Error; err != nil {
			return err
		}
		return tx.Save(&placement).Error
	})
	if err != nil {
		return nil, fmt.Errorf("cloud accounts: save placement: %w", err)
	}
	return &placement, nil
}

// DeletePlacement removes the placement at location (UnresolvedPlacement
// for the unkeyed one), refused while an allocation still runs there.
func (s *Store) DeletePlacement(ctx context.Context, connectionID, location string) error {
	record, err := s.awsConnection(ctx, connectionID)
	if err != nil {
		return err
	}
	if location == UnresolvedPlacement {
		location = ""
	}
	var placement Placement
	err = s.db.WithContext(ctx).Where("account_id = ? AND connection_id = ? AND location = ?", record.AccountID, record.ID, location).First(&placement).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	inUse := false
	if location == "" {
		// The unkeyed placement serves every location.
		if s.allocations != nil {
			inUse, err = s.allocations.HasNonTerminalAllocations(ctx, record.AccountID, record.ID)
		}
	} else if checker, ok := s.allocations.(PlacementReferenceChecker); ok {
		inUse, err = checker.HasNonTerminalAllocationsAt(ctx, record.AccountID, record.ID, location)
	}
	if err != nil {
		return fmt.Errorf("cloud accounts: checking allocation references: %w", err)
	}
	if inUse {
		return fmt.Errorf("%w: an allocation still runs in this placement; deprovision it first", ErrInvalid)
	}
	return s.db.WithContext(ctx).Delete(&placement).Error
}

// placementFor is the placement the actuation driver launches location in.
func (s *Store) placementFor(ctx context.Context, record *Account, location string) (*Placement, error) {
	var placements []Placement
	if err := s.db.WithContext(ctx).Where("account_id = ? AND connection_id = ?", record.AccountID, record.ID).Find(&placements).Error; err != nil {
		return nil, err
	}
	if len(placements) == 0 {
		return nil, fmt.Errorf("%w: configure a placement for this connection before allocating against it", ErrInvalid)
	}
	placement, ok := choosePlacement(placements, location)
	if !ok {
		return nil, fmt.Errorf("%w: this connection has no placement in %s (it launches in: %s)", ErrInvalid, location, placementLocations(placements))
	}
	return placement, nil
}

// replaceSolePlacement is the legacy launch-defaults endpoint's view of
// placements: the connection's only placement, replaced by req, unkeyed
// until resolveLaunchLocation keys it. Refused once a connection has more
// than one placement, since it could not say which one it means.
func (s *Store) replaceSolePlacement(ctx context.Context, record *Account, req UpdateLaunchDefaultsRequest) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("connection_id = ?", record.ID).Delete(&Placement{}).Error; err != nil {
			return err
		}
		placement := placementFromRequest(req)
		placement.ID, placement.AccountID, placement.ConnectionID = xid.New().String(), record.AccountID, record.ID
		return tx.Create(&placement).Error
	})
}

func (s *Store) countPlacements(ctx context.Context, connectionID string) (int64, error) {
	var count int64
	err := s.db.WithContext(ctx).Model(&Placement{}).Where("connection_id = ?", connectionID).Count(&count).Error
	return count, err
}

// migrateLaunchDefaultsToPlacements gives every read-write AWS connection
// that has launch defaults but no placement its first placement, keyed by
// launch_location (empty if not resolved yet; BackfillLaunchLocations keys
// it). Database only, idempotent; run by NewStore.
func migrateLaunchDefaultsToPlacements(db *gorm.DB) error {
	var legacy []Account
	if err := db.Where("provider = ? AND mode = ? AND launch_subnet_id <> ''", TypeAWS, ModeReadWrite).
		Where("NOT EXISTS (SELECT 1 FROM karst_connection_placements p WHERE p.connection_id = karst_cloud_accounts.id)").
		Find(&legacy).Error; err != nil {
		return err
	}
	for _, a := range legacy {
		placement := Placement{
			ID: xid.New().String(), AccountID: a.AccountID, ConnectionID: a.ID, Location: a.LaunchLocation,
			Region: a.LaunchRegion, ClusterARN: a.LaunchClusterARN, ExecutionRoleARN: a.LaunchExecutionRoleARN,
			CPU: a.LaunchCPU, Memory: a.LaunchMemory, LogGroup: a.LaunchLogGroup,
			SubnetID: a.LaunchSubnetID, SecurityGroupIDs: a.LaunchSecurityGroupIDs,
			PullCredentialsSecretARN: a.LaunchPullCredentialsSecretARN,
			ComputeType:              a.LaunchComputeType, Ec2CapacityProvider: a.LaunchEc2CapacityProvider,
		}
		if err := db.Create(&placement).Error; err != nil {
			return err
		}
		log.Infof("karst: connection %s: launch defaults migrated to a placement in %q", a.ID, a.LaunchLocation)
	}
	return nil
}

// attachPlacements fills each account's Placements in one query.
func (s *Store) attachPlacements(ctx context.Context, accounts []Account) error {
	if len(accounts) == 0 {
		return nil
	}
	ids := make([]string, len(accounts))
	for i := range accounts {
		ids[i] = accounts[i].ID
	}
	var placements []Placement
	if err := s.db.WithContext(ctx).Where("connection_id IN ?", ids).Order("location").Find(&placements).Error; err != nil {
		return err
	}
	byConnection := map[string][]Placement{}
	for _, p := range placements {
		byConnection[p.ConnectionID] = append(byConnection[p.ConnectionID], p)
	}
	for i := range accounts {
		accounts[i].Placements = byConnection[accounts[i].ID]
	}
	return nil
}
