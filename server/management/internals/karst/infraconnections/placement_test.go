// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraconnections

import (
	"context"
	"errors"
	"testing"
)

func TestLaunchLocationFromZone(t *testing.T) {
	for zone, want := range map[string]string{
		"us-west-2a":        "us-west-2",
		"us-east-1f":        "us-east-1",
		"us-west-2-den-1a":  "us-west-2-den-1",
		"us-east-1-bos-1a":  "us-east-1-bos-1",
		"ap-northeast-1d":   "ap-northeast-1",
		"":                  "",
		"a":                 "",
		"us-west-2":         "",
		"us-west-2-wl1-den": "",
	} {
		if got := launchLocationFromZone(zone); got != want {
			t.Errorf("launchLocationFromZone(%q) = %q, want %q", zone, got, want)
		}
	}
}

func TestUpdateLaunchDefaultsRecordsTheSubnetsLocation(t *testing.T) {
	s := newTestStore(t, newTestEncryptor(t))
	ctx := WithAccount(context.Background(), "acct-a")
	zones := map[string]string{"subnet-den": "us-west-2-den-1a", "subnet-pdx": "us-west-2b"}
	var calls int
	s.subnetZone = func(_ context.Context, rawSecret, region, subnetID string) (string, error) {
		calls++
		if rawSecret == "" || region != "us-west-2" {
			t.Errorf("lookup got secret %q region %q, want the decrypted secret and the launch region", rawSecret, region)
		}
		zone, ok := zones[subnetID]
		if !ok {
			return "", errors.New("InvalidSubnetID.NotFound")
		}
		return zone, nil
	}
	rw, err := s.Create(ctx, awsRequest(t, ModeReadWrite))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	req := UpdateLaunchDefaultsRequest{Region: "us-west-2", SubnetID: "subnet-den", ComputeType: "ec2", EC2CapacityProvider: "asg"}
	updated, err := s.UpdateLaunchDefaults(ctx, rw.ID, req)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if updated.LaunchLocation != "us-west-2-den-1" {
		t.Fatalf("got launch location %q, want the Local Zone group", updated.LaunchLocation)
	}

	// A subnet that cannot be looked up clears the old location instead of
	// keeping a stale one.
	req.SubnetID = "subnet-gone"
	if updated, err = s.UpdateLaunchDefaults(ctx, rw.ID, req); err != nil {
		t.Fatalf("update: %v", err)
	}
	rows, err := s.List(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if updated.LaunchLocation != "" || rows[0].LaunchLocation != "" {
		t.Fatalf("got %q / stored %q, want the stale location cleared", updated.LaunchLocation, rows[0].LaunchLocation)
	}

	// The boot backfill fills it in once the subnet resolves, and skips
	// connections already resolved.
	zones["subnet-gone"] = "us-west-2c"
	before := calls
	s.BackfillLaunchLocations(context.Background())
	if rows, _ = s.List(ctx); rows[0].LaunchLocation != "us-west-2" {
		t.Fatalf("got %q after backfill, want us-west-2", rows[0].LaunchLocation)
	}
	s.BackfillLaunchLocations(context.Background())
	if calls != before+1 {
		t.Fatalf("got %d lookups across two backfills, want 1", calls-before)
	}
}

// placementStore is a store whose subnet lookup knows zones, with one
// read-write AWS connection.
func placementStore(t *testing.T, zones map[string]string) (*Store, context.Context, string) {
	t.Helper()
	s := newTestStore(t, newTestEncryptor(t))
	s.subnetZone = func(_ context.Context, _, _, subnetID string) (string, error) {
		if zone, ok := zones[subnetID]; ok {
			return zone, nil
		}
		return "", errors.New("InvalidSubnetID.NotFound")
	}
	ctx := WithAccount(context.Background(), "acct-a")
	rw, err := s.Create(ctx, awsRequest(t, ModeReadWrite))
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	return s, ctx, rw.ID
}

func placementRequest(region, subnet, compute string) UpdateLaunchDefaultsRequest {
	req := UpdateLaunchDefaultsRequest{Region: region, ClusterARN: "arn:aws:ecs:" + region + ":111111111111:cluster/karst", ExecutionRoleARN: "arn:aws:iam::111111111111:role/karst-estavelle-execution-x",
		CPU: "256", Memory: "512", LogGroup: "/karst/estavelle", SubnetID: subnet, SecurityGroupIDs: []string{"sg-1"}, ComputeType: compute}
	if compute == "ec2" {
		req.EC2CapacityProvider = "asg"
	}
	return req
}

type fakeReferences struct{ at map[string]bool }

func (f fakeReferences) HasNonTerminalAllocations(context.Context, string, string) (bool, error) {
	return len(f.at) > 0, nil
}

func (f fakeReferences) HasNonTerminalAllocationsAt(_ context.Context, _, _, location string) (bool, error) {
	return f.at[location], nil
}

func TestPlacementsKeyByTheSubnetsLocation(t *testing.T) {
	s, ctx, id := placementStore(t, map[string]string{"subnet-pdx": "us-west-2a", "subnet-den": "us-west-2-den-1a", "subnet-iad": "us-east-1b", "subnet-pdx2": "us-west-2c"})

	for _, tc := range []struct{ region, subnet, compute, want string }{
		{"us-west-2", "subnet-pdx", "fargate", "us-west-2"},
		{"us-west-2", "subnet-den", "ec2", "us-west-2-den-1"},
		{"us-east-1", "subnet-iad", "ec2", "us-east-1"},
	} {
		placement, err := s.PutPlacement(ctx, id, placementRequest(tc.region, tc.subnet, tc.compute))
		if err != nil {
			t.Fatalf("put %s: %v", tc.subnet, err)
		}
		if placement.Location != tc.want {
			t.Fatalf("got location %q for %s, want %q", placement.Location, tc.subnet, tc.want)
		}
	}
	// Another subnet in a placed location replaces that placement.
	if _, err := s.PutPlacement(ctx, id, placementRequest("us-west-2", "subnet-pdx2", "ec2")); err != nil {
		t.Fatalf("replace: %v", err)
	}
	placements, err := s.ListPlacements(ctx, id)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(placements) != 3 || placements[1].Location != "us-west-2" || placements[1].SubnetID != "subnet-pdx2" {
		t.Fatalf("got %+v, want three placements with us-west-2 replaced", placements)
	}

	rows, err := s.List(ctx)
	if err != nil {
		t.Fatalf("list connections: %v", err)
	}
	if resp := rows[0].ToResponse(); len(resp.Placements) != 3 || !resp.AvenCapable {
		t.Fatalf("got %+v, want three placements and aven_capable", resp)
	}
}

func TestPutPlacementRefusesWhatCannotBePlaced(t *testing.T) {
	s, ctx, id := placementStore(t, map[string]string{"subnet-den": "us-west-2-den-1a"})
	for name, req := range map[string]UpdateLaunchDefaultsRequest{
		"Fargate in a Local Zone":    placementRequest("us-west-2", "subnet-den", "fargate"),
		"a subnet nobody can find":   placementRequest("us-west-2", "subnet-gone", "ec2"),
		"incomplete launch defaults": {Region: "us-west-2", SubnetID: "subnet-den", ComputeType: "ec2", EC2CapacityProvider: "asg"},
		"ec2 without a provider": func() UpdateLaunchDefaultsRequest {
			r := placementRequest("us-west-2", "subnet-den", "ec2")
			r.EC2CapacityProvider = ""
			return r
		}(),
	} {
		if _, err := s.PutPlacement(ctx, id, req); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: got %v, want ErrInvalid", name, err)
		}
	}
}

func TestDeletePlacementIsRefusedWhileAnAllocationRunsThere(t *testing.T) {
	s, ctx, id := placementStore(t, map[string]string{"subnet-pdx": "us-west-2a", "subnet-iad": "us-east-1b"})
	for _, req := range []UpdateLaunchDefaultsRequest{placementRequest("us-west-2", "subnet-pdx", "ec2"), placementRequest("us-east-1", "subnet-iad", "ec2")} {
		if _, err := s.PutPlacement(ctx, id, req); err != nil {
			t.Fatalf("put: %v", err)
		}
	}
	s.SetAllocationReferenceChecker(fakeReferences{at: map[string]bool{"us-west-2": true}})
	if err := s.DeletePlacement(ctx, id, "us-west-2"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid while an allocation runs in us-west-2", err)
	}
	if err := s.DeletePlacement(ctx, id, "us-east-1"); err != nil {
		t.Fatalf("delete us-east-1: %v", err)
	}
	if err := s.DeletePlacement(ctx, id, "us-east-1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound the second time", err)
	}
}

func TestActuationDriverUsesThePlacementForTheLocation(t *testing.T) {
	s, ctx, id := placementStore(t, map[string]string{"subnet-pdx": "us-west-2a"})
	if _, err := s.PutPlacement(ctx, id, placementRequest("us-west-2", "subnet-pdx", "ec2")); err != nil {
		t.Fatalf("put: %v", err)
	}
	if driver, err := s.ActuationDriver(ctx, id, "us-west-2"); err != nil || driver == nil {
		t.Fatalf("got %v, %v, want a driver for us-west-2", driver, err)
	}
	if _, err := s.ActuationDriver(ctx, id, "us-east-1"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid for a location with no placement", err)
	}
}

func TestCheckPlacement(t *testing.T) {
	s, ctx, id := placementStore(t, map[string]string{"subnet-den": "us-west-2-den-1a", "subnet-iad": "us-east-1b"})
	if _, err := s.PutPlacement(ctx, id, placementRequest("us-west-2", "subnet-den", "ec2")); err != nil {
		t.Fatalf("put: %v", err)
	}
	if _, err := s.PutPlacement(ctx, id, placementRequest("us-east-1", "subnet-iad", "fargate")); err != nil {
		t.Fatalf("put: %v", err)
	}
	connection := Account{ID: id, AccountID: "acct-a", Type: TypeAWS}
	for _, tc := range []struct {
		name     string
		location string
		aven     bool
		ok       bool
	}{
		{"aven in the Local Zone", "us-west-2-den-1", true, true},
		{"aven in the Local Zone's parent region", "us-west-2", true, false},
		{"estavelle on Fargate", "us-east-1", false, true},
		// An aven is an EC2 instance of its own (#768): the placement's
		// compute type is its estavelles' business, not the aven's.
		{"aven on a Fargate placement", "us-east-1", true, true},
	} {
		err := CheckPlacement(s.db, connection, tc.location, tc.aven)
		if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, ErrInvalid)) {
			t.Errorf("%s: got %v", tc.name, err)
		}
	}
	if err := CheckPlacement(s.db, Account{ID: "nomad", Type: TypeNomad}, "anywhere", true); err != nil {
		t.Fatalf("got %v, want non-AWS connections unchecked", err)
	}
}

func TestLegacyLaunchDefaultsManageTheOnlyPlacement(t *testing.T) {
	s, ctx, id := placementStore(t, map[string]string{"subnet-pdx": "us-west-2a", "subnet-iad": "us-east-1b"})
	updated, err := s.UpdateLaunchDefaults(ctx, id, placementRequest("us-west-2", "subnet-pdx", "ec2"))
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if len(updated.Placements) != 1 || updated.Placements[0].Location != "us-west-2" {
		t.Fatalf("got %+v, want one placement keyed us-west-2", updated.Placements)
	}
	if _, err := s.PutPlacement(ctx, id, placementRequest("us-east-1", "subnet-iad", "ec2")); err != nil {
		t.Fatalf("put: %v", err)
	}
	if _, err := s.UpdateLaunchDefaults(ctx, id, placementRequest("us-west-2", "subnet-pdx", "ec2")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("got %v, want ErrInvalid once there are two placements", err)
	}
}

func TestLaunchDefaultsMigrateToAPlacement(t *testing.T) {
	db := newTestDB(t)
	if err := db.AutoMigrate(&Account{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	legacy := []Account{
		{ID: "keyed", AccountID: "a", Type: TypeAWS, Mode: ModeReadWrite, LaunchRegion: "us-west-2", LaunchSubnetID: "subnet-1", LaunchLocation: "us-west-2-den-1", LaunchComputeType: "ec2", LaunchEc2CapacityProvider: "asg"},
		{ID: "unkeyed", AccountID: "a", Type: TypeAWS, Mode: ModeReadWrite, LaunchRegion: "us-east-1", LaunchSubnetID: "subnet-2"},
		{ID: "no-defaults", AccountID: "a", Type: TypeAWS, Mode: ModeReadWrite},
		{ID: "read-only", AccountID: "a", Type: TypeAWS, Mode: ModeReadOnly, LaunchSubnetID: "subnet-3"},
	}
	if err := db.Create(&legacy).Error; err != nil {
		t.Fatalf("seed: %v", err)
	}
	for range 2 { // idempotent
		if _, err := NewStore(db, newTestEncryptor(t)); err != nil {
			t.Fatalf("store: %v", err)
		}
	}
	var placements []Placement
	if err := db.Order("connection_id").Find(&placements).Error; err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(placements) != 2 || placements[0].ConnectionID != "keyed" || placements[0].Location != "us-west-2-den-1" || !placements[0].AvenCapable() ||
		placements[1].ConnectionID != "unkeyed" || placements[1].Location != "" || placements[1].Region != "us-east-1" {
		t.Fatalf("got %+v, want one placement each for the two configured read-write connections", placements)
	}
}
