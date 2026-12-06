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

func TestCheckPlacement(t *testing.T) {
	ec2 := Account{Type: TypeAWS, LaunchLocation: "us-west-2-den-1", LaunchComputeType: "ec2", LaunchEc2CapacityProvider: "asg"}
	fargate := Account{Type: TypeAWS, LaunchLocation: "us-east-1"}
	unresolved := Account{Type: TypeAWS, LaunchComputeType: "ec2", LaunchEc2CapacityProvider: "asg"}
	for _, tc := range []struct {
		name     string
		account  Account
		location string
		aven     bool
		ok       bool
	}{
		{"aven at the launch subnet's location", ec2, "us-west-2-den-1", true, true},
		{"aven at the parent region of a Local Zone subnet", ec2, "us-west-2", true, false},
		{"estavelle at another location", ec2, "us-east-1", false, false},
		{"estavelle on Fargate", fargate, "us-east-1", false, true},
		{"aven on Fargate", fargate, "us-east-1", true, false},
		{"unresolved location is not checked", unresolved, "eu-west-1", true, true},
		{"EC2 without a capacity provider cannot take an aven", Account{Type: TypeAWS, LaunchComputeType: "ec2"}, "x", true, false},
		{"non-AWS connections are not checked", Account{Type: TypeNomad}, "anywhere", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.account.CheckPlacement(tc.location, tc.aven)
			if tc.ok && err != nil {
				t.Fatalf("got %v, want nil", err)
			}
			if !tc.ok && !errors.Is(err, ErrInvalid) {
				t.Fatalf("got %v, want ErrInvalid", err)
			}
		})
	}
	if fargate.AvenCapable() || !ec2.AvenCapable() {
		t.Fatal("AvenCapable must be false for Fargate and true for EC2 with a capacity provider")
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
