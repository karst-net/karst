// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package infraconnections

import (
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
)

func TestAWSPartitionPicksTheBootstrapRegion(t *testing.T) {
	for secret, want := range map[string]string{
		`{"access_key_id":"a","secret_access_key":"s"}`:                          "us-east-1",
		`{"access_key_id":"a","secret_access_key":"s","partition":"aws"}`:        "us-east-1",
		`{"access_key_id":"a","secret_access_key":"s","partition":"aws-us-gov"}`: "us-gov-west-1",
	} {
		if err := validateAWSSecret([]byte(secret)); err != nil {
			t.Errorf("validate %s: %v", secret, err)
		}
		got, err := awsBootstrapRegionFor(secret)
		if err != nil || got != want {
			t.Errorf("%s: bootstrap region = %q, %v; want %q", secret, got, err, want)
		}
	}
	if err := validateAWSSecret([]byte(`{"access_key_id":"a","secret_access_key":"s","partition":"aws-cn"}`)); err == nil {
		t.Error("an unsupported partition was accepted")
	}
}

func TestAzureCloudPicksTheEndpoints(t *testing.T) {
	base := azureSecret{TenantID: "00000000-0000-0000-0000-000000000000", ClientID: "c", ClientSecret: "s", SubscriptionID: "sub"}
	for name, want := range map[string]cloud.Configuration{"": cloud.AzurePublic, "public": cloud.AzurePublic, "usgovernment": cloud.AzureGovernment} {
		s := base
		s.Cloud = name
		_, opts, err := azureClient(s)
		if err != nil {
			t.Fatalf("cloud %q: %v", name, err)
		}
		if opts.Cloud.ActiveDirectoryAuthorityHost != want.ActiveDirectoryAuthorityHost {
			t.Errorf("cloud %q: authority %q, want %q", name, opts.Cloud.ActiveDirectoryAuthorityHost, want.ActiveDirectoryAuthorityHost)
		}
	}
	s := base
	s.Cloud = "china"
	if _, _, err := azureClient(s); err == nil {
		t.Error("an unsupported cloud was accepted")
	}
	if err := validateAzureSecret([]byte(`{"tenant_id":"t","client_id":"c","client_secret":"s","subscription_id":"x","cloud":"usgovernment"}`)); err != nil {
		t.Errorf("usgovernment secret: %v", err)
	}
	if err := validateAzureSecret([]byte(`{"tenant_id":"t","client_id":"c","client_secret":"s","subscription_id":"x","cloud":"china"}`)); err == nil {
		t.Error("validate accepted an unsupported cloud")
	}
}
