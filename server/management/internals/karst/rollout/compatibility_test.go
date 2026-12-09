// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package rollout_test

import (
	"context"
	"testing"

	"github.com/netbirdio/netbird/management/internals/karst/rollout"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// fakeFleet is a minimal, hand-rolled fleetChecker double: no live DB
// needed to test Preview's own logic, since the counting query itself is
// already covered by node package's CheckEstavelleLifecycle tests.
type fakeFleet struct {
	relayBelow, gatewayBelow, dnsBelow, exitBelow int64
}

func (f fakeFleet) CountEstavelleLifecycleBelow(_ context.Context, _ string, _ uint32, _ *gorm.DB) (int64, error) {
	return f.relayBelow, nil
}

func (f fakeFleet) CountAvenIngressBelow(_ context.Context, _ string, _ uint32, _ *gorm.DB) (int64, error) {
	return f.gatewayBelow, nil
}

func (f fakeFleet) CountDnsZoneAffinityBelow(_ context.Context, _ string, _ uint32, _ *gorm.DB) (int64, error) {
	return f.dnsBelow, nil
}

func (f fakeFleet) CountExitAvailabilityBelow(_ context.Context, _ string, _ uint32, _ *gorm.DB) (int64, error) {
	return f.exitBelow, nil
}

func requireSchema(v uint32) *uint32 { return &v }

func TestPreviewSkipsComponentsWithNoRequirement(t *testing.T) {
	components := []rollout.PlanComponent{{Name: rollout.ComponentControl}, {Name: rollout.ComponentConsole}}
	result, err := rollout.Preview(context.Background(), "a", components, fakeFleet{relayBelow: 5, gatewayBelow: 5})
	require.NoError(t, err)
	require.Empty(t, result, "no Requires* field set means no compatibility row at all, not a vacuously compatible one")
	require.False(t, rollout.AnyBlocking(result))
}

func TestPreviewNotBlockingWhenFleetIsCompatible(t *testing.T) {
	components := []rollout.PlanComponent{{Name: rollout.ComponentControl, RequiresEstavelleLifecycleSchema: requireSchema(1)}}
	result, err := rollout.Preview(context.Background(), "a", components, fakeFleet{relayBelow: 0})
	require.NoError(t, err)
	require.Len(t, result, 1)
	require.False(t, result[0].Blocking)
	require.Zero(t, result[0].IncompatiblePeerCount)
	require.Empty(t, result[0].Message)
	require.False(t, rollout.AnyBlocking(result))
}

func TestPreviewBlocksAndExplainsWhenFleetIsIncompatible(t *testing.T) {
	components := []rollout.PlanComponent{{Name: rollout.ComponentControl, RequiresEstavelleLifecycleSchema: requireSchema(2)}}
	result, err := rollout.Preview(context.Background(), "a", components, fakeFleet{relayBelow: 7})
	require.NoError(t, err)
	require.Len(t, result, 1)
	require.True(t, result[0].Blocking)
	require.EqualValues(t, 7, result[0].IncompatiblePeerCount)
	require.Equal(t, "estavelle_lifecycle_schema", result[0].Capability)
	require.EqualValues(t, 2, result[0].Required)
	require.Contains(t, result[0].Message, "7 enrolled Karst agents")
	require.Contains(t, result[0].Message, "estavelle_lifecycle_schema 2")
	require.True(t, rollout.AnyBlocking(result))
}

func TestPreviewCoversMultipleComponentsAndAllCapabilitiesIndependently(t *testing.T) {
	components := []rollout.PlanComponent{
		{Name: rollout.ComponentControl, RequiresEstavelleLifecycleSchema: requireSchema(1), RequiresAvenIngressSchema: requireSchema(1)},
		{Name: rollout.ComponentEstavelleJob, RequiresEstavelleLifecycleSchema: requireSchema(1), RequiresDnsZoneAffinitySchema: requireSchema(1), RequiresExitAvailabilitySchema: requireSchema(1)},
		{Name: rollout.ComponentConsole},
	}
	result, err := rollout.Preview(context.Background(), "a", components, fakeFleet{relayBelow: 3, gatewayBelow: 0, dnsBelow: 4, exitBelow: 0})
	require.NoError(t, err)
	require.Len(t, result, 5, "control contributes two rows, estavelle_job three, console none")

	byComponentAndCapability := map[string]rollout.ComponentCompatibility{}
	for _, row := range result {
		byComponentAndCapability[row.Component+"/"+row.Capability] = row
	}
	require.True(t, byComponentAndCapability[rollout.ComponentControl+"/estavelle_lifecycle_schema"].Blocking)
	require.False(t, byComponentAndCapability[rollout.ComponentControl+"/aven_ingress_schema"].Blocking, "gatewayBelow is 0")
	require.True(t, byComponentAndCapability[rollout.ComponentEstavelleJob+"/estavelle_lifecycle_schema"].Blocking)
	require.True(t, byComponentAndCapability[rollout.ComponentEstavelleJob+"/dns_zone_affinity_schema"].Blocking, "dnsBelow is 4")
	require.False(t, byComponentAndCapability[rollout.ComponentEstavelleJob+"/exit_availability_schema"].Blocking, "exitBelow is 0")
	require.True(t, rollout.AnyBlocking(result))
}

func TestPreviewRequiresAFleetChecker(t *testing.T) {
	_, err := rollout.Preview(context.Background(), "a", []rollout.PlanComponent{{Name: rollout.ComponentControl, RequiresEstavelleLifecycleSchema: requireSchema(1)}}, nil)
	require.Error(t, err)
}
