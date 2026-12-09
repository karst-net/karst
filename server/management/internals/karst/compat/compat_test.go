// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package compat_test

import (
	"context"
	"testing"

	"github.com/netbirdio/netbird/management/internals/karst/compat"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// fakeFleet is a minimal, hand-rolled FleetChecker double: no live DB
// needed to test Preview's own logic, since the counting query itself is
// already covered by node package's CheckEstavelleLifecycle tests.
type fakeFleet struct {
	estavelleBelow, avenBelow, dnsBelow, exitBelow int64
}

func (f fakeFleet) CountEstavelleLifecycleBelow(_ context.Context, _ string, _ uint32, _ *gorm.DB) (int64, error) {
	return f.estavelleBelow, nil
}

func (f fakeFleet) CountAvenIngressBelow(_ context.Context, _ string, _ uint32, _ *gorm.DB) (int64, error) {
	return f.avenBelow, nil
}

func (f fakeFleet) CountDnsZoneAffinityBelow(_ context.Context, _ string, _ uint32, _ *gorm.DB) (int64, error) {
	return f.dnsBelow, nil
}

func (f fakeFleet) CountExitAvailabilityBelow(_ context.Context, _ string, _ uint32, _ *gorm.DB) (int64, error) {
	return f.exitBelow, nil
}

func TestPreviewEmptyRequirementsYieldsNoRows(t *testing.T) {
	result, err := compat.Preview(context.Background(), "a", nil, fakeFleet{})
	require.NoError(t, err)
	require.Empty(t, result)
	require.False(t, compat.AnyBlocking(result))
}

func TestPreviewNotBlockingWhenFleetIsCompatible(t *testing.T) {
	requirements := []compat.Requirement{{Component: "c", Capability: compat.CapabilityEstavelleLifecycleSchema, Required: 1}}
	result, err := compat.Preview(context.Background(), "a", requirements, fakeFleet{estavelleBelow: 0})
	require.NoError(t, err)
	require.Len(t, result, 1)
	require.False(t, result[0].Blocking)
	require.Zero(t, result[0].IncompatiblePeerCount)
	require.Empty(t, result[0].Message)
	require.False(t, compat.AnyBlocking(result))
}

func TestPreviewBlocksAndExplainsWhenFleetIsIncompatible(t *testing.T) {
	requirements := []compat.Requirement{{Component: "c", Capability: compat.CapabilityEstavelleLifecycleSchema, Required: 2}}
	result, err := compat.Preview(context.Background(), "a", requirements, fakeFleet{estavelleBelow: 7})
	require.NoError(t, err)
	require.Len(t, result, 1)
	require.True(t, result[0].Blocking)
	require.EqualValues(t, 7, result[0].IncompatiblePeerCount)
	require.Equal(t, compat.CapabilityEstavelleLifecycleSchema, result[0].Capability)
	require.EqualValues(t, 2, result[0].Required)
	require.Contains(t, result[0].Message, "7 enrolled Karst agents")
	require.Contains(t, result[0].Message, "estavelle_lifecycle_schema 2")
	require.True(t, compat.AnyBlocking(result))
}

func TestPreviewCoversAllFourCapabilitiesIndependently(t *testing.T) {
	requirements := []compat.Requirement{
		{Component: "c1", Capability: compat.CapabilityEstavelleLifecycleSchema, Required: 1},
		{Component: "c1", Capability: compat.CapabilityAvenIngressSchema, Required: 1},
		{Component: "c2", Capability: compat.CapabilityDnsZoneAffinitySchema, Required: 1},
		{Component: "c2", Capability: compat.CapabilityExitAvailabilitySchema, Required: 1},
	}
	result, err := compat.Preview(context.Background(), "a", requirements, fakeFleet{estavelleBelow: 3, avenBelow: 0, dnsBelow: 5, exitBelow: 0})
	require.NoError(t, err)
	require.Len(t, result, 4)

	byCapability := map[string]compat.Compatibility{}
	for _, row := range result {
		byCapability[row.Capability] = row
	}
	require.True(t, byCapability[compat.CapabilityEstavelleLifecycleSchema].Blocking)
	require.False(t, byCapability[compat.CapabilityAvenIngressSchema].Blocking)
	require.True(t, byCapability[compat.CapabilityDnsZoneAffinitySchema].Blocking)
	require.False(t, byCapability[compat.CapabilityExitAvailabilitySchema].Blocking)
	require.True(t, compat.AnyBlocking(result))
}

func TestPreviewRejectsAnUnknownCapability(t *testing.T) {
	requirements := []compat.Requirement{{Component: "c", Capability: "not_a_real_capability", Required: 1}}
	_, err := compat.Preview(context.Background(), "a", requirements, fakeFleet{})
	require.Error(t, err)
}

func TestPreviewRequiresAFleetChecker(t *testing.T) {
	requirements := []compat.Requirement{{Component: "c", Capability: compat.CapabilityEstavelleLifecycleSchema, Required: 1}}
	_, err := compat.Preview(context.Background(), "a", requirements, nil)
	require.Error(t, err)
}
