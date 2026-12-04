// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package main

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/shared/management/types"
)

func withOverlayPoolRestored(t *testing.T) {
	t.Helper()
	restore := types.OverlayIPv4Pool()
	restoreAllowed := types.OverlayIPv4Allowed()
	t.Cleanup(func() {
		types.SetOverlayIPv4Pool(restore)
		types.SetOverlayIPv4Allowed(restoreAllowed)
	})
	t.Setenv(karstOverlayIPv4AllowedEnv, "")
}

func TestUnsetOverlayPoolKeepsTheCGNATDefault(t *testing.T) {
	withOverlayPoolRestored(t)
	t.Setenv(karstOverlayIPv4PoolEnv, "")

	require.NoError(t, loadOverlayIPv4Pool())
	assert.Len(t, types.OverlayIPv4Pool(), 63)
	assert.True(t, netip.MustParsePrefix("100.64.0.0/10").Contains(netip.MustParseAddr(types.NewNetwork().Net.IP.String())))
}

func TestAConfiguredOverlayPoolMovesNewAccountsOutOfCGNAT(t *testing.T) {
	withOverlayPoolRestored(t)
	t.Setenv(karstOverlayIPv4PoolEnv, "10.40.0.0/16")

	require.NoError(t, loadOverlayIPv4Pool())
	assert.Equal(t, "10.40.0.0/16", types.NewNetwork().Net.String())
}

func TestAMalformedOverlayPoolRefusesToStartAndLeavesThePoolAlone(t *testing.T) {
	withOverlayPoolRestored(t)
	before := types.OverlayIPv4Pool()
	t.Setenv(karstOverlayIPv4PoolEnv, "10.40.0.0/24")

	err := loadOverlayIPv4Pool()
	require.Error(t, err)
	assert.Contains(t, err.Error(), karstOverlayIPv4PoolEnv)
	assert.Equal(t, before, types.OverlayIPv4Pool())
}

func TestTheAllowedRangesDefaultToThePool(t *testing.T) {
	withOverlayPoolRestored(t)
	t.Setenv(karstOverlayIPv4PoolEnv, "10.16.0.0/12")

	require.NoError(t, loadOverlayIPv4Pool())
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("10.16.0.0/12")}, types.OverlayIPv4Allowed())
	assert.NoError(t, types.CheckOverlayIPv4Range(netip.MustParsePrefix("10.20.0.0/16")))
	assert.Error(t, types.CheckOverlayIPv4Range(netip.MustParsePrefix("100.73.0.0/16")))
}

func TestAnUnsetPoolAllowsOnlyCGNAT(t *testing.T) {
	withOverlayPoolRestored(t)
	t.Setenv(karstOverlayIPv4PoolEnv, "")

	require.NoError(t, loadOverlayIPv4Pool())
	assert.Equal(t, []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}, types.OverlayIPv4Allowed())
}

func TestAnExplicitAllowListWidensWhatAdminsMayChoose(t *testing.T) {
	withOverlayPoolRestored(t)
	t.Setenv(karstOverlayIPv4PoolEnv, "")
	t.Setenv(karstOverlayIPv4AllowedEnv, "100.64.0.0/10,10.16.0.0/12")

	require.NoError(t, loadOverlayIPv4Pool())
	assert.NoError(t, types.CheckOverlayIPv4Range(netip.MustParsePrefix("10.16.0.0/16")))
	assert.NoError(t, types.CheckOverlayIPv4Range(netip.MustParsePrefix("100.73.0.0/16")))
	assert.Len(t, types.OverlayIPv4Pool(), 63, "the pool new accounts draw from is unchanged")
}

func TestAMalformedAllowListRefusesToStartAndChangesNothing(t *testing.T) {
	withOverlayPoolRestored(t)
	beforePool, beforeAllowed := types.OverlayIPv4Pool(), types.OverlayIPv4Allowed()
	t.Setenv(karstOverlayIPv4PoolEnv, "10.16.0.0/12")
	t.Setenv(karstOverlayIPv4AllowedEnv, "10.16.0.1/12")

	err := loadOverlayIPv4Pool()
	require.Error(t, err)
	assert.Contains(t, err.Error(), karstOverlayIPv4AllowedEnv)
	assert.Equal(t, beforePool, types.OverlayIPv4Pool())
	assert.Equal(t, beforeAllowed, types.OverlayIPv4Allowed())
}
