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
	t.Cleanup(func() { types.SetOverlayIPv4Pool(restore) })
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
