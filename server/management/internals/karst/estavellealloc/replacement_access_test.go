// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package estavellealloc

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/estavelleservice"
	"github.com/netbirdio/netbird/management/internals/karst/policy"
	"github.com/netbirdio/netbird/management/internals/karst/roster"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/types"
)

type allowLifecycle struct{}

func (allowLifecycle) CheckEstavelleLifecycle(context.Context, string, *gorm.DB) error { return nil }

// A replaced Estavelle must admit exactly whom the original admitted. The
// access grant (estavelleservice BackendAccess) is keyed by Estavelle ID, and
// a replacement gives the allocation a new one, so a grant left on the old
// ID leaves the new Estavelle with no grant at all, which AllowedOnRelay
// treats as unmanaged: open to every account's devices.
func TestReplacementKeepsTheAllocationsAccessScopeOnTheNewEstavelle(t *testing.T) {
	driver := replacementFixtureDriver()
	de := newReplacementDriveEnv(t, driver, replacementFixtureEstavelles(), fakeTelemetry{})

	// The real grant store, on the allocation store's own database, in place
	// of fakeGrants: the scope a relay enforces is what this test is about.
	require.NoError(t, de.db.AutoMigrate(&policy.Version{}, &types.Group{}, &types.GroupPeer{}, &types.User{}, &nbpeer.Peer{}))
	// Two of the allocation account's own devices: one in the granted group,
	// one outside it.
	require.NoError(t, de.db.FirstOrCreate(&types.Group{ID: "engineering", AccountID: "a", Name: "Engineering"}).Error)
	require.NoError(t, de.db.FirstOrCreate(&types.User{Id: "owner", AccountID: "a"}).Error)
	require.NoError(t, de.db.Create(&nbpeer.Peer{ID: "laptop", AccountID: "a", Key: "laptop-key", UserID: "owner", Name: "Laptop"}).Error)
	require.NoError(t, de.db.Create(&nbpeer.Peer{ID: "desktop", AccountID: "a", Key: "desktop-key", UserID: "owner", Name: "Desktop"}).Error)
	require.NoError(t, de.db.Create(&types.GroupPeer{AccountID: "a", GroupID: "engineering", PeerID: "laptop"}).Error)
	registry, err := estavellereg.NewStore(de.db)
	require.NoError(t, err)
	register := func(name string, keyByte byte) *estavellereg.StoredEstavelle {
		t.Helper()
		stored, err := registry.Create(de.ctx.estavelle, estavellereg.Entry{
			Address: "203.0.113.1:443", TLSServerName: name,
			IdentityKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{keyByte}, estavellereg.IdentityKeySize)),
		})
		require.NoError(t, err)
		return stored
	}
	oldRelay := register("old.aws.karst.internal", 1)
	newRelay := register("new.aws.karst.internal", 2)
	de.deps.Estavelles = fakeEstavelles{byName: map[string]*estavellereg.StoredEstavelle{
		oldRelay.TLSServerName: oldRelay,
		newRelay.TLSServerName: newRelay,
	}}

	grants, err := estavelleservice.NewStore(de.db)
	require.NoError(t, err)
	grants.LifecycleAgents = allowLifecycle{}
	_, err = grants.SetPublication(de.ctx.grant, "services")
	require.NoError(t, err)
	require.NoError(t, grants.RefreshAdmissionLease(oldRelay.ID))
	require.NoError(t, grants.RefreshAdmissionLease(newRelay.ID))
	de.deps.Grants = grants

	ready := bringToReadyWithReplacementFixtures(t, de)
	require.Equal(t, oldRelay.ID, ready.EstavelleID)

	admitsDevice := func(estavelleID, account, handle string) bool {
		t.Helper()
		ok, err := grants.AllowedOnRelay(context.Background(), estavelleID, account, handle)
		require.NoError(t, err)
		return ok
	}
	admits := func(estavelleID, account string) bool {
		t.Helper()
		return admitsDevice(estavelleID, account, "stranger-key")
	}
	// The scope is the allocation's account and, within it, its groups.
	scoped := func(estavelleID, when string) {
		t.Helper()
		require.False(t, admits(estavelleID, "other-account"),
			"%s: admits devices from an account the allocation never granted", when)
		require.False(t, admitsDevice(estavelleID, "a", "desktop-key"),
			"%s: admits a device of the allocation's account outside its granted groups", when)
		require.True(t, admitsDevice(estavelleID, "a", "laptop-key"),
			"%s: refuses a device in the allocation's granted group", when)
	}
	scoped(oldRelay.ID, "precondition, the original Estavelle")

	// Drive the replacement through to cutover, as
	// TestReplacementMovesClientsBeforeTheOldInstanceStops does.
	replacing, err := de.store.RequestReplace(de.ctx.alloc, ready.ID, ready.Revision, "v2")
	require.NoError(t, err)
	require.NoError(t, replaceProvisionStep(de.ctx, de.store, de.deps, *replacing))
	de.deps.Telemetry = fakeTelemetry{record: &estavellereg.EstavelleTelemetryRecord{AccountID: "a", ID: newRelay.ID, ReportedAt: time.Now().UTC()}}
	require.NoError(t, de.db.Model(&Allocation{}).Where("id = ?", ready.ID).
		Update("replacement_updated_at", time.Now().UTC().Add(-roster.DefaultInterval-time.Second)).Error)
	step := func(run func(scopedContexts, *Store, AllocateDeps, Allocation) error) {
		t.Helper()
		current, err := de.store.Get(de.ctx.alloc, ready.ID)
		require.NoError(t, err)
		require.NoError(t, run(de.ctx, de.store, de.deps, *current), fmt.Sprintf("state %q", current.ReplacementState))
	}
	step(replaceAdmitStep)
	// The overlap: both instances serve, and both are scoped, through the
	// whole time the old one's clients are being moved.
	scoped(newRelay.ID, "while both run, the replacement Estavelle")
	scoped(oldRelay.ID, "while both run, the original Estavelle")
	step(replaceAdvertiseStep)
	scoped(newRelay.ID, "while clients move, the replacement Estavelle")
	scoped(oldRelay.ID, "while clients move, the original Estavelle")
	de.deps.ConfirmDeadline = time.Nanosecond
	step(replaceConfirmStep)
	step(replaceRetireStep)
	scoped(newRelay.ID, "once the original stops, the replacement Estavelle")
	step(replaceDestroyStep)
	final, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.Empty(t, final.ReplacementState, final.ReplacementFailureReason)
	require.Equal(t, newRelay.ID, final.EstavelleID, "cutover happened")

	scoped(newRelay.ID, "after cutover, the replacement Estavelle")

	// The allocation's own grant now covers the new Estavelle, so revoking
	// the allocation later revokes the right one; the interim grant is gone.
	var services []estavelleservice.Service
	require.NoError(t, de.db.Where("account_id = ?", "a").Find(&services).Error)
	require.Len(t, services, 1)
	require.Equal(t, ready.ID, services[0].ID)
	require.Equal(t, newRelay.ID, services[0].PonorID)
	require.Equal(t, []string{"engineering"}, services[0].AllowedGroups)
}

// Admitting requires the interim grant: a replacement whose Estavelle cannot
// be scoped yet (no live admission lease, say) is never moved past admitting,
// however healthy it otherwise looks, and a timeout removes the grant along
// with the instance.
func TestReplaceAdmitStepWaitsForTheInterimGrantAndRemovesItOnTimeout(t *testing.T) {
	driver := replacementFixtureDriver()
	de := newReplacementDriveEnv(t, driver, replacementFixtureEstavelles(), fakeTelemetry{})
	ready := bringToReadyWithReplacementFixtures(t, de)
	replacing, err := de.store.RequestReplace(de.ctx.alloc, ready.ID, ready.Revision, "v2")
	require.NoError(t, err)
	require.NoError(t, replaceProvisionStep(de.ctx, de.store, de.deps, *replacing))

	de.deps.Telemetry = fakeTelemetry{record: &estavellereg.EstavelleTelemetryRecord{AccountID: "a", ID: "relay-2", ReportedAt: time.Now().UTC()}}
	require.NoError(t, de.db.Model(&Allocation{}).Where("id = ?", ready.ID).
		Update("replacement_updated_at", time.Now().UTC().Add(-roster.DefaultInterval-time.Second)).Error)
	de.grants.createErr = fmt.Errorf("%w: this relay has no live identity-bound admission writer", estavelleservice.ErrInvalid)

	current, err := de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.NoError(t, replaceAdmitStep(de.ctx, de.store, de.deps, *current))
	current, err = de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	require.Equal(t, ReplacementStateAdmitting, current.ReplacementState, "no grant, no admission")

	require.NoError(t, de.db.Model(&Allocation{}).Where("id = ?", ready.ID).
		Update("replacement_updated_at", time.Now().UTC().Add(-replaceAdmittingTimeout-time.Second)).Error)
	current, err = de.store.Get(de.ctx.alloc, ready.ID)
	require.NoError(t, err)
	err = replaceAdmitStep(de.ctx, de.store, de.deps, *current)
	require.ErrorContains(t, err, "no live identity-bound admission writer")
	require.Contains(t, de.grants.deletedIDs, replacementGrantID(ready.ID))
	require.Equal(t, []string{"i-2"}, driver.destroyedInstanceIDs, "the replacement instance is cleaned up, the old one never touched")
}
