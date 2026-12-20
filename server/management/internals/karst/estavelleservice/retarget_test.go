// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package estavelleservice

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/policy"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/route"
)

func TestRetargetMovesAServiceOntoItsReplacementEstavelle(t *testing.T) {
	s, svc := accessFixture(t)
	ctx := WithAccount(context.Background(), "a")
	svc.ExitIPv4 = true
	svc.AvenHandle = "gateway-key"
	created, err := s.Create(ctx, svc)
	require.NoError(t, err)
	oldPonor := svc.PonorID

	registry, err := estavellereg.NewStore(s.db)
	require.NoError(t, err)
	replacement, err := registry.Create(estavellereg.WithAccount(context.Background(), "a"), estavellereg.Entry{
		Address: "203.0.113.2:443", TLSServerName: "relay-2.example.com",
		IdentityKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, estavellereg.IdentityKeySize)),
	})
	require.NoError(t, err)
	require.NoError(t, s.RefreshAdmissionLease(replacement.ID))
	_, err = s.Create(ctx, Service{ID: "primary-replace", PonorID: replacement.ID, AccessManaged: true, AllowedGroups: []string{"engineering"}})
	require.NoError(t, err)

	allowed := func(ponor, account, handle string) bool {
		t.Helper()
		ok, err := s.AllowedOnRelay(ctx, ponor, account, handle)
		require.NoError(t, err)
		return ok
	}
	require.NoError(t, s.db.Create(&nbpeer.Peer{ID: "desktop", AccountID: "a", Key: "desktop-key", UserID: "owner", Name: "Desktop"}).Error)
	require.False(t, allowed(oldPonor, "a", "desktop-key"), "precondition: a device outside the groups is refused")
	gatewayBefore := allowed(oldPonor, "a", "gateway-key")
	require.True(t, allowed(replacement.ID, "a", "laptop-key"), "the interim grant admits the allocation's groups")
	require.False(t, allowed(replacement.ID, "other-account", "laptop-key"))

	var changed []string
	s.OnChange = func(accountID string) { changed = append(changed, accountID) }
	require.NoError(t, s.Retarget(ctx, "primary", "primary-replace", replacement.ID))
	require.Equal(t, []string{"a"}, changed, "a cutover is pushed to the account's nodes (#681)")

	var services []Service
	require.NoError(t, s.db.Where("account_id = ?", "a").Find(&services).Error)
	require.Len(t, services, 1)
	require.Equal(t, "primary", services[0].ID)
	require.Equal(t, replacement.ID, services[0].PonorID)
	require.Greater(t, services[0].Revision, created.Revision)

	require.True(t, allowed(replacement.ID, "a", "laptop-key"))
	require.False(t, allowed(replacement.ID, "a", "desktop-key"), "group scope carries over")
	require.Equal(t, gatewayBefore, allowed(replacement.ID, "a", "gateway-key"), "the exit gateway keeps the access it had")
	require.False(t, allowed(replacement.ID, "other-account", "laptop-key"), "account scope carries over")
	require.False(t, allowed(oldPonor, "a", "laptop-key"), "the old Estavelle is withdrawn, not reopened")
	require.False(t, allowed(oldPonor, "other-account", "laptop-key"))

	// Exit settings belong to the service, not the Estavelle: still exactly
	// one exit, under the same route IDs and policy grant.
	var routes []route.Route
	require.NoError(t, s.db.Find(&routes).Error)
	require.Len(t, routes, 1)
	require.Equal(t, route.ID("estavelle-exit-primary-0"), routes[0].ID)
	v, err := policy.TransactionStore(s.db).Current(policy.WithAccount(ctx, "a"))
	require.NoError(t, err)
	doc, err := policy.Parse([]byte(v.Document))
	require.NoError(t, err)
	require.Len(t, doc.Grants, 1)
	require.Equal(t, "estavelle-exit-primary", doc.Grants[0].ID)

	require.NoError(t, s.Retarget(ctx, "primary", "primary-replace", replacement.ID), "a retried cutover is a no-op")
}

// TestRetargetIsNotBlockedByAnUnrelatedStaleService covers issue #764 for
// the cutover path: a pre-existing service whose Ponor was deleted from the
// registry must not block retargeting a different service onto its
// replacement Estavelle.
func TestRetargetIsNotBlockedByAnUnrelatedStaleService(t *testing.T) {
	s, svc := accessFixture(t)
	ctx := WithAccount(context.Background(), "a")
	_, err := s.Create(ctx, svc)
	require.NoError(t, err)

	registry, err := estavellereg.NewStore(s.db)
	require.NoError(t, err)
	replacement, err := registry.Create(estavellereg.WithAccount(context.Background(), "a"), estavellereg.Entry{
		Address: "203.0.113.2:443", TLSServerName: "relay-2.example.com",
		IdentityKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, estavellereg.IdentityKeySize)),
	})
	require.NoError(t, err)
	require.NoError(t, s.RefreshAdmissionLease(replacement.ID))
	_, err = s.Create(ctx, Service{ID: "primary-replace", PonorID: replacement.ID, AccessManaged: true, AllowedGroups: []string{"engineering"}})
	require.NoError(t, err)

	strayPonor, err := registry.Create(estavellereg.WithAccount(context.Background(), "a"), estavellereg.Entry{
		Address: "203.0.113.3:443", TLSServerName: "relay-3.example.com",
		IdentityKey: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{3}, estavellereg.IdentityKeySize)),
	})
	require.NoError(t, err)
	require.NoError(t, s.RefreshAdmissionLease(strayPonor.ID))
	_, err = s.Create(ctx, Service{ID: "stray", PonorID: strayPonor.ID, AccessManaged: true, AllowedGroups: []string{"engineering"}})
	require.NoError(t, err)
	require.NoError(t, registry.Delete(estavellereg.WithAccount(context.Background(), "a"), strayPonor.ID))

	require.NoError(t, s.Retarget(ctx, "primary", "primary-replace", replacement.ID), "an unrelated stale service must not block a retarget")
}

func TestRetargetRefusesAnInterimGrantForAnotherEstavelle(t *testing.T) {
	s, svc := accessFixture(t)
	ctx := WithAccount(context.Background(), "a")
	_, err := s.Create(ctx, svc)
	require.NoError(t, err)
	s.OnChange = func(string) { t.Fatal("a refused retarget reported a change") }
	err = s.Retarget(ctx, "primary", "missing", "some-other-estavelle")
	require.ErrorIs(t, err, ErrNotFound)
	err = s.Retarget(ctx, "primary", "primary", "some-other-estavelle")
	require.ErrorIs(t, err, ErrInvalid)
}
