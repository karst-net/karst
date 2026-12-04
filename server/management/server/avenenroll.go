// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package server

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/netbirdio/netbird/management/server/activity"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/status"
)

// AvenEnrollKeyMaxExpiry caps how long an aven-enroll key stays usable.
// ADR-0071: the key's only consumer is the instance an aven allocation just
// launched, redeeming it at first boot. A container pull plus boot is
// minutes; anything still holding an unspent key after this long is not
// that instance coming up.
const AvenEnrollKeyMaxExpiry = 20 * time.Minute

// avenEnrollKeyNamePrefix marks the setup keys MintAvenEnrollKey issues, so
// the console's key list says what they are and an operator never mistakes
// one for a leaked general-purpose key.
const avenEnrollKeyNamePrefix = "aven enroll: "

// MintAvenEnrollKey issues the node-agent credential an aven allocation
// (ADR-0071, issue #592) hands its freshly launched instance. ADR-0065
// declined to let unattended machinery mint this tier of credential until a
// narrowly scoped primitive existed; this is that primitive, and every
// property below is part of the scope ADR-0071 reviews:
//
//   - Single use (one-off, usage limit 1) and short-lived (expiresIn,
//     capped at AvenEnrollKeyMaxExpiry).
//   - Exactly one auto-group, groupID: the allocation's own system-managed
//     group, which no route or policy references until control itself
//     binds the enrolled peer. The key grants no membership an admin chose
//     for people, and cannot be pointed at one.
//   - Minted in-process by control's own allocate worker -- no HTTP route,
//     PAT or role can request one, unlike the estavelle-enroll token's
//     Scaler-role endpoint.
//   - Hashed and stored like any setup key, so it shows in the console's
//     key list, is revocable there, and is redeemed through the ordinary
//     AddPeer path with all of that path's existing checks.
//
// Returns the plaintext secret (the only copy; never stored) and the key's
// ID, which the allocation records so teardown can delete the key whether or
// not it was ever redeemed.
//
// # Errors
// If accountID or groupID is empty, the group does not exist in the account,
// or the key cannot be persisted.
func (am *DefaultAccountManager) MintAvenEnrollKey(ctx context.Context, accountID, allocationID, groupID string, expiresIn time.Duration) (secret, keyID string, err error) {
	if accountID == "" || groupID == "" {
		return "", "", status.Errorf(status.InvalidArgument, "aven enroll key needs an account and a group")
	}
	if expiresIn <= 0 || expiresIn > AvenEnrollKeyMaxExpiry {
		expiresIn = AvenEnrollKeyMaxExpiry
	}
	var key *types.SetupKey
	err = am.Store.ExecuteInTransaction(ctx, func(tx store.Store) error {
		if _, err := tx.GetGroupByID(ctx, store.LockingStrengthShare, accountID, groupID); err != nil {
			return fmt.Errorf("aven enroll key: group %s: %w", groupID, err)
		}
		key, secret = types.GenerateSetupKey(avenEnrollKeyNamePrefix+allocationID, types.SetupKeyOneOff, expiresIn, []string{groupID}, 1, false, false)
		key.AccountID = accountID
		return tx.SaveSetupKey(ctx, key)
	})
	if err != nil {
		return "", "", err
	}
	am.StoreEvent(ctx, activity.SystemInitiator, key.Id, accountID, activity.SetupKeyCreated, key.EventMeta())
	return secret, key.Id, nil
}

// DeleteAvenEnrollKey removes a key MintAvenEnrollKey issued, spent or not --
// the aven allocation's teardown, and its cleanup when provisioning fails
// after minting. Idempotent: a key already gone is success. Refuses any key
// MintAvenEnrollKey did not issue, so a mistaken ID can never delete an
// administrator's own key.
func (am *DefaultAccountManager) DeleteAvenEnrollKey(ctx context.Context, accountID, keyID string) error {
	if keyID == "" {
		return nil
	}
	var deleted *types.SetupKey
	err := am.Store.ExecuteInTransaction(ctx, func(tx store.Store) error {
		key, err := tx.GetSetupKeyByID(ctx, store.LockingStrengthUpdate, accountID, keyID)
		if err != nil {
			return err
		}
		if len(key.Name) < len(avenEnrollKeyNamePrefix) || key.Name[:len(avenEnrollKeyNamePrefix)] != avenEnrollKeyNamePrefix || key.InvitationIssuerID != "" {
			return status.Errorf(status.PermissionDenied, "setup key %s was not issued for an aven allocation", keyID)
		}
		deleted = key
		return tx.DeleteSetupKey(ctx, accountID, keyID)
	})
	if err != nil {
		var s *status.Error
		if errors.As(err, &s) && s.Type() == status.NotFound {
			return nil
		}
		return err
	}
	am.StoreEvent(ctx, activity.SystemInitiator, keyID, accountID, activity.SetupKeyDeleted, deleted.EventMeta())
	return nil
}
