// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.
package server

import (
	"context"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/require"
	pb "google.golang.org/protobuf/proto"
	"gorm.io/gorm"

	karstapi "github.com/netbirdio/netbird/management/internals/karst/api"
	karstcontrol "github.com/netbirdio/netbird/management/internals/karst/control"
	karstidentity "github.com/netbirdio/netbird/management/internals/karst/identity"
	karstnode "github.com/netbirdio/netbird/management/internals/karst/node"
	"github.com/netbirdio/netbird/management/internals/modules/meshdomain"
	meshdomainmanager "github.com/netbirdio/netbird/management/internals/modules/meshdomain/manager"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/auth"
	"github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/shared/management/status"
)

func enrollmentFixture(t *testing.T) (*DefaultAccountManager, *types.User) {
	t.Helper()
	am, _, err := createManager(t)
	require.NoError(t, err)
	ctx := context.Background()
	account := newAccountWithId(ctx, "enrollment-account", "owner", "", "", "", false)
	require.NoError(t, am.Store.SaveAccount(ctx, account))
	user := types.NewRegularUser("member", "", "")
	user.AccountID = account.Id
	require.NoError(t, am.Store.SaveUser(ctx, user))
	return am, user
}

func storedEnrollment(t *testing.T, am *DefaultAccountManager, secret string) *types.SetupKey {
	t.Helper()
	sum := sha256.Sum256([]byte(strings.ToUpper(secret)))
	key, err := am.Store.GetSetupKeyBySecret(context.Background(), store.LockingStrengthNone, base64.StdEncoding.EncodeToString(sum[:]))
	require.NoError(t, err)
	return key
}

func enrollPeer(am *DefaultAccountManager, secret, identity string) (*nbpeer.Peer, error) {
	peer, _, _, _, err := am.LoginPeer(context.Background(), types.PeerLogin{WireGuardPubKey: identity, SetupKey: secret, Meta: nbpeer.PeerSystemMeta{Hostname: identity, GoOS: "linux"}})
	return peer, err
}

func TestEnrollmentMemberAndSingleUse(t *testing.T) {
	am, user := enrollmentFixture(t)
	ctx := context.Background()
	_, err := am.CreateSetupKey(ctx, user.AccountID, "admin key", types.SetupKeyReusable, time.Hour, nil, 0, user.Id, false, false)
	require.Error(t, err, "self-enrollment must not grant administrative key permissions")
	key, err := am.CreateEnrollmentKey(ctx, user.AccountID, user.Id)
	require.NoError(t, err)
	require.Equal(t, user.Id, storedEnrollment(t, am, key.Key).OwnerUserID)
	first, err := enrollPeer(am, key.Key, "first-device")
	require.NoError(t, err)
	require.Equal(t, user.Id, first.UserID)
	require.Equal(t, 1, storedEnrollment(t, am, key.Key).UsedTimes)
	_, err = enrollPeer(am, key.Key, "second-device")
	require.Error(t, err)
	// A lost response/cache does not need a fresh grant or create another peer.
	again, err := enrollPeer(am, "", "first-device")
	require.NoError(t, err)
	require.Equal(t, first.ID, again.ID)
}

func TestEnrollmentRejectsInvalidOrIneligible(t *testing.T) {
	for _, mode := range []string{"expired", "revoked", "blocked", "pending", "deleted", "wrong-account"} {
		t.Run(mode, func(t *testing.T) {
			am, user := enrollmentFixture(t)
			ctx := context.Background()
			key, err := am.CreateEnrollmentKey(ctx, user.AccountID, user.Id)
			require.NoError(t, err)
			stored := storedEnrollment(t, am, key.Key)
			switch mode {
			case "expired":
				at := time.Now().Add(-time.Minute)
				stored.ExpiresAt = &at
			case "revoked":
				stored.Revoked = true
			case "blocked":
				user.Blocked = true
			case "pending":
				user.PendingApproval = true
			case "wrong-account":
				user.AccountID = "another-account"
			case "deleted":
				require.NoError(t, am.Store.DeleteUser(ctx, user.AccountID, user.Id))
			}
			require.NoError(t, am.Store.SaveSetupKey(ctx, stored))
			if mode != "deleted" {
				require.NoError(t, am.Store.SaveUser(ctx, user))
			}
			_, err = enrollPeer(am, key.Key, "rejected-device")
			require.Error(t, err)
			_, err = am.Store.GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, "rejected-device")
			require.Error(t, err, "rejected enrollment must leave no peer")
			require.Zero(t, storedEnrollment(t, am, key.Key).UsedTimes)
			if mode == "expired" || mode == "revoked" {
				_, _, _, _, err = am.LoginPeer(ctx, types.PeerLogin{WireGuardPubKey: "jwt-rejected-device", UserID: user.Id, EnrollmentUserID: user.Id, SetupKey: key.Key, Meta: nbpeer.PeerSystemMeta{Hostname: "jwt-rejected-device"}})
				require.Error(t, err, "neither a JWT nor legacy owner metadata may bypass key validity")
			}
			if mode == "blocked" || mode == "pending" || mode == "deleted" || mode == "wrong-account" {
				_, err = am.CreateEnrollmentKey(ctx, "enrollment-account", user.Id)
				require.Error(t, err)
			}
		})
	}
}

func TestEnrollmentConcurrentRedemption(t *testing.T) {
	am, user := enrollmentFixture(t)
	key, err := am.CreateEnrollmentKey(context.Background(), user.AccountID, user.Id)
	require.NoError(t, err)
	start := make(chan struct{})
	results := make(chan error, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			_, err := enrollPeer(am, key.Key, fmt.Sprintf("device-%d", i))
			results <- err
		}(i)
	}
	close(start)
	wg.Wait()
	close(results)
	successes := 0
	for err := range results {
		if err == nil {
			successes++
		}
	}
	require.Equal(t, 1, successes)
	require.Equal(t, 1, storedEnrollment(t, am, key.Key).UsedTimes)
}

func TestEnrollmentIssuanceIsBounded(t *testing.T) {
	am, user := enrollmentFixture(t)
	for i := 0; i < 5; i++ {
		_, err := am.CreateEnrollmentKey(context.Background(), user.AccountID, user.Id)
		require.NoError(t, err)
	}
	_, err := am.CreateEnrollmentKey(context.Background(), user.AccountID, user.Id)
	require.ErrorContains(t, err, "too many enrollment requests")
}

// This crosses the HTTP issuer, real account manager and control redemption
// boundary. The authenticated subject is supplied as middleware would supply
// it; neither permission enforcement nor key issuance is replaced by a fake.
func TestEnrollmentPortalThroughControl(t *testing.T) {
	am, user := enrollmentFixture(t)
	nodes, err := karstnode.NewStore(am.Store.(*store.SqlStore).GetDB())
	require.NoError(t, err)
	router := mux.NewRouter()
	karstapi.RegisterEndpoints(nodes, am, am, nil, nil, nil, nil, nil, am, am.permissionsManager, nil, nil, nil, "", nil, nil, nil, nil, am, nil, nil, nil, nil, nil, nil, nil, nodes, nil, nil, router)
	req := httptest.NewRequest(http.MethodPost, "/karst/v1/me/devices/enroll", nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: user.AccountID, UserId: user.Id})
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, "no-store", rec.Header().Get("Cache-Control"))
	var grant struct {
		Key string `json:"key"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &grant))
	signer, err := karstidentity.Generate()
	require.NoError(t, err)
	kem, err := mlkem.GenerateKey1024()
	require.NoError(t, err)
	raw, err := pb.Marshal(&proto.KarstLoginRequest{SetupKey: grant.Key, Meta: &proto.PeerSystemMeta{Hostname: "member-device"}, KemPublicKey: kem.EncapsulationKey().Bytes()})
	require.NoError(t, err)
	handler := karstcontrol.LoginHandler{Nodes: nodes, Accounts: am}
	db := am.Store.(*store.SqlStore).GetDB()
	failIdentityWrite := true
	require.NoError(t, db.Callback().Create().Before("gorm:create").Register("enrollment-fault", func(tx *gorm.DB) {
		if tx.Statement.Table == "karst_node_identities" && failIdentityWrite {
			failIdentityWrite = false
			tx.AddError(errors.New("injected identity write failure"))
		}
	}))
	defer func() { require.NoError(t, db.Callback().Create().Remove("enrollment-fault")) }()
	_, err = handler.Handle(context.Background(), nil, signer.Public(), raw)
	require.ErrorContains(t, err, "injected identity write failure")
	require.Equal(t, 1, storedEnrollment(t, am, grant.Key).UsedTimes)
	_, err = nodes.Get(karstnode.Handle(signer.Public()))
	require.Error(t, err)
	// Retry the same proven identity after the business transaction committed.
	// It must repair the missing identity record without consuming another key.
	_, err = handler.Handle(context.Background(), nil, signer.Public(), raw)
	require.NoError(t, err)
	peer, err := am.Store.GetPeerByPeerPubKey(context.Background(), store.LockingStrengthNone, karstnode.Handle(signer.Public()))
	require.NoError(t, err)
	require.Equal(t, user.Id, peer.UserID)
	second, err := karstidentity.Generate()
	require.NoError(t, err)
	_, err = handler.Handle(context.Background(), nil, second.Public(), raw)
	require.Error(t, err, "the same portal credential must never enroll a second identity")
	_, err = nodes.Get(karstnode.Handle(second.Public()))
	require.Error(t, err)
}

func TestDeviceInvitationNeedsNoRecipientAccount(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	group := &types.Group{ID: "invited-devices", AccountID: member.AccountID, Name: "Invited devices", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))
	_, err := am.CreateDeviceInvitation(ctx, member.AccountID, member.Id, "Laptop", []string{group.ID}, "", member.Id, false, 0)
	require.Error(t, err, "members cannot issue administrative invitations")
	key, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "Laptop", []string{group.ID}, "", "owner", false, 0)
	require.NoError(t, err)
	stored := storedEnrollment(t, am, key.Key)
	require.Empty(t, stored.OwnerUserID, "recipient does not need an account")
	require.Equal(t, "owner", stored.InvitationIssuerID)
	require.NotContains(t, stored.EventMeta(), "key")
	require.Error(t, am.DeleteSetupKey(ctx, member.AccountID, "owner", stored.Id), "history cannot be deleted to evade issuance limits")
	require.Equal(t, 1, stored.UsageLimit)
	require.WithinDuration(t, time.Now().Add(24*time.Hour), stored.GetExpiresAt(), time.Minute)
	changed := stored.Copy()
	changed.AutoGroups = nil
	_, err = am.SaveSetupKey(ctx, member.AccountID, changed, "owner")
	require.Error(t, err, "an issued invitation cannot change access scope")
	device, err := enrollPeer(am, key.Key, "invited-device")
	require.NoError(t, err)
	require.Empty(t, device.UserID)
	groups, err := am.Store.GetPeerGroupIDs(ctx, store.LockingStrengthNone, member.AccountID, device.ID)
	require.NoError(t, err)
	require.Contains(t, groups, group.ID)
	_, err = enrollPeer(am, key.Key, "another-invited-device")
	require.Error(t, err)
}

func TestDeviceInvitationNameBecomesPeerIdentity(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	group := &types.Group{ID: "named-devices", AccountID: member.AccountID, Name: "Named devices", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))

	key, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "Adrian's MacBook Pro!", []string{group.ID}, "", "owner", false, 0)
	require.NoError(t, err)

	// The client's self-reported hostname must be ignored in favor of the
	// admin's invitation name: this is the whole point of #163.
	device, err := enrollPeer(am, key.Key, "some-clients-own-hostname")
	require.NoError(t, err)
	require.Equal(t, "Adrian's MacBook Pro!", device.Name, "peer.Name keeps the admin's literal invitation text")
	require.Equal(t, "adrian-s-macbook-pro-", device.DNSLabel, "DNSLabel is the same grammar-sanitized parse hostnames already get")
	require.NotContains(t, device.DNSLabel, "some-clients-own-hostname")
}

func TestDeviceInvitationRejectsUnnameableLabel(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	group := &types.Group{ID: "unnameable", AccountID: member.AccountID, Name: "Unnameable", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))

	_, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "!!!", []string{group.ID}, "", "owner", false, 0)
	require.Error(t, err, "a name with no letters or digits cannot become a DNS label")
}

func TestEnrollmentKeyPortalPlaceholderNameStaysOffPeers(t *testing.T) {
	am, user := enrollmentFixture(t)
	ctx := context.Background()

	key, err := am.CreateEnrollmentKey(ctx, user.AccountID, user.Id)
	require.NoError(t, err)
	require.Equal(t, "portal device", storedEnrollment(t, am, key.Key).Name, "sanity: the portal key really does carry a fixed placeholder name")

	device, err := enrollPeer(am, key.Key, "my-real-laptop")
	require.NoError(t, err)
	require.Equal(t, "my-real-laptop", device.Name, "the portal key's placeholder name must never become a peer's identity")
}

func TestDeviceInvitationIntoMeshDomainIsQualified(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	group := &types.Group{ID: "domain-devices", AccountID: member.AccountID, Name: "Domain devices", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))

	domainManager := meshdomainmanager.NewManager(am.Store, am, am.permissionsManager)
	root, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", "", "acme")
	require.NoError(t, err)
	engineering, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", root.ID, "engineering")
	require.NoError(t, err)

	key, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "build-box", []string{group.ID}, engineering.ID, "owner", false, 0)
	require.NoError(t, err)

	device, err := enrollPeer(am, key.Key, "whatever-the-client-calls-itself")
	require.NoError(t, err)
	require.Equal(t, engineering.ID, device.DomainID)
	require.Equal(t, "build-box.engineering.acme", device.DNSLabel, "the peer's DNS label is qualified by its mesh domain's Path")
}

// Wrap the real store so failures can be injected at the read/write boundary
// while still verifying the persisted enrollment state and transaction rollback.
type enrollmentDomainFailureStore struct {
	store.Store
	inTransaction bool
	onLookup      func(bool, *meshdomain.Domain, error) (*meshdomain.Domain, error)
}

func (s *enrollmentDomainFailureStore) GetDomainByID(ctx context.Context, lock store.LockingStrength, accountID, domainID string) (*meshdomain.Domain, error) {
	d, err := s.Store.GetDomainByID(ctx, lock, accountID, domainID)
	return s.onLookup(s.inTransaction, d, err)
}

func (s *enrollmentDomainFailureStore) ExecuteInTransaction(ctx context.Context, operation func(store.Store) error) error {
	return s.Store.ExecuteInTransaction(ctx, func(tx store.Store) error {
		return operation(&enrollmentDomainFailureStore{Store: tx, inTransaction: true, onLookup: s.onLookup})
	})
}

func TestDeviceInvitationRejectsUnavailableEnrollmentDomain(t *testing.T) {
	for _, mode := range []string{"deleted", "deleted-during-enrollment", "foreign-account", "lookup-error", "transaction-lookup-error", "transaction-path-change"} {
		t.Run(mode, func(t *testing.T) {
			am, member := enrollmentFixture(t)
			ctx := context.Background()
			group := &types.Group{ID: "domain-devices", AccountID: member.AccountID, Name: "Domain devices", Issued: "api"}
			require.NoError(t, am.Store.CreateGroup(ctx, group))
			d := meshdomain.NewDomain(member.AccountID, "", "engineering", "")
			require.NoError(t, am.Store.CreateDomain(ctx, d))
			key, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "build-box", []string{group.ID}, d.ID, "owner", false, 0)
			require.NoError(t, err)
			originalStore := am.Store
			lookupErr := errors.New("domain lookup unavailable")
			switch mode {
			case "deleted":
				// Simulate legacy dangling invitations (before deletion checked
				// active keys), bypassing the manager's new deletion guard.
				require.NoError(t, am.Store.DeleteDomain(ctx, member.AccountID, d.ID))
			case "foreign-account":
				foreign := meshdomain.NewDomain("another-account", "", "foreign", "")
				require.NoError(t, am.Store.CreateDomain(ctx, foreign))
				stored := storedEnrollment(t, am, key.Key)
				stored.DomainID = foreign.ID
				require.NoError(t, am.Store.SaveSetupKey(ctx, stored))
			default:
				am.Store = &enrollmentDomainFailureStore{
					Store: originalStore,
					onLookup: func(inTransaction bool, domain *meshdomain.Domain, err error) (*meshdomain.Domain, error) {
						if mode == "deleted-during-enrollment" {
							if !inTransaction {
								require.NoError(t, originalStore.DeleteDomain(ctx, member.AccountID, d.ID))
							}
							return domain, err
						}
						if err != nil || inTransaction != (mode != "lookup-error") {
							return domain, err
						}
						if mode == "transaction-path-change" {
							changed := *domain
							changed.Path = "different"
							return &changed, nil
						}
						return nil, lookupErr
					},
				}
			}
			network, err := originalStore.GetAccountNetwork(ctx, store.LockingStrengthNone, member.AccountID)
			require.NoError(t, err)
			device, err := enrollPeer(am, key.Key, "rejected-domain-device")
			require.Error(t, err)
			require.Nil(t, device)
			if mode == "lookup-error" || mode == "transaction-lookup-error" {
				require.ErrorIs(t, err, lookupErr)
			}
			_, err = originalStore.GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, "rejected-domain-device")
			require.Error(t, err, "failure must not persist a peer in the root or target domain")
			require.Zero(t, storedEnrollment(t, am, key.Key).UsedTimes, "failure must not consume the invitation")
			after, err := originalStore.GetAccountNetwork(ctx, store.LockingStrengthNone, member.AccountID)
			require.NoError(t, err)
			require.Equal(t, network.Serial, after.Serial, "failure must not publish a network change")
			if mode == "lookup-error" || mode == "transaction-lookup-error" || mode == "transaction-path-change" {
				am.Store = originalStore
				device, err = enrollPeer(am, key.Key, "rejected-domain-device")
				require.NoError(t, err, "retry after lookup recovery must retain the original scope")
				require.Equal(t, d.ID, device.DomainID)
				require.Equal(t, "build-box.engineering", device.DNSLabel)
			}
		})
	}
}

func TestDeviceInvitationRechecksDomainBeforeIssuance(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	group := &types.Group{ID: "domain-devices", AccountID: member.AccountID, Name: "Domain devices", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))
	d := meshdomain.NewDomain(member.AccountID, "", "engineering", "")
	require.NoError(t, am.Store.CreateDomain(ctx, d))
	before, err := am.Store.GetAccountSetupKeys(ctx, store.LockingStrengthNone, member.AccountID)
	require.NoError(t, err)
	lookupErr := errors.New("domain disappeared before invitation commit")
	am.Store = &enrollmentDomainFailureStore{
		Store: am.Store,
		onLookup: func(inTransaction bool, domain *meshdomain.Domain, err error) (*meshdomain.Domain, error) {
			if inTransaction {
				return nil, lookupErr
			}
			return domain, err
		},
	}
	key, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "build-box", []string{group.ID}, d.ID, "owner", false, 0)
	require.ErrorIs(t, err, lookupErr)
	require.Nil(t, key)
	after, err := am.Store.GetAccountSetupKeys(ctx, store.LockingStrengthNone, member.AccountID)
	require.NoError(t, err)
	require.Len(t, after, len(before), "no credential may be issued after the target becomes unavailable")
}

func TestDeviceInvitationDelegatedSubdomainAdmin(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	group := &types.Group{ID: "delegated-devices", AccountID: member.AccountID, Name: "Delegated devices", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))

	domainManager := meshdomainmanager.NewManager(am.Store, am, am.permissionsManager)
	root, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", "", "acme")
	require.NoError(t, err)
	engineering, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", root.ID, "engineering")
	require.NoError(t, err)
	sales, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", root.ID, "sales")
	require.NoError(t, err)

	// member.Id is an ordinary account member with zero account-wide grants
	// (enrollmentFixture's fixture user, types.NewRegularUser) -- without a
	// delegation, issuing any invitation is refused, matching
	// TestDeviceInvitationNeedsNoRecipientAccount.
	_, err = am.CreateDeviceInvitation(ctx, member.AccountID, member.Id, "should-fail", []string{group.ID}, engineering.ID, member.Id, false, 0)
	require.Error(t, err)

	_, err = domainManager.DelegateDomainAdmin(ctx, member.AccountID, "owner", engineering.ID, member.Id)
	require.NoError(t, err)

	// Now delegated for "engineering" specifically: can issue into it or a
	// subdomain created under it, but not into the unrelated "sales" domain.
	key, err := am.CreateDeviceInvitation(ctx, member.AccountID, member.Id, "delegated-device", []string{group.ID}, engineering.ID, member.Id, false, 0)
	require.NoError(t, err)
	device, err := enrollPeer(am, key.Key, "irrelevant-hostname")
	require.NoError(t, err)
	require.Equal(t, "delegated-device.engineering.acme", device.DNSLabel)

	_, err = am.CreateDeviceInvitation(ctx, member.AccountID, member.Id, "should-still-fail", []string{group.ID}, sales.ID, member.Id, false, 0)
	require.Error(t, err, "delegation to engineering must not reach the sibling sales domain")
}

func TestGetAdminPeers_DelegatedAdminSeesOnlyDomainSubtree(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	group := &types.Group{ID: "admin-peer-scope", AccountID: member.AccountID, Name: "Admin peer scope", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))

	domainManager := meshdomainmanager.NewManager(am.Store, am, am.permissionsManager)
	root, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", "", "acme")
	require.NoError(t, err)
	engineering, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", root.ID, "engineering")
	require.NoError(t, err)
	backend, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", engineering.ID, "backend")
	require.NoError(t, err)
	sales, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", root.ID, "sales")
	require.NoError(t, err)

	// A member's own peer must not turn them into an administrator.
	personalKey, err := am.CreateEnrollmentKey(ctx, member.AccountID, member.Id)
	require.NoError(t, err)
	_, err = enrollPeer(am, personalKey.Key, "members-laptop")
	require.NoError(t, err)
	_, err = am.GetAdminPeers(ctx, member.AccountID, member.Id, "", "")
	require.Error(t, err)

	for _, item := range []struct {
		name, domainID string
	}{
		{"engineering-node", engineering.ID},
		{"backend-node", backend.ID},
		{"sales-node", sales.ID},
	} {
		key, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", item.name, []string{group.ID}, item.domainID, "owner", false, 0)
		require.NoError(t, err)
		_, err = enrollPeer(am, key.Key, item.name+"-client")
		require.NoError(t, err)
	}

	_, err = domainManager.DelegateDomainAdmin(ctx, member.AccountID, "owner", engineering.ID, member.Id)
	require.NoError(t, err)
	visible, err := am.GetAdminPeers(ctx, member.AccountID, member.Id, "", "")
	require.NoError(t, err)
	names := make([]string, 0, len(visible))
	byName := make(map[string]*nbpeer.Peer, len(visible))
	for _, p := range visible {
		names = append(names, p.Name)
		byName[p.Name] = p
	}
	require.ElementsMatch(t, []string{"engineering-node", "backend-node"}, names)

	// The same boundary applies to destructive node management: delegation to
	// engineering reaches its descendant backend but never the sibling sales.
	salesPeers, err := am.Store.GetAccountPeers(ctx, store.LockingStrengthNone, member.AccountID, "sales-node", "")
	require.NoError(t, err)
	require.Len(t, salesPeers, 1)
	require.Error(t, am.DeletePeer(ctx, member.AccountID, salesPeers[0].ID, member.Id))
	require.NoError(t, am.DeletePeer(ctx, member.AccountID, byName["backend-node"].ID, member.Id))
}

func TestDeviceInvitationDelegatedAdminListsAndRevokesOwnDomainOnly(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	group := &types.Group{ID: "listing-devices", AccountID: member.AccountID, Name: "Listing devices", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))

	domainManager := meshdomainmanager.NewManager(am.Store, am, am.permissionsManager)
	root, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", "", "acme")
	require.NoError(t, err)
	engineering, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", root.ID, "engineering")
	require.NoError(t, err)

	// A pre-existing root invitation the delegated admin has no relation to.
	unrelated, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "root-device", []string{group.ID}, "", "owner", false, 0)
	require.NoError(t, err)

	_, err = am.ListDeviceInvitations(ctx, member.AccountID, member.Id)
	require.Error(t, err, "no account-wide grant and no delegation yet: refused outright")

	_, err = domainManager.DelegateDomainAdmin(ctx, member.AccountID, "owner", engineering.ID, member.Id)
	require.NoError(t, err)

	own, err := am.CreateDeviceInvitation(ctx, member.AccountID, member.Id, "own-device", []string{group.ID}, engineering.ID, member.Id, false, 0)
	require.NoError(t, err)

	// Stale/forged naming metadata cannot remove own access or expose an
	// unrelated invitation. Authorization follows DomainID, including on
	// revocation, rather than either invitation's cached DomainPath.
	ownStored := storedEnrollment(t, am, own.Key)
	ownStored.DomainPath = "outdated-path"
	require.NoError(t, am.Store.SaveSetupKey(ctx, ownStored))
	unrelatedStored := storedEnrollment(t, am, unrelated.Key)
	unrelatedStored.DomainPath = engineering.Path
	require.NoError(t, am.Store.SaveSetupKey(ctx, unrelatedStored))

	visible, err := am.ListDeviceInvitations(ctx, member.AccountID, member.Id)
	require.NoError(t, err)
	ids := make([]string, len(visible))
	for i, key := range visible {
		ids[i] = key.Id
	}
	require.Contains(t, ids, own.Id)
	require.NotContains(t, ids, unrelated.Id, "a delegated admin must not see an invitation outside their domain")

	revoked, err := am.RevokeDeviceInvitation(ctx, member.AccountID, member.Id, own.Id)
	require.NoError(t, err)
	require.True(t, revoked.Revoked)

	_, err = am.RevokeDeviceInvitation(ctx, member.AccountID, member.Id, unrelated.Id)
	require.Error(t, err, "a delegated admin must not revoke an invitation outside their domain")

	// The owner is unaffected: sees and can act on everything regardless of
	// domain delegation.
	all, err := am.ListDeviceInvitations(ctx, member.AccountID, "owner")
	require.NoError(t, err)
	require.Len(t, all, 2)
}

func TestUpdatePeer_MovesBetweenDomainsAndRequalifiesLabel(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	group := &types.Group{ID: "move-devices", AccountID: member.AccountID, Name: "Move devices", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))

	domainManager := meshdomainmanager.NewManager(am.Store, am, am.permissionsManager)
	root, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", "", "acme")
	require.NoError(t, err)
	engineering, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", root.ID, "engineering")
	require.NoError(t, err)
	sales, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", root.ID, "sales")
	require.NoError(t, err)

	key, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "movable", []string{group.ID}, engineering.ID, "owner", false, 0)
	require.NoError(t, err)
	device, err := enrollPeer(am, key.Key, "irrelevant-hostname")
	require.NoError(t, err)
	require.Equal(t, "movable.engineering.acme", device.DNSLabel)

	// Same name, different domain: the label is fully requalified, not just
	// appended to.
	update := device.Copy()
	update.DomainID = sales.ID
	moved, err := am.UpdatePeer(ctx, member.AccountID, "owner", update)
	require.NoError(t, err)
	require.Equal(t, sales.ID, moved.DomainID)
	require.Equal(t, "movable.sales.acme", moved.DNSLabel)

	// Moving back out to the account root drops the domain qualifier
	// entirely.
	update = moved.Copy()
	update.DomainID = ""
	unchanged, err := am.UpdatePeer(ctx, member.AccountID, "owner", update)
	require.NoError(t, err)
	require.Equal(t, sales.ID, unchanged.DomainID, "an omitted Go placement field preserves the domain")
	accountRoot, err := am.Store.GetAccountRootDomain(ctx, store.LockingStrengthNone, member.AccountID)
	require.NoError(t, err)
	update.DomainID = accountRoot.ID
	backToRoot, err := am.UpdatePeer(ctx, member.AccountID, "owner", update)
	require.NoError(t, err)
	require.Equal(t, accountRoot.ID, backToRoot.DomainID)
	require.Equal(t, "movable", backToRoot.DNSLabel)

	// A PUT that never mentions domain at all -- Copy() carries the current
	// DomainID forward unchanged, the same contract the fork's own generic
	// /api/peers/{id} handler relies on (peers_handler.go) so an edit to an
	// unrelated field can never silently reset a peer's domain.
	update = backToRoot.Copy()
	update.DomainID = engineering.ID
	inEngineering, err := am.UpdatePeer(ctx, member.AccountID, "owner", update)
	require.NoError(t, err)
	untouched := inEngineering.Copy()
	untouched.SSHEnabled = !untouched.SSHEnabled
	stillInEngineering, err := am.UpdatePeer(ctx, member.AccountID, "owner", untouched)
	require.NoError(t, err)
	require.Equal(t, engineering.ID, stillInEngineering.DomainID)
	require.Equal(t, "movable.engineering.acme", stillInEngineering.DNSLabel)
}

func TestUpdatePeer_DomainMoveRequiresAuthorizationOnBothEnds(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	group := &types.Group{ID: "scoped-move-devices", AccountID: member.AccountID, Name: "Scoped move devices", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))

	domainManager := meshdomainmanager.NewManager(am.Store, am, am.permissionsManager)
	root, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", "", "acme")
	require.NoError(t, err)
	engineering, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", root.ID, "engineering")
	require.NoError(t, err)
	sales, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", root.ID, "sales")
	require.NoError(t, err)
	_, err = domainManager.DelegateDomainAdmin(ctx, member.AccountID, "owner", engineering.ID, member.Id)
	require.NoError(t, err)

	key, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "scoped-device", []string{group.ID}, engineering.ID, "owner", false, 0)
	require.NoError(t, err)
	device, err := enrollPeer(am, key.Key, "irrelevant-hostname")
	require.NoError(t, err)

	// The delegated admin can edit a peer already in their own domain...
	update := device.Copy()
	update.SSHEnabled = true
	edited, err := am.UpdatePeer(ctx, member.AccountID, member.Id, update)
	require.NoError(t, err)
	require.True(t, edited.SSHEnabled)

	// ...but cannot move it into a domain they do not also administer...
	update = edited.Copy()
	update.DomainID = sales.ID
	_, err = am.UpdatePeer(ctx, member.AccountID, member.Id, update)
	require.Error(t, err, "moving into sales requires authorization over the destination too")

	// ...nor move a peer already in sales into their own domain: the source
	// end needs authorization just as much as the destination does.
	salesKey, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "sales-device", []string{group.ID}, sales.ID, "owner", false, 0)
	require.NoError(t, err)
	salesDevice, err := enrollPeer(am, salesKey.Key, "another-irrelevant-hostname")
	require.NoError(t, err)
	update = salesDevice.Copy()
	update.DomainID = engineering.ID
	_, err = am.UpdatePeer(ctx, member.AccountID, member.Id, update)
	require.Error(t, err, "moving out of sales requires authorization over the source too, not just the destination")
}

func TestDeviceInvitationHTTPLifecycle(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	group := &types.Group{ID: "http-invited", AccountID: member.AccountID, Name: "Invited", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))
	nodes, err := karstnode.NewStore(am.Store.(*store.SqlStore).GetDB())
	require.NoError(t, err)
	router := mux.NewRouter()
	karstapi.RegisterEndpoints(nodes, am, am, nil, nil, nil, nil, nil, am, am.permissionsManager, nil, nil, nil, "", nil, nil, nil, nil, am, nil, nil, nil, nil, nil, nil, nil, nodes, nil, nil, router)
	request := func(method, path, body, user string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: member.AccountID, UserId: user})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}
	body := `{"name":"Laptop","groups":["http-invited"],"for_user_id":"owner"}`
	denied := request(http.MethodPost, "/karst/v1/invitations", body, member.Id)
	require.Equal(t, http.StatusForbidden, denied.Code)
	created := request(http.MethodPost, "/karst/v1/invitations", body, "owner")
	require.Equal(t, http.StatusOK, created.Code, created.Body.String())
	require.Equal(t, "no-store", created.Header().Get("Cache-Control"))
	var grant struct {
		ID         string `json:"id"`
		Credential string `json:"credential"`
		State      string `json:"state"`
	}
	require.NoError(t, json.Unmarshal(created.Body.Bytes(), &grant))
	require.NotEmpty(t, grant.Credential)
	require.Equal(t, "pending", grant.State)
	listed := request(http.MethodGet, "/karst/v1/invitations", "", "owner")
	require.Equal(t, http.StatusOK, listed.Code, listed.Body.String())
	require.NotContains(t, listed.Body.String(), grant.Credential)
	require.NotContains(t, listed.Body.String(), "credential")
	revoked := request(http.MethodPost, "/karst/v1/invitations/"+grant.ID+"/revoke", "", "owner")
	require.Equal(t, http.StatusOK, revoked.Code, revoked.Body.String())
	require.Contains(t, revoked.Body.String(), `"state":"revoked"`)
	require.NotContains(t, revoked.Body.String(), grant.Credential)
	_, err = enrollPeer(am, grant.Credential, "revoked-invited-device")
	require.Error(t, err)
}

// /karst/v1/invitations* is exempt from the blanket KarstControl gate
// (ADR-0032) so a domain-delegated admin, who by definition has no
// account-wide grant, can still create, list and revoke a device invitation
// over real HTTP -- not just through DefaultAccountManager directly.
func TestDeviceInvitationHTTPDelegatedAdminReachesOwnDomainOnly(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	group := &types.Group{ID: "http-delegated", AccountID: member.AccountID, Name: "Delegated", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))
	nodes, err := karstnode.NewStore(am.Store.(*store.SqlStore).GetDB())
	require.NoError(t, err)

	domainManager := meshdomainmanager.NewManager(am.Store, am, am.permissionsManager)
	root, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", "", "acme")
	require.NoError(t, err)
	engineering, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", root.ID, "engineering")
	require.NoError(t, err)
	sales, err := domainManager.CreateDomain(ctx, member.AccountID, "owner", root.ID, "sales")
	require.NoError(t, err)
	_, err = domainManager.DelegateDomainAdmin(ctx, member.AccountID, "owner", engineering.ID, member.Id)
	require.NoError(t, err)

	router := mux.NewRouter()
	karstapi.RegisterEndpoints(nodes, am, am, nil, nil, nil, nil, nil, am, am.permissionsManager, domainManager, nil, nil, "", nil, nil, nil, nil, am, nil, nil, nil, nil, nil, nil, nil, nodes, nil, nil, router)
	request := func(method, path, body, user string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: member.AccountID, UserId: user})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// Create into the delegated domain: no account-wide grant needed.
	inDomain := request(http.MethodPost, "/karst/v1/invitations", `{"name":"eng-box","groups":["http-delegated"],"for_user_id":"owner","domain_id":"`+engineering.ID+`"}`, member.Id)
	require.Equal(t, http.StatusOK, inDomain.Code, inDomain.Body.String())
	var grant struct {
		ID string `json:"id"`
	}
	require.NoError(t, json.Unmarshal(inDomain.Body.Bytes(), &grant))

	// The unrelated sales domain is out of reach.
	outOfScope := request(http.MethodPost, "/karst/v1/invitations", `{"name":"sales-box","groups":["http-delegated"],"for_user_id":"owner","domain_id":"`+sales.ID+`"}`, member.Id)
	require.Equal(t, http.StatusForbidden, outOfScope.Code, outOfScope.Body.String())

	// The delegated admin sees their own invitation when listing.
	listed := request(http.MethodGet, "/karst/v1/invitations", "", member.Id)
	require.Equal(t, http.StatusOK, listed.Code, listed.Body.String())
	require.Contains(t, listed.Body.String(), grant.ID)

	// ...and can revoke it.
	revoked := request(http.MethodPost, "/karst/v1/invitations/"+grant.ID+"/revoke", "", member.Id)
	require.Equal(t, http.StatusOK, revoked.Code, revoked.Body.String())
	require.Contains(t, revoked.Body.String(), `"state":"revoked"`)
}

func TestDeviceInvitationConcurrentRedemptionAndExpiry(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	group := &types.Group{ID: "invitation-race", AccountID: member.AccountID, Name: "Invitation race", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))
	grant, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "Concurrent device", []string{group.ID}, "", "owner", false, 0)
	require.NoError(t, err)
	var wait sync.WaitGroup
	outcomes := make(chan error, 8)
	for i := 0; i < 8; i++ {
		wait.Add(1)
		go func(i int) {
			defer wait.Done()
			_, err := enrollPeer(am, grant.Key, fmt.Sprintf("invitation-race-%d", i))
			outcomes <- err
		}(i)
	}
	wait.Wait()
	close(outcomes)
	accepted := 0
	for err := range outcomes {
		if err == nil {
			accepted++
		}
	}
	require.Equal(t, 1, accepted)
	require.Equal(t, 1, storedEnrollment(t, am, grant.Key).UsedTimes)
	expired, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "Expired device", []string{group.ID}, "", "owner", false, 0)
	require.NoError(t, err)
	stored := storedEnrollment(t, am, expired.Key)
	past := time.Now().Add(-time.Minute)
	stored.ExpiresAt = &past
	require.NoError(t, am.Store.SaveSetupKey(ctx, stored))
	_, err = enrollPeer(am, expired.Key, "expired-invitation-device")
	require.Error(t, err)
	require.Zero(t, storedEnrollment(t, am, expired.Key).UsedTimes)
}

// Revocation must not reset the persisted issuance window.
func TestDeviceInvitationIssuanceIsBounded(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	group := &types.Group{ID: "invitation-limit", AccountID: member.AccountID, Name: "Invited", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))
	for i := 0; i < 20; i++ {
		key, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "Laptop", []string{group.ID}, "", "owner", false, 0)
		require.NoError(t, err)
		key.Revoked = true
		_, err = am.SaveSetupKey(ctx, member.AccountID, key, "owner")
		require.NoError(t, err)
	}
	_, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "Laptop", []string{group.ID}, "", "owner", false, 0)
	require.ErrorContains(t, err, "too many invitations")
}

func TestDeviceInvitationCanBeRevokedAfterGroupRemoval(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	group := &types.Group{ID: "removed-invitation-group", AccountID: member.AccountID, Name: "Invited", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))
	key, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "Laptop", []string{group.ID}, "", "owner", false, 0)
	require.NoError(t, err)
	require.NoError(t, am.Store.DeleteGroup(ctx, member.AccountID, group.ID))
	key.Revoked = true
	_, err = am.SaveSetupKey(ctx, member.AccountID, key, "owner")
	require.NoError(t, err)
	_, err = enrollPeer(am, key.Key, "revoked-with-removed-group")
	require.Error(t, err)
	require.Zero(t, storedEnrollment(t, am, key.Key).UsedTimes)
}

func TestEnrollmentExplicitDefaultRoot(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	root, err := am.Store.GetAccountRootDomain(ctx, store.LockingStrengthNone, member.AccountID)
	require.NoError(t, err)
	require.NotNil(t, root)
	require.Equal(t, "karst", root.DNSSuffix)
	group := &types.Group{ID: "root-devices", AccountID: member.AccountID, Name: "Root devices", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))
	invitation, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "laptop", []string{group.ID}, "", "owner", false, 0)
	require.NoError(t, err)
	require.Equal(t, root.ID, storedEnrollment(t, am, invitation.Key).DomainID)
	device, err := enrollPeer(am, invitation.Key, "client-hostname")
	require.NoError(t, err)
	require.Equal(t, root.ID, device.DomainID)
	require.Equal(t, "laptop", device.DNSLabel)
	suffix, err := am.GetDNSDomain(ctx, member.AccountID)
	require.NoError(t, err)
	require.Equal(t, "laptop.karst", device.FQDN(suffix))
	portalKey, err := am.CreateEnrollmentKey(ctx, member.AccountID, member.Id)
	require.NoError(t, err)
	personal, err := enrollPeer(am, portalKey.Key, "personal")
	require.NoError(t, err)
	require.Equal(t, root.ID, personal.DomainID)
	domains := meshdomainmanager.NewManager(am.Store, am, am.permissionsManager)
	child, err := domains.CreateDomain(ctx, member.AccountID, "owner", "", "engineering")
	require.NoError(t, err)
	require.Equal(t, root.ID, child.ParentID)
	require.Equal(t, "engineering", child.Path, "root suffix must never appear in a relative domain path")
	require.Error(t, domains.DeleteDomain(ctx, member.AccountID, "owner", root.ID))
	_, err = am.CreateDeviceInvitation(ctx, member.AccountID, member.Id, "unauthorized", []string{group.ID}, "", member.Id, false, 0)
	require.Error(t, err, "default selection must not grant a member root enrollment authority")
}

func TestEnrollmentRejectsOverlongQualifiedName(t *testing.T) {
	am, _, err := createManager(t)
	require.NoError(t, err)
	ctx := context.Background()
	account := newAccountWithId(ctx, "long-name-account", "long-name-owner", "", "", "", false)
	suffix := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 40)
	account.RootDomain.DNSSuffix = suffix
	account.Settings.DNSDomain = suffix
	account.Network.Dns = suffix
	require.NoError(t, am.Store.SaveAccount(ctx, account))
	group := &types.Group{ID: "long-name-devices", AccountID: account.Id, Name: "Long name devices", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))
	invitation, err := am.CreateDeviceInvitation(ctx, account.Id, "long-name-owner", strings.Repeat("n", 58), []string{group.ID}, "", "long-name-owner", false, 0)
	require.NoError(t, err)
	_, err = enrollPeer(am, invitation.Key, "long-device")
	require.ErrorContains(t, err, "253")
	require.Zero(t, storedEnrollment(t, am, invitation.Key).UsedTimes)
	_, err = am.Store.GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, "long-device")
	require.Error(t, err)
}

func TestEnrollmentDefaultAndExistingInvitationAfterRootRename(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	mgr := meshdomainmanager.NewManager(am.Store, am, am.permissionsManager)
	root, err := am.Store.GetAccountRootDomain(ctx, store.LockingStrengthNone, member.AccountID)
	require.NoError(t, err)
	group := &types.Group{ID: "renamed-root-devices", AccountID: member.AccountID, Name: "Root devices", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))
	invitation, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "laptop", []string{group.ID}, "", "owner", false, 0)
	require.NoError(t, err)
	preview, err := mgr.PreviewRootRename(ctx, member.AccountID, "owner", "corp.example")
	require.NoError(t, err)
	_, err = mgr.CommitRootRename(ctx, member.AccountID, "owner", "corp.example", preview.Revision)
	require.NoError(t, err)
	device, err := enrollPeer(am, invitation.Key, "pre-rename-invitation")
	require.NoError(t, err)
	require.Equal(t, root.ID, device.DomainID)
	suffix, err := am.GetDNSDomain(ctx, member.AccountID)
	require.NoError(t, err)
	require.Equal(t, "laptop.corp.example", device.FQDN(suffix))
	after, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", "fresh", []string{group.ID}, "", "owner", false, 0)
	require.NoError(t, err)
	require.Equal(t, root.ID, storedEnrollment(t, am, after.Key).DomainID)
	personalKey, err := am.CreateEnrollmentKey(ctx, member.AccountID, member.Id)
	require.NoError(t, err)
	personal, err := enrollPeer(am, personalKey.Key, "renamed-personal")
	require.NoError(t, err)
	require.Equal(t, root.ID, personal.DomainID)
	require.True(t, strings.HasSuffix(personal.FQDN(suffix), ".corp.example"))
}

func TestEnrollmentDomainDNSNamesInDelegatedViewsAfterRename(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	mgr := meshdomainmanager.NewManager(am.Store, am, am.permissionsManager)
	engineering, err := mgr.CreateDomain(ctx, member.AccountID, "owner", "", "engineering")
	require.NoError(t, err)
	build, err := mgr.CreateDomain(ctx, member.AccountID, "owner", engineering.ID, "build")
	require.NoError(t, err)
	_, err = mgr.CreateDomain(ctx, member.AccountID, "owner", "", "private")
	require.NoError(t, err)
	_, err = mgr.DelegateDomainAdmin(ctx, member.AccountID, "owner", engineering.ID, member.Id)
	require.NoError(t, err)
	preview, err := mgr.PreviewRootRename(ctx, member.AccountID, "owner", "corp.example")
	require.NoError(t, err)
	_, err = mgr.CommitRootRename(ctx, member.AccountID, "owner", "corp.example", preview.Revision)
	require.NoError(t, err)
	router := mux.NewRouter()
	karstapi.RegisterEndpoints(nil, am, am, nil, nil, nil, nil, nil, am, am.permissionsManager, mgr, nil, nil, "", nil, nil, nil, nil, am, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	req := httptest.NewRequest(http.MethodGet, "/karst/v1/domains", nil)
	req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: member.AccountID, UserId: member.Id})
	response := httptest.NewRecorder()
	router.ServeHTTP(response, req)
	require.Equal(t, http.StatusOK, response.Code, response.Body.String())
	var domains []struct {
		ID      string `json:"id"`
		DNSName string `json:"dns_name"`
		Path    string `json:"path"`
		Root    bool   `json:"is_root"`
	}
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &domains))
	require.Len(t, domains, 2, "a complete DNS name must not widen the visible domain tree")
	byID := make(map[string]string)
	for _, d := range domains {
		require.False(t, d.Root)
		byID[d.ID] = d.DNSName
	}
	require.Equal(t, "engineering.corp.example", byID[engineering.ID])
	require.Equal(t, "build.engineering.corp.example", byID[build.ID])
}

func TestEnrollmentRootHTTPProtectedLifecycle(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	root, err := am.Store.GetAccountRootDomain(ctx, store.LockingStrengthNone, member.AccountID)
	require.NoError(t, err)
	mgr := meshdomainmanager.NewManager(am.Store, am, am.permissionsManager)
	router := mux.NewRouter()
	karstapi.RegisterEndpoints(nil, am, am, nil, nil, nil, nil, nil, am, am.permissionsManager, mgr, nil, nil, "", nil, nil, nil, nil, am, nil, nil, nil, nil, nil, nil, nil, nil, nil, nil, router)
	for _, method := range []string{http.MethodDelete, http.MethodPut, http.MethodPatch} {
		req := httptest.NewRequest(method, "/karst/v1/domains/"+root.ID, strings.NewReader(`{"parent_id":"another-domain"}`))
		req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: member.AccountID, UserId: "owner"})
		response := httptest.NewRecorder()
		router.ServeHTTP(response, req)
		if method == http.MethodDelete {
			require.Equal(t, http.StatusPreconditionFailed, response.Code, response.Body.String())
		} else {
			require.Contains(t, []int{http.StatusNotFound, http.StatusMethodNotAllowed}, response.Code)
		}
	}
	after, err := am.Store.GetAccountRootDomain(ctx, store.LockingStrengthNone, member.AccountID)
	require.NoError(t, err)
	require.Equal(t, root.ID, after.ID)
	require.Empty(t, after.ParentID)
	require.Empty(t, after.Path)
	domains, err := am.Store.GetAccountDomains(ctx, store.LockingStrengthNone, member.AccountID)
	require.NoError(t, err)
	require.Len(t, domains, 1)
}

// Exercise invitation assignment across HTTP issuance and real control login.
// Reusable credentials must keep assigning the recipient after the first use.
func TestAssignedInvitationThroughControl(t *testing.T) {
	for _, reusable := range []bool{false, true} {
		t.Run(fmt.Sprintf("reusable=%t", reusable), func(t *testing.T) {
			am, user := enrollmentFixture(t)
			ctx := context.Background()
			group := &types.Group{ID: "assigned-invitation", AccountID: user.AccountID, Name: "Assigned", Issued: "api"}
			require.NoError(t, am.Store.CreateGroup(ctx, group))
			membershipGroup := &types.Group{ID: "membership-only", AccountID: user.AccountID, Name: "Membership only", Issued: "api"}
			require.NoError(t, am.Store.CreateGroup(ctx, membershipGroup))
			user.AutoGroups = []string{membershipGroup.ID}
			require.NoError(t, am.Store.SaveUser(ctx, user))
			nodes, err := karstnode.NewStore(am.Store.(*store.SqlStore).GetDB())
			require.NoError(t, err)
			router := mux.NewRouter()
			karstapi.RegisterEndpoints(nodes, am, am, nil, nil, nil, nil, nil, am, am.permissionsManager, nil, nil, nil, "", nil, nil, nil, nil, am, nil, nil, nil, nil, nil, nil, nil, nodes, nil, nil, router)
			body := fmt.Sprintf(`{"name":"assigned-device","groups":["assigned-invitation"],"for_user_id":%q,"reusable":%t,"usage_limit":2}`, user.Id, reusable)
			req := httptest.NewRequest(http.MethodPost, "/karst/v1/invitations", strings.NewReader(body))
			req = nbcontext.SetUserAuthInRequest(req, auth.UserAuth{AccountId: user.AccountID, UserId: "owner"})
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
			var grant struct {
				ID             string `json:"id"`
				Credential     string `json:"credential"`
				AssignedUserID string `json:"assigned_user_id"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &grant))
			require.Equal(t, user.Id, grant.AssignedUserID)
			assignees, err := nodes.InvitationAssignees([]string{grant.ID})
			require.NoError(t, err)
			require.Equal(t, user.Id, assignees[grant.ID])
			handler := karstcontrol.LoginHandler{Nodes: nodes, Accounts: am}
			for i := 0; i < 3; i++ {
				signer, err := karstidentity.Generate()
				require.NoError(t, err)
				kem, err := mlkem.GenerateKey1024()
				require.NoError(t, err)
				raw, err := pb.Marshal(&proto.KarstLoginRequest{SetupKey: grant.Credential, Meta: &proto.PeerSystemMeta{Hostname: fmt.Sprintf("device-%d", i)}, KemPublicKey: kem.EncapsulationKey().Bytes()})
				require.NoError(t, err)
				_, err = handler.Handle(ctx, nil, signer.Public(), raw)
				if i > 0 && (!reusable || i == 2) {
					require.Error(t, err, "usage limit must prevent another device")
					continue
				}
				require.NoError(t, err)
				peer, err := am.Store.GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, karstnode.Handle(signer.Public()))
				require.NoError(t, err)
				require.Equal(t, user.Id, peer.UserID)
				// peer.UserID above is ownership for display, copied from the
				// invitation's assignee -- never proof of an identity-provider
				// login (no JWT was ever presented: the login request above
				// carries only a setup key). Enabling either expiry here would
				// leave this device unable to reconnect once it trips, with no
				// way to log back in -- the console's own invitation UI
				// promises no IdP login is needed to enroll.
				require.False(t, peer.LoginExpirationEnabled, "an invitation-assigned peer has no way to log back in once this expires")
				require.False(t, peer.InactivityExpirationEnabled, "an invitation-assigned peer has no way to log back in once this expires")
				peerGroups, err := am.Store.GetPeerGroups(ctx, store.LockingStrengthNone, user.AccountID, peer.ID)
				require.NoError(t, err)
				groupIDs := make([]string, 0, len(peerGroups))
				for _, assigned := range peerGroups {
					groupIDs = append(groupIDs, assigned.ID)
				}
				require.Contains(t, groupIDs, group.ID, "invitation access groups must survive owner assignment")
				require.NotContains(t, groupIDs, membershipGroup.ID, "owner defaults must not expand invitation access")
				owner, err := nodes.EnrollmentOwner(grant.Credential)
				require.NoError(t, err)
				if reusable {
					require.Equal(t, user.Id, owner)
				} else {
					require.Empty(t, owner)
				}
			}
		})
	}
}

// A portal key's owner is copied onto the peer for ownership only: the device
// never had an identity-provider session, so a login expiry could never be
// renewed and would cut the device off a day after enrolling.
func TestPortalEnrollmentHasNoLoginExpiry(t *testing.T) {
	am, user := enrollmentFixture(t)
	key, err := am.CreateEnrollmentKey(context.Background(), user.AccountID, user.Id)
	require.NoError(t, err)
	device, err := enrollPeer(am, key.Key, "portal-device")
	require.NoError(t, err)
	require.Equal(t, user.Id, device.UserID)
	require.False(t, device.LoginExpirationEnabled)
	require.False(t, device.InactivityExpirationEnabled)
}

// A re-enrolling Karst client keeps its identity and presents a fresh
// invitation; that must renew an expired login instead of failing with
// "peer login has expired" until an administrator deletes the peer.
func TestExpiredPeerRenewsWithFreshInvitation(t *testing.T) {
	am, member := enrollmentFixture(t)
	ctx := context.Background()
	group := &types.Group{ID: "renewed-devices", AccountID: member.AccountID, Name: "Renewed devices", Issued: "api"}
	require.NoError(t, am.Store.CreateGroup(ctx, group))
	const identity = "renewed-device"
	login := func(secret, owner string) error {
		_, _, _, _, err := am.LoginPeer(ctx, types.PeerLogin{
			WireGuardPubKey: identity, SetupKey: secret, EnrollmentUserID: owner,
			Meta: nbpeer.PeerSystemMeta{Hostname: identity, GoOS: "darwin"},
		})
		return err
	}
	invite := func(name, assignee string) *types.SetupKey {
		key, err := am.CreateDeviceInvitation(ctx, member.AccountID, "owner", name, []string{group.ID}, "", assignee, false, 0)
		require.NoError(t, err)
		return key
	}
	stored := func() *nbpeer.Peer {
		p, err := am.Store.GetPeerByPeerPubKey(ctx, store.LockingStrengthNone, identity)
		require.NoError(t, err)
		return p
	}

	require.NoError(t, login(invite("laptop", member.Id).Key, member.Id))
	original := stored()
	require.Equal(t, member.Id, original.UserID)
	require.NoError(t, am.expireAndUpdatePeers(ctx, member.AccountID, []*nbpeer.Peer{original}, peerExpirationUserBlocked))
	require.ErrorIs(t, login("", ""), status.NewPeerLoginExpiredError())

	other := invite("someone-else", "owner")
	require.Error(t, login(other.Key, "owner"), "another user's invitation cannot renew this device")
	require.Zero(t, storedEnrollment(t, am, other.Key).UsedTimes)
	require.Error(t, login("not-a-real-setup-key", member.Id))
	require.True(t, stored().Status.LoginExpired)

	fresh := invite("laptop-again", member.Id)
	require.NoError(t, login(fresh.Key, member.Id))
	renewed := stored()
	require.Equal(t, original.ID, renewed.ID, "renewal keeps the existing peer")
	require.False(t, renewed.Status.LoginExpired)
	require.False(t, renewed.LoginExpirationEnabled)
	require.False(t, renewed.InactivityExpirationEnabled)
	require.Equal(t, 1, storedEnrollment(t, am, fresh.Key).UsedTimes)
	require.NoError(t, login("", ""), "ordinary reconnects work again")

	require.NoError(t, am.expireAndUpdatePeers(ctx, member.AccountID, []*nbpeer.Peer{renewed}, peerExpirationUserBlocked))
	require.Error(t, login(fresh.Key, member.Id), "a consumed invitation cannot renew twice")
}
