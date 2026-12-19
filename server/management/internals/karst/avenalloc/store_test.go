// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package avenalloc

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/netbirdio/netbird/management/internals/karst/infraconnections"
	"github.com/netbirdio/netbird/management/internals/karst/locationreg"
	"github.com/netbirdio/netbird/management/server/types"
)

type env struct {
	store        *Store
	db           *gorm.DB
	connectionID string
	groupID      string
}

func fixture(t *testing.T) env {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(fmt.Sprintf("file:%s?mode=memory&cache=shared", t.Name())), &gorm.Config{Logger: logger.Discard})
	require.NoError(t, err)
	sqlDB, err := db.DB()
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, sqlDB.Close()) })
	require.NoError(t, db.AutoMigrate(&infraconnections.Account{}, &infraconnections.Placement{}, &types.Group{}))
	store, err := NewStore(db)
	require.NoError(t, err)
	store.SetMaxConcurrentAllocations(100)
	connection := infraconnections.Account{ID: "conn-1", AccountID: "a", Type: infraconnections.TypeAWS, Mode: infraconnections.ModeReadWrite, Label: "aws"}
	require.NoError(t, db.Create(&connection).Error)
	// An EC2 placement in us-west-2 (ADR-0072): avens need EC2 capacity.
	require.NoError(t, db.Create(&infraconnections.Placement{ID: "pl-1", AccountID: "a", ConnectionID: "conn-1", Location: "us-west-2", Region: "us-west-2",
		ComputeType: "ec2", Ec2CapacityProvider: "karst-asg"}).Error)
	group := types.Group{ID: "everyone", AccountID: "a", Name: "Everyone"}
	require.NoError(t, db.Create(&group).Error)
	// cloudcatalog's own coordinates for us-west-2.
	require.NoError(t, db.Create(&locationreg.StoredLocation{AccountID: "a", ID: "loc-1", Lat: 45.8696, Lon: -119.6880, Label: "US West (Oregon)"}).Error)
	return env{store: store, db: db, connectionID: connection.ID, groupID: group.ID}
}

func (e env) draft() Allocation {
	return Allocation{
		Name:              "oregon",
		InfraConnectionID: e.connectionID,
		Location:          "us-west-2",
		ExitV4:            true,
		PermittedGroups:   []string{e.groupID},
		Image:             "ghcr.io/karst-net/karstd:v0.1.0",
	}
}

func scoped() context.Context { return WithAccount(context.Background(), "a") }

func TestCreateAssignsRequestedStateAndAnOwnGroupID(t *testing.T) {
	e := fixture(t)
	created, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)
	require.Equal(t, StateRequested, created.State)
	require.NotEmpty(t, created.GroupID, "the aven's group id is fixed before anything is created")
	require.NotEqual(t, created.ID, created.GroupID)
	require.EqualValues(t, 1, created.Revision)
}

func TestCreateRejectsInvalidRequests(t *testing.T) {
	e := fixture(t)
	for name, mutate := range map[string]func(*Allocation){
		"no capability":          func(a *Allocation) { a.ExitV4 = false },
		"no groups":              func(a *Allocation) { a.PermittedGroups = nil },
		"unknown group":          func(a *Allocation) { a.PermittedGroups = []string{"nope"} },
		"no image":               func(a *Allocation) { a.Image = "  " },
		"no name":                func(a *Allocation) { a.Name = "" },
		"unknown connection":     func(a *Allocation) { a.InfraConnectionID = "other" },
		"unauthorized location":  func(a *Allocation) { a.Location = "us-east-1" },
		"default route subnet":   func(a *Allocation) { a.Subnets = []string{"0.0.0.0/0"} },
		"host bits in subnet":    func(a *Allocation) { a.Subnets = []string{"10.1.2.3/16"} },
		"subnet is not a prefix": func(a *Allocation) { a.Subnets = []string{"10.1.2.3"} },
	} {
		t.Run(name, func(t *testing.T) {
			draft := e.draft()
			mutate(&draft)
			_, err := e.store.Create(scoped(), draft)
			require.ErrorIs(t, err, ErrInvalid)
		})
	}
	var count int64
	require.NoError(t, e.db.Model(&Allocation{}).Count(&count).Error)
	require.Zero(t, count, "a rejected request writes nothing")
}

func TestCreateNormalizesSubnetsAndAllowsSubnetOnly(t *testing.T) {
	e := fixture(t)
	draft := e.draft()
	draft.ExitV4 = false
	draft.Subnets = []string{" 10.20.0.0/16", "10.20.0.0/16", "fd00:1::/64"}
	created, err := e.store.Create(scoped(), draft)
	require.NoError(t, err)
	require.Equal(t, []string{"10.20.0.0/16", "fd00:1::/64"}, created.Subnets)
	prefixes := created.RoutePrefixes()
	require.Len(t, prefixes, 2)
}

func TestCreateEnforcesTheConcurrencyCeiling(t *testing.T) {
	e := fixture(t)
	e.store.SetMaxConcurrentAllocations(1)
	_, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)
	_, err = e.store.Create(scoped(), e.draft())
	require.ErrorIs(t, err, ErrInvalid)

	t.Run("unset", func(t *testing.T) {
		unset := fixture(t)
		unset.store.SetMaxConcurrentAllocations(0)
		_, err := unset.store.Create(scoped(), unset.draft())
		require.ErrorIs(t, err, ErrInvalid, "an unconfigured ceiling refuses, never allows unbounded instances")
	})
}

func TestTransitionIsCompareAndSetAndRecordsProgress(t *testing.T) {
	e := fixture(t)
	created, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)

	moved, err := e.store.Transition(scoped(), created.ID, created.Revision, StateRequested, StateProvisioning, Progress{EnrollKeyID: "k1", InstanceID: "i1"})
	require.NoError(t, err)
	require.Equal(t, "k1", moved.EnrollKeyID)
	require.Equal(t, "i1", moved.InstanceID)

	_, err = e.store.Transition(scoped(), created.ID, created.Revision, StateRequested, StateProvisioning, Progress{})
	require.ErrorIs(t, err, ErrExists, "a stale revision never applies")
	_, err = e.store.Transition(scoped(), created.ID, moved.Revision, StateProvisioning, StateReady, Progress{})
	require.ErrorIs(t, err, ErrInvalid, "routing cannot be skipped")

	failed, err := e.store.Transition(scoped(), created.ID, moved.Revision, StateProvisioning, StateFailed, Progress{Reason: "boom"})
	require.NoError(t, err)
	require.Equal(t, StateProvisioning, failed.FailedStep)
	require.Equal(t, "boom", failed.FailureReason)

	reread, err := e.store.Get(scoped(), created.ID)
	require.NoError(t, err)
	require.Equal(t, "i1", reread.InstanceID, "earlier progress survives a later transition")
}

func TestDeprovisionAndDeleteRules(t *testing.T) {
	e := fixture(t)
	created, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)
	_, err = e.store.RequestDeprovision(scoped(), created.ID, created.Revision)
	require.ErrorIs(t, err, ErrInvalid, "an in-flight allocation is not deprovisioned mid-step")

	moved, err := e.store.Transition(scoped(), created.ID, created.Revision, StateRequested, StateProvisioning, Progress{InstanceID: "i1"})
	require.NoError(t, err)
	require.ErrorIs(t, e.store.Delete(scoped(), created.ID, moved.Revision), ErrInvalid, "a row holding an instance cannot just be deleted")

	failed, err := e.store.Transition(scoped(), created.ID, moved.Revision, StateProvisioning, StateFailed, Progress{Reason: "x"})
	require.NoError(t, err)
	revoking, err := e.store.RequestDeprovision(scoped(), created.ID, failed.Revision)
	require.NoError(t, err)
	require.Equal(t, StateRevoking, revoking.State)

	fresh, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)
	require.NoError(t, e.store.Delete(scoped(), fresh.ID, fresh.Revision), "a never-started request deletes outright")
}

func TestCreateExpandsABareReleaseTagToTheKarstdImage(t *testing.T) {
	e := fixture(t)
	draft := e.draft()
	draft.Image = "v0.1.0-rc.63"
	created, err := e.store.Create(scoped(), draft)
	require.NoError(t, err)
	require.Equal(t, "ghcr.io/karst-net/karstd:v0.1.0-rc.63", created.Image)

	draft.Image = "registry.example/karstd@sha256:abc"
	created, err = e.store.Create(scoped(), draft)
	require.NoError(t, err)
	require.Equal(t, "registry.example/karstd@sha256:abc", created.Image, "a full reference is kept as given")
}

// ADR-0072: a request its connection has no placement for is refused at
// Create, before anything is persisted.
func TestCreateRefusesAnAvenItsConnectionCannotPlace(t *testing.T) {
	t.Run("a Fargate placement takes an aven", func(t *testing.T) {
		// #768: an aven is an EC2 instance of its own, whatever compute
		// type the placement's estavelles use.
		e := fixture(t)
		require.NoError(t, e.db.Model(&infraconnections.Placement{}).Where("id = ?", "pl-1").
			Updates(map[string]any{"compute_type": "fargate", "ec2_capacity_provider": ""}).Error)
		_, err := e.store.Create(scoped(), e.draft())
		require.NoError(t, err)
	})
	t.Run("no placement at the location", func(t *testing.T) {
		e := fixture(t)
		require.NoError(t, e.db.Model(&infraconnections.Placement{}).Where("id = ?", "pl-1").
			Update("location", "us-west-2-den-1").Error)
		_, err := e.store.Create(scoped(), e.draft())
		require.ErrorIs(t, err, ErrInvalid)
		require.ErrorContains(t, err, "no placement in us-west-2 (it launches in: us-west-2-den-1)")
		var count int64
		require.NoError(t, e.db.Model(&Allocation{}).Count(&count).Error)
		require.Zero(t, count, "nothing is persisted")
	})
	t.Run("a second placement at the location", func(t *testing.T) {
		e := fixture(t)
		require.NoError(t, e.db.Model(&infraconnections.Placement{}).Where("id = ?", "pl-1").
			Update("location", "us-west-2-den-1").Error)
		require.NoError(t, e.db.Create(&infraconnections.Placement{ID: "pl-2", AccountID: "a", ConnectionID: "conn-1", Location: "us-west-2", Region: "us-west-2",
			ComputeType: "ec2", Ec2CapacityProvider: "karst-asg"}).Error)
		_, err := e.store.Create(scoped(), e.draft())
		require.NoError(t, err)
	})
	t.Run("no placement at all", func(t *testing.T) {
		e := fixture(t)
		require.NoError(t, e.db.Where("1 = 1").Delete(&infraconnections.Placement{}).Error)
		_, err := e.store.Create(scoped(), e.draft())
		require.ErrorIs(t, err, ErrInvalid)
		require.ErrorContains(t, err, "no placement yet")
	})
}

func TestHasNonTerminalAllocationsAtIsPerLocation(t *testing.T) {
	e := fixture(t)
	_, err := e.store.Create(scoped(), e.draft())
	require.NoError(t, err)
	inUse, err := e.store.HasNonTerminalAllocationsAt(context.Background(), "a", e.connectionID, "us-west-2")
	require.NoError(t, err)
	require.True(t, inUse)
	inUse, err = e.store.HasNonTerminalAllocationsAt(context.Background(), "a", e.connectionID, "us-east-1")
	require.NoError(t, err)
	require.False(t, inUse)
}
