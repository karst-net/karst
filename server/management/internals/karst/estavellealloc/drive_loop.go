// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// The in-process reconciliation loop for ADR-0063's admin-triggered estavelle
// allocation -- replaces bins/karst-scaler/src/allocate_loop.rs's own
// poll loop (an external Rust binary, now removed) with a goroutine
// inside server/management itself. See ADR-0045's 2026-11-04 addendum and
// ADR-0063's own addendum for why: that external binary required manual,
// per-deployment setup (a locally built AWS-featured binary, a
// hand-written TOML config, an opt-in Nomad raw_exec task) nothing in the
// console flow ever told an administrator to do, so a requested
// allocation reached that state and simply stopped, with no signal why.
//
// ADR-0067 generalized the AWS-only half of this loop (previously
// awsdrive.go, calling the EC2 SDK by name) into infraprovision.Driver,
// so this file never names a cloud SDK call itself -- it drives whichever
// Driver infraconnections.Store.ActuationDriver returns for the
// allocation's own infrastructure connection, AWS or Nomad today.
package estavellealloc

import (
	"context"
	"errors"
	"fmt"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/estavelleservice"
	"github.com/netbirdio/netbird/management/internals/karst/infraconnections"
	"github.com/netbirdio/netbird/management/internals/karst/infraprovision"
	"github.com/netbirdio/netbird/management/internals/karst/roster"
)

// enrollMinter is MintEstavelleEnrollKey's own narrow shape -- the same
// method api/nodes.go's estavelle-enroll-tokens handler already calls
// through an identically narrow inline interface, satisfied by
// *server.DefaultAccountManager. Declared here, not imported from
// package server, so this package never depends on it and this loop
// never needs an HTTP/PAT round-trip to mint a token the Rust loop used
// to fetch over POST /estavelles/enroll-tokens.
type enrollMinter interface {
	MintEstavelleEnrollKey(ctx context.Context, accountID, poolID string, expiresIn time.Duration) (string, error)
}

// estavelleFinder is estavellereg.Store's own FindByTLSServerName -- the exact
// method api/estavelle_allocations.go's handleEstavelleAllocationGrant already
// calls through its own estavelleAllocationRegistry interface, narrowed
// identically here.
type estavelleFinder interface {
	FindByTLSServerName(ctx context.Context, tlsServerName string) (*estavellereg.StoredEstavelle, error)
}

// estavelleDeenroller is estavellereg.Store's own DeleteByTLSServerName -- issue
// #329's driver-teardown call, now made directly instead of through
// enroll::deenroll's HTTP round-trip -- and Delete, which a replacement's
// retiring step uses with the allocation's own recorded EstavelleID, so it
// does not depend on the driver still being able to name the old instance.
type estavelleDeenroller interface {
	DeleteByTLSServerName(ctx context.Context, tlsServerName string) error
	Delete(ctx context.Context, id string) error
}

// estavelleRetirer is estavellereg.Store's own SetRetiring (#682): a retiring
// Estavelle still serves, but nodes move their homes off it, and the change
// is pushed to the account's nodes at once.
type estavelleRetirer interface {
	SetRetiring(ctx context.Context, id string, retiring bool) error
}

// cutoverTracker is node.Store's netmap generation (#683): bumped after a
// change commits, and counted against the devices that have been sent it.
type cutoverTracker interface {
	BumpNetmapGeneration(ctx context.Context, accountID string) (uint64, error)
	CutoverProgress(ctx context.Context, handles []string, generation uint64) (reached, online int, err error)
}

// AccountDevices lists the device handles of every node in an account, the
// devices a change to the account's Estavelles reaches.
type AccountDevices func(ctx context.Context, accountID string) ([]string, error)

// DefaultReplaceConfirmDeadline is how long a replacement waits for the old
// instance's clients to leave and for its retirement to reach online devices
// before it stops the old instance anyway (ADR-0080): a device that is
// asleep or gone must not hold a replacement open for ever. Whoever is left
// is reported, and moves on the retirement notice or its own failure
// handling.
const DefaultReplaceConfirmDeadline = 10 * time.Minute

// estavelleTelemetryReader is estavellereg.Store's own LatestTelemetry --
// issue #560's "admitting" check needs more than TLSServerName resolving
// and a registry row existing (grantStep already shows that much is not
// proof the relay is actually up): a fresh self-report is proof the
// instance booted, enrolled, and ran at least one telemetry cycle, the
// same distinction api/nodes.go's healthFor already draws between
// "registered" and "confirmed."
type estavelleTelemetryReader interface {
	LatestTelemetry(ctx context.Context, id string) (*estavellereg.EstavelleTelemetryRecord, error)
}

// estavelleGrantStore is estavelleservice.Store's own Create/Delete -- the exact
// transactional path ADR-0063 requires granting/revoking go through, not
// a second one -- plus Retarget, the replacement cutover's move of an
// allocation's grant onto its new Estavelle. Create/Delete are narrowed
// identically to api/estavelle_allocations.go's own
// estavelleAllocationGrantStore.
type estavelleGrantStore interface {
	Create(context.Context, estavelleservice.Service) (*estavelleservice.Service, error)
	Delete(context.Context, string) error
	Retarget(ctx context.Context, id, interimID, targetPonorID string) error
}

// estavelleProber is estavelleprobe.Prober, narrowed: it confirms from
// outside a replacement's host that a client really can connect through it
// (ADR-0080, #686), and owns the roster admission its probe identity needs.
type estavelleProber interface {
	Admit(ctx context.Context, estavelleID string, until time.Time) error
	Revoke(ctx context.Context, estavelleID string) error
	Probe(ctx context.Context, estavelle estavellereg.StoredEstavelle) error
}

// probeAdmissionMargin is how long past replaceAdmittingTimeout the probe
// identity may stay on a replacement's roster, as a ceiling for the case
// where nothing gets to revoke it (control stopping mid-replacement).
const probeAdmissionMargin = 5 * time.Minute

// errNoProber is why a replacement is never admitted without a prober.
var errNoProber = errors.New("no external probe is configured, so no replacement can be confirmed reachable")

// infraConnections is infraconnections.Store's own ActuationDriver
// (ADR-0067) -- narrowed to exactly what this loop needs to actuate
// against a connection, so this package depends on infraconnections.Store's
// method set, not its storage internals.
type infraConnections interface {
	ActuationDriver(ctx context.Context, id, location string) (infraprovision.Driver, error)
}

// enrollTokenExpiry bounds how long the token minted for a newly created
// instance stays usable -- the boot window between Create returning and
// that instance's own `karst-estavelle enroll` redeeming it, not an
// operator-facing window. Mirrors server.defaultEstavelleEnrollKeyExpiry's own
// value; that constant is unexported, so this package keeps its own copy
// rather than reaching into package server for it.
const enrollTokenExpiry = 10 * time.Minute

// replacementTelemetryFreshWindow mirrors api/nodes.go's own
// relayTelemetryFreshWindow (unexported there, so duplicated here rather
// than imported -- the two packages have no reason to share a dependency
// for one constant): a telemetry report inside this window is this
// package's own proof an instance is genuinely admitting, not just
// registered.
const replacementTelemetryFreshWindow = 3 * time.Minute

// replaceAdmittingTimeout bounds the whole "wait for the replacement to be
// admitting" step (issue #560's own failure-handling requirement: never
// drain the old instance if the new one never comes up). Generous against
// a real cloud boot plus the replacement's own first telemetry report
// (bins/karst-relay's default report interval is 60s) and the roster
// producer's 25s rewrite cycle (roster.DefaultInterval) both docs/
// estavelle-services.md and roster.go already document -- long past either
// figure, not tuned to them closely, since a slow real boot should not be
// mistaken for a stuck one.
const replaceAdmittingTimeout = 10 * time.Minute

// AllocateDeps bundles everything RunAllocateWorker needs beyond the
// Store and the tick interval -- one struct instead of several
// positional parameters, since every field here is a long-lived
// dependency wired once at boot (internals/karst/bootstrap), not a
// per-call argument.
type AllocateDeps struct {
	InfraConnections infraConnections
	Enroll           enrollMinter
	Estavelles       estavelleFinder
	Deenroll         estavelleDeenroller
	Grants           estavelleGrantStore
	// Telemetry backs the "admitting" check a zero-downtime replacement's
	// own admitting step needs (issue #560) -- see estavelleTelemetryReader's
	// own doc comment for why TLSServerName/FindByTLSServerName alone are
	// not enough here, unlike the original provisioning path's grantStep.
	Telemetry estavelleTelemetryReader
	// Probe is the external connection check that admits a replacement
	// (#686). Nil admits no replacement: being registered and reporting
	// does not show that clients can reach an instance.
	Probe estavelleProber
	// Retiring marks a replacement's old Estavelle retiring (ADR-0080).
	// Nil fails a replacement at its advertising step rather than stopping
	// an old instance its clients were never told to leave.
	Retiring estavelleRetirer
	// Cutover and Devices confirm that the retirement reached the account's
	// online devices. With either nil that half is never confirmed, and a
	// replacement waits out its whole ConfirmDeadline.
	Cutover cutoverTracker
	Devices AccountDevices
	// ConfirmDeadline bounds a replacement's confirming step. Zero means
	// DefaultReplaceConfirmDeadline.
	ConfirmDeadline time.Duration
	// ControlAPIBase is the management server's own externally-reachable
	// API base URL, embedded in every created instance's enroll bundle so
	// karst-estavelle enroll knows where to call back -- the Rust loop's own
	// AllocateConfig.control_api_base, now an operator-configured value
	// (KARST_RELAY_ALLOCATE_CONTROL_API_BASE) threaded down from
	// cmd/karst-control/main.go the same way KARST_SCALER_ADVISOR_URL
	// already is. Empty fails every requested allocation closed, with a
	// clear reason, rather than creating an instance that can never
	// enroll.
	ControlAPIBase string
	// ControlAPICACertPEM is an optional, additional trust anchor (PEM
	// text) for every created instance's own enroll call to
	// ControlAPIBase -- KARST_RELAY_ALLOCATE_CONTROL_API_CA_PEM, threaded
	// down the same way ControlAPIBase is. Empty (every deployment behind
	// a publicly-issued certificate) means unchanged behavior from before
	// this field existed.
	ControlAPICACertPEM string
}

// RunAllocateWorker drives every pending ADR-0063 estavelle allocation,
// across every account, forward by exactly one step per tick. Started
// once, unconditionally, at boot (internals/karst/bootstrap) -- no
// feature flag, the same always-on posture control/estavelle/console already
// have in the Nomad jobspec, replacing the opt-in `scaler_allocate_enabled`
// var this loop's external predecessor needed.
func RunAllocateWorker(ctx context.Context, store *Store, deps AllocateDeps, interval time.Duration, onError func(error)) {
	tick := func() {
		if err := allocateTick(ctx, store, deps); err != nil {
			onError(err)
		}
		// Replacements drive after the main pass, same ticker, same
		// synchronous-not-concurrent discipline -- a replacement only ever
		// touches a StateReady allocation's side-channel fields, so it
		// never contends with the main pass's own CAS writes on the same
		// row.
		if err := replacementTick(ctx, store, deps); err != nil {
			onError(err)
		}
	}
	tick()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Synchronous, deliberately: a Driver's Create/Drain/Destroy
			// are slow, side-effecting calls, so a tick that outlasts
			// interval must never run concurrently with the next one --
			// calling tick() inline, rather than `go tick()`, makes that
			// structural. time.Ticker drops a tick instead of queuing one
			// while the previous send on ticker.C is still unread, so a
			// slow tick simply delays the next one rather than
			// overlapping it.
			tick()
		}
	}
}

// scopedContexts carries one allocation's account scoped four different
// ways -- estavellealloc's own WithAccount plus infraconnections'/estavellereg'/
// estavelleservice's, each package's own unexported context key, the same
// fan-out api/estavelle_allocations.go's own `handle` func already builds
// per request (allocCtx/registryCtx/serviceCtx), just once per allocation
// per tick instead of once per HTTP call.
type scopedContexts struct {
	alloc     context.Context
	infra     context.Context
	estavelle context.Context
	grant     context.Context
}

func allocateTick(ctx context.Context, store *Store, deps AllocateDeps) error {
	pending, err := store.PendingAcrossAccounts(ctx)
	if err != nil {
		return err
	}
	for _, allocation := range pending {
		scoped := scopedContexts{
			alloc:     WithAccount(ctx, allocation.AccountID),
			infra:     infraconnections.WithAccount(ctx, allocation.AccountID),
			estavelle: estavellereg.WithAccount(ctx, allocation.AccountID),
			grant:     estavelleservice.WithAccount(estavelleservice.WithActor(ctx, "estavelle-allocation"), allocation.AccountID),
		}
		if err := driveOne(scoped, store, deps, allocation); err != nil {
			log.WithError(err).WithField("allocation_id", allocation.ID).Error("karst: estavelle allocation: drive step failed")
		}
	}
	return nil
}

func driveOne(ctx scopedContexts, store *Store, deps AllocateDeps, allocation Allocation) error {
	switch allocation.State {
	case StateRequested:
		return provisionStep(ctx, store, deps, allocation)
	case StateProvisioning, StateGranting:
		return grantStep(ctx, store, deps, allocation)
	case StateRevoking:
		return revokeStep(ctx, store, deps, allocation)
	case StateDeprovisioning:
		return deprovisionStep(ctx, store, deps, allocation)
	default:
		// ready/failed/deprovisioned never appear here: PendingAcrossAccounts
		// (store.go) already filters to the five in-flight states.
		return fmt.Errorf("allocation %s: unrecognized state %q", allocation.ID, allocation.State)
	}
}

// provisionStep calls the allocation's own Driver.Create, which looks for
// an already-live instance under this allocation's own correlation first
// (a retry after a crash between a previous successful Create and this
// function's own Transition call landing) before provisioning a new one.
// RunningImage is already populated at this point if the console's
// allocation request named one (Store.Create) -- empty just means "use
// the connection's own launch default," passed through unchanged.
func provisionStep(ctx scopedContexts, store *Store, deps AllocateDeps, allocation Allocation) error {
	driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
	if err != nil {
		return failAllocation(ctx.alloc, store, allocation, StateRequested, err)
	}
	if deps.ControlAPIBase == "" {
		return failAllocation(ctx.alloc, store, allocation, StateRequested,
			errors.New("KARST_RELAY_ALLOCATE_CONTROL_API_BASE is not configured"))
	}
	token, err := deps.Enroll.MintEstavelleEnrollKey(ctx.alloc, allocation.AccountID, allocation.ID, enrollTokenExpiry)
	if err != nil {
		return failAllocation(ctx.alloc, store, allocation, StateRequested, err)
	}
	instance, err := driver.Create(ctx.infra, allocation.ID, infraprovision.CreateRequest{
		ControlAPIBase:      deps.ControlAPIBase,
		ControlAPICACertPEM: deps.ControlAPICACertPEM,
		Token:               token,
		Image:               allocation.RunningImage,
	})
	if err != nil {
		return failAllocation(ctx.alloc, store, allocation, StateRequested, err)
	}
	_, err = store.Transition(ctx.alloc, allocation.ID, allocation.Revision, StateRequested, StateProvisioning, "", instance.ID, "")
	return err
}

// grantStep is allocate_loop.rs::grant plus the server-side half
// handleEstavelleAllocationGrant already performed in-process, now one
// function instead of an HTTP round trip between them. Reached from both
// StateProvisioning (first attempt) and StateGranting (a resumed one
// after this loop itself restarted) -- the Driver's own TLSServerName is
// re-read every time, never cached in this process, for the same
// restart-survival reason.
func grantStep(ctx scopedContexts, store *Store, deps AllocateDeps, allocation Allocation) error {
	driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
	if err != nil {
		return failAllocation(ctx.alloc, store, allocation, allocation.State, err)
	}
	name, err := driver.TLSServerName(ctx.infra, allocation.InstanceID)
	if err != nil {
		return failAllocation(ctx.alloc, store, allocation, allocation.State, err)
	}
	if name == "" {
		// The instance exists but has not finished announcing its own
		// correlation label yet (should be near-instantaneous after
		// Create, but a provider's own eventual-consistency window on a
		// just-created resource is real) -- not a failure, retry next
		// tick.
		return nil
	}
	estavelle, err := deps.Estavelles.FindByTLSServerName(ctx.estavelle, name)
	if err != nil {
		if errors.Is(err, estavellereg.ErrNotFound) {
			return nil // not registered yet -- not a failure, retry next tick
		}
		return failAllocation(ctx.alloc, store, allocation, allocation.State, err)
	}
	current := allocation
	if current.State == StateProvisioning {
		updated, err := store.Transition(ctx.alloc, current.ID, current.Revision, StateProvisioning, StateGranting, "", "", "")
		if err != nil {
			return err
		}
		current = *updated
	}
	service := estavelleservice.Service{
		ID:            current.ID,
		PonorID:       estavelle.ID,
		AccessManaged: true,
		AllowedGroups: current.PermittedGroups,
		ExitIPv4:      current.EgressV4,
		ExitIPv6:      current.EgressV6,
	}
	// ErrExists means a previous attempt's Create already landed and only
	// the Transition below crashed or timed out -- resuming forward is
	// correct, not a real failure, same as handleEstavelleAllocationGrant.
	if _, err := deps.Grants.Create(ctx.grant, service); err != nil && !errors.Is(err, estavelleservice.ErrExists) {
		return failAllocation(ctx.alloc, store, current, StateGranting, err)
	}
	_, err = store.Transition(ctx.alloc, current.ID, current.Revision, StateGranting, StateReady, "", "", estavelle.ID)
	return err
}

// revokeStep withdraws the grant estavelleservice.Store holds, then moves the
// allocation into deprovisioning -- ADR-0063's reversed teardown order's
// first half, the same call handleEstavelleAllocationRevoke already made
// in-process.
func revokeStep(ctx scopedContexts, store *Store, deps AllocateDeps, allocation Allocation) error {
	if err := deps.Grants.Delete(ctx.grant, allocation.ID); err != nil && !errors.Is(err, estavelleservice.ErrNotFound) {
		return failAllocation(ctx.alloc, store, allocation, StateRevoking, err)
	}
	_, err := store.Transition(ctx.alloc, allocation.ID, allocation.Revision, StateRevoking, StateDeprovisioning, "", "", "")
	return err
}

// deprovisionStep drains then destroys the instance, deenrolling its
// estavellereg row by the same correlation label grantStep already relied
// on -- the grant was already withdrawn by revokeStep above, before this
// ever runs, so nothing here can leave an access grant pointing at
// compute the system believes torn down. Idempotent once nothing is left
// to destroy (InstanceID already empty, or the Driver reports it already
// gone). An allocation being forgotten (RequestForget, #771) skips the
// driver altogether and deenrolls its estavelle by recorded ID.
func deprovisionStep(ctx scopedContexts, store *Store, deps AllocateDeps, allocation Allocation) error {
	if allocation.CloudTeardownSkipped {
		if allocation.EstavelleID != "" {
			if err := deps.Deenroll.Delete(ctx.estavelle, allocation.EstavelleID); err != nil && !errors.Is(err, estavellereg.ErrNotFound) {
				return failAllocation(ctx.alloc, store, allocation, StateDeprovisioning, err)
			}
		}
		_, err := store.Transition(ctx.alloc, allocation.ID, allocation.Revision, StateDeprovisioning, StateDeprovisioned, "estavelle deenrolled; cloud teardown skipped, so any instance still in the cloud is untracked", "", "")
		return err
	}
	if allocation.InstanceID == "" {
		_, err := store.Transition(ctx.alloc, allocation.ID, allocation.Revision, StateDeprovisioning, StateDeprovisioned, "", "", "")
		return err
	}
	driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
	if err != nil {
		return failAllocation(ctx.alloc, store, allocation, StateDeprovisioning, err)
	}
	if err := driver.Drain(ctx.infra, allocation.InstanceID); err != nil {
		return failAllocation(ctx.alloc, store, allocation, StateDeprovisioning, err)
	}
	tlsServerName, err := driver.Destroy(ctx.infra, allocation.InstanceID)
	stillDeleting := errors.Is(err, infraprovision.ErrStillDeleting)
	if err != nil && (!stillDeleting || time.Since(allocation.UpdatedAt) > infraprovision.DeletionTimeout) {
		return failAllocation(ctx.alloc, store, allocation, StateDeprovisioning, err)
	}
	// Deenrolled even while the deletion is still under way: a retry made
	// mid-deletion may no longer be able to read the name (GitHub issue
	// #611), and the instance is going regardless.
	if tlsServerName != "" {
		if err := deps.Deenroll.DeleteByTLSServerName(ctx.estavelle, tlsServerName); err != nil && !errors.Is(err, estavellereg.ErrNotFound) {
			return failAllocation(ctx.alloc, store, allocation, StateDeprovisioning, err)
		}
	}
	if stillDeleting {
		log.WithField("allocation_id", allocation.ID).Infof("karst: estavelle allocation: %v; checking again next tick", err)
		return nil
	}
	_, err = store.Transition(ctx.alloc, allocation.ID, allocation.Revision, StateDeprovisioning, StateDeprovisioned, "", "", "")
	return err
}

// failAllocation transitions allocation to StateFailed, recording cause's
// message as the reason, and returns cause itself -- not any secondary
// error recording the transition -- since that is what the tick loop
// logs and what matters to an operator reading it.
func failAllocation(ctx context.Context, store *Store, allocation Allocation, from string, cause error) error {
	if _, err := store.Transition(ctx, allocation.ID, allocation.Revision, from, StateFailed, cause.Error(), "", ""); err != nil {
		log.WithError(err).WithField("allocation_id", allocation.ID).
			Error("karst: estavelle allocation: failed, and recording that failure also failed")
	}
	return cause
}

// replacementCorrelation is the Create correlation tag a replacement's new
// instance is provisioned under (issue #560) -- deliberately distinct from
// the ID the instance of record was created under, so a Driver's own
// crash-safe "already live" lookup (awsdriver's describeLiveInstanceByPool,
// nomaddriver's describeLiveByAllocation, the GCP/Azure/Kubernetes name
// lookups) never finds the still-running *old* instance and mistakes it
// for an already-created replacement. RequestReplace stores a fresh one per
// replacement (issue #724): one shared by every replacement would be found
// on the instance the previous replacement left behind, and it must be a
// valid name part for every driver (a VM, instance or pod name). It is
// stable across ticks for the same in-flight replacement. A replacement
// requested before the ID was stored keeps the one it started with.
func replacementCorrelation(allocation Allocation) string {
	if allocation.ReplacementCorrelationID != "" {
		return allocation.ReplacementCorrelationID
	}
	return allocation.ID + "/replace"
}

// replacementGrantID names the interim grant that scopes a replacement
// instance's Estavelle while the old one still holds the allocation's own
// grant (estavelleservice allows one service per Estavelle). Without it the
// new Estavelle has no BackendAccess row at all, which AllowedOnRelay treats
// as unmanaged: open to every account's devices.
func replacementGrantID(allocationID string) string {
	return allocationID + "-replace"
}

// replacementTick drives every StateReady allocation with a non-failed,
// non-empty ReplacementState forward by exactly one step -- the
// replacement analog of allocateTick, run from the same ticker
// (RunAllocateWorker) right after the main pass.
func replacementTick(ctx context.Context, store *Store, deps AllocateDeps) error {
	pending, err := store.PendingReplacementsAcrossAccounts(ctx)
	if err != nil {
		return err
	}
	for _, allocation := range pending {
		scoped := scopedContexts{
			alloc:     WithAccount(ctx, allocation.AccountID),
			infra:     infraconnections.WithAccount(ctx, allocation.AccountID),
			estavelle: estavellereg.WithAccount(ctx, allocation.AccountID),
			grant:     estavelleservice.WithAccount(estavelleservice.WithActor(ctx, "estavelle-allocation"), allocation.AccountID),
		}
		if err := driveReplacement(scoped, store, deps, allocation); err != nil {
			log.WithError(err).WithField("allocation_id", allocation.ID).Error("karst: estavelle allocation: replacement drive step failed")
		}
	}
	return nil
}

func driveReplacement(ctx scopedContexts, store *Store, deps AllocateDeps, allocation Allocation) error {
	switch allocation.ReplacementState {
	case ReplacementStateProvisioning:
		return replaceProvisionStep(ctx, store, deps, allocation)
	case ReplacementStateAdmitting:
		return replaceAdmitStep(ctx, store, deps, allocation)
	case ReplacementStateAdvertising:
		return replaceAdvertiseStep(ctx, store, deps, allocation)
	case ReplacementStateConfirming:
		return replaceConfirmStep(ctx, store, deps, allocation)
	case ReplacementStateRetiring, ReplacementStateDraining:
		return replaceRetireStep(ctx, store, deps, allocation)
	case ReplacementStateDestroying:
		return replaceDestroyStep(ctx, store, deps, allocation)
	default:
		// "failed" never appears here: PendingReplacementsAcrossAccounts
		// already excludes it.
		return fmt.Errorf("allocation %s: unrecognized replacement state %q", allocation.ID, allocation.ReplacementState)
	}
}

// replaceProvisionStep creates the new instance at DesiredImage, under
// replacementCorrelation rather than the allocation's own ID -- see that
// helper's own doc comment. The old instance (allocation.InstanceID) is
// never touched here.
func replaceProvisionStep(ctx scopedContexts, store *Store, deps AllocateDeps, allocation Allocation) error {
	driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, ReplacementStateProvisioning, err)
	}
	if deps.ControlAPIBase == "" {
		return failReplacement(ctx.alloc, store, allocation, ReplacementStateProvisioning,
			errors.New("KARST_RELAY_ALLOCATE_CONTROL_API_BASE is not configured"))
	}
	correlationID := replacementCorrelation(allocation)
	token, err := deps.Enroll.MintEstavelleEnrollKey(ctx.alloc, allocation.AccountID, correlationID, enrollTokenExpiry)
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, ReplacementStateProvisioning, err)
	}
	instance, err := driver.Create(ctx.infra, correlationID, infraprovision.CreateRequest{
		ControlAPIBase:      deps.ControlAPIBase,
		ControlAPICACertPEM: deps.ControlAPICACertPEM,
		Token:               token,
		Image:               allocation.DesiredImage,
	})
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, ReplacementStateProvisioning, err)
	}
	_, err = store.TransitionReplacement(ctx.alloc, allocation.ID, allocation.Revision, ReplacementStateProvisioning, ReplacementStateAdmitting, instance.ID)
	return err
}

// replacementIsAdmitting is the "more than TLSServerName resolving" check
// estavelleTelemetryReader's own doc comment describes: registered, AND a
// fresh self-report (proof it actually booted and ran), AND at least one
// full roster.DefaultInterval since this replacement entered the admitting
// step -- an explicit, checked margin for the control-plane's roster
// producer to have picked up the new registration at least once, rather
// than relying on the fresh-telemetry window to imply it incidentally --
// AND, last, a real client connection from outside its host (#686): TLS as
// a client validates it, the signed Ponor handshake checked against the
// registered identity_key, and a Ping answered.
//
// A probe that fails is not an error: like every other check here it is
// retried each tick until replaceAdmittingTimeout, and probeErr carries the
// last reason so the timeout can say why.
func replacementIsAdmitting(ctx scopedContexts, deps AllocateDeps, driver infraprovision.Driver, allocation Allocation) (admitting bool, probeErr error, err error) {
	estavelle, err := replacementEstavelle(ctx, deps, driver, allocation)
	if err != nil || estavelle == nil {
		return false, nil, err // not booted or not registered yet -- retry later
	}
	if deps.Probe == nil {
		return false, errNoProber, nil
	}
	// The probe identity joins this Estavelle's roster now, so that by the
	// time the checks below pass, its roster pull has picked it up.
	until := allocation.ReplacementUpdatedAt.Add(replaceAdmittingTimeout + probeAdmissionMargin)
	if err := deps.Probe.Admit(ctx.estavelle, estavelle.ID, until); err != nil {
		return false, err, nil
	}
	if deps.Telemetry == nil {
		return false, nil, nil
	}
	record, err := deps.Telemetry.LatestTelemetry(ctx.estavelle, estavelle.ID)
	if err != nil {
		return false, nil, err
	}
	if record == nil || time.Since(record.ReportedAt) > replacementTelemetryFreshWindow {
		return false, nil, nil // registered, but never (or no longer) self-reporting
	}
	if time.Since(allocation.ReplacementUpdatedAt) < roster.DefaultInterval {
		return false, nil, nil // give the roster producer's own cycle time to pick this up
	}
	if err := deps.Probe.Probe(ctx.estavelle, *estavelle); err != nil {
		log.WithError(err).WithField("allocation_id", allocation.ID).Debug("karst: estavelle allocation: replacement probe failed; retrying")
		return false, err, nil
	}
	return true, nil, nil
}

// replacementEstavelle is the replacement instance's registry entry, or nil
// while it has not booted or registered.
func replacementEstavelle(ctx scopedContexts, deps AllocateDeps, driver infraprovision.Driver, allocation Allocation) (*estavellereg.StoredEstavelle, error) {
	name, err := driver.TLSServerName(ctx.infra, allocation.ReplacementInstanceID)
	if err != nil || name == "" {
		return nil, err
	}
	estavelle, err := deps.Estavelles.FindByTLSServerName(ctx.estavelle, name)
	if errors.Is(err, estavellereg.ErrNotFound) {
		return nil, nil
	}
	return estavelle, err
}

// revokeProbe takes the probe identity off the replacement's roster once
// its admission is decided either way. Best effort: the admission expires
// by itself regardless.
func revokeProbe(ctx scopedContexts, deps AllocateDeps, driver infraprovision.Driver, allocation Allocation) {
	if deps.Probe == nil {
		return
	}
	estavelle, err := replacementEstavelle(ctx, deps, driver, allocation)
	if err == nil && estavelle != nil {
		err = deps.Probe.Revoke(ctx.estavelle, estavelle.ID)
	}
	if err != nil {
		log.WithError(err).WithField("allocation_id", allocation.ID).Warn("karst: estavelle allocation: removing the probe from the replacement's roster failed; it expires by itself")
	}
}

// grantReplacement scopes the replacement's Estavelle to the allocation's
// permitted groups under replacementGrantID, as soon as it is registered and
// the grant store will accept it (it needs the Estavelle's own live
// admission lease, which its first roster pull writes). It reports false,
// with the store's error if any, until the grant exists; replaceAdmitStep
// never treats a replacement as admitting before that, so no client is
// moved onto an Estavelle whose roster is not scoped.
//
// The interim grant carries no exit settings: those belong to the
// allocation's own grant and move with it at cutover (Retarget). Copying
// them here would offer a second, distinct exit route for the same Aven
// for as long as the replacement runs.
func grantReplacement(ctx scopedContexts, deps AllocateDeps, driver infraprovision.Driver, allocation Allocation) (bool, error) {
	name, err := driver.TLSServerName(ctx.infra, allocation.ReplacementInstanceID)
	if err != nil || name == "" {
		return false, err
	}
	estavelle, err := deps.Estavelles.FindByTLSServerName(ctx.estavelle, name)
	if err != nil {
		if errors.Is(err, estavellereg.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	_, err = deps.Grants.Create(ctx.grant, estavelleservice.Service{
		ID:            replacementGrantID(allocation.ID),
		PonorID:       estavelle.ID,
		AccessManaged: true,
		AllowedGroups: allocation.PermittedGroups,
	})
	if err != nil && !errors.Is(err, estavelleservice.ErrExists) {
		return false, err
	}
	return true, nil
}

// replaceAdmitStep waits for the new instance to be admitting (not just
// registered -- see replacementIsAdmitting), bounded by
// replaceAdmittingTimeout. A timeout cleans up the half-created
// replacement instance best-effort and fails the replacement without ever
// touching the old instance -- the issue's own explicit failure-handling
// requirement.
func replaceAdmitStep(ctx scopedContexts, store *Store, deps AllocateDeps, allocation Allocation) error {
	driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, ReplacementStateAdmitting, err)
	}
	granted, grantErr := grantReplacement(ctx, deps, driver, allocation)
	admitting := false
	var probeErr error
	if granted {
		admitting, probeErr, err = replacementIsAdmitting(ctx, deps, driver, allocation)
		if err != nil {
			return failReplacement(ctx.alloc, store, allocation, ReplacementStateAdmitting, err)
		}
	}
	if admitting {
		revokeProbe(ctx, deps, driver, allocation)
		_, err = store.TransitionReplacement(ctx.alloc, allocation.ID, allocation.Revision, ReplacementStateAdmitting, ReplacementStateAdvertising, "")
		return err
	}
	if time.Since(allocation.ReplacementUpdatedAt) <= replaceAdmittingTimeout {
		return nil // not admitting yet -- retry next tick
	}
	cause := fmt.Errorf("replacement instance never became admitting within %s", replaceAdmittingTimeout)
	if grantErr != nil {
		cause = fmt.Errorf("%w (last grant error: %v)", cause, grantErr)
	}
	if probeErr != nil {
		cause = fmt.Errorf("%w (no client connection through it succeeded: %v)", cause, probeErr)
	}
	revokeProbe(ctx, deps, driver, allocation)
	if err := deps.Grants.Delete(ctx.grant, replacementGrantID(allocation.ID)); err != nil && !errors.Is(err, estavelleservice.ErrNotFound) {
		log.WithError(err).WithField("allocation_id", allocation.ID).Warn("karst: estavelle allocation: replacement cleanup: interim grant removal failed")
	}
	if allocation.ReplacementInstanceID != "" {
		if err := driver.Drain(ctx.infra, allocation.ReplacementInstanceID); err != nil {
			log.WithError(err).WithField("allocation_id", allocation.ID).Warn("karst: estavelle allocation: replacement cleanup: drain failed")
		}
		if _, err := driver.Destroy(ctx.infra, allocation.ReplacementInstanceID); err != nil {
			log.WithError(err).WithField("allocation_id", allocation.ID).Warn("karst: estavelle allocation: replacement cleanup: destroy failed")
		}
	}
	return failReplacement(ctx.alloc, store, allocation, ReplacementStateAdmitting, cause)
}

// replaceAdvertiseStep marks the old Estavelle retiring, which pushes the
// change to the account's nodes: each moves its home to the new instance,
// which is already admitting, before the old one goes (ADR-0080). It then
// records the account's netmap generation, bumped here, after the change
// committed, so that a device at that generation or later was sent a netmap
// saying the old instance is retiring. Reading the push's own bump instead
// would race it: the push is coalesced and bumps on a timer.
//
// Safe to run again: marking an Estavelle retiring twice changes nothing,
// and a second bump only raises the bar to a generation the push still
// reaches.
func replaceAdvertiseStep(ctx scopedContexts, store *Store, deps AllocateDeps, allocation Allocation) error {
	if deps.Retiring == nil {
		return failReplacement(ctx.alloc, store, allocation, ReplacementStateAdvertising,
			errors.New("no way to mark the previous instance retiring is configured, so its clients cannot be moved first"))
	}
	if allocation.EstavelleID != "" {
		err := deps.Retiring.SetRetiring(ctx.estavelle, allocation.EstavelleID, true)
		if err != nil && !errors.Is(err, estavellereg.ErrNotFound) {
			return failReplacement(ctx.alloc, store, allocation, ReplacementStateAdvertising, err)
		}
	}
	var generation uint64
	if deps.Cutover != nil {
		var err error
		generation, err = deps.Cutover.BumpNetmapGeneration(ctx.alloc, allocation.AccountID)
		if err != nil {
			return failReplacement(ctx.alloc, store, allocation, ReplacementStateAdvertising, err)
		}
	}
	if err := store.RecordReplacementProgress(ctx.alloc, allocation.ID, ReplacementStateAdvertising, ReplacementProgress{AdvertGeneration: &generation}); err != nil {
		return err
	}
	_, err := store.TransitionReplacement(ctx.alloc, allocation.ID, allocation.Revision, ReplacementStateAdvertising, ReplacementStateConfirming, "")
	return err
}

// replaceConfirmStep waits until the old instance reports no clients, in a
// telemetry report made since this step began, and every online device in
// the account has been sent the retirement, or until the confirm deadline
// passes. Either way it then moves on to retiring: a straggler is reported
// (in the allocation's progress fields and the log), never waited for
// without end. A reading that fails is not a failure of the replacement:
// the deadline still bounds the wait.
func replaceConfirmStep(ctx scopedContexts, store *Store, deps AllocateDeps, allocation Allocation) error {
	started := allocation.ReplacementUpdatedAt
	var progress ReplacementProgress
	clients := -1 // not yet known
	if deps.Telemetry != nil && allocation.EstavelleID != "" {
		record, err := deps.Telemetry.LatestTelemetry(ctx.estavelle, allocation.EstavelleID)
		switch {
		case err != nil:
			log.WithError(err).WithField("allocation_id", allocation.ID).Warn("karst: estavelle allocation: replacement: reading the previous instance's telemetry failed")
		case record != nil && record.ReportedAt.After(started):
			clients = record.LocalClients
			progress.ClientsRemaining = &clients
		}
	}
	reached, online := 0, -1 // online < 0: not yet known
	if deps.Cutover != nil && deps.Devices != nil {
		handles, err := deps.Devices(ctx.alloc, allocation.AccountID)
		if err == nil {
			reached, online, err = deps.Cutover.CutoverProgress(ctx.alloc, handles, allocation.ReplacementAdvertGeneration)
		}
		if err != nil {
			online = -1
			log.WithError(err).WithField("allocation_id", allocation.ID).Warn("karst: estavelle allocation: replacement: counting devices with the retirement failed")
		} else {
			progress.DevicesReached, progress.DevicesOnline = &reached, &online
		}
	}
	if err := store.RecordReplacementProgress(ctx.alloc, allocation.ID, ReplacementStateConfirming, progress); err != nil {
		return err
	}
	confirmed := clients == 0 && online >= 0 && reached >= online
	if !confirmed {
		deadline := deps.ConfirmDeadline
		if deadline <= 0 {
			deadline = DefaultReplaceConfirmDeadline
		}
		if time.Since(started) <= deadline {
			return nil // clients still moving -- check again next tick
		}
		log.WithFields(log.Fields{
			"allocation_id":     allocation.ID,
			"clients_remaining": clients,
			"devices_reached":   reached,
			"devices_online":    online,
		}).Warnf("karst: estavelle allocation: replacement: the previous instance's clients did not all move within %s; retiring it anyway", deadline)
	}
	_, err := store.TransitionReplacement(ctx.alloc, allocation.ID, allocation.Revision, ReplacementStateConfirming, ReplacementStateRetiring, "")
	return err
}

// replaceRetireStep takes the old instance out of service: deenrolls it,
// moves the allocation's own grant to the new Estavelle, and only then stops
// it (ADR-0080). Deenrolled first, so that nodes drop it from their netmaps
// and stragglers move before it stops, and so that it is never registered
// without a grant: an Estavelle with no grant is unmanaged, open to every
// account's devices, and Retarget is what takes this one's away. Also
// finishes a replacement left at the old draining step.
//
// Resumable: deenrolling an Estavelle that is already gone, a Retarget that
// already happened and a Drain of a stopped instance all succeed.
func replaceRetireStep(ctx scopedContexts, store *Store, deps AllocateDeps, allocation Allocation) error {
	from := allocation.ReplacementState
	driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, from, err)
	}
	newEstavelle, err := replacementEstavelle(ctx, deps, driver, allocation)
	if err == nil && newEstavelle == nil {
		err = errors.New("the replacement instance is no longer registered")
	}
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, from, err)
	}
	if allocation.EstavelleID != "" {
		if err := deps.Deenroll.Delete(ctx.estavelle, allocation.EstavelleID); err != nil && !errors.Is(err, estavellereg.ErrNotFound) {
			return failReplacement(ctx.alloc, store, allocation, from, err)
		}
	}
	if err := deps.Grants.Retarget(ctx.grant, allocation.ID, replacementGrantID(allocation.ID), newEstavelle.ID); err != nil {
		return failReplacement(ctx.alloc, store, allocation, from, err)
	}
	if err := driver.Drain(ctx.infra, allocation.InstanceID); err != nil {
		return failReplacement(ctx.alloc, store, allocation, from, err)
	}
	_, err = store.TransitionReplacement(ctx.alloc, allocation.ID, allocation.Revision, from, ReplacementStateDestroying, "")
	return err
}

// replaceDestroyStep destroys the old instance, deenrolls its registry
// row (already done by replaceRetireStep, so normally a no-op), then cuts
// over: the new instance becomes the allocation's instance of record
// (CompleteReplacement). Resumable: a retry after a failure here
// re-destroys allocation.InstanceID (the drivers' own Destroy is
// idempotent once nothing is left, mirroring deprovisionStep's identical
// assumption) rather than creating anything new.
func replaceDestroyStep(ctx scopedContexts, store *Store, deps AllocateDeps, allocation Allocation) error {
	driver, err := deps.InfraConnections.ActuationDriver(ctx.infra, allocation.InfraConnectionID, allocation.Location)
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, ReplacementStateDestroying, err)
	}
	tlsServerName, err := driver.Destroy(ctx.infra, allocation.InstanceID)
	stillDeleting := errors.Is(err, infraprovision.ErrStillDeleting)
	if err != nil && (!stillDeleting || time.Since(allocation.ReplacementUpdatedAt) > infraprovision.DeletionTimeout) {
		return failReplacement(ctx.alloc, store, allocation, ReplacementStateDestroying, err)
	}
	// As in deprovisionStep: deenroll while the name is still readable.
	if tlsServerName != "" {
		if err := deps.Deenroll.DeleteByTLSServerName(ctx.estavelle, tlsServerName); err != nil && !errors.Is(err, estavellereg.ErrNotFound) {
			return failReplacement(ctx.alloc, store, allocation, ReplacementStateDestroying, err)
		}
	}
	if stillDeleting {
		log.WithField("allocation_id", allocation.ID).Infof("karst: estavelle allocation: replacement: %v; checking again next tick", err)
		return nil
	}
	// Re-read the new instance's own registration rather than carrying
	// anything cached from replaceAdmitStep -- the same never-cache-across-
	// a-possible-restart discipline grantStep already follows.
	newTLSServerName, err := driver.TLSServerName(ctx.infra, allocation.ReplacementInstanceID)
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, ReplacementStateDestroying, err)
	}
	newEstavelle, err := deps.Estavelles.FindByTLSServerName(ctx.estavelle, newTLSServerName)
	if err != nil {
		return failReplacement(ctx.alloc, store, allocation, ReplacementStateDestroying, err)
	}
	// The allocation's own grant (groups and exit settings) moves to the new
	// Estavelle, and the interim one goes, before the allocation records the
	// cutover: a retry after a crash here finds Retarget already done.
	if err := deps.Grants.Retarget(ctx.grant, allocation.ID, replacementGrantID(allocation.ID), newEstavelle.ID); err != nil {
		return failReplacement(ctx.alloc, store, allocation, ReplacementStateDestroying, err)
	}
	_, err = store.CompleteReplacement(ctx.alloc, allocation.ID, allocation.Revision, allocation.ReplacementInstanceID, newEstavelle.ID, allocation.DesiredImage)
	return err
}

// failReplacement records that the replacement stuck at from, leaving the
// old instance and the allocation's main State entirely untouched -- the
// replacement analog of failAllocation.
func failReplacement(ctx context.Context, store *Store, allocation Allocation, from string, cause error) error {
	if _, err := store.FailReplacement(ctx, allocation.ID, allocation.Revision, from, cause.Error()); err != nil {
		log.WithError(err).WithField("allocation_id", allocation.ID).
			Error("karst: estavelle allocation: replacement failed, and recording that failure also failed")
	}
	return cause
}
