// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package infraprovision defines the provider-agnostic interface
// estavellealloc's reconciliation loop (ADR-0063) drives a named relay
// allocation through, so the loop itself never names a cloud SDK call --
// see docs/adr/0067-unified-relay-provisioning-workflow.md. It holds only
// the interface and the few provider-agnostic helpers both concrete
// drivers (infraprovision/awsdriver, infraprovision/nomaddriver) need
// identically. It has no dependency on infraconnections or estavellealloc, so
// neither forms an import cycle through it: infraconnections constructs a
// Driver (it alone holds the decrypted credential), estavellealloc only ever
// calls one.
//
// This is not karst_scaler_driver.Driver (crates/karst-scaler-driver)
// reused: that trait is Rust, pool-scoped (list/create(n)/drain/destroy
// against a pool_id), for the separate continuous pool autoscaler.
// estavellealloc drives exactly one named instance at a time, with no pool
// and no count -- ADR-0067's "Alternatives rejected" explains why forcing
// pool shape onto this a second time was rejected.
package infraprovision

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Instance is one provider-specific thing a Driver created, as it exists
// right now -- Create's own return value.
type Instance struct {
	// ID is the provider's own handle: an EC2 instance id for awsdriver, a
	// dispatched Nomad job id for nomaddriver. Opaque to estavellealloc, which
	// only ever stores and replays it back into TLSServerName/Drain/Destroy.
	ID string
	// TLSServerName is the correlation label a relay registers itself
	// under (estavellereg.StoredEstavelle.TLSServerName) -- "" if not yet
	// discoverable, which callers must treat as "retry later," not a
	// failure.
	TLSServerName string
}

// Workload is what a Driver launches. The zero value is an estavelle, so
// every caller that predates avens (ADR-0071) keeps meaning exactly what it
// always meant.
type Workload string

const (
	// WorkloadEstavelle is karst-estavelle, enrolling with Token.
	WorkloadEstavelle Workload = ""
	// WorkloadAven is karstd as an aven (an exit or subnet node), enrolling
	// with Invitation (ADR-0071). It needs NET_ADMIN, /dev/net/tun and IP
	// forwarding, so a driver launches it in a different shape from an
	// estavelle -- and refuses outright where its platform can provide none
	// of them (Fargate).
	WorkloadAven Workload = "aven"
)

// CreateRequest is everything a Driver needs to boot one relay and let it
// enroll itself.
type CreateRequest struct {
	// Workload selects what to launch; see its constants.
	Workload Workload
	// Invitation is WorkloadAven's enrollment credential: a
	// karst-invite-v1 string around a single-use aven-enroll key
	// (server.MintAvenEnrollKey), handed to the container as
	// KARST_INVITATION. Empty for an estavelle, which uses Token instead.
	Invitation string
	// ControlAPIBase is the management server's own externally-reachable
	// API base URL, so the newly created instance's own `karst-relay
	// enroll` boot path knows where to call back.
	ControlAPIBase string
	// Token is a single-use, narrowly-scoped relay-enroll credential,
	// minted by the caller (estavellealloc's own enrollMinter) immediately
	// before calling Create -- a Driver never mints its own.
	Token string
	// Image, when non-empty, is a full image reference
	// (ghcr.io/karst-net/karst-estavelle:<tag>; estavellealloc expands bare
	// tags, issue #598) that overrides the connection's own stored launch
	// image for this one instance: the ECS container image, a dispatch Meta
	// entry for nomaddriver, the pod's container image for kubernetesdriver.
	// Set for an allocation's picked version and for issue #560's
	// zero-downtime version replacement.
	// Empty (every other caller) means "use the connection's own launch
	// defaults," unchanged from before this field existed: the request
	// still can't choose the launch shape in general (ADR-0045 §6's
	// addendum), only the one dimension a replacement needs to vary.
	Image string
	// ControlAPICACertPEM is an optional, additional trust anchor (PEM
	// text) for the newly created instance's own enroll call to
	// ControlAPIBase -- empty (every deployment behind a publicly-issued
	// certificate) means the instance's own OS trust store alone must
	// validate it, unchanged from before this field existed. Not a
	// secret: a CA certificate, unlike Token, is public by design.
	ControlAPICACertPEM string
}

// DriverError is a Driver operation's own failure -- deliberately one
// message-carrying type rather than a set of named variants, mirroring
// karst_scaler_driver::DriverError's own reasoning: a real driver's
// failure modes (quota, a transient API error, a job template that does
// not exist, ...) are not yet a well-enough-understood set to name as
// distinct variants without guessing which ones callers will actually
// need to branch on.
type DriverError struct {
	Msg string
	// Err, when set, is a sentinel such as ErrRefused that callers may test
	// for with errors.Is; Msg already says everything there is to say.
	Err error
}

func (e *DriverError) Error() string { return e.Msg }

func (e *DriverError) Unwrap() error { return e.Err }

// ErrRefused marks a failure that will not go away by trying again: the
// provider refused the request itself (a permission the account does not
// grant, a quota, a resource it cannot use), not a throttle, an outage or a
// resource that is not ready yet. A caller that would otherwise retry until
// a timeout fails at once, with the provider's reason (#768).
var ErrRefused = errors.New("the provider refused the request")

// ErrStillDeleting is what Destroy wraps when it started an instance's
// deletion but its own bounded wait ran out before the deletion finished
// (GitHub issue #611). Not a failure: the deletion carries on without the
// caller, which waits and calls Destroy again on a later tick. Destroy may
// still return the instance's TLSServerName alongside it, since a retry
// made mid-deletion may no longer be able to read it.
var ErrStillDeleting = errors.New("the instance is still being deleted")

// DeletionTimeout is how long a caller keeps waiting out ErrStillDeleting,
// counted from when its teardown step began, before it gives up and fails
// the allocation: far longer than a healthy CloudFormation delete of an ECS
// service and its capacity provider, short enough that a stuck one surfaces
// the same working day.
const DeletionTimeout = 30 * time.Minute

// Driver is what estavellealloc's reconciliation loop drives a named
// allocation through, once per tick, regardless of which infrastructure
// connection backs it -- see the package doc comment for why this is not
// the Rust pool Driver trait reused.
type Driver interface {
	// Create provisions one instance correlated to allocationID, or
	// returns one already live under that same correlation if a previous
	// call already succeeded but the caller crashed or timed out before
	// recording it -- callers may call this again after such a crash;
	// implementations must look before they create.
	Create(ctx context.Context, allocationID string, req CreateRequest) (Instance, error)
	// TLSServerName re-reads instanceID's own correlation label, once
	// discoverable. "", nil means "not yet" -- the instance's own boot
	// window hasn't finished -- and must be retried, not treated as a
	// failure.
	TLSServerName(ctx context.Context, instanceID string) (string, error)
	// Drain stops instanceID from taking new work and returns once it has
	// drained or the Driver's own bounded wait for that has elapsed. A
	// caller may call Destroy immediately after a successful return.
	Drain(ctx context.Context, instanceID string) error
	// Destroy removes instanceID for good and returns its TLSServerName
	// if still discoverable (so the caller can deenroll the matching
	// estavellereg row), "" if not. An error wrapping ErrStillDeleting
	// means the deletion is under way but unfinished: call it again later.
	Destroy(ctx context.Context, instanceID string) (string, error)
}

// Rekeyer is implemented by drivers that can restart an aven with a new
// invitation (ADR-0073): the aven's identity is replaced in place, on the
// instance it already runs on, after control deleted its old peer and
// minted a fresh single-use key. A driver that does not implement it
// cannot re-key; callers report ErrRekeyUnsupported.
type Rekeyer interface {
	// Rekey restarts allocationID's aven, instanceID, with req (an aven
	// request carrying its image and the new invitation) and returns the
	// instance to track from now on: instanceID itself unless the driver
	// had to replace it. Safe to call again with the same request after a
	// crash or an error.
	Rekey(ctx context.Context, instanceID, allocationID string, req CreateRequest) (Instance, error)
}

// ErrRekeyUnsupported is reported for an aven whose connection's driver is
// not a Rekeyer.
var ErrRekeyUnsupported = errors.New("this infrastructure connection's driver cannot re-key an aven")

// EgressAddressOwner says whose public address AttachEgressAddress gives an
// instance.
type EgressAddressOwner int

const (
	// AllocationAddress is the allocation's own egress address: allocated
	// the first time it is attached, moved from whichever instance held it,
	// and kept across every instance until ReleaseEgressAddress. It is what
	// keeps an exit's egress IP the same across an Aven replacement (#688,
	// ADR-0080).
	AllocationAddress EgressAddressOwner = iota
	// InstanceAddress is an address of the instance's own, so a replacement
	// Aven can enroll and be health-checked before the allocation's address
	// moves to it. An instance that already has a public address keeps it.
	// The driver releases it when the allocation's address replaces it or
	// the instance is destroyed.
	InstanceAddress
)

// EgressAddresser is implemented by drivers whose Aven's public egress
// address can belong to the allocation rather than to one instance. A
// driver that does not implement it gives each instance its own address, so
// replacing an Aven changes the exit's egress IP.
type EgressAddresser interface {
	// AttachEgressAddress makes sure instanceID's Aven reaches the internet
	// from a public address of owner's, and returns that address. "", nil
	// means not yet: the instance has nothing running to attach it to.
	// Idempotent; an error wrapping ErrEgressAddressUnsupported means this
	// instance cannot take one, such as one launched before the driver
	// could.
	AttachEgressAddress(ctx context.Context, allocationID, instanceID string, owner EgressAddressOwner) (string, error)
	// ReleaseEgressAddress releases allocationID's own egress address, once
	// no instance of the allocation is left. Releasing one that does not
	// exist succeeds.
	ReleaseEgressAddress(ctx context.Context, allocationID string) error
}

// BootReporter is implemented by drivers whose instances report why they
// could not start their workload (#777): an aven whose image cannot be
// pulled never enrolls, and without this the allocation waits out the whole
// enroll window and fails with nothing but a timeout.
type BootReporter interface {
	// BootFailure is what instanceID last reported as the reason it could
	// not start its workload, such as "could not pull <image>: manifest
	// unknown". "", nil means it has reported nothing: it is still booting,
	// it started, or it predates the report. A start that succeeds clears
	// an earlier report.
	BootFailure(ctx context.Context, instanceID string) (string, error)
}

// BootFailureIsFinal reports whether reason, from BootReporter.BootFailure,
// names a failure that the instance's own retries will not fix: an image or
// tag the registry does not have, a reference it cannot parse, or a
// credential it or AWS refuses. A throttle, a timeout or a network error is
// not final; the instance tries again, and only the enroll window ends it.
func BootFailureIsFinal(reason string) bool {
	r := strings.ToLower(reason)
	for _, passing := range bootFailurePassing {
		if strings.Contains(r, passing) {
			return false
		}
	}
	for _, final := range bootFailureFinal {
		if strings.Contains(r, final) {
			return true
		}
	}
	return false
}

// bootFailurePassing are signs of a failure that may go away by itself.
// They are checked first: a registry that is throttling or down says
// nothing about whether the image exists.
var bootFailurePassing = []string{
	"toomanyrequests", "too many requests", "rate limit", "throttl",
	"timeout", "timed out", "deadline exceeded", "temporary", "try again",
	"connection reset", "connection refused", "no such host", "eof",
	"internal server error", "bad gateway", "service unavailable", "gateway timeout",
}

// bootFailureFinal are what Docker, a registry or AWS say when the request
// itself is wrong.
var bootFailureFinal = []string{
	"manifest unknown", "not found", "name unknown", "invalid reference format",
	"repository does not exist", "denied", "unauthorized", "forbidden",
	"accessdenied", "resourcenotfound", "invalidparameter",
}

// ErrEgressAddressUnsupported is what AttachEgressAddress wraps for an
// instance that cannot take an egress address.
var ErrEgressAddressUnsupported = errors.New("this instance cannot take a movable egress address")

// TLSServerNameFor derives the stable, unique, whitespace-free ASCII
// correlation label a Driver implementation uses -- SHA-256(token), first
// 6 bytes, lowercase hex, dotted with suffix so two drivers' labels (or a
// BYO-registered relay's own address-derived one) never collide. The raw
// token is single-use and this label ends up in a estavellereg entry other
// peers can see, so it is derived by hashing, never embedded verbatim.
//
// awsdriver must call this with suffix "aws.karst.internal" -- byte-for-
// byte identical to bins/karst-scaler-aws's own derivation (bundle.rs),
// since both actuators' instances are looked up by this same tag value.
// nomaddriver has no such cross-process compatibility constraint and uses
// its own suffix, "nomad.karst.internal", only to keep the two drivers'
// labels visibly distinct from each other.
func TLSServerNameFor(allocationID, token, suffix string) string {
	digest := sha256.Sum256([]byte(token))
	return fmt.Sprintf("%s-%s.%s", allocationID, hex.EncodeToString(digest[:6]), suffix)
}
