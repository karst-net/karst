// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Command karst-control is the Karst coordination server.
//
// It is the forked NetBird management daemon with KarstControlService attached
// (ADR-0011). Everything the fork does is unchanged; Karst adds a second gRPC
// service on the same port.
//
// # Why a separate main
//
// The fork's own `management/main.go` is left untouched. Attaching here uses
// two seams the fork already exposes — `cmd.SetNewServer`, which replaces the
// server constructor, and `BaseServer.RegisterGRPCExtension`, documented as "a
// generic extension point with no knowledge of any specific service" — so
// **not one forked file is modified**.
//
// That is not tidiness. Spike 0001 §5.3 measured 28% of upstream commits
// landing on the files we would otherwise diverge on; every line changed there
// is a future conflict when cherry-picking a security fix.
package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"time"

	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel"

	"github.com/netbirdio/netbird/management/cmd"
	karstapi "github.com/netbirdio/netbird/management/internals/karst/api"
	"github.com/netbirdio/netbird/management/internals/karst/bedrock"
	"github.com/netbirdio/netbird/management/internals/karst/bootstrap"
	"github.com/netbirdio/netbird/management/internals/karst/ephemeralanchor"
	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/policy"
	"github.com/netbirdio/netbird/management/internals/karst/regionallow"
	"github.com/netbirdio/netbird/management/internals/karst/roster"
	"github.com/netbirdio/netbird/management/internals/karst/tenancy"
	nbserver "github.com/netbirdio/netbird/management/internals/server"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/telemetry"
	"github.com/netbirdio/netbird/shared/management/proto"
)

// karstPolicyEnv names a file holding the ACL document (PLAN.md §4.3).
//
// Absent means no policy, which compiles to an empty packet filter and so to
// **default deny**. A server that has not been given a policy therefore denies
// traffic rather than permitting all of it: the symptom is a network that does
// not work, rather than one that works too well.
const karstPolicyEnv = "KARST_POLICY_FILE"

// The co-located relay's roster — PLAN.md §5, GitHub issue [#47](https://github.com/karst-net/karst/issues/47).
//
// Unset means no roster is written, which is right for a server with no relay
// beside it. Set, the file is rewritten on an interval whether or not
// membership changed, because the relay's admission lease is refreshed by the
// file's modification time and expires after ninety seconds.
const (
	karstRosterFileEnv = "KARST_ESTAVELLE_ROSTER_FILE"
	// karstRosterAquiferEnv is an optional deployment-wide prefix, not a
	// required fixed aquifer value — ADR-0033. Each node's real aquifer is
	// derived from its own account (roster.NodeSource), which is what scopes
	// forwarding per tenant instead of resting on an operator's promise that
	// a shared relay only ever serves one account. Unset is fine and common:
	// bare account IDs are already unique per deployment.
	karstRosterAquiferEnv  = "KARST_AQUIFER"
	karstRosterIntervalEnv = "KARST_ESTAVELLE_ROSTER_INTERVAL"
)

// karstEstavelleRegistryEnv names the relay registry published to every node.
//
// The counterpart of the roster and easily confused with it: the roster tells a
// relay which nodes to admit, and the registry tells nodes which estavelles exist.
// A deployment needs both, and having only one is silent — the relay admits
// nobody who ever arrives, because nobody was told to arrive.
const karstEstavelleRegistryEnv = "KARST_ESTAVELLE_REGISTRY_FILE"

// karstTenancyGrantsEnv names ADR-0037's operator-granted cross-tenant
// access file. Unset means what it always has: BaseServer.IsValidChildAccount
// stays effectively always-false, and the fork's own ?account= override
// reaches no account but the caller's own. Set, the file is the whole truth
// of who may view which other account -- reconciled on every boot, the same
// declarative convention as the relay and TURN registries.
const karstTenancyGrantsEnv = "KARST_TENANCY_GRANTS_FILE"

// karstAllowedRegionsEnv names ADR-0045 §4c's deployment-wide region
// allowlist file. Unset means the deployment has configured no allowlist at
// all: §4b's anchor dispatcher enumerates nothing for any provider, and §1
// pool creation is refused outright for every region-bound provider — the
// ADR's own fail-closed default, not a special case. Set, the file is the
// whole truth of which (provider, region) pairs may ever be probed or
// stood up, reconciled on every boot like the relay/TURN registries and
// tenancy grants above.
const karstAllowedRegionsEnv = "KARST_ALLOWED_REGIONS_FILE"

// karstEphemeralAnchorsEnv names ADR-0045 §4d's ephemeral-anchor list and
// duty-cycle schedule file. Unset means no ephemeral anchor is ever probed
// by any node, and bins/karst-anchor-scheduler makes no AWS call at all for
// any zone — the identical fail-closed default karstAllowedRegionsEnv's own
// doc comment describes, not a special case.
const karstEphemeralAnchorsEnv = "KARST_EPHEMERAL_ANCHORS_FILE"

// karstOperatorAccountsEnv names the accounts that operate this deployment,
// as a comma-separated list of account ids. Owners and admins of these
// accounts, acting in their own account, are the only callers who may
// change the settings every tenant shares over the API: the region
// allowlist, the ephemeral anchors and their schedule, and the scaling
// mode (ADR-0033 tenant isolation). Unset means nobody may change them
// over the API; the two *_FILE settings above still apply at boot.
const karstOperatorAccountsEnv = "KARST_OPERATOR_ACCOUNTS"

// karstScalerAdvisorURLEnv names ADR-0045 §7 Phase 1 PR 5's own
// server-to-server dial target: where karst-scaler advise's own loopback
// /recommendations endpoint is reachable from this server's host (e.g.
// "http://127.0.0.1:9100" if both processes share a host, or an internal
// address if they don't). Unset means GET /karst/v1/scaler/recommendations
// is a configured-but-absent endpoint -- a precondition-failed response,
// not a 404, the same "optional capability, not a missing route" posture
// every other store-backed endpoint in this file already has. Deliberately
// a bare URL, not a file: unlike every other *_FILE env var above, there is
// no document to reconcile at boot, only an address to dial per request.
const karstScalerAdvisorURLEnv = "KARST_SCALER_ADVISOR_URL"

// karstEstavelleAllocateControlAPIBaseEnv is this server's own
// externally-reachable API base (e.g. "https://control.example.test/api"),
// embedded in every relay allocation's launched instance's own enroll
// bundle so karst-relay enroll knows where to call back -- ADR-0045's
// 2026-11-04 addendum, replacing the external `karst-scaler allocate`
// Rust process's own AllocateConfig.control_api_base TOML field. Unset
// means every ADR-0063 relay allocation fails closed with a clear reason
// instead of launching an instance that can never enroll.
const karstEstavelleAllocateControlAPIBaseEnv = "KARST_ESTAVELLE_ALLOCATE_CONTROL_API_BASE"

// karstEstavelleAllocateControlAPICACertPEMEnv is an optional, additional
// trust anchor (PEM text) for every allocated instance's own enroll call to
// karstEstavelleAllocateControlAPIBaseEnv -- needed only when that base is
// not already covered by a publicly-issued certificate (e.g. a deployment
// behind a self-signed/internal CA). Unset means unchanged behavior: the
// instance's own OS trust store alone must validate it. Not a secret: a CA
// certificate, unlike an enroll token, is public by design.
const karstEstavelleAllocateControlAPICACertPEMEnv = "KARST_ESTAVELLE_ALLOCATE_CONTROL_API_CA_PEM"

// karstEnrollmentRelayCAFileEnv names the estavelle's own certificate when no
// public CA issued it (the compose/Nomad bootstrap's state/tls/relay.crt).
// Control hands it out as relay_ca -- in the console's enrollment metadata,
// so its invitations carry it, and in every aven allocation's invitation
// (ADR-0071) -- so enrolled nodes can complete TLS to that estavelle. Unset
// means invitations carry no relay CA, as before. A missing file is logged
// and skipped rather than fatal: an estavelle switched to a public
// certificate needs none.
const karstEnrollmentRelayCAFileEnv = "KARST_ENROLLMENT_RELAY_CA_FILE"

// karstEstavelleAllocateMaxConcurrentEnv is the per-account ceiling on
// non-terminal (not yet fully deprovisioned) relay allocations --
// ADR-0045 §6 bullet 4's "hard ceilings... are mandatory configuration,
// with no 'unlimited' value," applied a second time by that ADR's
// 2026-11-04 addendum now that this actuation runs in-process. Unset (or
// non-positive) means every allocation request is refused, not
// "unlimited" -- see estavellealloc.Store.Create's own doc comment.
const karstEstavelleAllocateMaxConcurrentEnv = "KARST_ESTAVELLE_ALLOCATE_MAX_CONCURRENT"

// karstDemandHistoryIntervalEnv/karstDemandHistoryRetentionEnv configure
// ADR-0045 §8 (Phase 3)'s demand-history retention worker. Unset means the
// defaults below: hourly sampling (fine enough to see daily patterns,
// coarse enough that even a year of retention is a few thousand rows),
// retained 400 days (one full seasonal cycle plus margin) -- an
// operator-overridable decision, not a precedent reused from elsewhere in
// this codebase (audit data retains indefinitely with no pruning code at
// all, confirmed by reading it, so there was no existing number to copy).
const (
	karstDemandHistoryIntervalEnv  = "KARST_DEMAND_HISTORY_INTERVAL"
	karstDemandHistoryRetentionEnv = "KARST_DEMAND_HISTORY_RETENTION"
)

const (
	karstDemandHistoryDefaultInterval  = time.Hour
	karstDemandHistoryDefaultRetention = 400 * 24 * time.Hour
)

// The anchor scheduler's configuration — ADR-0016, GitHub issue [#61](https://github.com/karst-net/karst/issues/61).
//
// Unset means what it has always meant for this deployment: nobody anchors
// the audit log but the offline authority ceremony, which is a human running
// `karst-bedrock sign` when they remember to. Set, the key file must hold the
// raw 32-byte seed `karst-bedrock init anchor` writes — this reads exactly
// that file, so the same key generated for the offline ceremony can be
// pointed at the server instead, or a fresh one made for it.
//
// A key here can only ever sign `anchor` (ADR-0016's whole point), so this is
// deliberately a lighter bar than the roster or bootstrap-key envs above: a
// bad or unenabled key logs and waits rather than failing startup, because
// the ordinary rollout order is "start the server with this set, then run
// the root ceremony that adds the key to the chain" — treating the interim
// as fatal would make that order impossible.
const (
	karstBedrockAnchorKeyEnv        = "KARST_BEDROCK_ANCHOR_KEY_FILE"
	karstBedrockAnchorMaxAgeEnv     = "KARST_BEDROCK_ANCHOR_MAX_AGE"
	karstBedrockAnchorMinEntriesEnv = "KARST_BEDROCK_ANCHOR_MIN_ENTRIES"
)

// karstBedrockAnchorPollInterval is how often the scheduler checks AnchorDue,
// not how often it anchors — see bedrock.AnchorDue's own doc for why those
// are different knobs. Not configurable: it is cheap (a handful of local
// reads against a log that is small by construction) and operationally
// meaningless on its own, unlike karstBedrockAnchorMaxAgeEnv.
const karstBedrockAnchorPollInterval = 5 * time.Minute

// karstBedrockAnchorDefaultMaxAge and karstBedrockAnchorDefaultMinEntries are
// AnchorDue's two thresholds when an operator sets a key but not a pace.
// A day and a thousand entries are arbitrary in the sense any default is;
// they are chosen to be quiet on a small self-hosted deployment while still
// bounding the undetectable-truncation window to a day at most.
const (
	karstBedrockAnchorDefaultMaxAge     = 24 * time.Hour
	karstBedrockAnchorDefaultMinEntries = 1000
)

// karstBootstrapKeyEnv names a file to mint the first enrollment key into.
//
// Set, and if the file does not already exist, the server creates one setup
// key at startup and writes it there — the only way to enroll a node on a
// deployment with no identity provider, which is every deployment on its first
// day (GETTING-STARTED.md §8). Unset, nothing happens and the only path to a
// key is the authenticated API, which is right for a deployment that has one.
//
// Existence is the whole idempotence rule: the plaintext is recoverable from
// nowhere else, so a server that minted a second key on every restart would
// leave a trail of live credentials nobody could revoke by name.
const karstBootstrapKeyEnv = "KARST_BOOTSTRAP_SETUP_KEY_FILE"

func main() {
	// An installer probes the exact image without credentials, volumes or booting
	// management. Older images reject the option instead of silently ignoring
	// an environment variable that carries a new enforcement requirement.
	if len(os.Args) == 2 && os.Args[1] == "--estavelle-installation-capabilities" {
		fmt.Println("managed-roster-v1")
		return
	}
	// Before anything can create an account: writeBootstrapKey below makes
	// the first one, and its network comes from this pool.
	if err := loadOverlayIPv4Pool(); err != nil {
		fmt.Fprintf(os.Stderr, "karst: %v\n", err)
		os.Exit(1)
	}
	pol, err := loadPolicy()
	if err != nil {
		fmt.Fprintf(os.Stderr, "karst: %v\n", err)
		os.Exit(1)
	}
	estavelles, err := loadEstavelles()
	if err != nil {
		fmt.Fprintf(os.Stderr, "karst: %v\n", err)
		os.Exit(1)
	}
	tenancyGrants, err := loadTenancyGrants()
	if err != nil {
		fmt.Fprintf(os.Stderr, "karst: %v\n", err)
		os.Exit(1)
	}
	allowedRegions, err := loadAllowedRegions()
	if err != nil {
		fmt.Fprintf(os.Stderr, "karst: %v\n", err)
		os.Exit(1)
	}
	ephemeralAnchors, err := loadEphemeralAnchors()
	if err != nil {
		fmt.Fprintf(os.Stderr, "karst: %v\n", err)
		os.Exit(1)
	}
	operatorAccounts, err := karstapi.ParseOperatorAccounts(os.Getenv(karstOperatorAccountsEnv))
	if err != nil {
		fmt.Fprintf(os.Stderr, "karst: %s: %v\n", karstOperatorAccountsEnv, err)
		os.Exit(1)
	}
	if len(operatorAccounts) == 0 {
		log.Infof("karst: %s is unset, so regions, ephemeral anchors and the scaling mode cannot be changed over the API", karstOperatorAccountsEnv)
	} else {
		log.Infof("karst: %d operator account(s) may change deployment-wide settings", len(operatorAccounts))
	}
	karstapi.SetOperatorAccounts(operatorAccounts)
	scalerAdvisorURL := strings.TrimSuffix(os.Getenv(karstScalerAdvisorURLEnv), "/")
	estavelleAllocateControlAPIBase := strings.TrimSuffix(os.Getenv(karstEstavelleAllocateControlAPIBaseEnv), "/")
	estavelleAllocateControlAPICACertPEM := os.Getenv(karstEstavelleAllocateControlAPICACertPEMEnv)
	enrollmentRelayCAPEM := loadEnrollmentRelayCA(os.Getenv(karstEnrollmentRelayCAFileEnv))

	estavelleAllocateMaxConcurrent, warnRefuseAll, err := parseEstavelleAllocateMaxConcurrent(os.Getenv(karstEstavelleAllocateMaxConcurrentEnv))
	if err != nil {
		log.Fatalf("karst: %s=%v", karstEstavelleAllocateMaxConcurrentEnv, err)
	}
	if warnRefuseAll {
		log.Printf("karst: %s -- every relay allocation request will be refused (ADR-0045 §6)", karstEstavelleAllocateMaxConcurrentEnv)
	}

	demandHistoryInterval := karstDemandHistoryDefaultInterval
	if raw := os.Getenv(karstDemandHistoryIntervalEnv); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			log.Fatalf("karst: %s=%q is not a duration: %v", karstDemandHistoryIntervalEnv, raw, err)
		}
		demandHistoryInterval = parsed
	}
	demandHistoryRetention := karstDemandHistoryDefaultRetention
	if raw := os.Getenv(karstDemandHistoryRetentionEnv); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			log.Fatalf("karst: %s=%q is not a duration: %v", karstDemandHistoryRetentionEnv, raw, err)
		}
		demandHistoryRetention = parsed
	}

	// Canceled when main returns, which is the only shutdown signal this
	// process has: cmd.Execute blocks until the daemon stops.
	ctx, stop := context.WithCancel(context.Background())
	defer stop()

	// Registered once, globally, for the whole process: every span this
	// binary creates (control/service.go, bedrock/scheduler.go) reads from
	// whatever otel.SetTracerProvider last set, per telemetry
	// .NewTracerProvider's own doc comment on why that beats threading a
	// TracerProvider through every struct that wants to create a span. The
	// shutdown func is deferred here rather than passed anywhere else,
	// matching how `defer stop()` above already owns this process's one
	// shutdown moment — cmd.Execute() returning nil.
	tp, shutdownTracing, err := telemetry.NewTracerProvider(ctx)
	if err != nil {
		log.Fatalf("karst: tracing: %v", err)
	}
	otel.SetTracerProvider(tp)
	defer func() {
		if err := shutdownTracing(context.Background()); err != nil {
			log.Warnf("karst: tracing shutdown: %v", err)
		}
	}()

	cmd.SetNewServer(func(cfg *nbserver.Config) nbserver.Server {
		rejectLegacyTurnConfig(cfg)
		s := nbserver.NewServer(cfg)
		k, err := bootstrap.Install(s, pol, estavelles, tenancyGrants, allowedRegions, ephemeralAnchors, scalerAdvisorURL, demandHistoryInterval, demandHistoryRetention, estavelleAllocateControlAPIBase, estavelleAllocateControlAPICACertPEM, estavelleAllocateMaxConcurrent, enrollmentRelayCAPEM)
		if err != nil {
			// Failing to start is deliberate. A management server that comes up
			// without KarstControlService looks healthy and silently accepts no
			// Karst node, which is harder to diagnose than not starting.
			log.Fatalf("karst: cannot install the control service: %v", err)
		}
		startRosterRefresher(ctx, k)
		writeBootstrapKey(ctx, s.AccountManager())
		startBedrockAnchorScheduler(ctx, k)
		return s
	})

	if err := cmd.Execute(); err != nil {
		os.Exit(1)
	}
}

// startRosterRefresher keeps a co-located relay's admission file current.
//
// **Fatal on a bad configuration, and silent when there is none.** An operator
// who set the path meant to run a relay beside this server; starting anyway
// would produce a relay that admits nodes for ninety seconds and then stops,
// which is the failure this exists to prevent and is remarkably hard to
// diagnose from the relay's end. An operator who set nothing gets nothing.
func startRosterRefresher(ctx context.Context, k *bootstrap.Karst) {
	requireManaged := false
	if raw := os.Getenv("KARST_ESTAVELLE_REQUIRE_MANAGED"); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			log.Fatalf("karst: KARST_ESTAVELLE_REQUIRE_MANAGED must be a boolean")
		}
		requireManaged = parsed
	}
	path := os.Getenv(karstRosterFileEnv)
	if requireManaged && path == "" {
		log.Fatalf("karst: managed-only admission requires a roster file")
	}
	if path == "" {
		return
	}
	interval := roster.DefaultInterval
	if raw := os.Getenv(karstRosterIntervalEnv); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			log.Fatalf("karst: %s=%q is not a duration: %v", karstRosterIntervalEnv, raw, err)
		}
		interval = parsed
	}
	var source roster.Source = roster.NodeSource{Nodes: k.Nodes}
	var refreshed func() error
	estavelleID := os.Getenv("KARST_ESTAVELLE_ROSTER_ID")
	if file := os.Getenv("KARST_ESTAVELLE_ROSTER_ID_FILE"); estavelleID == "" && file != "" {
		raw, err := os.ReadFile(file)
		if err == nil {
			decoded, decodeErr := hex.DecodeString(strings.TrimSpace(string(raw)))
			if decodeErr != nil || len(decoded) != 32 {
				log.Fatalf("karst: invalid relay roster identity file")
			}
			estavelleID = base64.RawURLEncoding.EncodeToString(decoded)
		} else if !os.IsNotExist(err) {
			log.Fatalf("karst: relay roster identity: %v", err)
		}
	}
	if requireManaged && estavelleID == "" {
		log.Fatalf("karst: managed-only admission requires an explicit relay identity")
	}
	if estavelleID != "" {
		source = roster.ScopedSource{Source: source, Store: k.RelayServices, EstavelleID: estavelleID, RequireManaged: requireManaged}
		refreshed = func() error { return k.RelayServices.RefreshAdmissionLease(estavelleID) }
	}
	r, err := roster.New(source, roster.Config{
		AfterWrite:    refreshed,
		Audit:         k.TrafficAudit,
		Path:          path,
		AquiferPrefix: os.Getenv(karstRosterAquiferEnv),
		Interval:      interval,
	}, log.Warnf)
	if err != nil {
		log.Fatalf("karst: relay roster: %v", err)
	}
	log.Infof("karst: writing the relay roster to %s every %s", path, interval)
	go r.Run(ctx)
}

// writeBootstrapKey mints the first enrollment key when there is no IdP.
//
// Fatal on every failure, and deliberately so: an operator who set the path is
// waiting to read a key out of that file, and a server that started without
// writing one would leave them running `karstd` against a key that is not
// there, diagnosing an enrollment error whose cause is three layers away.
//
// The order below is not incidental. The file is created **empty and
// exclusively before the key is minted**, so the two failures that would
// otherwise strand a live credential — the path is unwritable, or another
// process is doing this at the same moment — happen while there is still
// nothing to strand.
func writeBootstrapKey(ctx context.Context, accounts account.Manager) {
	path := os.Getenv(karstBootstrapKeyEnv)
	if path == "" {
		return
	}

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	switch {
	case errors.Is(err, fs.ErrExist):
		log.Warnf("karst: bootstrap key file %s already exists; keys expire after one hour or ten enrollments. To renew, remove the file and restart; renewal revokes the previous key.", path)
		return
	case err != nil:
		log.Fatalf("karst: %s=%s: %v", karstBootstrapKeyEnv, path, err)
	}

	key, err := bootstrap.MintBootstrapKey(ctx, accounts, bootstrap.BootstrapKeyOptions{})
	if err != nil {
		_ = f.Close()
		// The placeholder must go, or the next start reads "already there" off
		// an empty file and never tries again.
		_ = os.Remove(path)
		log.Fatalf("karst: %v", err)
	}

	_, writeErr := fmt.Fprintln(f, key)
	closeErr := f.Close()
	if err := errors.Join(writeErr, closeErr); err != nil {
		// The key is real, is in the database, and is now in no file. Say that,
		// rather than a bare I/O error: it is the difference between an
		// operator who revokes it and one who does not know it exists.
		log.Fatalf("karst: an enrollment key was created but could not be saved to %s (%v). "+
			"It is live and its plaintext is lost; revoke %q from the console once one works.",
			path, err, bootstrap.BootstrapKeyName)
	}
	log.Warnf("karst: wrote a bootstrap enrollment key to %s. Put it in a node's "+
		"[control] setup_key. It expires after one hour or ten enrollments; revoke it once an identity provider is configured.", path)
}

// startBedrockAnchorScheduler runs ADR-0016's anchor tier automatically: the
// job that gives bedrock.AnchorDue its first production caller.
//
// **Fatal on a bad key, quiet forever after that.** An operator who set the
// path meant this key to sign; a seed that will not load is a configuration
// mistake worth stopping on, the same call startRosterRefresher makes. Once
// loaded, though, a given account's key not yet being in that account's
// chain anchor list is not a mistake — it is the ordinary gap between an
// account enabling Bedrock and running the root ceremony that enables it —
// so each account's scheduler only logs that once, and keeps ticking.
//
// One shared key drives every account's scheduler — ADR-0033 §2 — via
// bedrock.Fleet, which starts and stops a Scheduler per account as
// bedrock.Configuration.Mode changes, with no restart needed. There used to
// be exactly one account resolved here, once, at startup; any account past
// the first got no anchoring at all. See ADR-0033's "Scoping note" for what
// this does and does not fix: what an anchor commits to
// (bootstrap.Karst.Audit) is still one audit log shared by the whole
// deployment, not partitioned per account — a materially larger, explicitly
// deferred change tracked separately.
func startBedrockAnchorScheduler(ctx context.Context, k *bootstrap.Karst) {
	path := os.Getenv(karstBedrockAnchorKeyEnv)
	if path == "" {
		return
	}
	seed, err := os.ReadFile(path)
	if err != nil {
		log.Fatalf("karst: %s=%s: %v", karstBedrockAnchorKeyEnv, path, err)
	}
	key, err := bedrock.AnchorFromSeed(seed)
	if err != nil {
		log.Fatalf("karst: %s=%s: %v", karstBedrockAnchorKeyEnv, path, err)
	}

	maxAge := karstBedrockAnchorDefaultMaxAge
	if raw := os.Getenv(karstBedrockAnchorMaxAgeEnv); raw != "" {
		parsed, err := time.ParseDuration(raw)
		if err != nil {
			log.Fatalf("karst: %s=%q is not a duration: %v", karstBedrockAnchorMaxAgeEnv, raw, err)
		}
		maxAge = parsed
	}
	minEntries := uint64(karstBedrockAnchorDefaultMinEntries)
	if raw := os.Getenv(karstBedrockAnchorMinEntriesEnv); raw != "" {
		parsed, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			log.Fatalf("karst: %s=%q is not a non-negative integer: %v", karstBedrockAnchorMinEntriesEnv, raw, err)
		}
		minEntries = parsed
	}

	fleet := bedrock.NewFleet(k.Chain, k.Audit, key, minEntries, maxAge, k.Chain.Metrics, k.Store)
	log.Infof("karst: bedrock anchor scheduler fleet enabled: checking every %s for accounts with "+
		"Bedrock enabled, anchoring each after %d entries or %s, whichever comes first",
		karstBedrockAnchorPollInterval, minEntries, maxAge)
	go fleet.Run(ctx, karstBedrockAnchorPollInterval, karstBedrockAnchorPollInterval)
}

// loadRelays reads the relay registry a node is told about — §4.2.
//
// **Unset is not a safe default here, only a quiet one.** With no registry the
// server runs correctly and hands every node an empty relay list, so nodes that
// cannot reach each other directly cannot reach each other at all; nothing
// fails, relaying simply never happens. The warning is emitted by
// bootstrap.Install, which is the one place that sees the final list.
//
// A registry that is set and unreadable is fatal, for the reason a bad policy
// is: karstd fails the *entire* netmap over one malformed entry, so a typo here
// takes the whole deployment down with a symptom that points nowhere near it.
func loadEstavelles() ([]*proto.KarstEstavelle, error) {
	path := os.Getenv(karstEstavelleRegistryEnv)
	if path == "" {
		return nil, nil
	}
	estavelles, err := estavellereg.Load(path)
	if err != nil {
		return nil, err
	}
	log.Infof("karst: loaded %d estavelles from %s", len(estavelles), path)
	return estavelles, nil
}

// loadTenancyGrants reads ADR-0037's operator-granted cross-tenant access
// file. Unset returns (nil, nil), which bootstrap.Install's Reconcile treats
// as "revoke everything" -- correct both for a deployment that never
// configured this and for one that just unset it.
func loadTenancyGrants() ([]tenancy.Grant, error) {
	path := os.Getenv(karstTenancyGrantsEnv)
	if path == "" {
		return nil, nil
	}
	grants, err := tenancy.Load(path)
	if err != nil {
		return nil, err
	}
	log.Infof("karst: loaded %d tenancy grants from %s", len(grants), path)
	return grants, nil
}

// loadAllowedRegions reads ADR-0045 §4c's deployment-wide region allowlist
// file. Unset returns (nil, nil), which bootstrap.Install's Reconcile treats
// as "revoke everything" -- correct both for a deployment that never
// configured this (every region-bound provider stays unprobed and
// unprovisionable) and for one that just unset it.
func loadAllowedRegions() (regionallow.Document, error) {
	path := os.Getenv(karstAllowedRegionsEnv)
	if path == "" {
		return nil, nil
	}
	doc, err := regionallow.Load(path)
	if err != nil {
		return nil, err
	}
	count := 0
	for _, regions := range doc {
		count += len(regions)
	}
	log.Infof("karst: loaded %d allowed region(s) across %d provider(s) from %s", count, len(doc), path)
	return doc, nil
}

// loadEphemeralAnchors reads ADR-0045 §4d's ephemeral-anchor list and
// duty-cycle schedule file. Unset returns the zero Document, which
// bootstrap.Install's Reconcile treats as "revoke every anchor and zero the
// schedule" -- correct both for a deployment that never configured this and
// for one that just unset it.
func loadEphemeralAnchors() (ephemeralanchor.Document, error) {
	path := os.Getenv(karstEphemeralAnchorsEnv)
	if path == "" {
		return ephemeralanchor.Document{}, nil
	}
	doc, err := ephemeralanchor.Load(path)
	if err != nil {
		return ephemeralanchor.Document{}, err
	}
	log.Infof("karst: loaded %d ephemeral anchor(s) from %s, duty cycle %ds every %ds",
		len(doc.Anchors), path, doc.DutyCycleSeconds, doc.WindowPeriodSeconds)
	return doc, nil
}

// rejectLegacyTurnConfig refuses to start against the fork's own
// `turn:`/`credentials` block in management.json. Karst dropped standalone
// TURN support entirely (Relay-only transport fallback, ADR-0008) and has no
// TURN-credential path of its own left to conflict with, but the inherited
// fork's TimeBasedAuthSecretsManager (server.go, wired in controllers.go)
// still delivers TURN credentials over SyncResponse.NetbirdConfig.Turns if
// an operator's management.json happens to carry a live turn block — most
// plausibly by reusing one written for a plain NetBird deployment. Karst
// does not modify the forked files that implement it — the same reason
// bootstrap.go gives for attaching through seams instead — so this rejects
// the config at startup rather than silently letting a product that no
// longer has TURN start handing out TURN credentials anyway.
//
// A present-but-empty block is not that failure and must stay allowed:
// deploy/compose/bootstrap.sh writes exactly one, `TimeBasedCredentials:
// false` with no `Turns`, to every deployment today, as an inert placeholder
// the fork's config loader is happy to see absent or present. server.go's
// sendInitialSync only ever calls GenerateTurnToken behind
// `TURNConfig.TimeBasedCredentials`, and conversion.go's `turns` projection
// only ever has entries to iterate when `TURNConfig.Turns` is non-empty — so
// neither flag set is the bar for "actually configured", not mere presence
// of the struct.
//
// Fatal rather than a warning because a warning is exactly what would get
// missed in the startup log of the one deployment where it matters.
func rejectLegacyTurnConfig(cfg *nbserver.Config) {
	if err := checkLegacyTurnConfig(cfg); err != nil {
		log.Fatalf("karst: %v", err)
	}
}

// checkLegacyTurnConfig is rejectLegacyTurnConfig's testable half.
func checkLegacyTurnConfig(cfg *nbserver.Config) error {
	if cfg == nil || cfg.NbConfig == nil || cfg.NbConfig.TURNConfig == nil {
		return nil
	}
	turn := cfg.NbConfig.TURNConfig
	if !turn.TimeBasedCredentials && len(turn.Turns) == 0 {
		return nil
	}
	return fmt.Errorf("management.json's turn config block is active (TimeBasedCredentials=%t, "+
		"%d server(s)), which karst-control does not support — Karst dropped standalone TURN "+
		"support in favor of Relay-only transport fallback. Remove the turn block from the config file.",
		turn.TimeBasedCredentials, len(turn.Turns))
}

// parseEstavelleAllocateMaxConcurrent is main's testable half for
// karstEstavelleAllocateMaxConcurrentEnv. Unset (raw == "") returns 0 with no
// warning -- the in-process default. A non-integer raw value is a genuine
// misconfiguration and comes back as err. A successfully parsed non-positive
// value comes back as 0 with warn=true rather than err: this const's own doc
// comment and estavellealloc.Store.Create's both treat non-positive as "refuse
// every allocation request," not a startup failure -- it is this
// deployment's documented default, not a typo the way a non-numeric value
// above is.
func parseEstavelleAllocateMaxConcurrent(raw string) (value int, warn bool, err error) {
	if raw == "" {
		return 0, false, nil
	}
	parsed, err := strconv.Atoi(raw)
	if err != nil {
		return 0, false, fmt.Errorf("%q is not an integer", raw)
	}
	if parsed <= 0 {
		return 0, true, nil
	}
	return parsed, false, nil
}

func loadPolicy() (*policy.Document, error) {
	path := os.Getenv(karstPolicyEnv)
	if path == "" {
		log.Warnf("karst: no %s set; the packet filter will be empty, which is default deny",
			karstPolicyEnv)
		return nil, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read policy %s: %w", path, err)
	}
	// Parsed at startup rather than on first use: a malformed policy should
	// stop the server now, not compile to an empty filter that locks the
	// network out at the moment someone first connects.
	doc, err := policy.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("policy %s: %w", path, err)
	}
	log.Infof("karst: loaded policy from %s (%d rules)", path, len(doc.ACLs))
	return doc, nil
}

// loadEnrollmentRelayCA reads KARST_ENROLLMENT_RELAY_CA_FILE. Anything that
// is not a PEM certificate is dropped with a log line rather than handed to
// every enrolling node, which would refuse the whole invitation over it.
func loadEnrollmentRelayCA(path string) string {
	if path == "" {
		return ""
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		log.Printf("karst: %s=%s: %v -- invitations will carry no relay CA", karstEnrollmentRelayCAFileEnv, path, err)
		return ""
	}
	text := strings.TrimSpace(string(raw))
	if !strings.Contains(text, "-----BEGIN CERTIFICATE-----") || len(text) > 32768 {
		log.Printf("karst: %s=%s is not a PEM certificate of at most 32 KiB -- invitations will carry no relay CA", karstEnrollmentRelayCAFileEnv, path)
		return ""
	}
	return text + "\n"
}
