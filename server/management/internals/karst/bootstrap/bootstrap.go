// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

// Package bootstrap wires KarstControlService into the management daemon.
//
// It attaches through two seams the fork already provides — `SetNewServer` and
// `RegisterGRPCExtension`, the latter documented as "a generic extension point
// with no knowledge of any specific service" — so **no forked file is
// modified**. That matters for the reason Spike 0001 §5.3 measured: 28% of
// upstream commits land on the files we would otherwise diverge on, and every
// line changed there is a future cherry-pick conflict on a security fix.
package bootstrap

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/gorilla/mux"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc"
	"gorm.io/gorm"

	"github.com/netbirdio/netbird/management/internals/controllers/network_map/update_channel"
	karstapi "github.com/netbirdio/netbird/management/internals/karst/api"
	"github.com/netbirdio/netbird/management/internals/karst/audit"
	"github.com/netbirdio/netbird/management/internals/karst/avenalloc"
	"github.com/netbirdio/netbird/management/internals/karst/bedrock"
	karstbilling "github.com/netbirdio/netbird/management/internals/karst/billing"
	"github.com/netbirdio/netbird/management/internals/karst/channel"
	"github.com/netbirdio/netbird/management/internals/karst/compliance"
	"github.com/netbirdio/netbird/management/internals/karst/control"
	"github.com/netbirdio/netbird/management/internals/karst/cplocation"
	"github.com/netbirdio/netbird/management/internals/karst/egress"
	"github.com/netbirdio/netbird/management/internals/karst/ephemeralanchor"
	"github.com/netbirdio/netbird/management/internals/karst/estavellealloc"
	"github.com/netbirdio/netbird/management/internals/karst/estavelleprobe"
	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/estavelleroster"
	"github.com/netbirdio/netbird/management/internals/karst/estavelleservice"
	"github.com/netbirdio/netbird/management/internals/karst/estavelletelemetry"
	"github.com/netbirdio/netbird/management/internals/karst/estavelleusage"
	"github.com/netbirdio/netbird/management/internals/karst/firstrun"
	"github.com/netbirdio/netbird/management/internals/karst/grouplocation"
	"github.com/netbirdio/netbird/management/internals/karst/ha"
	"github.com/netbirdio/netbird/management/internals/karst/httplimit"
	"github.com/netbirdio/netbird/management/internals/karst/identity"
	"github.com/netbirdio/netbird/management/internals/karst/infraconnections"
	"github.com/netbirdio/netbird/management/internals/karst/knownevents"
	"github.com/netbirdio/netbird/management/internals/karst/locationreg"
	"github.com/netbirdio/netbird/management/internals/karst/metrichistory"
	"github.com/netbirdio/netbird/management/internals/karst/node"
	"github.com/netbirdio/netbird/management/internals/karst/policy"
	"github.com/netbirdio/netbird/management/internals/karst/psk"
	"github.com/netbirdio/netbird/management/internals/karst/regionallow"
	"github.com/netbirdio/netbird/management/internals/karst/rollout"
	"github.com/netbirdio/netbird/management/internals/karst/roster"
	"github.com/netbirdio/netbird/management/internals/karst/routetelemetry"
	"github.com/netbirdio/netbird/management/internals/karst/scalingmode"
	"github.com/netbirdio/netbird/management/internals/karst/tenancy"
	"github.com/netbirdio/netbird/management/internals/karst/trafficaudit"
	"github.com/netbirdio/netbird/management/internals/karst/tutorialmode"
	"github.com/netbirdio/netbird/management/internals/karst/usage"
	meshdomainmanager "github.com/netbirdio/netbird/management/internals/modules/meshdomain/manager"
	nbserver "github.com/netbirdio/netbird/management/internals/server"
	"github.com/netbirdio/netbird/management/server/account"
	"github.com/netbirdio/netbird/management/server/http/middleware/bypass"
	nbpeer "github.com/netbirdio/netbird/management/server/peer"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/management/server/types"
	"github.com/netbirdio/netbird/shared/management/proto"
	"github.com/netbirdio/netbird/util/crypt"
)

// EpochSeconds and CurrentEpoch used to live here; both moved to
// control.EpochSeconds/control.CurrentEpoch so control.EpochScheduler (which
// keeps the epoch live for the life of the process — see its doc comment for
// why deriving the value once at startup was not enough on its own) can call
// CurrentEpoch without a circular import back into this package.
//
// The cost this package's comment used to note here still applies unchanged:
// the epoch is only as good as the clock. A server whose time is badly wrong
// hands out PSKs from a different generation than its peers, and because
// §7.3 accepts n and n-1, a skew beyond one epoch is what breaks it — 24
// hours of slack, which NTP failure would have to be severe to exceed.

// ServerKeys is the singleton row holding the server's long-lived secrets.
//
// These MUST persist. Nodes **pin** the public halves at enrollment, so
// regenerating them on restart does not degrade gracefully — it breaks every
// enrolled node at once, with each one reporting that the server failed to
// authenticate. Losing this row is an outage that looks like an attack.
type ServerKeys struct {
	ID uint `gorm:"primaryKey"`
	// 64-byte ML-KEM-768 seed. Secret.
	KemSeed []byte `gorm:"not null"`
	// 32-byte ML-DSA-65 seed. Secret.
	IdentitySeed []byte `gorm:"not null"`
	// 32-byte per-pair PSK master (§2.6). Secret, and the most valuable byte
	// string in the deployment: it derives every PSK in the network.
	PSKMaster []byte `gorm:"not null"`
	// Sealed says the three columns above hold FieldEncrypt ciphertexts
	// rather than the raw seeds (serverkeys_seal.go). False on every row
	// written before sealing existed; loadOrCreateKeys always returns the
	// seeds opened.
	Sealed    bool      `gorm:"not null;default:false"`
	CreatedAt time.Time `json:"-"`
}

func (ServerKeys) TableName() string { return "karst_server_keys" }

// Karst is the assembled service and the material a node must be given.
type Karst struct {
	Service   *control.Service
	StaticKEM []byte
	VerifyKey []byte
	Epoch     uint32
	// Nodes is the enrolled-identity store, exposed so a co-located relay's
	// roster can be rendered from it (PLAN.md §5, GitHub issue [#47](https://github.com/karst-net/karst/issues/47)). Read-only
	// as far as that caller is concerned; the handlers above own the writes.
	Nodes *node.Store
	// Chain, Audit, and Store are exposed so an optional bedrock.Fleet can be
	// wired up outside this package — ADR-0016, ADR-0033 §2, GitHub issues
	// [#61](https://github.com/karst-net/karst/issues/61) and #166. Env-var
	// parsing belongs in main.go alongside every other KARST_* variable, not
	// in this package, which stays agnostic of how it is configured.
	Chain *bedrock.Log
	Audit *audit.Log
	// Store is the account-scoped Bedrock configuration store (mode, quorum)
	// — Fleet.Reconcile reads which accounts have Bedrock enabled from it.
	Store *bedrock.Store
	// RelayServices exposes the observation worker for process-scoped startup.
	RelayServices *estavelleservice.Store
	// TrafficAudit is exposed so the co-located roster writer can publish the
	// account references relays quote in their reports (ADR-0082).
	TrafficAudit *trafficaudit.Store
}

const trafficAuditRetentionEnv = "KARST_TRAFFIC_AUDIT_RETENTION_DAYS"

// trafficAuditRetention reads how long traffic audit data is kept.
func trafficAuditRetention() (time.Duration, error) {
	raw := os.Getenv(trafficAuditRetentionEnv)
	if raw == "" {
		return trafficaudit.DefaultRetention, nil
	}
	const maxDays = int(trafficaudit.MaxRetention / (24 * time.Hour))
	days, err := strconv.Atoi(raw)
	if err != nil || days < 1 || days > maxDays {
		return 0, fmt.Errorf("%s must be a whole number of days from 1 to %d", trafficAuditRetentionEnv, maxDays)
	}
	return time.Duration(days) * 24 * time.Hour, nil
}

// relayAllocatePollInterval is estavellealloc.RunAllocateWorker's own tick
// interval -- matches the external Rust loop's own documented example
// default (docs/operations/scaler-aws-driver.md's poll_interval_secs = 15,
// since removed along with that loop). Not operator-configurable: unlike
// the control-API base URL or the concurrency ceiling, there is no
// security or correctness reason an operator would need to change this.
const relayAllocatePollInterval = 15 * time.Second

// estavelleRosterBypassPath is estavelleroster's own pull endpoint's bypass
// pattern — a package constant rather than a literal repeated at both its
// registration site and its regression test, so the two cannot drift apart.
// "*" matches one path segment under path.Match, exactly the estavelleId one.
const estavelleRosterBypassPath = "/api/karst/v1/estavelles/*/roster"

// paddleWebhookPath is where Paddle posts billing events. Paddle's own
// signature and freshness check (karstbilling.PaddleWebhookVerifier) is its
// sole authentication; it has no account session to present.
const paddleWebhookPath = "/karst/v1/webhooks/paddle"

// relaySignedEndpointBypassPaths is every AuthMiddleware bypass pattern a
// signature-authenticated endpoint needs to be reachable: one entry per
// route registerRelaySignedEndpoints (or, for enroll, api.RegisterEndpoints)
// mounts, each as exact as path.Match allows. A bypass only skips the
// session check; every one of these handlers still runs its own signature
// check, and TestRelaySignedRoutesReachTheirOwnAuthentication walks the
// router to show that and that no session route is covered.
var relaySignedEndpointBypassPaths = []string{
	// ADR-0045 §6: a not-yet-registered relay's one-off enrollment token.
	estavelleusage.APIPrefix + karstapi.EstavellesEnrollPath,
	// estavelleroster.pull: ML-DSA-87 signature over the estavelle id.
	estavelleRosterBypassPath,
	// karstbilling.NewPaddleWebhookHandler: Paddle-Signature HMAC.
	estavelleusage.APIPrefix + paddleWebhookPath,
	// estavelletelemetry.report (ADR-0021): ML-DSA-87 signed report.
	"/api/karst/v1/estavelles/*/telemetry",
	// estavelleusage upload: KarstUsage request signature plus the batch's own.
	estavelleusage.APIPrefix + estavelleusage.UploadPath,
	// api.RegisterEstavelleCreditEndpoint: signed credit request and surrender.
	estavelleusage.APIPrefix + estavelleusage.CreditRequestPath,
	estavelleusage.APIPrefix + estavelleusage.CreditSurrenderPath + "*/surrender",
}

// registerRelaySignedEndpointAuthBypasses adds every bypass-list entry a
// relay-signed endpoint (ADR-0021: authenticated by its own ML-DSA-87
// signature, not a user session) or the Paddle webhook needs to actually be
// reachable — see this function's call site for why these are needed at
// all. Pulled out of that call site so a unit test can exercise exactly
// what production wiring calls, instead of a copy of the pattern that could
// drift from it.
func registerRelaySignedEndpointAuthBypasses() {
	for _, p := range relaySignedEndpointBypassPaths {
		if err := bypass.AddBypassPath(p); err != nil {
			log.WithError(err).Errorf("karst: failed to register the auth bypass path %q", p)
		}
	}
}

// apiBodyLimit is the router-wide request body cap: httplimit's default for
// every route, raised only for the relay usage upload, whose signed batches
// can reach estavelleusage.MaxUploadBodyBytes.
func apiBodyLimit() (*httplimit.BodyLimit, error) {
	return httplimit.NewBodyLimit(httplimit.DefaultBodyLimit, map[string]int64{
		estavelleusage.APIPrefix + estavelleusage.UploadPath: estavelleusage.MaxUploadBodyBytes,
	})
}

// relaySignedEndpoints is what registerRelaySignedEndpoints' handlers need.
type relaySignedEndpoints struct {
	paddleVerifier *karstbilling.PaddleWebhookVerifier
	billing        *karstbilling.Store
	relays         *estavellereg.Store
	roster         roster.NodeSource
	relayServices  *estavelleservice.Store
	prober         *estavelleprobe.Prober
	trafficAudit   *trafficaudit.Store
	usage          *estavelleusage.Store
}

// registerRelaySignedEndpoints mounts every route that authenticates by a
// signature rather than an account session, and registers the bypass
// entries that let a request reach it. Kept in one place, beside its
// bypass list, so a new signed route cannot be added without the test that
// walks this function's router noticing a missing bypass.
func registerRelaySignedEndpoints(router *mux.Router, e relaySignedEndpoints) {
	registerRelaySignedEndpointAuthBypasses()
	router.Handle(paddleWebhookPath, karstbilling.NewPaddleWebhookHandler(e.paddleVerifier, e.billing)).Methods(http.MethodPost)
	estavelletelemetry.RegisterEndpoints(router, e.relays)
	estavelleroster.RegisterEndpoints(router, e.roster, e.relayServices, e.relays, e.prober, e.trafficAudit)
	estavelleusage.RegisterUploadEndpoint(router, e.usage)
	karstapi.RegisterEstavelleCreditEndpoint(router, e.usage, e.billing)
}

// Install registers KarstControlService on the daemon's gRPC server.
//
// Returns the pins an operator must distribute with auth keys. Handing out
// only the KEM half silently downgrades forward secrecy, so both are returned
// together and logged together.
// The relay registry is passed in rather than discovered because a relay's
// identity key is a pin: §4.2 has a node trust the key this server vouches for
// and nothing else, which is only meaningful if a human decided what it is.
// Nil means no relays, and therefore no relaying — see karst/estavellereg.
//
// scalerAdvisorURL is ADR-0045 §7 Phase 1 PR 5's own operator-configured
// address (KARST_SCALER_ADVISOR_URL): where karst-scaler advise's own
// loopback /recommendations endpoint is reachable from this server's host.
// Empty means the GET /karst/v1/scaler/recommendations endpoint is
// configured-but-absent — see RegisterEndpoints' own doc comment.
//
// relayAllocateControlAPIBase and relayAllocateMaxConcurrent are ADR-0045's
// 2026-11-04 addendum's own two operator-configured values for the
// in-process relay-allocation actuation loop (estavellealloc.RunAllocateWorker,
// below) -- KARST_RELAY_ALLOCATE_CONTROL_API_BASE (this server's own
// externally-reachable API base, embedded in every launched instance's
// enroll bundle) and KARST_RELAY_ALLOCATE_MAX_CONCURRENT (the per-account
// concurrency ceiling ADR-0045 §6 bullet 4 requires as mandatory
// configuration with no "unlimited" value). Either left unset fails every
// allocation closed with a clear reason, the same "configured-but-absent"
// posture scalerAdvisorURL already has -- see estavellealloc.Store.Create and
// provisionStep's own doc comments.
func Install(s *nbserver.BaseServer, pol *policy.Document, relays []*proto.KarstEstavelle, tenancyGrants []tenancy.Grant, allowedRegions regionallow.Document, ephemeralAnchors ephemeralanchor.Document, scalerAdvisorURL string, demandHistoryInterval, demandHistoryRetention time.Duration, relayAllocateControlAPIBase, relayAllocateControlAPICACertPEM string, relayAllocateMaxConcurrent int, enrollmentRelayCAPEM string) (*Karst, error) {
	sql, ok := s.Store().(*store.SqlStore)
	if !ok {
		// Karst owns three tables of its own and reaches the database through
		// the store's GORM handle. A non-SQL store would need its own
		// implementation rather than a silent degradation.
		return nil, errors.New("karst: the store is not SQL-backed")
	}
	db := sql.GetDB()
	if err := sql.InitializeDeviceUsage(); err != nil {
		return nil, fmt.Errorf("karst: device usage: %w", err)
	}

	// BaseServer.Metrics() is lazily memoized and fatal-on-error at
	// construction, so it is always non-nil here — no nil check needed before
	// handing karstMetrics to the constructors below.
	karstMetrics := s.Metrics().KarstMetrics()

	// One FieldEncrypt for every Karst column sealed under the data-store
	// key: the server keys here, infrastructure connection secrets below.
	var fieldEncrypt *crypt.FieldEncrypt
	if s.Config.DataStoreEncryptionKey != "" {
		var err error
		fieldEncrypt, err = crypt.NewFieldEncrypt(s.Config.DataStoreEncryptionKey)
		if err != nil {
			return nil, fmt.Errorf("karst: data-store field encryption: %w", err)
		}
	}

	keys, err := loadOrCreateKeys(db, fieldEncrypt)
	if err != nil {
		return nil, err
	}

	static, err := channel.NewStaticFromSeed(keys.KemSeed)
	if err != nil {
		return nil, fmt.Errorf("karst: restore static key: %w", err)
	}
	srvIdentity, err := identity.FromSeed(keys.IdentitySeed)
	if err != nil {
		return nil, fmt.Errorf("karst: restore server identity: %w", err)
	}
	master, err := psk.NewSoftwareMaster(keys.PSKMaster)
	if err != nil {
		return nil, fmt.Errorf("karst: psk master: %w", err)
	}
	deriver, err := psk.NewDeriver(master)
	if err != nil {
		return nil, fmt.Errorf("karst: psk deriver: %w", err)
	}
	// ADR-0080 (#686): the external check an Estavelle replacement must
	// pass before it is admitted. KARST_RELAY_ALLOCATE_PROBE_CA_PEM is the
	// probe's counterpart of karstd's estavelle_ca_file: a CA, beside the
	// system roots, that the replacement's TLS certificate may chain to.
	estavelleProber, err := estavelleprobe.New(db, master, os.Getenv("KARST_RELAY_ALLOCATE_PROBE_CA_PEM"))
	if err != nil {
		return nil, fmt.Errorf("karst: estavelle probe: %w", err)
	}

	nodes, err := node.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: node store: %w", err)
	}
	var paddleWebhookVerifier *karstbilling.PaddleWebhookVerifier
	if secret := os.Getenv("KARST_PADDLE_WEBHOOK_SECRET"); secret != "" {
		paddleWebhookVerifier, err = karstbilling.NewPaddleWebhookVerifier(secret)
		if err != nil {
			return nil, fmt.Errorf("karst: configure Paddle webhook: %w", err)
		}
	}
	paddleEnabled := false
	if configured := os.Getenv("KARST_PADDLE_ENABLED"); configured != "" {
		paddleEnabled, err = strconv.ParseBool(configured)
		if err != nil {
			return nil, fmt.Errorf("karst: KARST_PADDLE_ENABLED must be a boolean: %w", err)
		}
	}
	if paddleEnabled && paddleWebhookVerifier == nil {
		return nil, fmt.Errorf("karst: Paddle collection requires KARST_PADDLE_WEBHOOK_SECRET")
	}
	// Enabled collection defaults to Paddle sandbox. Production charging needs
	// an independent operator approval flag so a missing/typoed environment
	// setting cannot turn pilot traffic into live transactions.
	paddleSandbox := paddleEnabled
	if configured := os.Getenv("KARST_PADDLE_SANDBOX"); configured != "" {
		paddleSandbox, err = strconv.ParseBool(configured)
		if err != nil {
			return nil, fmt.Errorf("karst: KARST_PADDLE_SANDBOX must be a boolean: %w", err)
		}
	}
	paddleLiveApproved := false
	if configured := os.Getenv("KARST_PADDLE_LIVE_APPROVED"); configured != "" {
		paddleLiveApproved, err = strconv.ParseBool(configured)
		if err != nil {
			return nil, fmt.Errorf("karst: KARST_PADDLE_LIVE_APPROVED must be a boolean: %w", err)
		}
	}
	if err := validatePaddleMode(paddleEnabled, paddleSandbox, paddleLiveApproved); err != nil {
		return nil, err
	}
	paddleClient, err := karstbilling.NewPaddleClient(paddleEnabled, paddleSandbox, os.Getenv("KARST_PADDLE_API_KEY"), nil)
	if err != nil {
		return nil, fmt.Errorf("karst: configure Paddle client: %w", err)
	}
	// Old portal grants bypassed consumption and can no longer be trusted.
	// Invalidate them on upgrade, including grants whose ownership row was
	// deleted by the old redemption path. Newly issued grants carry ownership
	// atomically in the setup-key row and are unaffected on later starts.
	if err := invalidateLegacyEnrollmentGrants(db); err != nil {
		return nil, err
	}
	// Sessions a previous process was serving are still open in the table: its
	// streams' deferred closes did not run, because the process is gone. Close
	// them at the last request each one was seen making, and drop history past
	// the retention window, before anything can read the table back.
	recovered, pruned, err := nodes.RecoverSessions(time.Now())
	if err != nil {
		return nil, fmt.Errorf("karst: recover device sessions: %w", err)
	}
	if recovered > 0 || pruned > 0 {
		log.Infof("karst: device sessions: closed %d left open by a previous run, pruned %d past %s",
			recovered, pruned, node.SessionRetention)
	}
	// Tenant-supplied audit sinks and LXD addresses may reach public
	// addresses only, plus whatever private ranges the operator lists.
	egressPolicy, err := egress.ParseAllowPrivate(os.Getenv(egress.AllowPrivateEnv))
	if err != nil {
		return nil, fmt.Errorf("karst: %w", err)
	}
	auditLog, err := audit.New(db)
	if err != nil {
		return nil, fmt.Errorf("karst: audit log: %w", err)
	}
	auditLog.SetEgressPolicy(egressPolicy)
	// Delivery is outbox-backed: startup immediately retries events that were
	// queued before a restart, while receiver failures never block a control
	// mutation or alter the append-only chain.
	auditLog.StartDeliveryWorker(context.Background(), audit.NewTransport(egressPolicy), 5*time.Second, 100)
	complianceStore, err := compliance.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: compliance store: %w", err)
	}
	complianceStore.StartRetentionWorker(context.Background(), func(err error) { log.WithError(err).Error("karst: prune compliance evidence") })
	policyStore, err := policy.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: policy store: %w", err)
	}
	// complianceDraftStore is #363 PR5's persisted admin policy-write store
	// for compliance guardrails -- see control.PermitHandler's own Draft
	// field doc comment for why PermitHandler.Draft is wired to its
	// CurrentDraft method below rather than left nil.
	complianceDraftStore, err := policy.NewComplianceDraftStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: compliance draft store: %w", err)
	}
	// GitHub issue #681: a change to the Estavelle registry, its grants or a
	// route's candidates is pushed to the account's nodes rather than left
	// for their next 60 s poll.
	netmapPush := newNetmapPusher(sql, s.PeersUpdateManager(), nodes)
	relayStore, err := estavellereg.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: relay store: %w", err)
	}
	relayStore.OnChange = netmapPush.Notify
	relayStore.Metrics = karstMetrics
	usageRelayStore, err := estavelleusage.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: relay usage store: %w", err)
	}
	billingStore, err := karstbilling.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: billing store: %w", err)
	}
	billingStore.StartRetentionWorker(context.Background(), 24*time.Hour, func(err error) {
		log.WithError(err).Error("karst: prune billing history")
	})
	billingStore.StartPaymentWorker(context.Background(), paddleClient, time.Minute, func(err error) {
		log.WithError(err).Error("karst: process Paddle payment outbox")
	})
	billingStore.StartWebhookWorker(context.Background(), 5*time.Second, func(err error) {
		log.WithError(err).Error("karst: process Paddle webhook inbox")
	})
	go karstbilling.RunEstavelleAlertWorker(context.Background(), billingStore, usageRelayStore, 5*time.Minute, func(err error) {
		log.WithError(err).Error("karst: relay billing alert evaluation failed")
	})
	// ADR-0045 §8 (Phase 3): retains demand history on an interval so a
	// future forecaster (and the NOC view's own time-series panels) have
	// data to train/chart against -- see estavellereg.Store's own doc comment
	// on RegionDemandSample for why this did not already exist.
	relayStore.StartDemandHistoryWorker(context.Background(), demandHistoryInterval, demandHistoryRetention)
	relayServiceStore, err := estavelleservice.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: relay service store: %w", err)
	}
	relayServiceStore.OnChange = netmapPush.Notify
	relayServiceStore.LifecycleAgents = nodes
	// ADR-0082: who used this deployment's Estavelles, how much and when.
	auditRetention, err := trafficAuditRetention()
	if err != nil {
		return nil, fmt.Errorf("karst: traffic audit: %w", err)
	}
	trafficAuditStore, err := trafficaudit.NewStore(db, nodes, relayServiceStore, auditRetention)
	if err != nil {
		return nil, fmt.Errorf("karst: %w", err)
	}
	trafficAuditStore.StartRetentionWorker(context.Background(), func(err error) {
		log.WithError(err).Error("karst: prune traffic audit data")
	})
	// ADR-0063/#455: the admin-triggered relay allocation record and its
	// own state machine, independent of relayServiceStore's access state
	// and the scaler's pool state. See estavellealloc's own package doc.
	relayAllocationStore, err := estavellealloc.NewStore(db, nodes)
	if err != nil {
		return nil, fmt.Errorf("karst: relay allocation store: %w", err)
	}
	relayAllocationStore.SetMaxConcurrentAllocations(relayAllocateMaxConcurrent)
	// ADR-0071/#592: aven (exit/subnet node) allocations, the sibling of
	// estavelle allocations, sharing their concurrency ceiling setting.
	avenAllocationStore, err := avenalloc.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: aven allocation store: %w", err)
	}
	avenAllocationStore.SetMaxConcurrentAllocations(relayAllocateMaxConcurrent)
	// ADR-0066/#484: the admin-tracked component rollout plan and its own
	// state machine. Reuses nodes (the same *node.Store already threaded
	// into NetmapHandler) as its fleet compatibility checker -- see
	// rollout.Preview's own doc comment for why this package has no
	// reconciliation loop, unlike relayAllocationStore just above.
	rolloutStore, err := rollout.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: rollout plan store: %w", err)
	}
	knownEventsStore, err := knownevents.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: known events store: %w", err)
	}
	// ADR-0046 §1 extension: the NOC map's admin-authorized "possible
	// locations" registry, and the location each route gateway group and
	// the control plane itself declare -- see each package's own doc
	// comment.
	locationStore, err := locationreg.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: location registry: %w", err)
	}
	groupLocationStore, err := grouplocation.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: group location store: %w", err)
	}
	controlPlaneLocationStore, err := cplocation.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: control plane location store: %w", err)
	}
	bedrockStore, err := bedrock.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: bedrock store: %w", err)
	}
	bedrockLog, err := bedrock.NewLog(db)
	if err != nil {
		return nil, fmt.Errorf("karst: bedrock log: %w", err)
	}
	bedrockLog.Metrics = karstMetrics
	// ADR-0037: operator-granted cross-tenant account access. Reconciled
	// declaratively against tenancyGrants on every boot -- an empty/nil
	// slice (KARST_TENANCY_GRANTS_FILE unset) clears any grants a previous
	// run left, the same "the file is the whole truth" convention the relay
	// and TURN registries already use. Injected into s's container so
	// BaseServer.IsValidChildAccount (internals/server/modules.go) can reach
	// it without this package depending back on that one.
	tenancyStore, err := tenancy.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: tenancy store: %w", err)
	}
	if err := tenancyStore.Reconcile(context.Background(), tenancyGrants); err != nil {
		return nil, fmt.Errorf("karst: tenancy: reconcile grants: %w", err)
	}
	nbserver.Inject(s, tenancyStore)
	// ADR-0045 §4c: the deployment-wide region allowlist. Reconciled
	// declaratively against allowedRegions on every boot, the identical
	// convention tenancyStore just above uses -- an empty/nil map
	// (KARST_ALLOWED_REGIONS_FILE unset) clears any allowlist a previous run
	// left, which is the ADR's own fail-closed default rather than a special
	// case. Handed directly to the NetmapHandler constructed below, not
	// injected via nbserver.Inject -- unlike tenancy, nothing outside this
	// package's own netmap projection needs to reach it.
	regionAllowStore, err := regionallow.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: region allowlist store: %w", err)
	}
	if err := regionAllowStore.Reconcile(context.Background(), allowedRegions); err != nil {
		return nil, fmt.Errorf("karst: region allowlist: reconcile: %w", err)
	}
	// ADR-0045 §4d: the ephemeral-anchor list and duty-cycle schedule.
	// Reconciled declaratively against ephemeralAnchors on every boot, the
	// identical convention regionAllowStore just above uses -- a zero
	// Document (KARST_EPHEMERAL_ANCHORS_FILE unset) clears any anchors a
	// previous run left and zeroes the schedule, this package's own
	// fail-closed default rather than a special case.
	ephemeralAnchorStore, err := ephemeralanchor.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: ephemeral anchor store: %w", err)
	}
	if err := ephemeralAnchorStore.Reconcile(context.Background(), ephemeralAnchors); err != nil {
		return nil, fmt.Errorf("karst: ephemeral anchors: reconcile: %w", err)
	}
	// Issue #281: per-route egress telemetry, self-reported by each route's
	// current gateway over the control channel's own existing session --
	// handed to NetmapHandler the same way regionAllowStore is above, and
	// to karstapi the same way groupLocationStore is, for the NOC view's
	// read side.
	routeTelemetryStore, err := routetelemetry.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: route telemetry store: %w", err)
	}
	// ADR-0079: the last day of CPU/memory/network samples behind the NOC
	// view's trends, plus this process's own sampler for the control-plane
	// marker (it has no peer to report on its behalf).
	metricHistoryStore, err := metrichistory.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: metric history store: %w", err)
	}
	selfSampler := &metrichistory.SelfSampler{}
	go selfSampler.Run(context.Background(), metricHistoryStore, time.Minute)
	karstapi.SetNocMetricSources(metricHistoryStore, selfSampler)
	// Issue #356/#379: the deployment-wide ADR-0045 §7 Phase 1 (manual)/
	// Phase 2 (automated) actuation switch. No boot-time reconcile against
	// a config file, unlike regionAllowStore/ephemeralAnchorStore above --
	// this is an admin-editable live setting (#380), not something a
	// deploy-time document should overwrite on every restart.
	scalingModeStore, err := scalingmode.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: scaling mode store: %w", err)
	}
	// The console's first-run onboarding gate (default domain + initial
	// groups) -- see package firstrun's own doc comment for why NewStore's
	// backfill, not a hook into account creation, is what makes a missing
	// row safe to default to "incomplete".
	firstRunStore, err := firstrun.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: first-run store: %w", err)
	}
	// The console's per-page guidance-text on/off switch, default-on.
	tutorialModeStore, err := tutorialmode.NewStore(db)
	if err != nil {
		return nil, fmt.Errorf("karst: tutorial mode store: %w", err)
	}
	// ADR-0045 §6 addenda: admin-entered AWS/Azure/GCP/Kubernetes
	// infrastructure connections for the Authorized Locations picker.
	// Requires the same data-store encryption key boot.go already threads
	// into the main SQL store (s.Store()) -- infraconnections.NewStore
	// refuses to store a credential unencrypted, so a deployment with no
	// key configured simply cannot create one (Create returns
	// ErrEncryptionRequired); List/Discover/Delete still work against
	// anything created while a key was configured.
	infraConnectionStore, err := infraconnections.NewStore(db, fieldEncrypt)
	if err != nil {
		return nil, fmt.Errorf("karst: infrastructure connection store: %w", err)
	}
	infraConnectionStore.SetEgressPolicy(egressPolicy)
	// relayAllocationStore itself implements infraconnections.AllocationReferenceChecker
	// (estavellealloc.Store.HasNonTerminalAllocations) -- wired here, the one
	// place both stores already exist, rather than through NewStore's own
	// signature (see AllocationReferenceChecker's own doc comment for why).
	infraConnectionStore.SetAllocationReferenceChecker(allocationReferenceCheckers{relayAllocationStore, avenAllocationStore})
	// GitHub issue #607: record where each AWS connection configured before
	// launch_location existed actually launches. One DescribeSubnets per
	// such connection, off the boot path.
	go infraConnectionStore.BackfillLaunchLocations(context.Background())
	// ADR-0045's 2026-11-04 addendum / ADR-0063's own addendum: the
	// in-process AWS actuation loop, replacing the external
	// `karst-scaler allocate` Rust process this package used to depend
	// on. Always started -- no feature flag, the same always-on posture
	// control/relay/console already have -- but every step still refuses
	// outright until an operator has configured
	// KARST_RELAY_ALLOCATE_CONTROL_API_BASE, KARST_RELAY_ALLOCATE_MAX_CONCURRENT,
	// and the connection's own launch defaults (Settings), so a
	// deployment that never touches AWS allocation sees no behavior
	// change from this loop running.
	if enroller, ok := s.AccountManager().(interface {
		MintEstavelleEnrollKey(context.Context, string, string, time.Duration) (string, error)
	}); ok {
		go estavellealloc.RunAllocateWorker(context.Background(), relayAllocationStore, estavellealloc.AllocateDeps{
			InfraConnections: infraConnectionStore,
			Enroll:           enroller,
			Estavelles:       relayStore,
			Deenroll:         relayStore,
			Grants:           relayServiceStore,
			// relayStore (estavellereg.Store) already implements
			// LatestTelemetry -- issue #560's zero-downtime replacement
			// "admitting" check reuses it rather than a second dependency.
			Telemetry: relayStore,
			Probe:     estavelleProber,
			// ADR-0080 (#684): a replacement moves the old instance's
			// clients before stopping it -- marked retiring (relayStore),
			// confirmed by its telemetry and by the account's online
			// devices having been sent the change (nodes, #683).
			Retiring:            relayStore,
			Cutover:             nodes,
			Devices:             accountDeviceHandles(sql),
			ConfirmDeadline:     replaceConfirmDeadline(),
			ControlAPIBase:      relayAllocateControlAPIBase,
			ControlAPICACertPEM: relayAllocateControlAPICACertPEM,
		}, relayAllocatePollInterval, func(err error) {
			log.WithError(err).Error("karst: relay allocation: allocate worker tick failed")
		})
	} else {
		log.Warn("karst: relay allocation: account manager does not support minting relay-enroll keys; the allocate worker was not started")
	}
	// ADR-0071: the aven allocation worker. Like the estavelle worker it
	// always runs and fails each allocation closed with a clear reason
	// until KARST_ESTAVELLE_ALLOCATE_CONTROL_API_BASE is set.
	if accounts, ok := s.AccountManager().(avenalloc.Accounts); ok {
		go avenalloc.RunWorker(context.Background(), avenAllocationStore, avenalloc.Deps{
			InfraConnections: infraConnectionStore,
			Accounts:         accounts,
			ControlAPIBase:   relayAllocateControlAPIBase,
			ServerKEMPin:     static.PublicKey(),
			ServerVerifyPin:  srvIdentity.Public(),
			RelayCAPEM:       enrollmentRelayCAPEM,
			Sessions:         nodes,
			// Version replacement (#687, ADR-0080).
			Health:   routeTelemetryStore,
			Retiring: nodes,
			Cutover:  nodes,
			Devices:  avenalloc.AccountDevices(accountDeviceHandles(sql)),
			Notify:   netmapPush.Notify,
		}, relayAllocatePollInterval, func(err error) {
			log.WithError(err).Error("karst: aven allocation: worker tick failed")
		})
	} else {
		log.Warn("karst: aven allocation: account manager does not support aven allocation; the worker was not started")
	}
	// Static relays remain a fallback for accounts that have not created an
	// account-scoped registry. They are not copied into a global table at boot.
	// The configured document remains a read-only fallback for accounts that
	// have not yet written their own policy. Persisting it here would turn one
	// operator file into a global, cross-account policy revision.

	bodyLimit, err := apiBodyLimit()
	if err != nil {
		return nil, fmt.Errorf("karst: API body limit: %w", err)
	}

	// Register after NewAPIHandler has installed the shared auth, CORS, and
	// metrics middleware and its built-in routes, so the route ordering stays
	// mechanically clear. router.Use'ing NewAPIHandler's AuthMiddleware onto
	// this whole "/api" subrouter (handler.go) runs for every route under it,
	// karstRouter or not, and registering a handler on the parent router
	// instead of karstRouter only skips karstAuthorization's own per-route
	// role check, not AuthMiddleware itself. Any relay-signed endpoint below
	// -- one that authenticates by an ML-DSA-87 signature, not a user
	// session (ADR-0021) -- therefore needs an explicit bypass entry, or
	// every real call 401s with AuthMiddleware's own "no valid
	// authentication provided" before the handler, and its actual signature
	// check, ever runs.
	if err := s.RegisterAPIExtension(nbserver.APIExtension{Register: func(router *mux.Router) {
		// Cap every request body on the whole "/api" subrouter, NetBird's
		// handlers included (they decode r.Body with no limit, some of them
		// before any session check). gorilla runs router.Use middleware for
		// every route at match time, whenever it was registered.
		router.Use(bodyLimit.Middleware)
		// estavellesEnroll (ADR-0045 §6) authenticates a not-yet-registered
		// relay's own one-off enrollment token directly, exactly because it
		// has no router-level session to present. Without this bypass entry
		// every real enroll call 401s with AuthMiddleware's own "token
		// invalid" (it reads the enroll secret as a malformed JWT) before
		// estavellesEnroll's handler -- and its actual token check -- ever
		// runs; this went unnoticed all the way through PR #572 because no
		// container reached a real enroll POST until EC2-backed Local Zone
		// support (#573) finally got one past every earlier blocker.
		//
		// estavelleroster's own pull endpoint (registered below) has the
		// identical gap: it sits directly on this router, same as
		// estavellesEnroll above, but -- unlike that route -- nothing ever
		// added its path to the bypass list, so AuthMiddleware rejects every
		// real pull with a bare 401 before estavelleroster.pull's own
		// ML-DSA-87 signature check ever runs. This went unnoticed through
		// PRs #577-#579 because every earlier blocker (the missing
		// remote-roster-pull mechanism, the IAM/Destroy-polling gap, the
		// request's own dropped "/api" path prefix) kept a real pull from
		// ever reaching this far.
		//
		// The Paddle webhook, relay telemetry, relay usage batches and relay
		// credits had the same gap until every signed route moved into
		// registerRelaySignedEndpoints (registered last, below) with its
		// bypass entry beside it.
		karstapi.RegisterEnrollmentMetadata(router, static.PublicKey(), srvIdentity.Public(), enrollmentRelayCAPEM)
		karstapi.SetEstavelleEnrollPins(static.PublicKey(), srvIdentity.Public())
		karstapi.RegisterTrafficAuditEndpoints(router, s.PermissionsManager(), trafficAuditStore, relayStore, auditLog)
		karstapi.RegisterUsageEndpoints(router, s.PermissionsManager(), usage.Reporter{DB: db}, auditLog)
		karstapi.RegisterEstavelleUsageEndpoints(router, s.PermissionsManager(), usageRelayStore, auditLog)
		karstapi.RegisterEstavelleAlertEndpoints(router, s.PermissionsManager(), usageRelayStore, billingStore, auditLog)
		karstapi.RegisterEstavelleCapEndpoints(router, s.PermissionsManager(), billingStore, auditLog)
		karstapi.RegisterPaymentEndpoints(router, s.PermissionsManager(), db, billingStore, auditLog, paddleClient != nil)
		domainManager := meshdomainmanager.NewManager(s.Store(), s.AccountManager(), s.PermissionsManager())
		karstapi.RegisterEndpoints(nodes, s.AccountManager(), s.AccountManager(), auditLog, policyStore, relayStore, bedrockStore, bedrockLog, s.AccountManager(), s.PermissionsManager(), domainManager, tenancyStore, regionAllowStore, scalerAdvisorURL, knownEventsStore, locationStore, groupLocationStore, controlPlaneLocationStore, s.AccountManager(), regionAllowStore, ephemeralAnchorStore, routeTelemetryStore, scalingModeStore, firstRunStore, tutorialModeStore, infraConnectionStore, nodes, complianceStore, complianceDraftStore, router)
		karstapi.RegisterOverlayNetworkEndpoints(router, s.PermissionsManager(), s.AccountManager(), s.SettingsManager())
		karstapi.RegisterEstavelleServiceEndpoints(router, s.PermissionsManager(), relayServiceStore, karstapi.EstavelleServiceOptions{Accounts: s.AccountManager(), Audit: auditLog})
		karstapi.RegisterEstavelleAllocationEndpoints(router, s.PermissionsManager(), relayAllocationStore, relayStore, relayServiceStore, karstapi.EstavelleAllocationOptions{Audit: auditLog})
		karstapi.RegisterAvenAllocationEndpoints(router, s.PermissionsManager(), avenAllocationStore, karstapi.AvenAllocationOptions{Audit: auditLog})
		karstapi.RegisterRolloutEndpoints(router, s.PermissionsManager(), rolloutStore, nodes, karstapi.RolloutOptions{Audit: auditLog})
		registerRelaySignedEndpoints(router, relaySignedEndpoints{
			paddleVerifier: paddleWebhookVerifier,
			billing:        billingStore,
			relays:         relayStore,
			roster:         roster.NodeSource{Nodes: nodes},
			relayServices:  relayServiceStore,
			prober:         estavelleProber,
			trafficAudit:   trafficAuditStore,
			usage:          usageRelayStore,
		})
	}}); err != nil {
		return nil, fmt.Errorf("karst: register API extension: %w", err)
	}

	accounts := s.AccountManager()
	peers := &storePeers{store: sql, accounts: accounts}
	oidc := &control.OIDC{
		Tokens:   s.AuthManager(),
		Accounts: accounts,
		Claimer:  s.SessionStore(),
	}

	// account.Manager (the fork's own, hundred-method interface) does not
	// declare GetDNSDomain -- control.PeerLoginer deliberately does not
	// depend on that wide interface (see its own doc comment), so this
	// asserts down to the narrow one instead of widening account.Manager
	// itself, which every production AccountManager already satisfies
	// (DefaultAccountManager.GetDNSDomain).
	peerLoginer, ok := accounts.(control.PeerLoginer)
	if !ok {
		return nil, fmt.Errorf("karst: account manager does not implement control.PeerLoginer")
	}

	epoch := control.CurrentEpoch(time.Now())
	router := &handler{
		login:      &control.LoginHandler{Nodes: nodes, Accounts: peerLoginer, OIDC: oidc},
		compliance: &control.ComplianceHandler{Store: complianceStore, Peers: peers},
		// Draft, Policy and PolicyStore are #363 PR5's wiring: every issued
		// snapshot now compiles from whatever draft the account has actually
		// persisted (zero guardrails until an admin writes one), against the
		// account's real identity Document for group: selector resolution --
		// same Policy/PolicyStore fallback NetmapHandler uses below.
		permit: &control.PermitHandler{Store: complianceStore, Peers: peers, Draft: complianceDraftStore.CurrentDraft, Policy: pol, PolicyStore: policyStore},
		netmap: &control.NetmapHandler{
			Metrics:             karstMetrics,
			HomeMoved:           netmapPush.Notify,
			HeldAvens:           avenAllocationStore,
			ComplianceIngestion: true,
			CompliancePermit:    true,
			Nodes:               nodes,
			Peers:               peers,
			PSK:                 deriver,
			DNS:                 accounts,
			Routes:              accounts,
			Policy:              pol,
			PolicyStore:         policyStore,
			Estavelles:          relays,
			RelayStore:          relayStore,
			RelayServices:       relayServiceStore,
			Bedrock:             bedrockLog,
			RegionAllow:         regionAllowStore,
			EphemeralAnchors:    ephemeralAnchorStore,
			RouteTelemetry:      routeTelemetryStore,
			TrafficAudit:        trafficAuditStore,
			History:             metricHistoryStore,
		},
		bedrock:         &control.BedrockHandler{Log: bedrockLog, Peers: peers},
		estavelleReport: &control.EstavelleReportHandler{Relays: relayStore, History: metricHistoryStore},
		trafficAudit:    &control.TrafficAuditHandler{Store: trafficAuditStore, Relays: relayStore},
	}
	// Set directly, synchronously, before anything can possibly serve a
	// request off router.netmap — the EpochScheduler goroutine started below
	// would eventually converge on the same value via its own first tick, but
	// only this guarantees no request in the window between here and that
	// goroutine actually running ever reads the zero value.
	router.netmap.Epoch.Store(epoch)

	svc := control.New(static, identity.ControlSigner{Key: srvIdentity},
		composedIdentityLookup(nodes.LookupFunc(), relayStore.LookupFunc()), identity.ControlVerifier{}, router)
	// What makes `/me/sessions` a session history rather than a list of audit
	// rows with a null end time and a null address.
	svc.RecordSessionsWith(sessionRecorder{nodes: nodes})
	svc.NotifySessionChangesWith(gatewaySessionPush(sql, netmapPush))
	// Drives management.karst.netmap.push.duration.ms (plans/phase-6
	// /08-observability.md §5 W5).
	svc.RecordMetricsWith(karstMetrics)
	// GitHub issues [#72](https://github.com/karst-net/karst/issues/72) and [#73](https://github.com/karst-net/karst/issues/73): a subscribed node hears about a deprovisioning event
	// on its already-open stream instead of waiting up to REFRESH's 60 s poll.
	// The manager's lightweight notification registry is driven beside its
	// inherited SyncResponse channels, so Karst does not cause construction of
	// a full upstream network map that it would discard.
	svc.SubscribeToUpdatesWith(peers, s.PeersUpdateManager())
	// Keeps router.netmap.Epoch live for the rest of the process's life —
	// without this, the value set above is correct at startup and silently
	// wrong the moment real time crosses an epoch boundary (control/epoch.go's
	// doc comment has the full account of why this was a real bug, found
	// while building the PSK-epoch-age metric for the observability
	// workstream). Unconditional, the same way auditLog's delivery worker
	// above is: this is not an optional feature an operator turns on, so it
	// is not gated behind anything bedrock.Scheduler's own wiring is (that one
	// needs an operator-supplied AnchorKey; this one does not need any
	// configuration to be correct).
	go (&control.EpochScheduler{Handler: router.netmap, Updates: s.PeersUpdateManager(), Metrics: karstMetrics}).
		Run(context.Background(), time.Minute)

	// The compliance outbox needs an error-returning publisher so a failed HA
	// publish remains pending. Local delivery uses the same lightweight channel.
	notifyCompliancePeer := func(ctx context.Context, peerID string) error {
		s.PeersUpdateManager().SendNotification(ctx, peerID)
		return nil
	}
	// HA is active only for Postgres. A SQLite deployment remains deliberately
	// single-replica rather than pretending its local file can coordinate one.
	if sql.GetStoreEngine() == "postgres" {
		replica := os.Getenv("KARST_REPLICA_ID")
		if replica == "" {
			replica, _ = os.Hostname()
		}
		hub, err := ha.New(context.Background(), db, sql.PostgresPool(), replica, os.Getenv("KARST_HA_NOTIFY_CHANNEL"))
		if err != nil {
			return nil, err
		}
		if err := svc.CoordinateSessionsWith(hub); err != nil {
			return nil, fmt.Errorf("karst: reconcile HA sessions: %w", err)
		}
		if updates, ok := s.PeersUpdateManager().(*update_channel.PeersUpdateManager); ok {
			notifyCompliancePeer = func(ctx context.Context, peerID string) error {
				updates.DeliverNotification(ctx, peerID)
				return hub.PublishPeer(ctx, peerID)
			}
			updates.PublishNotificationsWith(func(ctx context.Context, peerID string) {
				if err := hub.PublishPeer(ctx, peerID); err != nil {
					log.WithError(err).Warn("karst: publish HA peer notification")
				}
			})
			hub.OnPeer(func(peerID string) { updates.DeliverNotification(context.Background(), peerID) })
			// GitHub issue #155: a PublishPeer fired while this replica's
			// LISTEN connection was down or reconnecting is gone for good —
			// see ResyncAllNotifiedPeers's own doc comment for why nothing
			// can single out just the peers actually affected, so every
			// (re)connect wakes every locally subscribed peer instead.
			hub.OnListenEstablished(func() { updates.ResyncAllNotifiedPeers(context.Background()) })
		}
	}

	complianceStore.StartInvalidationWorker(context.Background(), notifyCompliancePeer, func(err error) { log.WithError(err).Warn("karst: compliance invalidation retry pending") })

	s.RegisterGRPCExtension(nbserver.GRPCExtension{
		Register: func(reg grpc.ServiceRegistrar) {
			proto.RegisterKarstControlServiceServer(reg, svc)
			log.Info("KarstControlService registered on gRPC server")
		},
	})

	k := &Karst{
		Service:       svc,
		StaticKEM:     svc.Pins().StaticKEM,
		VerifyKey:     svc.Pins().VerifyKey,
		Epoch:         epoch,
		Nodes:         nodes,
		Chain:         bedrockLog,
		Audit:         auditLog,
		Store:         bedrockStore,
		RelayServices: relayServiceStore,
		TrafficAudit:  trafficAuditStore,
	}

	// The pins are public and must reach operators; the seeds never appear.
	log.Infof("karst: server KEM pin  %s", base64.StdEncoding.EncodeToString(k.StaticKEM))
	log.Infof("karst: server sign pin %s", base64.StdEncoding.EncodeToString(k.VerifyKey))
	log.Infof("karst: psk epoch %d (rotates every %ds)", k.Epoch, control.EpochSeconds)

	// Said out loud because its absence is invisible from every other vantage
	// point: a relay with a valid config and a current roster still sees no
	// connections, since a node dials only relays its netmap named (GitHub issue
	// [#48](https://github.com/karst-net/karst/issues/48)). A warning here is the one place that reads as a cause.
	if len(relays) == 0 {
		log.Warnf("karst: no relay registry; nodes will be told of no relays and " +
			"cannot relay, so a pair that fails to connect directly cannot connect at all")
	} else {
		for _, r := range relays {
			log.Infof("karst: relay %s (%s) region %s",
				r.GetAddress(), r.GetTlsServerName(), r.GetRegion())
		}
	}

	return k, nil
}

// migrateMu serializes first-start within a single process.
//
// Concurrent callers contend on the schema, and on SQLite that surfaces as
// "database table is locked: sqlite_master" rather than as anything the
// original "table already exists" tolerance recognized. Inside one process
// there is no reason to race at all, so this removes the contention outright
// instead of recovering from it. Cross-process contention — two replicas
// against one database, the case the tolerance below was written for — a mutex
// cannot help with, which is what the retry is for.
var migrateMu sync.Mutex

// loadOrCreateKeys reads the singleton row, creating it on first start, and
// returns the seeds opened.
//
// enc is the data-store encryption key, nil when none is configured. With it,
// a new row is written sealed and an existing plaintext row is sealed in
// place (serverkeys_seal.go says why that, rather than refusing to start). A
// sealed row without it, or with a different key, is a startup error: there
// is no way to use the keys, and generating new ones would break every pin.
//
// Retries because first-start contention is transient: the losing caller sees
// a locked schema, and a moment later the winner has finished and the row is
// simply there to be read. Bounded, and the last error is returned unchanged,
// so a genuinely broken store still fails rather than hanging. Idempotent by
// construction — every attempt either reads the winner's row or creates the
// only one.
func loadOrCreateKeys(db *gorm.DB, enc *crypt.FieldEncrypt) (*ServerKeys, error) {
	migrateMu.Lock()
	defer migrateMu.Unlock()

	const attempts = 10
	var err error
	for i := range attempts {
		var keys *ServerKeys
		if keys, err = tryLoadOrCreateKeys(db, enc); err == nil {
			return keys, nil
		}
		if errors.Is(err, errSealedWithoutKey) || errors.Is(err, errUnusableServerKeys) {
			// Configuration, not contention: retrying cannot help.
			return nil, err
		}
		if i == attempts-1 {
			break
		}
		// Jittered backoff. Without the jitter, contending callers retry in
		// lockstep and collide again on exactly the same schedule. The byte is
		// scaled across the jitter window rather than used as a duration —
		// a raw byte is nanoseconds, which would be no jitter at all.
		var j [1]byte
		_, _ = rand.Read(j[:])
		jitter := time.Duration(j[0]) * (3 * time.Millisecond) / 256
		time.Sleep(time.Duration(i+1)*5*time.Millisecond + jitter)
	}
	return nil, err
}

// errUnusableServerKeys wraps a row that was read but cannot be opened.
var errUnusableServerKeys = errors.New("karst: unusable server keys")

func readServerKeys(db *gorm.DB, enc *crypt.FieldEncrypt) (*ServerKeys, error) {
	var row ServerKeys
	if err := db.Where("id = ?", 1).First(&row).Error; err != nil {
		return nil, err
	}
	keys, err := openServerKeys(enc, &row)
	if err != nil && !errors.Is(err, errSealedWithoutKey) {
		return nil, fmt.Errorf("%w: %w", errUnusableServerKeys, err)
	}
	return keys, err
}

func tryLoadOrCreateKeys(db *gorm.DB, enc *crypt.FieldEncrypt) (*ServerKeys, error) {
	// Two replicas starting against a fresh database race here, and AutoMigrate
	// is not safe against itself: the loser gets "table already exists". That
	// is benign — the winner created exactly the table we wanted — so the
	// error is only fatal if the table is *still* unusable afterwards, which
	// the read below establishes. Treating it as fatal outright would mean a
	// deployment with replicas crash-looping on first start.
	migrateErr := db.AutoMigrate(&ServerKeys{})

	keys, err := readServerKeys(db, enc)
	switch {
	case err == nil:
		if !keys.Sealed {
			if enc == nil {
				warnPlaintextServerKeys()
				return keys, nil
			}
			return sealExistingServerKeys(db, enc, keys)
		}
		return keys, nil
	case errors.Is(err, errSealedWithoutKey), errors.Is(err, errUnusableServerKeys):
		// The row is there and cannot be used. Never fall through to
		// generating new keys: that would break every pin.
		return nil, err
	case !errors.Is(err, gorm.ErrRecordNotFound):
		if migrateErr != nil {
			// The table is genuinely unusable, and the migration is why.
			return nil, fmt.Errorf("karst: migrate server keys: %w", migrateErr)
		}
		return nil, fmt.Errorf("karst: read server keys: %w", err)
	}

	kemSeed := make([]byte, serverKeySizes.kem)
	idSeed := make([]byte, serverKeySizes.identity)
	master := make([]byte, serverKeySizes.master)
	for _, b := range [][]byte{kemSeed, idSeed, master} {
		if _, err := rand.Read(b); err != nil {
			return nil, fmt.Errorf("karst: generate server keys: %w", err)
		}
	}

	plain := &ServerKeys{
		ID:           1,
		KemSeed:      kemSeed,
		IdentitySeed: idSeed,
		PSKMaster:    master,
		CreatedAt:    time.Now().UTC(),
	}
	stored := plain
	if enc != nil {
		if stored, err = sealServerKeys(enc, plain); err != nil {
			return nil, err
		}
	}
	// A plain Create, not an upsert: two processes racing to initialize a
	// fresh database must not both succeed with different keys, which would
	// give half the nodes an unusable pin. The loser re-reads the winner's row.
	if err := db.Create(stored).Error; err != nil {
		if existing, reread := readServerKeys(db, enc); reread == nil {
			if !existing.Sealed && enc != nil {
				return sealExistingServerKeys(db, enc, existing)
			}
			return existing, nil
		} else if errors.Is(reread, errSealedWithoutKey) || errors.Is(reread, errUnusableServerKeys) {
			return nil, reread
		}
		return nil, fmt.Errorf("karst: create server keys: %w", err)
	}
	if enc == nil {
		warnPlaintextServerKeys()
	}
	log.Warn("karst: generated new server keys; nodes must be given the pins below")
	plain.Sealed = stored.Sealed
	return plain, nil
}

// sealExistingServerKeys seals a plaintext row in place and returns the keys
// as read back from it.
//
// The update is conditional on the row still being plaintext, so two
// replicas upgrading at once cannot both seal it: the loser's update matches
// nothing and it reads the winner's sealed row. Either way the result is the
// row as stored, opened, and it must hold the seeds this process started
// with — otherwise the keys changed underneath it and every pin would break.
func sealExistingServerKeys(db *gorm.DB, enc *crypt.FieldEncrypt, plain *ServerKeys) (*ServerKeys, error) {
	stored, err := sealServerKeys(enc, plain)
	if err != nil {
		return nil, err
	}
	res := db.Model(&ServerKeys{}).
		Where("id = ? AND sealed = ?", 1, false).
		Select("KemSeed", "IdentitySeed", "PSKMaster", "Sealed").
		Updates(stored)
	if res.Error != nil {
		return nil, fmt.Errorf("karst: seal server keys: %w", res.Error)
	}
	keys, err := readServerKeys(db, enc)
	if err != nil {
		return nil, fmt.Errorf("karst: read back sealed server keys: %w", err)
	}
	if !keys.Sealed {
		return nil, errors.New("karst: seal server keys: the row is still unencrypted after sealing it")
	}
	if !bytes.Equal(keys.KemSeed, plain.KemSeed) || !bytes.Equal(keys.IdentitySeed, plain.IdentitySeed) ||
		!bytes.Equal(keys.PSKMaster, plain.PSKMaster) {
		return nil, fmt.Errorf("%w: the server keys changed while they were being sealed", errUnusableServerKeys)
	}
	if res.RowsAffected > 0 {
		log.Warn("karst: sealed the server keys with the DataStoreEncryptionKey; copies made before this, " +
			"such as database backups and replicas' WAL, still hold them unencrypted")
	}
	return keys, nil
}

// storePeers adapts the fork's store and account manager to control.PeerLister.
//
// The peer listing lives on the *store*, not on the account manager — an
// assumption control.PeerLister originally got wrong, and which its fake
// happily satisfied because the fake was written against the invented
// interface rather than the real one. The same class of gap that
// TestRegistrationAgainstTheRealAccountManager exists to close for LoginPeer.
type storePeers struct {
	store    store.Store
	accounts account.Manager
}

func (s *storePeers) GetAccountIDForPeerKey(ctx context.Context, key string) (string, error) {
	return s.accounts.GetAccountIDForPeerKey(ctx, key)
}

func (s *storePeers) GetPeerByPeerPubKey(ctx context.Context, key string) (*nbpeer.Peer, error) {
	return s.store.GetPeerByPeerPubKey(ctx, store.LockingStrengthShare, key)
}

// GetPeersFromAccount returns every peer in the account.
//
// Not filtered by what the requester may reach: §4.3 makes the server a
// distributor of policy rather than an enforcement point, so reachability is
// decided by the compiled packet filter in the datapath. Filtering here as
// well would mean two places that must agree about access, which is one more
// than can be kept correct.
func (s *storePeers) GetPeersFromAccount(ctx context.Context, accountID, _, _ string) ([]*nbpeer.Peer, error) {
	return s.store.GetAccountPeers(ctx, store.LockingStrengthShare, accountID, "", "")
}

// AccountPrefixes reports the prefix lengths of the account's overlay networks.
//
// Read from the account rather than assumed. The fork allocates a /16 out of
// 100.64.0.0/10 and a /64 ULA today, and hard-coding those would be right until
// the day an account is allocated differently — at which point every node would
// come up with an interface whose prefix does not cover its peers, and the
// symptom would be a network where nothing routes.
func (s *storePeers) AccountPrefixes(ctx context.Context, accountID string) (uint8, uint8, error) {
	network, err := s.store.GetAccountNetwork(ctx, store.LockingStrengthShare, accountID)
	if err != nil {
		return 0, 0, fmt.Errorf("account network: %w", err)
	}
	v4, _ := network.Net.Mask.Size()
	if v4 <= 0 {
		// A zero-length mask would put every address in the world on-link. That
		// is not a network to fall back to; it is one to refuse.
		return 0, 0, fmt.Errorf("account %s has no usable IPv4 prefix", accountID)
	}
	// IPv6 is optional: an account allocated before ULA support has none, and a
	// node with no IPv6 address does not need one.
	v6, _ := network.NetV6.Mask.Size()
	if v6 < 0 {
		v6 = 0
	}
	return uint8(v4), uint8(v6), nil
}

// composedIdentityLookup tries the ordinary node lookup first and, on a
// miss, the estavelle registry — ADR-0078. A node_id can only resolve
// against one of the two in practice (a node_id comes from LoginPeer's own
// derivation, an estavelle_id is SHA-256 of a registered relay's identity
// key; the two namespaces overlap only at negligible cryptographic-collision
// probability), so trying one after the other is safe, not ambiguous.
func composedIdentityLookup(node, estavelle channel.IdentityLookup) channel.IdentityLookup {
	return func(nodeID []byte) []byte {
		if pub := node(nodeID); pub != nil {
			return pub
		}
		return estavelle(nodeID)
	}
}

// handler routes a decrypted request to the right sub-handler.
//
// The wire carries one opaque payload per request, so the first byte selects.
// A oneof in the proto would be tidier and is the obvious later change; this
// keeps the envelope free of message-type knowledge for now.
type handler struct {
	compliance      *control.ComplianceHandler
	permit          *control.PermitHandler
	login           *control.LoginHandler
	netmap          *control.NetmapHandler
	bedrock         *control.BedrockHandler
	estavelleReport *control.EstavelleReportHandler
	trafficAudit    *control.TrafficAuditHandler
}

// Request kinds. Values are on the wire, so they may not be reordered.
const (
	KindLogin   byte = 1
	KindNetmap  byte = 2
	KindBedrock byte = 3
)

func (h *handler) Handle(ctx context.Context, nodeID, identityPub, payload []byte) ([]byte, error) {
	if len(payload) == 0 {
		return nil, errors.New("karst: empty request")
	}
	kind, body := payload[0], payload[1:]
	switch kind {
	case KindLogin:
		return h.login.Handle(ctx, nodeID, identityPub, body)
	case KindNetmap:
		return h.netmap.Handle(ctx, nodeID, identityPub, body)
	case control.KindCompliance:
		if h.compliance == nil {
			return nil, errors.New("karst: compliance is not configured on this server")
		}
		return h.compliance.Handle(ctx, nodeID, identityPub, body)
	case control.KindCompliancePermit:
		if h.permit == nil {
			return nil, errors.New("karst: compliance permits are not configured on this server")
		}
		return h.permit.Handle(ctx, nodeID, identityPub, body)
	case KindBedrock:
		if h.bedrock == nil {
			return nil, errors.New("karst: bedrock is not configured on this server")
		}
		return h.bedrock.Handle(ctx, nodeID, identityPub, body)
	case control.KindEstavelleReport:
		if h.estavelleReport == nil {
			return nil, errors.New("karst: estavelle telemetry is not configured on this server")
		}
		return h.estavelleReport.Handle(ctx, nodeID, identityPub, body)
	case control.KindTrafficAudit:
		if h.trafficAudit == nil {
			return nil, errors.New("karst: traffic audit is not configured on this server")
		}
		return h.trafficAudit.Handle(ctx, nodeID, identityPub, body)
	default:
		return nil, fmt.Errorf("karst: unknown request kind %d", kind)
	}
}

func invalidateLegacyEnrollmentGrants(db *gorm.DB) error {
	if err := db.Model(&types.SetupKey{}).Where("name = ? AND (owner_user_id = ? OR owner_user_id IS NULL) AND (invitation_issuer_id = ? OR invitation_issuer_id IS NULL)", "portal device", "", "").Update("revoked", true).Error; err != nil {
		return fmt.Errorf("karst: invalidate legacy enrollment grants: %w", err)
	}
	if err := db.Model(&types.SetupKey{}).Where("name = ? AND (expires_at IS NULL OR usage_limit = 0)", BootstrapKeyName).Update("revoked", true).Error; err != nil {
		return fmt.Errorf("karst: invalidate unbounded bootstrap grants: %w", err)
	}
	return nil
}

// allocationReferenceCheckers lets infraconnections' delete guard consult
// both allocation kinds: a connection is in use while either an estavelle or
// an aven allocation on it is not yet deprovisioned.
type allocationReferenceCheckers []infraconnections.AllocationReferenceChecker

func (c allocationReferenceCheckers) HasNonTerminalAllocationsAt(ctx context.Context, accountID, connectionID, location string) (bool, error) {
	for _, checker := range c {
		at, ok := checker.(infraconnections.PlacementReferenceChecker)
		if !ok {
			continue
		}
		inUse, err := at.HasNonTerminalAllocationsAt(ctx, accountID, connectionID, location)
		if err != nil || inUse {
			return inUse, err
		}
	}
	return false, nil
}

func (c allocationReferenceCheckers) HasNonTerminalAllocations(ctx context.Context, accountID, connectionID string) (bool, error) {
	for _, checker := range c {
		inUse, err := checker.HasNonTerminalAllocations(ctx, accountID, connectionID)
		if err != nil || inUse {
			return inUse, err
		}
	}
	return false, nil
}
