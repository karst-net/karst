package server

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	log "github.com/sirupsen/logrus"
	"go.opentelemetry.io/otel/metric"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/net/http2"
	//lint:ignore SA1019 h2c also handles the HTTP/1 Upgrade mechanism, which http.Server's Protocols field does not
	"golang.org/x/net/http2/h2c"
	"google.golang.org/grpc"

	"github.com/netbirdio/netbird/encryption"
	nbconfig "github.com/netbirdio/netbird/management/internals/server/config"
	"github.com/netbirdio/netbird/management/server/idp"
	"github.com/netbirdio/netbird/management/server/store"
	"github.com/netbirdio/netbird/util/wsproxy"
	wsproxyserver "github.com/netbirdio/netbird/util/wsproxy/server"
	"github.com/netbirdio/netbird/version"
)

const (
	// ManagementLegacyPort is the port that was used before by the Management gRPC server.
	// It is used for backward compatibility now.
	ManagementLegacyPort = 33073
	// DefaultSelfHostedDomain is the default domain used for self-hosted fresh installs.
	DefaultSelfHostedDomain = "netbird.selfhosted"

	ContainerKeyBaseServer = "baseServer"
)

// Timeouts for the management listeners. The shared gRPC/HTTP port carries
// long-lived gRPC streams (peer Sync, job streams) and proxied WebSocket
// connections, so it gets no ReadTimeout or WriteTimeout: on HTTP/2 both
// apply per stream and would cut those streams off. A peer that never
// finishes its request headers, or a connection with nothing in flight, is
// still bounded.
const (
	// managementReadHeaderTimeout bounds how long a client may take to send
	// request headers (and, for h2c, the HTTP/2 preface request).
	managementReadHeaderTimeout = 10 * time.Second
	// managementIdleTimeout closes keep-alive connections with no active
	// request or stream. Clients reconnect transparently.
	managementIdleTimeout = 120 * time.Second
	// managementPingAfter and managementPingTimeout close an HTTP/2 connection
	// whose client is gone. Such a client says nothing, so its streams would
	// stay open, and an Aven that lost power would keep its routes (#831).
	// gRPC's own keepalive does not cover this port, where net/http and not
	// gRPC reads the connection. karstd pings every 30 seconds itself, so the
	// server only ever pings one that has stopped.
	managementPingAfter   = 40 * time.Second
	managementPingTimeout = 10 * time.Second
	// challengeServerTimeout bounds every phase of a request on the plain
	// HTTP listener that only answers ACME challenges and redirects.
	challengeServerTimeout = 30 * time.Second
)

// newManagementHTTPServer returns the http.Server for the shared gRPC/HTTP
// port. See the timeout constants for why only these timeouts are set.
func newManagementHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: managementReadHeaderTimeout,
		IdleTimeout:       managementIdleTimeout,
		HTTP2: &http.HTTP2Config{
			SendPingTimeout: managementPingAfter,
			PingTimeout:     managementPingTimeout,
		},
	}
}

// newChallengeHTTPServer returns the http.Server for the LetsEncrypt
// HTTP-01 challenge listener. Its requests are short, so it gets full
// timeouts.
func newChallengeHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: managementReadHeaderTimeout,
		ReadTimeout:       challengeServerTimeout,
		WriteTimeout:      challengeServerTimeout,
		IdleTimeout:       managementIdleTimeout,
	}
}

type Server interface {
	Start(ctx context.Context) error
	Stop() error
	Errors() <-chan error
	GetContainer(key string) (any, bool)
	SetContainer(key string, container any)
}

// BaseServer holds the HTTP server instance.
// Add any additional fields you need, such as database connections, Config, etc.
type BaseServer struct {
	// Config holds the server configuration
	Config *nbconfig.Config
	// container of dependencies, each dependency is identified by a unique string.
	container map[string]any
	// AfterInit is a function that will be called after the server is initialized
	afterInit []func(s *BaseServer)

	dnsDomain                   string
	disableGeoliteUpdate        bool
	userDeleteFromIDPEnabled    bool
	mgmtSingleAccModeDomain     string
	mgmtMetricsPort             int
	mgmtMetricsAddress          string
	mgmtPort                    int
	disableLegacyManagementPort bool
	autoResolveDomains          bool

	proxyAuthClose func()

	// grpcExtensions holds additional gRPC services, interceptors, and shutdown
	// hooks registered by external modules via RegisterGRPCExtension. Populated
	// during boot (single-threaded), consumed by GRPCServer() and Stop().
	grpcExtensions []GRPCExtension
	// apiExtensions are registered after NewAPIHandler has installed its common
	// middleware and built-in routes, and before the router is served.
	apiExtensionMu  sync.Mutex
	apiExtensions   []APIExtension
	apiHandlerBuilt bool

	listener    net.Listener
	certManager *autocert.Manager
	update      *version.Update

	errCh  chan error
	wg     sync.WaitGroup
	cancel context.CancelFunc
}

// Config holds the configuration parameters for creating a new server
type Config struct {
	NbConfig                    *nbconfig.Config
	DNSDomain                   string
	MgmtSingleAccModeDomain     string
	MgmtPort                    int
	MgmtMetricsPort             int
	MgmtMetricsAddress          string // host only; empty means loopback (GitHub issue #660)
	DisableLegacyManagementPort bool
	DisableGeoliteUpdate        bool
	UserDeleteFromIDPEnabled    bool
	AutoResolveDomains          bool
}

// NewServer initializes and configures a new Server instance
func NewServer(cfg *Config) *BaseServer {
	s := &BaseServer{
		Config:                      cfg.NbConfig,
		container:                   make(map[string]any),
		dnsDomain:                   cfg.DNSDomain,
		mgmtSingleAccModeDomain:     cfg.MgmtSingleAccModeDomain,
		disableGeoliteUpdate:        cfg.DisableGeoliteUpdate,
		userDeleteFromIDPEnabled:    cfg.UserDeleteFromIDPEnabled,
		mgmtPort:                    cfg.MgmtPort,
		disableLegacyManagementPort: cfg.DisableLegacyManagementPort,
		mgmtMetricsPort:             cfg.MgmtMetricsPort,
		mgmtMetricsAddress:          cfg.MgmtMetricsAddress,
		autoResolveDomains:          cfg.AutoResolveDomains,
	}
	s.container[ContainerKeyBaseServer] = s

	return s
}

func (s *BaseServer) AfterInit(fn func(s *BaseServer)) {
	s.afterInit = append(s.afterInit, fn)
}

// Start begins listening for HTTP requests on the configured address
func (s *BaseServer) Start(ctx context.Context) error {
	srvCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.errCh = make(chan error, 4)

	if s.autoResolveDomains {
		s.ResolveDomains(srvCtx)
	}

	s.PeersManager()
	s.GeoLocationManager()

	err := s.Metrics().Expose(srvCtx, metricsListenAddress(s.mgmtMetricsAddress, s.mgmtMetricsPort), "/metrics")
	if err != nil {
		return fmt.Errorf("failed to expose metrics: %v", err)
	}
	s.EphemeralManager().LoadInitialPeers(srvCtx)

	var tlsConfig *tls.Config
	tlsEnabled := false
	if s.Config.HttpConfig.LetsEncryptDomain != "" {
		s.certManager, err = encryption.CreateCertManager(s.Config.Datadir, s.Config.HttpConfig.LetsEncryptDomain)
		if err != nil {
			return fmt.Errorf("failed creating LetsEncrypt cert manager: %v", err)
		}
		tlsEnabled = true
	} else if s.Config.HttpConfig.CertFile != "" && s.Config.HttpConfig.CertKey != "" {
		tlsConfig, err = loadTLSConfig(s.Config.HttpConfig.CertFile, s.Config.HttpConfig.CertKey)
		if err != nil {
			log.WithContext(srvCtx).Errorf("cannot load TLS credentials: %v", err)
			return err
		}
		tlsEnabled = true
	}

	// Eagerly create the gRPC server so that all AfterInit hooks are registered
	// before we iterate them. Lazy creation after the loop would miss hooks
	// registered during GRPCServer() construction (e.g., SetServiceManager).
	s.GRPCServer()

	for _, fn := range s.afterInit {
		if fn != nil {
			fn(s)
		}
	}

	var compatListener net.Listener
	if s.mgmtPort != ManagementLegacyPort && !s.disableLegacyManagementPort {
		// The Management gRPC server was running on port 33073 previously. Old agents that are already connected to it
		// are using port 33073. For compatibility purposes we keep running a 2nd gRPC server on port 33073.
		compatListener, err = s.serveGRPC(srvCtx, s.GRPCServer(), ManagementLegacyPort)
		if err != nil {
			return err
		}
		log.WithContext(srvCtx).Infof("running gRPC backward compatibility server: %s", compatListener.Addr().String())
	}

	rootHandler := s.handlerFunc(srvCtx, s.GRPCServer(), s.APIHandler(), s.IDPHandler(), s.Metrics().GetMeter())
	switch {
	case s.certManager != nil:
		// a call to certManager.Listener() always creates a new listener so we do it once
		cml := s.certManager.Listener()
		if s.mgmtPort == 443 {
			// CertManager, HTTP and gRPC API all on the same port
			rootHandler = s.certManager.HTTPHandler(rootHandler)
			s.listener = cml
		} else {
			s.listener, err = tls.Listen("tcp", fmt.Sprintf(":%d", s.mgmtPort), s.certManager.TLSConfig())
			if err != nil {
				return fmt.Errorf("failed creating TLS listener on port %d: %v", s.mgmtPort, err)
			}
			log.WithContext(ctx).Infof("running HTTP server (LetsEncrypt challenge handler): %s", cml.Addr().String())
			s.serveHTTP(ctx, cml, s.certManager.HTTPHandler(nil))
		}
	case tlsConfig != nil:
		s.listener, err = tls.Listen("tcp", fmt.Sprintf(":%d", s.mgmtPort), tlsConfig)
		if err != nil {
			return fmt.Errorf("failed creating TLS listener on port %d: %v", s.mgmtPort, err)
		}
	default:
		s.listener, err = net.Listen("tcp", fmt.Sprintf(":%d", s.mgmtPort))
		if err != nil {
			return fmt.Errorf("failed creating TCP listener on port %d: %v", s.mgmtPort, err)
		}
	}

	log.WithContext(ctx).Infof("management server version %s", version.NetbirdVersion())
	log.WithContext(ctx).Infof("running HTTP server and gRPC server on the same port: %s", s.listener.Addr().String())
	s.serveGRPCWithHTTP(ctx, s.listener, rootHandler, tlsEnabled)

	s.update = version.NewUpdateAndStart("nb/management")
	s.update.SetDaemonVersion(version.NetbirdVersion())
	s.update.SetOnUpdateListener(func() {
		log.WithContext(ctx).Infof("your management version, \"%s\", is outdated, a new management version is available. Learn more here: https://github.com/netbirdio/netbird/releases", version.NetbirdVersion())
	})

	return nil
}

// Stop attempts a graceful shutdown, waiting up to 5 seconds for active connections to finish
func (s *BaseServer) Stop() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	s.IntegratedValidator().Stop(ctx)
	if s.GeoLocationManager() != nil {
		_ = s.GeoLocationManager().Stop()
	}
	s.EphemeralManager().Stop()
	_ = s.Metrics().Close()
	if s.listener != nil {
		_ = s.listener.Close()
	}
	if s.certManager != nil {
		_ = s.certManager.Listener().Close()
	}
	s.GRPCServer().Stop()
	if s.proxyAuthClose != nil {
		s.proxyAuthClose()
		s.proxyAuthClose = nil
	}
	runExtensionShutdownHooks(ctx, s.grpcExtensions)
	_ = s.Store().Close(ctx)
	_ = s.EventStore().Close(ctx)
	if s.update != nil {
		s.update.StopWatch()
	}
	// Stop embedded IdP if configured
	if embeddedIdP, ok := s.IdpManager().(*idp.EmbeddedIdPManager); ok {
		_ = embeddedIdP.Stop(ctx)
	}

	select {
	case <-s.Errors():
		log.WithContext(ctx).Infof("stopped Management Service")
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Done returns a channel that is closed when the server stops
func (s *BaseServer) Errors() <-chan error {
	return s.errCh
}

// GetContainer retrieves a dependency from the BaseServer's container by its key
func (s *BaseServer) GetContainer(key string) (any, bool) {
	container, exists := s.container[key]
	return container, exists
}

// SetContainer stores a dependency in the BaseServer's container with the specified key
func (s *BaseServer) SetContainer(key string, container any) {
	if _, exists := s.container[key]; exists {
		log.Tracef("container with key %s already exists", key)
		return
	}
	s.container[key] = container
	log.Tracef("container with key %s set successfully", key)
}

// SetHandlerFunc allows overriding the default HTTP handler function.
// This is useful for multiplexing additional services on the same port.
func (s *BaseServer) SetHandlerFunc(handler http.Handler) {
	s.container["customHandler"] = handler
	log.Tracef("custom handler set successfully")
}

func (s *BaseServer) handlerFunc(_ context.Context, gRPCHandler *grpc.Server, httpHandler http.Handler, idpHandler http.Handler, meter metric.Meter) http.Handler {
	// Check if a custom handler was set (for multiplexing additional services)
	if customHandler, ok := s.GetContainer("customHandler"); ok {
		if handler, ok := customHandler.(http.Handler); ok {
			log.Tracef("using custom handler")
			return handler
		}
	}

	// Use default handler
	wsProxy := wsproxyserver.New(gRPCHandler, wsproxyserver.WithOTelMeter(meter))

	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch {
		case request.ProtoMajor == 2 && (strings.HasPrefix(request.Header.Get("Content-Type"), "application/grpc") ||
			strings.HasPrefix(request.Header.Get("Content-Type"), "application/grpc+proto")):
			gRPCHandler.ServeHTTP(writer, request)
		case request.URL.Path == wsproxy.ProxyPath+wsproxy.ManagementComponent:
			wsProxy.Handler().ServeHTTP(writer, request)
		case idpHandler != nil && strings.HasPrefix(request.URL.Path, "/oauth2"):
			idpHandler.ServeHTTP(writer, request)
		default:
			httpHandler.ServeHTTP(writer, request)
		}
	})
}

func (s *BaseServer) serveGRPC(ctx context.Context, grpcServer *grpc.Server, port int) (net.Listener, error) {
	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return nil, err
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		err := grpcServer.Serve(listener)

		if ctx.Err() != nil {
			return
		}

		select {
		case s.errCh <- err:
		default:
		}
	}()

	return listener, nil
}

func (s *BaseServer) serveHTTP(ctx context.Context, httpListener net.Listener, handler http.Handler) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		err := newChallengeHTTPServer(handler).Serve(httpListener)
		if ctx.Err() != nil {
			return
		}

		select {
		case s.errCh <- err:
		default:
		}
	}()
}

func (s *BaseServer) serveGRPCWithHTTP(ctx context.Context, listener net.Listener, handler http.Handler, tlsEnabled bool) {
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		var err error
		if tlsEnabled {
			err = newManagementHTTPServer(handler).Serve(listener)
		} else {
			// the following magic is needed to support HTTP2 without TLS
			// and still share a single port between gRPC and HTTP APIs.
			// The http2.Server takes its IdleTimeout and HTTP2 settings from
			// the http.Server below (h2c passes it as BaseConfig).
			//lint:ignore SA1019 h2c also handles the HTTP/1 Upgrade mechanism, which http.Server's Protocols field does not
			h1s := newManagementHTTPServer(h2c.NewHandler(handler, &http2.Server{}))
			err = h1s.Serve(listener)
		}

		if ctx.Err() != nil {
			return
		}

		select {
		case s.errCh <- err:
		default:
		}
	}()
}

// ResolveDomains determines dnsDomain and mgmtSingleAccModeDomain based on store state.
// Fresh installs use the default self-hosted domain, while existing installs reuse the
// persisted account domain to keep addressing stable across config changes.
func (s *BaseServer) ResolveDomains(ctx context.Context) {
	st := s.Store()

	setDefault := func(logMsg string, args ...any) {
		if logMsg != "" {
			log.WithContext(ctx).Warnf(logMsg, args...)
		}
		s.dnsDomain = DefaultSelfHostedDomain
		s.mgmtSingleAccModeDomain = DefaultSelfHostedDomain
	}

	accountsCount, err := st.GetAccountsCounter(ctx)
	if err != nil {
		setDefault("resolve domains: failed to read accounts counter: %v; using default domain %q", err, DefaultSelfHostedDomain)
		return
	}

	if accountsCount == 0 {
		s.dnsDomain = DefaultSelfHostedDomain
		s.mgmtSingleAccModeDomain = DefaultSelfHostedDomain
		log.WithContext(ctx).Infof("resolve domains: fresh install detected, using default domain %q", DefaultSelfHostedDomain)
		return
	}

	accountID, err := st.GetAnyAccountID(ctx)
	if err != nil {
		setDefault("resolve domains: failed to get existing account ID: %v; using default domain %q", err, DefaultSelfHostedDomain)
		return
	}

	if accountID == "" {
		setDefault("resolve domains: empty account ID returned for existing accounts; using default domain %q", DefaultSelfHostedDomain)
		return
	}

	domain, _, err := st.GetAccountDomainAndCategory(ctx, store.LockingStrengthNone, accountID)
	if err != nil {
		setDefault("resolve domains: failed to get account domain for account %q: %v; using default domain %q", accountID, err, DefaultSelfHostedDomain)
		return
	}

	if domain == "" {
		setDefault("resolve domains: account %q has empty domain; using default domain %q", accountID, DefaultSelfHostedDomain)
		return
	}

	s.dnsDomain = domain
	s.mgmtSingleAccModeDomain = domain
	log.WithContext(ctx).Infof("resolve domains: using persisted account domain %q", domain)
}
