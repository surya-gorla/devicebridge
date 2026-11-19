package runtimehost

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/surya-gorla/devicebridge/internal/devicemcp"
	"github.com/surya-gorla/devicebridge/internal/operationlog"
	"github.com/surya-gorla/devicebridge/internal/pairedlink"
	"github.com/surya-gorla/devicebridge/internal/pairing"
	"github.com/surya-gorla/devicebridge/internal/resourceauth"
	"github.com/surya-gorla/devicebridge/internal/statefile"
)

type Runtime struct {
	cfg         Config
	stateGuard  io.Closer
	coordinator *pairing.Coordinator
	journal     *operationlog.Store
	verifier    *resourceauth.RemoteVerifier
	relay       *pairedlink.Server
	server      *http.Server
	once        sync.Once
	closed      atomic.Bool
	done        chan struct{}
	errMu       sync.Mutex
	serveErr    error
}

func loadRoots(filename string) (*x509.CertPool, error) {
	data, err := readTrustedFile(filename, 64<<10)
	if err != nil {
		return nil, ErrConfig
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, ErrConfig
	}
	return roots, nil
}

// LoadClientConfiguration reads public endpoint/trust configuration only. It
// does not open broker state, inspect the provider secret, or read a TLS key.
func LoadClientConfiguration(filename string) (string, *x509.CertPool, error) {
	cfg, err := LoadConfig(filename)
	if err != nil {
		return "", nil, ErrConfig
	}
	roots, err := loadRoots(cfg.TLS.RootsFile)
	if err != nil {
		return "", nil, ErrConfig
	}
	return cfg.ResourceID(), roots, nil
}

func loadTLS(cfg Config) (*tls.Config, error) {
	certPEM, err := readTrustedFile(cfg.TLS.CertificateFile, 64<<10)
	if err != nil {
		return nil, ErrConfig
	}
	keyPEM, err := readTrustedFile(cfg.TLS.PrivateKeyFile, 64<<10)
	if err != nil {
		return nil, ErrConfig
	}
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	clear(keyPEM)
	if err != nil || len(certificate.Certificate) == 0 {
		return nil, ErrConfig
	}
	leaf, err := x509.ParseCertificate(certificate.Certificate[0])
	if err != nil || leaf.IsCA {
		return nil, ErrConfig
	}
	roots, err := loadRoots(cfg.TLS.RootsFile)
	if err != nil {
		return nil, err
	}
	intermediates := x509.NewCertPool()
	for _, raw := range certificate.Certificate[1:] {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return nil, ErrConfig
		}
		intermediates.AddCert(cert)
	}
	host, _, _ := net.SplitHostPort(cfg.Listen)
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return nil, ErrConfig
	}
	return &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}, nil
}

// Start opens EXISTING state and starts one literal-loopback TLS listener.
// There is no state-creation, fake verifier, environment URL override, proxy,
// public listener or owner-key fallback in this ordinary startup path.
func Start(ctx context.Context, cfg Config) (*Runtime, error) { return start(ctx, cfg, nil) }

func start(ctx context.Context, cfg Config, given net.Listener) (*Runtime, error) {
	if ctx == nil || ctx.Err() != nil || cfg.Validate() != nil {
		return nil, ErrConfig
	}
	r := &Runtime{cfg: cfg, done: make(chan struct{})}
	complete := false
	defer func() {
		if !complete {
			r.Close()
			if given != nil {
				given.Close()
			}
		}
	}()
	var err error
	r.stateGuard, err = privateDirectory(cfg.StateDirectory, false)
	if err != nil || checkStateMarker(cfg) != nil {
		return nil, ErrState
	}
	tlsConfig, err := loadTLS(cfg)
	if err != nil {
		return nil, ErrConfig
	}
	r.coordinator, err = pairing.OpenCoordinator(filepath.Join(cfg.StateDirectory, "pairing.db"), nil, statefile.Options{RequirePrivateCustody: true})
	if err != nil {
		return nil, ErrState
	}
	r.journal, err = operationlog.OpenExisting(filepath.Join(cfg.StateDirectory, "operations.db"), cfg.Name, cfg.MaxOperations, statefile.Options{RequirePrivateCustody: true})
	if err != nil {
		return nil, ErrState
	}
	secret, ok := os.LookupEnv(cfg.Provider.SecretEnvironment)
	if !ok || len(secret) < 16 {
		return nil, ErrProvider
	}
	var providerRoots *x509.CertPool
	if cfg.Provider.RootsFile != "" {
		providerRoots, err = loadRoots(cfg.Provider.RootsFile)
		if err != nil {
			return nil, ErrConfig
		}
	}
	providerClient := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: providerRoots, MinVersion: tls.VersionTLS12}}}
	r.verifier, err = resourceauth.NewRemoteVerifier(ctx, resourceauth.RemoteConfig{
		Issuer: cfg.Provider.Issuer, Audience: cfg.ResourceID(), TokenMode: resourceauth.TokenMode(cfg.Provider.TokenMode),
		JWKSURL: cfg.Provider.JWKSURL, IntrospectionURL: cfg.Provider.IntrospectionURL,
		ClientID: cfg.Provider.ClientID, ClientSecret: secret, HTTPClient: providerClient,
	})
	if err != nil {
		return nil, ErrProvider
	}
	guard, err := resourceauth.NewHTTPGuard(resourceauth.HTTPGuardConfig{
		Issuer: cfg.Provider.Issuer, ResourceID: cfg.ResourceID(), Remote: r.verifier,
		Scopes: []string{"devices:list"}, StepUpScopes: []string{"files:read", "devices:manage"},
	})
	if err != nil {
		return nil, ErrConfig
	}
	r.relay, err = pairedlink.NewLocalTLSServer(r.coordinator, cfg.DeviceEndpoint())
	if err != nil {
		return nil, ErrConfig
	}
	mcp, err := devicemcp.NewLocalHandler(devicemcp.Config{Guard: guard, Coordinator: r.coordinator, Relay: r.relay,
		OperationStore: r.journal, WorkspaceID: cfg.WorkspaceID, RequireDurableOperations: true})
	if err != nil {
		return nil, ErrConfig
	}
	management, err := r.management(guard)
	if err != nil {
		return nil, ErrConfig
	}
	slots := make(chan struct{}, 16)
	handler := http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		peer, _, peerErr := net.SplitHostPort(request.RemoteAddr)
		ip := net.ParseIP(peer)
		if r.closed.Load() {
			http.Error(w, "runtime unavailable", http.StatusServiceUnavailable)
			return
		}
		if checkStateMarker(cfg) != nil {
			// Observing loss is sticky, even if the file is restored before the
			// periodic watcher runs. Ordinary startup never repairs that state.
			r.fail(ErrState)
			http.Error(w, "runtime unavailable", http.StatusServiceUnavailable)
			return
		}
		if peerErr != nil || ip == nil || !ip.IsLoopback() || request.TLS == nil || !request.TLS.HandshakeComplete ||
			request.TLS.Version < tls.VersionTLS12 || request.Host != cfg.Listen || request.URL.RawPath != "" ||
			request.URL.RawQuery != "" || request.URL.ForceQuery {
			http.Error(w, "private TLS endpoint required", http.StatusForbidden)
			return
		}
		if request.URL.Path == "/paired/connect" {
			r.relay.Handler().ServeHTTP(w, request)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "runtime busy", http.StatusServiceUnavailable)
			return
		}
		if handler, ok := management[request.URL.Path]; ok {
			handler.ServeHTTP(w, request)
			return
		}
		mcp.ServeHTTP(w, request)
	})
	r.server = &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	listener := given
	if listener == nil {
		listener, err = net.Listen("tcp", cfg.Listen)
	}
	if err != nil || listener == nil {
		return nil, ErrServe
	}
	if listener.Addr().String() != cfg.Listen {
		listener.Close()
		return nil, ErrConfig
	}
	complete = true
	go func() {
		err := r.server.Serve(tls.NewListener(listener, tlsConfig))
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !r.closed.Load() {
			r.setError(ErrServe)
		}
		r.Close()
		close(r.done)
	}()
	go func() {
		ticker := time.NewTicker(200 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				r.Close()
				return
			case <-r.done:
				return
			case <-ticker.C:
				if checkStateMarker(cfg) != nil {
					r.fail(ErrState)
					return
				}
			}
		}
	}()
	return r, nil
}

func (r *Runtime) Wait(ctx context.Context) error {
	if r == nil || ctx == nil {
		return ErrServe
	}
	select {
	case <-r.done:
		r.errMu.Lock()
		defer r.errMu.Unlock()
		return r.serveErr
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (r *Runtime) setError(err error) {
	r.errMu.Lock()
	defer r.errMu.Unlock()
	if r.serveErr == nil {
		r.serveErr = err
	}
}

func (r *Runtime) fail(err error) {
	r.setError(err)
	if !r.closed.Swap(true) {
		go r.Close()
	}
}

func (r *Runtime) Close() error {
	if r == nil {
		return nil
	}
	r.once.Do(func() {
		r.closed.Store(true)
		// Force-close HTTP requests first so cancellation reaches the relay;
		// close upgraded sockets explicitly before authorization stores.
		if r.server != nil {
			_ = r.server.Close()
		}
		if r.relay != nil {
			_ = r.relay.Close()
		}
		if r.journal != nil {
			_ = r.journal.Close()
		}
		if r.coordinator != nil {
			_ = r.coordinator.Close()
		}
		if r.verifier != nil {
			r.verifier.Close()
		}
		if r.stateGuard != nil {
			_ = r.stateGuard.Close()
		}
	})
	return nil
}
