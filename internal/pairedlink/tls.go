package pairedlink

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/surya-gorla/devicebridge/internal/opauth"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

// TLSClientConfig is fixed operator configuration for the disposable fixture.
// It accepts no token-derived destination, proxy, redirect, arbitrary transport,
// hostname override or insecure-verification switch. RootCAs is copied before
// use; the normal TLS verifier checks the literal endpoint IP against its SAN.
type TLSClientConfig struct {
	Endpoint string
	RootCAs  *x509.CertPool
}

func literalLoopbackAuthority(authority string) bool {
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	number, portErr := strconv.Atoi(port)
	return err == nil && ip.IsLoopback() && ip.Zone() == "" && !ip.Is4In6() &&
		ip.String() == host && portErr == nil && number > 0 && number <= 65535 &&
		strconv.Itoa(number) == port && net.JoinHostPort(host, port) == authority
}

func localTLSEndpoint(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 512 || strings.ContainsAny(raw, "\x00\r\n\t") ||
		u.Scheme != "wss" || !literalLoopbackAuthority(u.Host) ||
		u.Path != "/paired/connect" || u.RawPath != "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" ||
		u.Opaque != "" || u.String() != raw {
		return nil, errors.New("canonical literal-loopback wss endpoint required")
	}
	return u, nil
}

func localTLSClient(cfg TLSClientConfig) (*http.Client, error) {
	if _, err := localTLSEndpoint(cfg.Endpoint); err != nil {
		return nil, err
	}
	if cfg.RootCAs == nil {
		return nil, errors.New("explicit trusted fixture certificate roots required")
	}
	// Do not clone a process-global transport: injected proxy/dial/TLS hooks
	// would silently change this boundary. The numeric loopback endpoint also
	// avoids a DNS-resolution/rebinding step entirely.
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout: HandshakeTimeout, KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig: &tls.Config{
			RootCAs: cfg.RootCAs.Clone(), MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
		},
		TLSHandshakeTimeout:    HandshakeTimeout,
		ResponseHeaderTimeout:  HandshakeTimeout,
		MaxResponseHeaderBytes: 16 << 10,
		DisableCompression:     true,
	}
	return &http.Client{
		Transport: transport,
		// Bound connection/proof establishment with contexts and stage timers;
		// never impose a total HTTP response lifetime on an upgraded socket.
		Timeout: 0,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// ConnectTLSWithKey authenticates a TLS server, then proves the enrolled
// device's key on that same connection. TLS adds no account or file authority.
func ConnectTLSWithKey(ctx context.Context, cfg TLSClientConfig, deviceID string, key crypto.Signer) (*ClientSession, error) {
	client, err := localTLSClient(cfg)
	if err != nil {
		return nil, err
	}
	defer client.CloseIdleConnections()
	return connectWithKey(ctx, cfg.Endpoint, deviceID, key, client)
}

// NewLocalTLSServer requires the exact configured loopback authority and an
// actual TLS connection. The caller must serve Handler using an operator-owned
// certificate and TLS listener; forwarded headers cannot satisfy this check.
func NewLocalTLSServer(coordinator *pairing.Coordinator, endpoint string) (*Server, error) {
	u, err := localTLSEndpoint(endpoint)
	if err != nil {
		return nil, err
	}
	server, err := NewServer(coordinator)
	if err != nil {
		return nil, err
	}
	server.tlsAuthority = u.Host
	return server, nil
}

func (s *Server) allowedTransport(r *http.Request) bool {
	if s.tlsAuthority == "" {
		return r.TLS == nil && loopbackHost(r.Host) && loopbackHost(r.RemoteAddr) &&
			(r.Header.Get("Origin") == "" || r.Header.Get("Origin") == "http://"+r.Host)
	}
	if r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version < tls.VersionTLS12 ||
		r.Host != s.tlsAuthority || !literalLoopbackAuthority(r.RemoteAddr) ||
		len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("X-Device-Token")) != 0 {
		return false
	}
	origins := r.Header.Values("Origin")
	return len(origins) == 0 || len(origins) == 1 &&
		(origins[0] == "" || origins[0] == "https://"+s.tlsAuthority)
}

// RunSyntheticDeviceTLSWithKey retains the marked disposable-workspace and
// durable one-use permission checks and bounded reconnect policy of the
// plaintext fixture runner. Reconnects never replay operations, implicitly
// enroll a device, load a broker-side owner key or widen the filesystem boundary.
func RunSyntheticDeviceTLSWithKey(
	ctx context.Context, cfg TLSClientConfig,
	deviceID, fixture, tenant, owner string,
	deviceKey crypto.Signer, verifier *opauth.Verifier,
) error {
	return runSyntheticDevice(ctx, deviceID, fixture, tenant, owner, verifier, syntheticHeartbeatInterval,
		func(ctx context.Context) (*ClientSession, error) {
			return ConnectTLSWithKey(ctx, cfg, deviceID, deviceKey)
		})
}
