package pairedlink

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/opauth"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

func newTLSFixture(t *testing.T, certificate *tls.Certificate) (*pairingFixture, TLSClientConfig) {
	t.Helper()
	f := newFixture(t)
	f.httpServer.Close()
	ts := httptest.NewUnstartedServer(nil)
	f.url = "wss://" + ts.Listener.Addr().String() + "/paired/connect"
	server, err := NewLocalTLSServer(f.coordinator, f.url)
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = server.Handler()
	ts.TLS = &tls.Config{MinVersion: tls.VersionTLS12}
	if certificate != nil {
		ts.TLS.Certificates = []tls.Certificate{*certificate}
	}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	f.server, f.httpServer = server, ts
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	return f, TLSClientConfig{Endpoint: f.url, RootCAs: roots}
}

func fixtureCertificate(t *testing.T, address string, expired bool) tls.Certificate {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	certificate := &x509.Certificate{
		SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP(address)}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if expired {
		certificate.NotBefore, certificate.NotAfter = now.Add(-2*time.Hour), now.Add(-time.Hour)
	}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, public, private)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}
}

type observedTLSKey struct {
	crypto.Signer
	calls atomic.Int64
}

func (key *observedTLSKey) Sign(random io.Reader, message []byte, options crypto.SignerOpts) ([]byte, error) {
	key.calls.Add(1)
	return key.Signer.Sign(random, message, options)
}

func TestTLSVerifiedConnectionOutlivesHandshakeContext(t *testing.T) {
	f, cfg := newTLSFixture(t, nil)
	// A canceled handshake request must not become the upgraded socket's
	// lifetime context. A later operation has its own fresh deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	session, err := ConnectTLSWithKey(ctx, cfg, f.device.ID, f.private)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	defer session.Close()
	announceTestExecutor(t, ctx, f, session)
	<-ctx.Done()
	cancel()
	operation, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := session.Ping(operation); err != nil || !f.server.IsConnected(f.device.ID) {
		t.Fatalf("TLS session inherited completed handshake deadline: %v", err)
	}
}

func TestTLSCertificateFailuresPrecedeDeviceSigning(t *testing.T) {
	for _, name := range []string{"untrusted-root", "wrong-host", "expired"} {
		t.Run(name, func(t *testing.T) {
			var certificate *tls.Certificate
			if name != "untrusted-root" {
				address := "127.0.0.1"
				if name == "wrong-host" {
					address = "127.0.0.2"
				}
				value := fixtureCertificate(t, address, name == "expired")
				certificate = &value
			}
			f, cfg := newTLSFixture(t, certificate)
			if name == "untrusted-root" {
				cfg.RootCAs = x509.NewCertPool()
			}
			key := &observedTLSKey{Signer: f.private}
			ctx, cancel := ctxTest(t)
			defer cancel()
			if session, err := ConnectTLSWithKey(ctx, cfg, f.device.ID, key); err == nil || session != nil {
				t.Fatal("untrusted or mismatched TLS server accepted")
			}
			if key.calls.Load() != 0 || f.server.ConnectedCount() != 0 {
				t.Fatal("device signed or attached before TLS server authentication")
			}
		})
	}
}

func TestTLSConfigurationRejectsPublicAndAmbiguousEndpoints(t *testing.T) {
	f, cfg := newTLSFixture(t, nil)
	key := &observedTLSKey{Signer: f.private}
	for _, endpoint := range []string{
		"ws://127.0.0.1:443/paired/connect", "https://127.0.0.1:443/paired/connect",
		"wss://example.invalid:443/paired/connect", "wss://192.0.2.1:443/paired/connect",
		"wss://10.1.2.3:443/paired/connect", "wss://localhost:443/paired/connect",
		"wss://user@127.0.0.1:443/paired/connect", "wss://127.0.0.1:443/paired/connect?token=x",
		"wss://127.0.0.1:443/paired/connect?", "wss://127.0.0.1:443/paired/connect#x",
		"wss://127.0.0.1:443/paired/%63onnect", "wss://127.0.0.1:443/paired/connect/",
		"wss://127.0.0.1:0/paired/connect", "wss://127.0.0.1:0443/paired/connect",
		"wss://127.0.0.1:65536/paired/connect", "wss://[::1%lo]:443/paired/connect",
	} {
		candidate := cfg
		candidate.Endpoint = endpoint
		if _, err := localTLSClient(candidate); err == nil {
			t.Error("unsafe TLS client configuration accepted")
		}
		if _, err := NewLocalTLSServer(f.coordinator, endpoint); err == nil {
			t.Error("unsafe TLS server authority accepted")
		}
	}
	if _, err := localTLSClient(TLSClientConfig{Endpoint: cfg.Endpoint}); err == nil {
		t.Fatal("implicit certificate trust accepted")
	}
	if _, err := NewLocalTLSServer(nil, cfg.Endpoint); err == nil {
		t.Fatal("TLS server accepted absent enrollment authority")
	}
	if _, err := ConnectWithKey(context.Background(), cfg.Endpoint, f.device.ID, key); err == nil {
		t.Fatal("plaintext API silently selected TLS mode")
	}
	if key.calls.Load() != 0 {
		t.Fatal("invalid configuration used the device signer")
	}
}

func TestTLSRedirectNeverContactsTargetOrSigns(t *testing.T) {
	for _, plain := range []bool{false, true} {
		t.Run(map[bool]string{false: "tls-target", true: "plaintext-target"}[plain], func(t *testing.T) {
			var contacted atomic.Int64
			handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				contacted.Add(1)
				w.WriteHeader(http.StatusForbidden)
			})
			var target *httptest.Server
			if plain {
				target = httptest.NewServer(handler)
			} else {
				target = httptest.NewTLSServer(handler)
			}
			defer target.Close()
			source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, target.URL+"/paired/connect", http.StatusFound)
			}))
			defer source.Close()
			roots := x509.NewCertPool()
			roots.AddCert(source.Certificate())
			if !plain {
				roots.AddCert(target.Certificate())
			}
			_, private, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			key := &observedTLSKey{Signer: private}
			cfg := TLSClientConfig{Endpoint: strings.Replace(source.URL, "https://", "wss://", 1) + "/paired/connect", RootCAs: roots}
			ctx, cancel := ctxTest(t)
			defer cancel()
			if session, err := ConnectTLSWithKey(ctx, cfg, "dev_0123456789abcdef0123456789abcdef", key); err == nil || session != nil {
				t.Fatal("redirect was accepted as an enrolled connection")
			}
			if contacted.Load() != 0 || key.calls.Load() != 0 {
				t.Fatal("redirect target contacted or device key used")
			}
		})
	}
}

func TestTLSServerEnforcesTransportAuthorityOriginAndRoute(t *testing.T) {
	f, cfg := newTLSFixture(t, nil)
	client, err := localTLSClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	endpoint := strings.Replace(cfg.Endpoint, "wss://", "https://", 1)
	for _, test := range []struct {
		name string
		edit func(*http.Request)
		want int
	}{
		{"insecure-origin", func(r *http.Request) { r.Header.Set("Origin", "http://"+r.URL.Host) }, 403},
		{"foreign-origin", func(r *http.Request) { r.Header.Set("Origin", "https://127.0.0.2:443") }, 403},
		{"duplicate-origin", func(r *http.Request) {
			r.Header["Origin"] = []string{"https://" + r.URL.Host, "https://elsewhere.invalid"}
		}, 403},
		{"public-host", func(r *http.Request) { r.Host = "public.example.invalid:443" }, 403},
		{"different-loopback-host", func(r *http.Request) { r.Host = "127.0.0.2:443" }, 403},
		{"bearer-is-not-device-proof", func(r *http.Request) { r.Header.Set("Authorization", "Bearer synthetic-legacy-token") }, 403},
		{"legacy-token-is-not-device-proof", func(r *http.Request) { r.Header.Set("X-Device-Token", "synthetic-legacy-token") }, 403},
		{"alternate-route", func(r *http.Request) { r.URL.Path += "/" }, 404},
		{"escaped-route", func(r *http.Request) { r.URL.RawPath = "/paired/%63onnect" }, 404},
		{"empty-query", func(r *http.Request) { r.URL.ForceQuery = true }, 404},
	} {
		t.Run(test.name, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodGet, endpoint, nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("X-Device-ID", f.device.ID)
			test.edit(request)
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != test.want {
				t.Fatalf("unsafe request status = %d, want %d", response.StatusCode, test.want)
			}
		})
	}
	// Unit-level peer/TLS injection tests the server guard without binding a
	// public interface or trusting proxy headers as transport evidence.
	for _, remote := range []bool{false, true} {
		request := httptest.NewRequest(http.MethodGet, "/paired/connect", nil)
		request.Host, request.RemoteAddr = f.server.tlsAuthority, "127.0.0.1:12345"
		request.Header.Set("X-Forwarded-Proto", "https")
		if remote {
			request.RemoteAddr = "192.0.2.1:12345"
			request.TLS = &tls.ConnectionState{Version: tls.VersionTLS13, HandshakeComplete: true}
		}
		response := httptest.NewRecorder()
		f.server.Handler().ServeHTTP(response, request)
		if response.Code != http.StatusForbidden {
			t.Fatal("public peer or forwarded-only TLS evidence accepted")
		}
	}
}

func TestTLSWrongDeviceKeyDenied(t *testing.T) {
	f, cfg := newTLSFixture(t, nil)
	_, wrong, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := ctxTest(t)
	defer cancel()
	if session, err := ConnectTLSWithKey(ctx, cfg, f.device.ID, wrong); err == nil || session != nil {
		t.Fatal("TLS replaced the independently enrolled device-key check")
	}
	if f.server.ConnectedCount() != 0 {
		t.Fatal("wrong device key left an active TLS session")
	}
}

func TestTLSReplayedConnectionProofDenied(t *testing.T) {
	f, cfg := newTLSFixture(t, nil)
	ctx, cancel := ctxTest(t)
	defer cancel()
	client, err := localTLSClient(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	headers := http.Header{"X-Device-Id": {f.device.ID}, "Origin": {"https://" + f.server.tlsAuthority}}
	var previous []byte
	for attempt := 0; attempt < 2; attempt++ {
		connection, _, err := websocket.Dial(ctx, cfg.Endpoint, &websocket.DialOptions{HTTPClient: client, HTTPHeader: headers})
		if err != nil {
			t.Fatal(err)
		}
		defer connection.CloseNow()
		var challenge Message
		if err := wsjson.Read(ctx, connection, &challenge); err != nil {
			t.Fatal(err)
		}
		if attempt == 0 {
			previous, err = pairing.ConnectionProof(f.private, f.device.ID, challenge.Challenge)
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := wsjson.Write(ctx, connection, Message{Type: "proof", DeviceID: f.device.ID,
			Signature: base64.RawURLEncoding.EncodeToString(previous)}); err != nil {
			t.Fatal(err)
		}
		var response Message
		err = wsjson.Read(ctx, connection, &response)
		if attempt == 0 && (err != nil || response.Type != "ready") {
			t.Fatal("valid TLS proof refused")
		}
		if attempt == 1 && err == nil && response.Type == "ready" {
			t.Fatal("previous TLS connection proof authenticated a fresh connection")
		}
		connection.CloseNow()
		waitUntil(t, func() bool { return f.server.ConnectedCount() == 0 })
	}
}

type tlsWorkspace struct {
	backend  *AuthorizedWorkspace
	signer   *opauth.Signer
	store    *opauth.BoltReplayStore
	fixture  string
	identity opauth.Identity
	verifier *opauth.Verifier
}

func startTLSWorkspace(t *testing.T, f *pairingFixture, cfg TLSClientConfig, deviceKey, ownerKey crypto.Signer) *tlsWorkspace {
	t.Helper()
	fixture, err := demodevice.CreateFixture()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(fixture) })
	identity, err := demodevice.DemoIdentityForDevice(fixture, f.device.Owner.Tenant, f.device.Owner.User, f.device.ID)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := opauth.NewSignerWithKey(ownerKey, identity)
	if err != nil {
		t.Fatal(err)
	}
	public := ownerKey.Public().(ed25519.PublicKey)
	state, err := os.MkdirTemp(t.TempDir(), "private-tls-approval-")
	if err != nil {
		t.Fatal(err)
	}
	store, err := opauth.OpenBoltReplayStore(filepath.Join(state, "permissions.db"), public, identity)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	verifier, err := opauth.NewDurableVerifier(public, identity, nil, store)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- RunSyntheticDeviceTLSWithKey(ctx, cfg, f.device.ID, fixture, identity.Tenant, identity.Owner, deviceKey, verifier)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("TLS fixture runner did not exit")
		}
	})
	waitUntil(t, func() bool { return f.server.IsConnected(f.device.ID) })
	backend, err := f.server.WorkspaceForAccount(f.owner, f.device.ID)
	if err != nil {
		t.Fatal(err)
	}
	return &tlsWorkspace{backend: backend, signer: signer, store: store, fixture: fixture, identity: identity, verifier: verifier}
}

func TestTLSFixtureRetainsOneUsePermissionsAndDeviceRevocation(t *testing.T) {
	f, cfg := newTLSFixture(t, nil)
	_, ownerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	workspace := startTLSWorkspace(t, f, cfg, f.private, ownerKey)
	ctx, cancel := ctxTest(t)
	defer cancel()
	grant, err := workspace.signer.Issue("read", "hello.txt", time.Now(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := workspace.backend.ReadFile(ctx, "hello.txt", "missing-owner-permission"); !errors.Is(err, ErrDeviceRejected) {
		t.Fatal("TLS connection alone authorized fixture access")
	}
	if _, err := workspace.backend.ReadFile(ctx, "other.txt", grant); !errors.Is(err, ErrDeviceRejected) {
		t.Fatal("TLS operation changed the approved path")
	}
	content, err := workspace.backend.ReadFile(ctx, "hello.txt", grant)
	if err != nil || len(content) != 46 {
		t.Fatalf("approved TLS fixture read failed: %v", err)
	}
	if _, err := workspace.backend.ReadFile(ctx, "hello.txt", grant); !errors.Is(err, ErrDeviceRejected) {
		t.Fatal("TLS reconnectable transport made an owner permission reusable")
	}
	list, err := workspace.signer.Issue("list", ".", time.Now(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := workspace.backend.ListDir(ctx, ".", list); err != nil || len(entries) == 0 {
		t.Fatalf("approved TLS listing failed: %v", err)
	}
	if used, revoked, err := workspace.store.State(); err != nil || revoked || used != 2 {
		t.Fatal("denials or transport activity changed one-use permission consumption")
	}
	if err := f.coordinator.Revoke(f.owner, f.device.ID); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return f.server.ConnectedCount() == 0 })
	if _, err := workspace.backend.ReadFile(ctx, "hello.txt", grant); !errors.Is(err, ErrOwnerDenied) {
		t.Fatal("revoked TLS device remained accessible")
	}
	if session, err := ConnectTLSWithKey(ctx, cfg, f.device.ID, f.private); err == nil || session != nil {
		t.Fatal("revoked device reconnected through TLS")
	}
}

func TestTLSFixtureRetainsWorkspaceAndDurableStateGates(t *testing.T) {
	f, cfg := newTLSFixture(t, nil)
	_, ownerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	workspace := startTLSWorkspace(t, f, cfg, f.private, ownerKey)
	memory, err := opauth.NewVerifier(ownerKey.Public().(ed25519.PublicKey), workspace.identity, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		fixture, tenant string
		verifier        *opauth.Verifier
	}{
		{t.TempDir(), workspace.identity.Tenant, workspace.verifier},
		{workspace.fixture, "different-tenant", workspace.verifier},
		{workspace.fixture, workspace.identity.Tenant, memory},
	} {
		if err := RunSyntheticDeviceTLSWithKey(context.Background(), cfg, f.device.ID, test.fixture,
			test.tenant, workspace.identity.Owner, f.private, test.verifier); err == nil {
			t.Fatal("TLS runner widened the fixture or durable authorization boundary")
		}
	}
	if err := f.coordinator.Close(); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return f.server.ConnectedCount() == 0 })
	ctx, cancel := ctxTest(t)
	defer cancel()
	if session, err := ConnectTLSWithKey(ctx, cfg, f.device.ID, f.private); err == nil || session != nil {
		t.Fatal("TLS connection survived unavailable enrollment history")
	}
}

func TestTLSChallengeWaitUsesHandshakeContext(t *testing.T) {
	finished := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connection, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer connection.CloseNow()
		defer close(finished)
		// Leave the TLS/WebSocket upgrade complete but never send the
		// enrolled-device challenge. Client cancellation must close it.
		_, _, _ = connection.Read(context.Background())
	}))
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := &observedTLSKey{Signer: private}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = ConnectTLSWithKey(ctx, TLSClientConfig{Endpoint: strings.Replace(server.URL, "https://", "wss://", 1) + "/paired/connect", RootCAs: roots},
		"dev_0123456789abcdef0123456789abcdef", key)
	if err == nil || time.Since(start) > time.Second || key.calls.Load() != 0 {
		t.Fatal("challenge wait escaped its bound or used the key without a challenge")
	}
	select {
	case <-finished:
	case <-time.After(time.Second):
		t.Fatal("failed handshake left the upgraded socket open")
	}
}
