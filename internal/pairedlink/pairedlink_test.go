package pairedlink

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

type fakeOwnerAuth struct {
	owner  pairing.Owner
	scopes []string // nil uses the full synthetic-fixture scope set
}

func (a fakeOwnerAuth) VerifyAccessToken(_ context.Context, token string) (pairing.AccessClaims, error) {
	if token != "synthetic-authenticated-account-test-token" {
		return pairing.AccessClaims{}, pairing.ErrDenied
	}
	scopes := a.scopes
	if scopes == nil {
		scopes = []string{"devices:list", "devices:manage", "files:read"}
	}
	return pairing.AccessClaims{
		Owner: a.owner, Issuer: "https://fake-idp.invalid",
		Audience: "devicebridge:paired-test", ExpiresAt: time.Now().Add(time.Hour),
		Scopes: scopes,
	}, nil
}

type pairingFixture struct {
	dbFile      string
	coordinator *pairing.Coordinator
	server      *Server
	httpServer  *httptest.Server
	owner       pairing.VerifiedOwner
	private     ed25519.PrivateKey
	device      pairing.Device
	url         string
}

func newFixture(t *testing.T) *pairingFixture {
	return newFixtureWithClock(t, nil)
}

// newFixtureWithClock controls only the synthetic coordinator clock, allowing
// queued-operation expiry races to be tested without sleeping for token TTLs.
func newFixtureWithClock(t *testing.T, clock func() time.Time, verified ...pairing.VerifiedOwner) *pairingFixture {
	t.Helper()
	parent, err := os.MkdirTemp(t.TempDir(), "private-pairedlink-")
	if err != nil {
		t.Fatal(err)
	}
	dbFile := filepath.Join(parent, "pairing.db")
	coordinator, err := pairing.InitializeCoordinator(dbFile, clock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = coordinator.Close() })
	owner, err := pairing.AuthorizeOwner(context.Background(), "synthetic-authenticated-account-test-token",
		fakeOwnerAuth{owner: pairing.Owner{Tenant: "test-tenant", User: "test-owner"}},
		pairing.TokenRequirements{Issuer: "https://fake-idp.invalid", Audience: "devicebridge:paired-test"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(verified) == 1 {
		owner = verified[0]
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request, err := coordinator.Begin(pub, "Synthetic Laptop")
	if err != nil {
		t.Fatal(err)
	}
	preview, err := coordinator.Inspect(owner, request.UserCode)
	if err != nil || preview.Fingerprint != request.Fingerprint {
		t.Fatalf("preview mismatch: %+v err=%v", preview, err)
	}
	if err := coordinator.Approve(owner, request.UserCode, preview.Fingerprint); err != nil {
		t.Fatal(err)
	}
	proof, err := pairing.EnrollmentProof(private, request.DeviceSecret, request.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	device, err := coordinator.Finish(request.DeviceSecret, proof)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(coordinator)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &pairingFixture{
		dbFile:      dbFile,
		coordinator: coordinator, server: srv, httpServer: ts,
		owner: owner, private: private, device: device,
		url: strings.Replace(ts.URL, "http://", "ws://", 1) + "/paired/connect",
	}
}
func ctxTest(t *testing.T) (context.Context, context.CancelFunc) {
	t.Helper()
	return context.WithTimeout(context.Background(), 4*time.Second)
}
func waitUntil(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("expected connection state was not reached")
}

func announceTestExecutor(t *testing.T, ctx context.Context, f *pairingFixture, session *ClientSession) {
	t.Helper()
	if err := session.announceExecutorReady(ctx); err != nil {
		t.Fatal(err)
	}
	// Admission becomes visible only after the server's ACK write succeeds;
	// the peer may finish reading that ACK before the server publishes it.
	waitUntil(t, func() bool { return f.server.IsConnected(f.device.ID) })
}

func TestWebSocketDeviceKeyProofOnExactlySameConnection(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := ctxTest(t)
	defer cancel()
	session, err := Connect(ctx, f.url, f.device.ID, f.private)
	if err != nil {
		t.Fatal(err)
	}
	if f.server.IsConnected(f.device.ID) {
		t.Fatal("key proof alone advertised an executor")
	}
	announceTestExecutor(t, ctx, f, session)
	if !f.server.IsConnected(f.device.ID) || f.server.ConnectedCount() != 1 {
		t.Fatal("authenticated device was not registered as active")
	}
	if err := session.Ping(ctx); err != nil {
		t.Fatalf("signed device ping failed: %v", err)
	}
	if err := session.Close(); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return f.server.ConnectedCount() == 0 })
}
func TestForgedPrivateKeyNeverAuthenticates(t *testing.T) {
	f := newFixture(t)
	_, attacker, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := ctxTest(t)
	defer cancel()
	if session, err := Connect(ctx, f.url, f.device.ID, attacker); err == nil {
		if session != nil {
			session.Close()
		}
		t.Fatal("attacker private key authenticated as owner device")
	}
	if f.server.IsConnected(f.device.ID) {
		t.Fatal("forged proof left an active device session")
	}
}
func TestOwnerRevocationClosesAlreadyConnectedWebSocket(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := ctxTest(t)
	defer cancel()
	session, err := Connect(ctx, f.url, f.device.ID, f.private)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if err := f.coordinator.Revoke(f.owner, f.device.ID); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return f.server.ConnectedCount() == 0 })
	if err := session.Ping(ctx); err == nil {
		t.Fatal("revoked live device still exchanges frames")
	}
	if session, err := Connect(ctx, f.url, f.device.ID, f.private); err == nil {
		if session != nil {
			session.Close()
		}
		t.Fatal("revoked key successfully connected again")
	}
}
func TestDuplicateDeviceWebSocketSessionDenied(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := ctxTest(t)
	defer cancel()
	original, err := Connect(ctx, f.url, f.device.ID, f.private)
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	if other, err := Connect(ctx, f.url, f.device.ID, f.private); err == nil {
		if other != nil {
			other.Close()
		}
		t.Fatal("second device session was accepted simultaneously")
	}
	if err := original.Ping(ctx); err != nil {
		t.Fatalf("duplicate takeover killed genuine device: %v", err)
	}
}
func TestOriginHostAndDeviceIDBoundaries(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		name, host, origin, id string
		want                   int
	}{
		{"external host", "badhost.example:8092", "", f.device.ID, 403},
		{"external origin", "", "https://evil.example", f.device.ID, 403},
		{"not a registered ID", "", "", "missing", 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, f.httpServer.URL+"/paired/connect", nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.host != "" {
				req.Host = tc.host
			}
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			req.Header.Set("X-Device-ID", tc.id)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("status=%d want=%d", resp.StatusCode, tc.want)
			}
		})
	}
	for _, endpoint := range []string{
		"ws://evil.example:8092/paired/connect",
		"wss://127.0.0.1:8092/paired/connect",
		"ws://0.0.0.0:8092/paired/connect",
		"ws://127.0.0.1:8092/wrong",
		"ws://127.0.0.1:8092/paired/connect?token=secret",
	} {
		if validSyntheticEndpoint(endpoint) {
			t.Errorf("unsafe client endpoint accepted: %s", endpoint)
		}
	}
}
func TestReplayedProofFromPreviousWebSocketIsRejected(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := ctxTest(t)
	defer cancel()
	// First socket: intercept server challenge and produce a good response.
	headers := http.Header{}
	headers.Set("X-Device-ID", f.device.ID)
	a, _, err := websocket.Dial(ctx, f.url, &websocket.DialOptions{HTTPHeader: headers})
	if err != nil {
		t.Fatal(err)
	}
	defer a.CloseNow()
	var first Message
	if err := wsjson.Read(ctx, a, &first); err != nil {
		t.Fatal(err)
	}
	proof, err := pairing.ConnectionProof(f.private, f.device.ID, first.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	if err := wsjson.Write(ctx, a, Message{Type: "proof", DeviceID: f.device.ID,
		Signature: base64.RawURLEncoding.EncodeToString(proof)}); err != nil {
		t.Fatal(err)
	}
	var ready Message
	if err := wsjson.Read(ctx, a, &ready); err != nil || ready.Type != "ready" {
		t.Fatalf("first proof refused: %+v err=%v", ready, err)
	}
	a.CloseNow()
	waitUntil(t, func() bool { return f.server.ConnectedCount() == 0 })
	// Second socket gets a NEW challenge. Replay the first signature.
	b, _, err := websocket.Dial(ctx, f.url, &websocket.DialOptions{HTTPHeader: headers})
	if err != nil {
		t.Fatal(err)
	}
	defer b.CloseNow()
	var second Message
	if err := wsjson.Read(ctx, b, &second); err != nil {
		t.Fatal(err)
	}
	if second.Challenge == first.Challenge {
		t.Fatal("server reused one-time challenge")
	}
	if err := wsjson.Write(ctx, b, Message{Type: "proof", DeviceID: f.device.ID,
		Signature: base64.RawURLEncoding.EncodeToString(proof)}); err != nil {
		t.Fatal(err)
	}
	var denial Message
	if err := wsjson.Read(ctx, b, &denial); err == nil && denial.Type == "ready" {
		t.Fatal("replayed earlier connection signature authenticated second socket")
	}
}
func TestUnknownToolOrOperationFramesFailClosed(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := ctxTest(t)
	defer cancel()
	s, err := Connect(ctx, f.url, f.device.ID, f.private)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := wsjson.Write(ctx, s.conn, Message{Type: "run_shell", DeviceID: f.device.ID}); err != nil {
		t.Fatal(err)
	}
	var reply Message
	if err := wsjson.Read(ctx, s.conn, &reply); err == nil {
		t.Fatalf("unimplemented remote operation accepted: %+v", reply)
	}
	waitUntil(t, func() bool { return f.server.ConnectedCount() == 0 })
}
func TestDBBecomingUnavailableClosesActiveDevice(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := ctxTest(t)
	defer cancel()
	s, err := Connect(ctx, f.url, f.device.ID, f.private)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := f.coordinator.Close(); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return f.server.ConnectedCount() == 0 })
	if err := s.Ping(ctx); err == nil {
		t.Fatal("closed authorization database left device operational")
	}
}
func TestNilCoordinatorCannotLaunchPairedServer(t *testing.T) {
	if _, err := NewServer(nil); err == nil {
		t.Fatal("server accepted missing trusted registration store")
	}
}
func TestForgedSignatureCannotBeUsedAsConnectionToken(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := ctxTest(t)
	defer cancel()
	// This test exercises the raw protocol to ensure that an arbitrary
	// session-looking JSON envelope cannot skip proof verification.
	headers := http.Header{}
	headers.Set("X-Device-ID", f.device.ID)
	conn, _, err := websocket.Dial(ctx, f.url, &websocket.DialOptions{HTTPHeader: headers})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	var challenge Message
	if err := wsjson.Read(ctx, conn, &challenge); err != nil {
		t.Fatal(err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(make([]byte, 64))
	if err := wsjson.Write(ctx, conn, Message{Type: "proof", DeviceID: f.device.ID, Signature: nonce}); err != nil {
		t.Fatal(err)
	}
	var reply Message
	if err := wsjson.Read(ctx, conn, &reply); err == nil {
		t.Fatalf("fake bearer-like message bypassed device proof: %+v", reply)
	}
	if f.server.IsConnected(f.device.ID) {
		t.Fatal("unverified socket was registered as active")
	}
}

var _ = errors.Is
