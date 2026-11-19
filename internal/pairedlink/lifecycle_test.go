package pairedlink

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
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
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/opauth"
)

type lifecycleFixture struct {
	f        *pairingFixture
	root     string
	identity opauth.Identity
	signer   *opauth.Signer
	verifier *opauth.Verifier
	store    *opauth.BoltReplayStore
}

func TestReconnectCancellationAndAttemptBudget(t *testing.T) {
	for _, cancelDuringWait := range []bool{true, false} {
		t.Run(map[bool]string{true: "cancel-backoff", false: "exhaust-budget"}[cancelDuringWait], func(t *testing.T) {
			h := newLifecycleFixture(t)
			var calls atomic.Int64
			first := make(chan struct{})
			run := h.start(t, func(context.Context) (*ClientSession, error) {
				if calls.Add(1) == 1 {
					close(first)
				}
				return nil, io.EOF
			})
			<-first
			want := ErrOffline
			if cancelDuringWait {
				// Below the minimum first backoff (125ms); no second attempt
				// is eligible when cancellation interrupts the wait.
				time.Sleep(30 * time.Millisecond)
				run.stop()
				want = context.Canceled
			}
			select {
			case <-run.done:
			case <-time.After(3 * time.Second):
				t.Fatal("bounded reconnect did not terminate")
			}
			if !errors.Is(run.err, want) {
				t.Fatalf("reconnect exit=%v, want=%v", run.err, want)
			}
			if cancelDuringWait && calls.Load() != 1 || !cancelDuringWait && calls.Load() != maxSyntheticReconnects+1 {
				t.Fatalf("unexpected connection attempts: %d", calls.Load())
			}
			if n, revoked, err := h.store.State(); err != nil || revoked || n != 0 {
				t.Fatalf("retries altered grant history: %d %v %v", n, revoked, err)
			}
		})
	}
}

func TestExecutorStateLossOrRevocationIsTerminal(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(map[bool]string{false: "store-close", true: "owner-revoke"}[revoke], func(t *testing.T) {
			h := newLifecycleFixture(t)
			var calls atomic.Int64
			run := h.start(t, func(ctx context.Context) (*ClientSession, error) {
				calls.Add(1)
				return Connect(ctx, h.f.url, h.f.device.ID, h.f.private)
			})
			waitUntil(t, func() bool { return h.f.server.IsConnected(h.f.device.ID) })
			want := opauth.ErrStateFailed
			if revoke {
				if err := h.store.Revoke(); err != nil {
					t.Fatal(err)
				}
				want = opauth.ErrRevoked
			} else if err := h.store.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-run.done:
			case <-time.After(time.Second):
				t.Fatal("executor retained readiness after permission state loss")
			}
			if !errors.Is(run.err, want) || calls.Load() != 1 {
				t.Fatalf("permission failure retried: calls=%d err=%v", calls.Load(), run.err)
			}
			waitUntil(t, func() bool { return !h.f.server.IsConnected(h.f.device.ID) })
		})
	}
}

func TestMalformedProtocolNeverRetriesAsTransportLoss(t *testing.T) {
	network := &net.OpError{Op: "read", Net: "tcp", Err: io.EOF}
	for _, err := range []error{
		errors.Join(errDeviceProtocol, network),
		errors.Join(websocket.CloseError{Code: websocket.StatusPolicyViolation}, network),
		errors.Join(websocket.CloseError{Code: websocket.StatusProtocolError}, network),
	} {
		if retryableConnectionError(err) {
			t.Fatalf("terminal protocol error became retryable through its cause: %v", err)
		}
	}
	h := newLifecycleFixture(t)
	var calls atomic.Int64
	run := h.start(t, func(ctx context.Context) (*ClientSession, error) {
		calls.Add(1)
		return Connect(ctx, h.f.url, h.f.device.ID, h.f.private)
	})
	waitUntil(t, func() bool { return h.f.server.IsConnected(h.f.device.ID) })
	h.f.server.mu.Lock()
	session := h.f.server.active[h.f.device.ID]
	h.f.server.mu.Unlock()
	ctx, cancel := ctxTest(t)
	defer cancel()
	if err := session.writeMu.Acquire(ctx, 1); err != nil {
		t.Fatal(err)
	}
	err := wsjson.Write(ctx, session.conn, demorpc.Message{Type: "pong", DeviceID: h.f.device.ID, Error: "not a control frame"})
	session.writeMu.Release(1)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-run.done:
	case <-ctx.Done():
		t.Fatal("malformed peer did not stop runner")
	}
	if !errors.Is(run.err, errDeviceProtocol) || calls.Load() != 1 {
		t.Fatalf("malformed peer caused a reconnect: calls=%d err=%v", calls.Load(), run.err)
	}
}

func TestFatalTLSAlertIsNotATransportRetry(t *testing.T) {
	f := newFixture(t)
	var contacted atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		contacted.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	// The actual TLS peer must return protocol_version before HTTP or key
	// proof. Go wraps that fatal alert in net.OpError, just like network I/O.
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	cfg := TLSClientConfig{Endpoint: strings.Replace(server.URL, "https://", "wss://", 1) + "/paired/connect", RootCAs: roots}
	key := &observedTLSKey{Signer: f.private}
	ctx, cancel := ctxTest(t)
	defer cancel()
	session, err := ConnectTLSWithKey(ctx, cfg, f.device.ID, key)
	if session != nil {
		_ = session.Close()
	}
	if err == nil || key.calls.Load() != 0 || contacted.Load() != 0 {
		t.Fatal("incompatible TLS peer reached HTTP or device proof")
	}
	if retryableConnectionError(err) {
		t.Fatalf("fatal TLS alert was classified as transport loss: %v", err)
	}
	for _, operation := range []string{"remote error", "local error"} {
		wrapped := &net.OpError{Op: operation, Err: io.EOF}
		if retryableConnectionError(wrapped) {
			t.Fatal("TLS error wrapper inherited its cause's retry status")
		}
	}
	for _, operation := range []string{"dial", "read", "write"} {
		if !retryableConnectionError(&net.OpError{Op: operation, Net: "tcp", Err: io.EOF}) {
			t.Fatal("ordinary TCP transport loss stopped being retryable")
		}
	}
}

func TestInvalidReadinessCannotAdmitOperations(t *testing.T) {
	for _, name := range []string{"wrong-device", "payload", "duplicate"} {
		t.Run(name, func(t *testing.T) {
			h := newLifecycleFixture(t)
			ctx, cancel := ctxTest(t)
			defer cancel()
			client, err := Connect(ctx, h.f.url, h.f.device.ID, h.f.private)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			frame := demorpc.Message{Type: "executor_ready", DeviceID: h.f.device.ID}
			switch name {
			case "wrong-device":
				frame.DeviceID = "dev_00000000000000000000000000000000"
			case "payload":
				frame.Operation = "read"
			case "duplicate":
				announceTestExecutor(t, ctx, h.f, client)
			}
			if err := wsjson.Write(ctx, client.conn, frame); err != nil {
				t.Fatal(err)
			}
			var response demorpc.Message
			if err := wsjson.Read(ctx, client.conn, &response); err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("invalid readiness was accepted or retained: %v", err)
			}
			waitUntil(t, func() bool { return h.f.server.ConnectedCount() == 0 })
			if h.f.server.IsConnected(h.f.device.ID) {
				t.Fatal("invalid readiness advertised an online executor")
			}
			backend, err := h.f.server.WorkspaceForAccount(h.f.owner, h.f.device.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := backend.ReadFile(ctx, "hello.txt", h.grant(t)); !errors.Is(err, ErrOffline) {
				t.Fatalf("invalid readiness admitted dispatch: %v", err)
			}
			if n, revoked, err := h.store.State(); err != nil || revoked || n != 0 {
				t.Fatalf("invalid readiness changed grant history: %d %v %v", n, revoked, err)
			}
		})
	}
}

func TestAuthenticationDenialNeverReconnects(t *testing.T) {
	for _, name := range []string{"wrong-key", "revoked-device"} {
		t.Run(name, func(t *testing.T) {
			h := newLifecycleFixture(t)
			key := h.f.private
			if name == "wrong-key" {
				_, other, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				key = other
			} else if err := h.f.coordinator.Revoke(h.f.owner, h.f.device.ID); err != nil {
				t.Fatal(err)
			}
			var calls atomic.Int64
			run := h.start(t, func(ctx context.Context) (*ClientSession, error) {
				calls.Add(1)
				return Connect(ctx, h.f.url, h.f.device.ID, key)
			})
			select {
			case <-run.done:
			case <-time.After(time.Second):
				t.Fatal("denied identity did not stop connection setup")
			}
			if run.err == nil || retryableConnectionError(run.err) || calls.Load() != 1 {
				t.Fatalf("authentication denial retried: calls=%d err=%v", calls.Load(), run.err)
			}
			if h.f.server.IsConnected(h.f.device.ID) {
				t.Fatal("denied device acquired executor readiness")
			}
		})
	}
}

func TestRelayCloseOwnsReadyAndHandshakeSockets(t *testing.T) {
	h := newLifecycleFixture(t)
	run := h.start(t, func(ctx context.Context) (*ClientSession, error) {
		return Connect(ctx, h.f.url, h.f.device.ID, h.f.private)
	})
	waitUntil(t, func() bool { return h.f.server.IsConnected(h.f.device.ID) })
	ctx, cancel := ctxTest(t)
	defer cancel()
	headers := http.Header{"X-Device-ID": []string{h.f.device.ID}}
	unproved, _, err := websocket.Dial(ctx, h.f.url, &websocket.DialOptions{HTTPHeader: headers})
	if err != nil {
		t.Fatal(err)
	}
	defer unproved.CloseNow()
	var challenge Message
	if err := wsjson.Read(ctx, unproved, &challenge); err != nil || challenge.Type != "challenge" {
		t.Fatalf("pending fixture challenge: %v", err)
	}
	if err := h.f.server.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.f.server.Close(); err != nil {
		t.Fatal(err)
	}
	if h.f.server.IsConnected(h.f.device.ID) {
		t.Fatal("stopped relay still advertised an executor")
	}
	backend, err := h.f.server.WorkspaceForAccount(h.f.owner, h.f.device.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := backend.ReadFile(ctx, "hello.txt", h.grant(t)); !errors.Is(err, ErrOffline) {
		t.Fatalf("stopped relay admitted dispatch: %v", err)
	}
	if err := wsjson.Read(ctx, unproved, &challenge); err == nil || errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("relay shutdown left an upgraded proof socket open: %v", err)
	}
	if client, err := Connect(ctx, h.f.url, h.f.device.ID, h.f.private); err == nil || client != nil {
		t.Fatal("stopped relay accepted a new connection")
	}
	run.stop()
	<-run.done
	waitUntil(t, func() bool {
		h.f.server.mu.Lock()
		defer h.f.server.mu.Unlock()
		return len(h.f.server.active) == 0 && len(h.f.server.connections) == 0
	})
	if n, revoked, err := h.store.State(); err != nil || revoked || n != 0 {
		t.Fatalf("shutdown consumed a grant: %d %v %v", n, revoked, err)
	}
}

func newLifecycleFixture(t *testing.T) *lifecycleFixture {
	t.Helper()
	return newLifecycleFixtureFor(t, newFixture(t))
}

func newLifecycleFixtureFor(t *testing.T, f *pairingFixture) *lifecycleFixture {
	t.Helper()
	root, err := demodevice.CreateFixture()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	id, err := demodevice.DemoIdentityForDevice(root, f.device.Owner.Tenant, f.device.Owner.User, f.device.ID)
	if err != nil {
		t.Fatal(err)
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := opauth.NewSigner(private, id)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(t.TempDir(), "private-lifecycle-state-")
	if err != nil {
		t.Fatal(err)
	}
	store, err := opauth.OpenBoltReplayStore(filepath.Join(dir, "permissions.db"), pub, id)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	verifier, err := opauth.NewDurableVerifier(pub, id, nil, store)
	if err != nil {
		t.Fatal(err)
	}
	return &lifecycleFixture{f, root, id, signer, verifier, store}
}

func (h *lifecycleFixture) grant(t *testing.T) string {
	t.Helper()
	grant, err := h.signer.Issue("read", "hello.txt", time.Now(), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return grant
}

type lifecycleRun struct {
	stop context.CancelFunc
	done chan struct{}
	err  error // read only after done closes
}

func (h *lifecycleFixture) start(t *testing.T, connect func(context.Context) (*ClientSession, error)) *lifecycleRun {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	run := &lifecycleRun{stop: cancel, done: make(chan struct{})}
	go func() {
		run.err = runSyntheticDevice(ctx, h.f.device.ID, h.root, h.identity.Tenant, h.identity.Owner,
			h.verifier, 40*time.Millisecond, connect)
		close(run.done)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-run.done:
		case <-time.After(2 * time.Second):
			t.Error("lifecycle runner did not stop")
		}
	})
	return run
}

func TestAuthenticatedSocketIsNotAnExecutor(t *testing.T) {
	h := newLifecycleFixture(t)
	ctx, cancel := ctxTest(t)
	defer cancel()
	client, err := Connect(ctx, h.f.url, h.f.device.ID, h.f.private)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if h.f.server.IsConnected(h.f.device.ID) {
		t.Error("bare authenticated socket advertised an online executor")
	}
	backend, err := h.f.server.WorkspaceForAccount(h.f.owner, h.f.device.ID)
	if err != nil {
		t.Fatal(err)
	}
	call, stop := context.WithTimeout(ctx, 100*time.Millisecond)
	defer stop()
	if _, err := backend.ReadFile(call, "hello.txt", h.grant(t)); !errors.Is(err, ErrOffline) {
		t.Errorf("unready executor did not fail offline before dispatch: %v", err)
	}
	if n, revoked, err := h.store.State(); err != nil || revoked || n != 0 {
		t.Fatalf("unready connection changed permission state: %d %v %v", n, revoked, err)
	}
	read, stopRead := context.WithTimeout(ctx, 60*time.Millisecond)
	defer stopRead()
	var frame demorpc.Message
	if err := wsjson.Read(read, client.conn, &frame); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unready socket received a frame or unexpected close: type=%q err=%v", frame.Type, err)
	}
}

func TestUnavailablePermissionStateNeverConnects(t *testing.T) {
	h := newLifecycleFixture(t)
	if err := h.store.Close(); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int64
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	err := runSyntheticDevice(ctx, h.f.device.ID, h.root, h.identity.Tenant, h.identity.Owner,
		h.verifier, 40*time.Millisecond, func(ctx context.Context) (*ClientSession, error) {
			calls.Add(1)
			return Connect(ctx, h.f.url, h.f.device.ID, h.f.private)
		})
	if calls.Load() != 0 || !errors.Is(err, opauth.ErrStateFailed) {
		t.Fatalf("unavailable history reached connection setup: calls=%d err=%v", calls.Load(), err)
	}
}

func TestTransportLossReconnectsWithoutReplayingCompletedOperation(t *testing.T) {
	for _, secure := range []bool{false, true} {
		t.Run(map[bool]string{false: "local-ws", true: "verified-wss"}[secure], func(t *testing.T) {
			var f *pairingFixture
			var cfg TLSClientConfig
			if secure {
				f, cfg = newTLSFixture(t, nil)
			} else {
				f = newFixture(t)
			}
			h := newLifecycleFixtureFor(t, f)
			testReconnectWithoutReplay(t, h, func(ctx context.Context) (*ClientSession, error) {
				if secure {
					return ConnectTLSWithKey(ctx, cfg, f.device.ID, f.private)
				}
				return Connect(ctx, f.url, f.device.ID, f.private)
			})
		})
	}
}

func testReconnectWithoutReplay(t *testing.T, h *lifecycleFixture, connect func(context.Context) (*ClientSession, error)) {
	t.Helper()
	var calls atomic.Int64
	run := h.start(t, func(ctx context.Context) (*ClientSession, error) {
		calls.Add(1)
		return connect(ctx)
	})
	waitUntil(t, func() bool { return h.f.server.IsConnected(h.f.device.ID) })
	store, _ := durableStore(t)
	backend := durableFor(t, h.f, h.identity.Workspace, store)
	ctx, cancel := ctxTest(t)
	defer cancel()
	grant := h.grant(t)
	first, err := backend.Execute(ctx, durableID(1), "read", "hello.txt", grant)
	if err != nil || len(first.Content) == 0 {
		t.Fatalf("first approved read failed: %v", err)
	}
	h.f.server.mu.Lock()
	previous := h.f.server.active[h.f.device.ID]
	h.f.server.mu.Unlock()
	_ = previous.conn.CloseNow()
	deadline := time.NewTimer(3 * time.Second)
	defer deadline.Stop()
	for calls.Load() < 2 || !h.f.server.IsConnected(h.f.device.ID) {
		select {
		case <-run.done:
			t.Fatalf("transport loss ended the runner without reconnection: %v", run.err)
		case <-deadline.C:
			t.Fatal("executor did not reconnect within its bounded retry window")
		case <-time.After(10 * time.Millisecond):
		}
	}
	duplicate, err := backend.Execute(ctx, durableID(1), "read", "hello.txt", grant)
	if err != nil || !duplicate.Duplicate || len(duplicate.Content) != 0 {
		t.Fatalf("completed operation was not metadata-only after reconnect: %v", err)
	}
	if n, revoked, err := h.store.State(); err != nil || revoked || n != 1 {
		t.Fatalf("reconnect repeated an operation or reset permission history: %d %v %v", n, revoked, err)
	}
	if _, err := backend.Execute(ctx, durableID(2), "read", "hello.txt", grant); !errors.Is(err, ErrDeviceRejected) {
		t.Fatalf("old owner grant was reusable after reconnect: %v", err)
	}
	if next, err := backend.Execute(ctx, durableID(3), "read", "hello.txt", h.grant(t)); err != nil || len(next.Content) == 0 {
		t.Fatalf("fresh approved operation failed after reconnect: %v", err)
	}
}
