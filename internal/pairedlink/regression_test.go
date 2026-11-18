package pairedlink

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

func TestBrokerIdentityCannotBeChangedByOtherOwner(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := ctxTest(t)
	defer cancel()
	s, err := Connect(ctx, f.url, f.device.ID, f.private)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	f.server.mu.Lock()
	attached := f.server.active[f.device.ID]
	f.server.mu.Unlock()
	if attached == nil || attached.device.Owner != f.owner.Owner() {
		t.Fatalf("broker identity did not originate from durable enrollment: %+v", attached)
	}
	another, err := pairing.AuthorizeOwner(context.Background(), "synthetic-authenticated-account-test-token",
		fakeOwnerAuth{owner: pairing.Owner{Tenant: "other-tenant", User: "other-owner"}},
		pairing.TokenRequirements{Issuer: "https://fake-idp.invalid", Audience: "devicebridge:paired-test"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := f.coordinator.Revoke(another, f.device.ID); !errors.Is(err, pairing.ErrDenied) {
		t.Fatalf("other tenant revoked authenticated computer: %v", err)
	}
	if err := s.Ping(ctx); err != nil {
		t.Fatalf("other account disrupted owner session: %v", err)
	}
}
func TestUnknownEnrolledIDOrBearerHeaderCannotCreateSession(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := ctxTest(t)
	defer cancel()
	unknown := "dev_" + strings.Repeat("0", 32)
	if s, err := Connect(ctx, f.url, unknown, f.private); err == nil {
		if s != nil {
			s.Close()
		}
		t.Fatal("unknown device ID connected with a valid unrelated private key")
	}
	header := http.Header{}
	header.Set("X-Device-ID", f.device.ID)
	header.Set("Authorization", "Bearer legacy-device-shared-token-should-never-be-enough")
	conn, _, err := websocket.Dial(ctx, f.url, &websocket.DialOptions{HTTPHeader: header})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	var challenge Message
	if err := wsjson.Read(ctx, conn, &challenge); err != nil {
		t.Fatal(err)
	}
	if challenge.Type != "challenge" || challenge.DeviceID != f.device.ID {
		t.Fatalf("bearer header unexpectedly skipped proof: %+v", challenge)
	}
	if err := wsjson.Write(ctx, conn, Message{Type: "ready", DeviceID: f.device.ID}); err != nil {
		t.Fatal(err)
	}
	var result Message
	if err := wsjson.Read(ctx, conn, &result); err == nil {
		t.Fatalf("shared token or fabricated ready event accepted: %+v", result)
	}
	if f.server.IsConnected(f.device.ID) {
		t.Fatal("unproven connection attached")
	}
}
func TestPersistentEnrollmentCanAuthenticateAfterServerRestart(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := ctxTest(t)
	defer cancel()
	s, err := Connect(ctx, f.url, f.device.ID, f.private)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	s.Close()
	waitUntil(t, func() bool { return f.server.ConnectedCount() == 0 })
	file := f.dbFile
	if err := f.coordinator.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := pairing.OpenCoordinator(file, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	server2, err := NewServer(reopened)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(server2.Handler())
	defer ts.Close()
	url := strings.Replace(ts.URL, "http://", "ws://", 1) + "/paired/connect"
	next, err := Connect(ctx, url, f.device.ID, f.private)
	if err != nil {
		t.Fatalf("owner's enrolled computer lost credential after server restart: %v", err)
	}
	defer next.Close()
	if err := next.Ping(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestMultipleSequentialDeviceReconnectionsDoNotReuseNonce(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 20; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		s, err := Connect(ctx, f.url, f.device.ID, f.private)
		if err != nil {
			cancel()
			t.Fatalf("connection iteration %d: %v", i, err)
		}
		if err := s.Ping(ctx); err != nil {
			t.Errorf("ping iteration %d: %v", i, err)
		}
		s.Close()
		waitUntil(t, func() bool { return f.server.ConnectedCount() == 0 })
		cancel()
	}
}
func TestUnauthenticatedSocketCannotExecuteAnyCommand(t *testing.T) {
	f := newFixture(t)
	ctx, cancel := ctxTest(t)
	defer cancel()
	header := http.Header{}
	header.Set("X-Device-ID", f.device.ID)
	conn, _, err := websocket.Dial(ctx, f.url, &websocket.DialOptions{HTTPHeader: header})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	var nonce Message
	if err := wsjson.Read(ctx, conn, &nonce); err != nil {
		t.Fatal(err)
	}
	if err := wsjson.Write(ctx, conn, Message{Type: "read_file", DeviceID: f.device.ID}); err != nil {
		t.Fatal(err)
	}
	var response Message
	if err := wsjson.Read(ctx, conn, &response); err == nil {
		t.Fatalf("unauthenticated file command returned response %+v", response)
	}
	if f.server.ConnectedCount() != 0 {
		t.Fatal("unauthenticated socket became active")
	}
}

// An OAuth token that only lists or manages devices must never silently
// grant MCP file tools. File reads need a separate explicit files:read scope,
// and an independently validated one-use owner-signed device permission.
func TestDeviceListingOrManagementCannotGrantFileWorkspace(t *testing.T) {
	f := newFixture(t)
	for _, tc := range []struct {
		name   string
		scopes []string
		allow  bool
	}{
		{"list only", []string{"devices:list"}, false},
		{"manage only", []string{"devices:manage"}, false},
		{"list and manage", []string{"devices:list", "devices:manage"}, false},
		{"read only", []string{"files:read"}, true},
		{"list with explicit read", []string{"devices:list", "files:read"}, true},
		{"all three", []string{"devices:list", "devices:manage", "files:read"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			owner, err := pairing.AuthorizeOwner(context.Background(),
				"synthetic-authenticated-account-test-token",
				fakeOwnerAuth{owner: f.device.Owner, scopes: tc.scopes},
				pairing.TokenRequirements{
					Issuer:   "https://fake-idp.invalid",
					Audience: "devicebridge:paired-test",
				}, time.Now())
			if err != nil {
				t.Fatalf("valid synthetic token was denied: %v", err)
			}
			backend, err := f.server.WorkspaceForAccount(owner, f.device.ID)
			if !tc.allow {
				if !errors.Is(err, ErrOwnerDenied) || backend != nil {
					t.Fatalf("token without files:read unlocked workspace: backend=%v err=%v", backend, err)
				}
				return
			}
			if err != nil || backend == nil {
				t.Fatalf("explicit files:read could not construct own workspace: %v", err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if _, err := backend.ReadFile(ctx, "synthetic.txt", ""); !errors.Is(err, ErrOwnerDenied) {
				t.Fatalf("OAuth scopes bypassed separate on-device signed permission: %v", err)
			}
		})
	}
}

// A short-lived, legitimately authenticated principal must not authorize a
// dispatch after waiting behind the per-device writer. A device's
// connection proof is not blanket authorization to bypass user-token expiry.
func TestExpiredOwnerCannotDispatchAfterDeviceWriterQueue(t *testing.T) {
	var nanos atomic.Int64
	nanos.Store(time.Now().UnixNano())
	clock := func() time.Time { return time.Unix(0, nanos.Load()).UTC() }
	f := newFixtureWithClock(t, clock)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	client, err := Connect(ctx, f.url, f.device.ID, f.private)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	announceTestExecutor(t, ctx, f, client)
	backend, err := f.server.WorkspaceForAccount(f.owner, f.device.ID)
	if err != nil {
		t.Fatal(err)
	}

	f.server.mu.Lock()
	session := f.server.active[f.device.ID]
	f.server.mu.Unlock()
	if session == nil {
		t.Fatal("registered device was not connected")
	}

	// Block the writer so the MCP request has already passed
	// its first token check but cannot yet be sent to the device.
	if err := session.writeMu.Acquire(ctx, 1); err != nil {
		t.Fatal(err)
	}
	locked := true
	defer func() {
		if locked {
			session.writeMu.Release(1)
		}
	}()

	result := make(chan error, 1)
	go func() {
		_, err := backend.ReadFile(ctx, "synthetic.txt", "synthetic-one-use-grant")
		result <- err
	}()
	waitUntil(t, func() bool {
		session.mu.Lock()
		defer session.mu.Unlock()
		return len(session.pending) == 1
	})
	nanos.Store(time.Now().Add(2 * time.Hour).UnixNano())
	session.writeMu.Release(1)
	locked = false

	select {
	case err := <-result:
		if !errors.Is(err, ErrOwnerDenied) {
			t.Fatalf("expired original owner authorized delayed dispatch: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("expired owner check blocked instead of denying promptly")
	}
}

func TestExpiredOwnerCannotReceiveDelayedDeviceResult(t *testing.T) {
	var nanos atomic.Int64
	nanos.Store(time.Now().UnixNano())
	clock := func() time.Time { return time.Unix(0, nanos.Load()).UTC() }
	f := newFixtureWithClock(t, clock)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	client, err := Connect(ctx, f.url, f.device.ID, f.private)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	announceTestExecutor(t, ctx, f, client)
	backend, err := f.server.WorkspaceForAccount(f.owner, f.device.ID)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := backend.ReadFile(ctx, "synthetic.txt", "synthetic-one-use-grant")
		done <- err
	}()

	// This is a manually simulated enrolled device, not a real file read.
	// Receive the request but do not deliver a reply until its owner token
	// has expired. A late successful result must not be disclosed.
	var request demorpc.Message
	if err := wsjson.Read(ctx, client.conn, &request); err != nil {
		t.Fatal(err)
	}
	if request.Type != "request" || request.DeviceID != f.device.ID ||
		request.Operation != demorpc.OperationRead || len(request.ID) != 32 {
		t.Fatalf("unexpected synthetic request envelope: %+v", request)
	}
	nanos.Store(time.Now().Add(2 * time.Hour).UnixNano())
	if err := wsjson.Write(ctx, client.conn, demorpc.Message{
		Type: "result", ID: request.ID, DeviceID: f.device.ID,
		Content: "synthetic-result-must-not-leak",
	}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrOwnerDenied) {
			t.Fatalf("returned result after the original owner token expired: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("expired result authorization did not finish promptly")
	}
}
