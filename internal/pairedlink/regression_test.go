package pairedlink

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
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
