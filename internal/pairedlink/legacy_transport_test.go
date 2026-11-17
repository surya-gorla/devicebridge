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
)

func TestConnectRejectsRedirectBeforeContactOrAuthentication(t *testing.T) {
	f := newFixture(t)
	var contacted atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		contacted.Add(1)
		f.server.Handler().ServeHTTP(w, r)
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/paired/connect", http.StatusFound)
	}))
	defer source.Close()
	ctx, cancel := ctxTest(t)
	defer cancel()
	session, err := Connect(ctx, strings.Replace(source.URL, "http://", "ws://", 1)+"/paired/connect", f.device.ID, f.private)
	if session != nil {
		_ = session.Close()
	}
	if err == nil || session != nil {
		t.Error("redirect accepted as an enrolled connection")
	}
	if contacted.Load() != 0 {
		t.Errorf("redirect target contacted %d times", contacted.Load())
	}
}

type connectHTTPTrap struct{ calls atomic.Int64 }

func (trap *connectHTTPTrap) RoundTrip(*http.Request) (*http.Response, error) {
	trap.calls.Add(1)
	return nil, errors.New("ambient HTTP hook must not be used by the device client")
}

func TestConnectDoesNotInheritAmbientHTTPHooks(t *testing.T) {
	f := newFixture(t)
	trap := &connectHTTPTrap{}
	// These package tests are deliberately not parallel: both globals are
	// restored before the next test, including on failure.
	previousClient, previousTransport := http.DefaultClient, http.DefaultTransport
	http.DefaultClient = &http.Client{Transport: trap}
	http.DefaultTransport = trap
	defer func() {
		http.DefaultClient, http.DefaultTransport = previousClient, previousTransport
	}()
	ctx, cancel := ctxTest(t)
	defer cancel()
	session, err := Connect(ctx, f.url, f.device.ID, f.private)
	if err != nil {
		t.Fatalf("dedicated local transport did not connect: %v; ambient calls=%d", err, trap.calls.Load())
	}
	defer session.Close()
	if err := session.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if trap.calls.Load() != 0 {
		t.Fatal("client inherited an ambient HTTP hook")
	}
}

func TestConnectRejectsDNSAndEndpointAliasesBeforeDial(t *testing.T) {
	f := newFixture(t)
	trap := &connectHTTPTrap{}
	previousClient, previousTransport := http.DefaultClient, http.DefaultTransport
	http.DefaultClient = &http.Client{Transport: trap}
	http.DefaultTransport = trap
	defer func() {
		http.DefaultClient, http.DefaultTransport = previousClient, previousTransport
	}()
	for _, endpoint := range []string{
		"ws://localhost:443/paired/connect",
		"ws://127.0.0.1:443/paired/%63onnect",
		"ws://127.0.0.1:443/paired/connect?",
		"ws://127.0.0.1:0443/paired/connect",
		"ws://127.0.0.1:65536/paired/connect",
		"ws://127.0.0.1:0/paired/connect",
		"ws://127.0.0.1:443/paired/connect#",
		"ws://[::ffff:127.0.0.1]:443/paired/connect",
		"ws://[0:0:0:0:0:0:0:1]:443/paired/connect",
		"ws://[::1%25lo]:443/paired/connect",
	} {
		t.Run(endpoint, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
			defer cancel()
			session, err := Connect(ctx, endpoint, f.device.ID, f.private)
			if session != nil {
				_ = session.Close()
			}
			if session != nil || err == nil || err.Error() != "synthetic loopback enrolled device parameters required" {
				t.Errorf("endpoint was not rejected before dialing: %v", err)
			}
		})
	}
	if trap.calls.Load() != 0 {
		t.Errorf("invalid endpoints reached HTTP transport %d times", trap.calls.Load())
	}
	for _, endpoint := range []string{
		"ws://127.0.0.1:443/paired/connect",
		"ws://[::1]:443/paired/connect",
	} {
		if !validSyntheticEndpoint(endpoint) {
			t.Error("canonical literal loopback endpoint refused")
		}
	}
}

func TestConnectBoundsUpgradeAndProofSetup(t *testing.T) {
	f := newFixture(t)
	upgraded := make(chan struct{})
	stall := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		close(upgraded)
		// Send no challenge. Read only to observe client cancellation/closure.
		_, _, _ = conn.Read(r.Context())
	}))
	defer stall.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		session, err := Connect(ctx, strings.Replace(stall.URL, "http://", "ws://", 1)+"/paired/connect", f.device.ID, f.private)
		if session != nil {
			_ = session.Close()
		}
		done <- err
	}()
	select {
	case <-upgraded:
	case <-time.After(2 * time.Second):
		cancel()
		<-done
		t.Fatal("fixture upgrade did not complete")
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("stalled challenge was not bounded by setup deadline: %v", err)
		}
	case <-time.After(HandshakeTimeout + 2*time.Second):
		cancel()
		<-done
		t.Fatal("connection setup exceeded the handshake budget")
	}
}
