package pairedlink

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestLegacyLoopbackRejectsRedirectBeforeContactOrSigning(t *testing.T) {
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
	key := &observedTLSKey{Signer: f.private}
	ctx, cancel := ctxTest(t)
	defer cancel()
	session, err := ConnectWithKey(ctx, strings.Replace(source.URL, "http://", "ws://", 1)+"/paired/connect", f.device.ID, key)
	if session != nil {
		_ = session.Close()
	}
	if err == nil || session != nil {
		t.Error("legacy client accepted a redirect as an enrolled connection")
	}
	if contacted.Load() != 0 || key.calls.Load() != 0 {
		t.Errorf("redirect escaped configured endpoint: target contacts=%d signing calls=%d", contacted.Load(), key.calls.Load())
	}
}

type legacyHTTPTrap struct{ calls atomic.Int64 }

func (trap *legacyHTTPTrap) RoundTrip(*http.Request) (*http.Response, error) {
	trap.calls.Add(1)
	return nil, errors.New("ambient HTTP hook must not be used by the device client")
}

func TestLegacyLoopbackDoesNotInheritAmbientHTTPHooks(t *testing.T) {
	f := newFixture(t)
	trap := &legacyHTTPTrap{}
	previousClient, previousTransport := http.DefaultClient, http.DefaultTransport
	http.DefaultClient = &http.Client{Transport: trap}
	http.DefaultTransport = trap
	defer func() {
		http.DefaultClient, http.DefaultTransport = previousClient, previousTransport
	}()
	ctx, cancel := ctxTest(t)
	defer cancel()
	session, err := ConnectWithKey(ctx, f.url, f.device.ID, f.private)
	if err != nil {
		t.Fatalf("dedicated local transport did not connect: %v; ambient calls=%d", err, trap.calls.Load())
	}
	defer session.Close()
	if err := session.Ping(ctx); err != nil {
		t.Fatal(err)
	}
	if trap.calls.Load() != 0 {
		t.Fatal("legacy client inherited an ambient HTTP hook")
	}
}

func TestLegacyLoopbackEndpointCannotResolveDNSOrUseAliases(t *testing.T) {
	for _, endpoint := range []string{
		"ws://localhost:443/paired/connect",
		"ws://remote.example.invalid:443/paired/connect",
		"ws://192.0.2.1:443/paired/connect",
		"ws://127.0.0.1:443/paired/%63onnect",
		"ws://127.0.0.1:443/paired/connect?",
		"ws://127.0.0.1:0443/paired/connect",
		"ws://127.0.0.1:65536/paired/connect",
		"ws://127.0.0.1:443/paired/connect#",
	} {
		if validSyntheticEndpoint(endpoint) {
			t.Errorf("legacy endpoint permits DNS or an alias: %s", endpoint)
		}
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
