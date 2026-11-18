package ownerclient

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const fixtureToken = "owner-client-fixture-token-00000000000000000000"

func clientForServer(t *testing.T, server *httptest.Server) *Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	client, err := New(Config{ResourceID: server.URL + "/mcp", Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func accountReply(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	fmt.Fprint(w, `{"tenant":"tenant","owner":"owner"}`)
}

func TestConfigurationRequiresExactLiteralLoopbackTLSAndCopiedRoots(t *testing.T) {
	for _, endpoint := range []string{
		"http://127.0.0.1:443/mcp", "https://localhost:443/mcp", "https://192.0.2.1:443/mcp",
		"https://127.0.0.1/mcp", "https://127.0.0.1:0443/mcp", "https://127.0.0.1:0/mcp",
		"https://user@127.0.0.1:443/mcp", "https://127.0.0.1:443/mcp?", "https://127.0.0.1:443/mcp#x",
		"https://127.0.0.1:443/%6dcp", "https://127.0.0.1:443/mcp/", "https://[::ffff:127.0.0.1]:443/mcp",
	} {
		if client, err := New(Config{ResourceID: endpoint, Roots: x509.NewCertPool()}); err == nil || client != nil {
			t.Fatal("noncanonical endpoint accepted")
		}
	}
	if _, err := New(Config{ResourceID: "https://127.0.0.1:443/mcp"}); err == nil {
		t.Fatal("implicit roots accepted")
	}
	var calls atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); accountReply(w) }))
	defer server.Close()
	roots := x509.NewCertPool()
	client, err := New(Config{ResourceID: server.URL + "/mcp", Roots: roots})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	roots.AddCert(server.Certificate()) // Must not alter the already-created client.
	if _, err := client.Account(context.Background(), fixtureToken); err == nil || calls.Load() != 0 {
		t.Fatal("mutated roots changed live trust")
	}
	good := clientForServer(t, server)
	if account, err := good.Account(context.Background(), fixtureToken); err != nil || account != (Account{"tenant", "owner"}) || calls.Load() != 1 {
		t.Fatal("explicit trusted TLS control failed")
	}
}

type countingRoundTripper struct{ calls *atomic.Int64 }

func (c countingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	c.calls.Add(1)
	return nil, errors.New("global transport must not run")
}

func TestTransportIgnoresAmbientClientsProxyAndRejectsRedirect(t *testing.T) {
	var outside, globals, served atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { outside.Add(1) }))
	defer target.Close()
	t.Setenv("HTTPS_PROXY", target.URL)
	t.Setenv("HTTP_PROXY", target.URL)
	oldClient, oldTransport := http.DefaultClient, http.DefaultTransport
	http.DefaultTransport = countingRoundTripper{&globals}
	http.DefaultClient = &http.Client{Transport: http.DefaultTransport}
	defer func() { http.DefaultClient, http.DefaultTransport = oldClient, oldTransport }()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		served.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != "/owner/account" || r.Header.Get("Authorization") != "Bearer "+fixtureToken {
			t.Error("request not pinned/authenticated")
		}
		if served.Load() == 1 {
			accountReply(w)
			return
		}
		http.Redirect(w, r, target.URL+"/collect", http.StatusTemporaryRedirect)
	}))
	defer server.Close()
	client := clientForServer(t, server)
	if _, err := client.Account(context.Background(), fixtureToken); err != nil {
		t.Fatal("fresh transport control failed")
	}
	if _, err := client.Account(context.Background(), fixtureToken); err == nil || outside.Load() != 0 || globals.Load() != 0 || served.Load() != 2 {
		t.Fatal("redirect/proxy/global client used or request replayed")
	}
	request, _ := http.NewRequest(http.MethodPost, target.URL+"/collect", nil)
	pinned := pinnedTransport{client, fixtureToken, server.URL + "/owner/account", maxManagementBytes}
	if _, err := pinned.RoundTrip(request); err == nil || request.Header.Get("Authorization") != "" || outside.Load() != 0 {
		t.Fatal("credential attachment allowed another endpoint")
	}
}

func TestManagementResponsesAreBoundedStrictAndSanitized(t *testing.T) {
	for name, body := range map[string]string{
		"duplicate":      `{"tenant":"tenant","tenant":"other","owner":"owner"}`,
		"case_duplicate": `{"tenant":"tenant","Tenant":"other","owner":"owner"}`,
		"unknown":        `{"tenant":"tenant","owner":"owner","token":"PRIVATE-FIXTURE"}`,
		"trailing":       `{"tenant":"tenant","owner":"owner"}{}`,
		"missing":        `{"tenant":"tenant"}`,
		"oversized":      `{"tenant":"` + strings.Repeat("a", maxManagementBytes) + `","owner":"owner"}`,
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				fmt.Fprint(w, body)
			}))
			defer server.Close()
			_, err := clientForServer(t, server).Account(context.Background(), fixtureToken)
			if err == nil || strings.Contains(err.Error(), "PRIVATE-FIXTURE") || strings.Contains(err.Error(), body) {
				t.Fatal("ambiguous response accepted or echoed")
			}
		})
	}
}

func TestTokenContextAndCloseFailuresDoNotSendRequests(t *testing.T) {
	var calls atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); accountReply(w) }))
	defer server.Close()
	client := clientForServer(t, server)
	for _, token := range []string{"", "short", fixtureToken + "\n", fixtureToken + " secret", strings.Repeat("a", 8193)} {
		if _, err := client.Account(context.Background(), token); err == nil {
			t.Fatal("invalid bearer accepted")
		}
	}
	if _, err := client.Account(nil, fixtureToken); err == nil {
		t.Fatal("nil context accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.Account(ctx, fixtureToken); err == nil {
		t.Fatal("cancelled call succeeded")
	}
	client.Close()
	if _, err := client.Account(context.Background(), fixtureToken); err == nil || calls.Load() != 0 {
		t.Fatal("closed/invalid call reached service")
	}
}

func TestCallerDeadlineBoundsManagementRequest(t *testing.T) {
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer func() { close(release); server.Close() }()
	client := clientForServer(t, server)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	started := time.Now()
	if _, err := client.Account(ctx, fixtureToken); err == nil || time.Since(started) > time.Second {
		t.Fatal("caller deadline ignored")
	}
}
