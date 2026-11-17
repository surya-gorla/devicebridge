package resourceauth

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const testResourceURL = "https://mcp.example.test/mcp"

func newTestHTTPGuard(t *testing.T, h *testHarness) *HTTPGuard {
	t.Helper()
	guard, err := NewHTTPGuard(HTTPGuardConfig{
		ResourceID: testResourceURL, Issuer: testIssuer,
		Keys:         map[string]*rsa.PublicKey{testKeyID: &h.private.PublicKey},
		Scopes:       []string{"devices:list"},
		StepUpScopes: []string{"files:read", "devices:manage"},
		Clock:        func() time.Time { return h.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return guard
}
func signHTTPClaims(t *testing.T, h *testHarness, scope string, modify func(*accessClaims)) string {
	t.Helper()
	claims := h.validClaims()
	claims.Audience = jwt.ClaimStrings{testResourceURL}
	claims.Scope = scope
	if modify != nil {
		modify(&claims)
	}
	return h.sign(t, claims, nil)
}

func TestHTTPGuardSignedScopeAndRouteBoundary(t *testing.T) {
	h := newTestHarness(t)
	guard := newTestHTTPGuard(t, h)
	var called atomic.Int32
	handler, err := guard.Protect("files:read", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := PrincipalFromContext(r.Context())
		if !ok || !principal.HasScope("files:read", h.now) ||
			principal.HasScope("devices:manage", h.now) || principal.Owner().Tenant != "tenant-1" {
			t.Error("invalid signed read-only owner principal")
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		called.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	if err != nil {
		t.Fatal(err)
	}
	good := signHTTPClaims(t, h, "files:read", nil)
	wrongAudience := signHTTPClaims(t, h, "files:read", func(c *accessClaims) {
		c.Audience = jwt.ClaimStrings{"https://other.example.test/mcp"}
	})
	wrongIssuer := signHTTPClaims(t, h, "files:read", func(c *accessClaims) { c.Issuer = "https://other.example.test" })
	expired := signHTTPClaims(t, h, "files:read", func(c *accessClaims) { c.ExpiresAt = jwt.NewNumericDate(h.now.Add(-time.Second)) })
	service := signHTTPClaims(t, h, "files:read", func(c *accessClaims) { c.PrincipalType = "service" })
	cases := []struct {
		name, host, path string
		headers          []string
		want             int
	}{
		{"valid read-only", "mcp.example.test", "/mcp", []string{"Bearer " + good}, http.StatusNoContent},
		{"missing", "mcp.example.test", "/mcp", nil, http.StatusUnauthorized},
		{"wrong audience", "mcp.example.test", "/mcp", []string{"Bearer " + wrongAudience}, http.StatusUnauthorized},
		{"wrong issuer", "mcp.example.test", "/mcp", []string{"Bearer " + wrongIssuer}, http.StatusUnauthorized},
		{"expired", "mcp.example.test", "/mcp", []string{"Bearer " + expired}, http.StatusUnauthorized},
		{"service principal", "mcp.example.test", "/mcp", []string{"Bearer " + service}, http.StatusUnauthorized},
		{"list-only scope", "mcp.example.test", "/mcp", []string{"Bearer " + signHTTPClaims(t, h, "devices:list", nil)}, http.StatusForbidden},
		{"manage-only scope", "mcp.example.test", "/mcp", []string{"Bearer " + signHTTPClaims(t, h, "devices:manage", nil)}, http.StatusForbidden},
		{"tampered signature", "mcp.example.test", "/mcp", []string{"Bearer " + good[:len(good)-8] + "aaaaaaaa"}, http.StatusUnauthorized},
		{"basic scheme", "mcp.example.test", "/mcp", []string{"Basic " + good}, http.StatusUnauthorized},
		{"oversized token header", "mcp.example.test", "/mcp", []string{"Bearer " + strings.Repeat("A", MaxTokenBytes+1)}, http.StatusUnauthorized},
		{"duplicate headers", "mcp.example.test", "/mcp", []string{"Bearer " + good, "Bearer " + good}, http.StatusUnauthorized},
		{"combined headers", "mcp.example.test", "/mcp", []string{"Bearer " + good + ",Bearer " + good}, http.StatusUnauthorized},
		{"wrong host", "other.example.test", "/mcp", []string{"Bearer " + good}, http.StatusNotFound},
		{"wrong route", "mcp.example.test", "/elsewhere", []string{"Bearer " + good}, http.StatusNotFound},
		{"query", "mcp.example.test", "/mcp?other=1", []string{"Bearer " + good}, http.StatusNotFound},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, tc.path, nil)
			req.Host = tc.host
			for _, value := range tc.headers {
				req.Header.Add("Authorization", value)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status %d != %d", rec.Code, tc.want)
			}
			if rec.Code == http.StatusUnauthorized || rec.Code == http.StatusForbidden {
				challenge := rec.Header().Get("WWW-Authenticate")
				if !strings.Contains(challenge, "scope=\"files:read\"") ||
					!strings.Contains(challenge, "resource_metadata=") ||
					rec.Header().Get("Cache-Control") != "no-store" ||
					strings.Contains(rec.Body.String(), good) {
					t.Fatalf("unsafe or undiscoverable denial: %v", rec.Header())
				}
				if rec.Code == http.StatusForbidden && !strings.Contains(challenge, "error=\"insufficient_scope\"") {
					t.Fatal("missing RFC 6750 insufficient_scope")
				}
			}
		})
	}
	for _, origins := range [][]string{
		{"https://other.example.test"}, {"null"},
		{"https://mcp.example.test", "https://other.example.test"},
	} {
		req := httptest.NewRequest(http.MethodPost, testResourceURL, nil)
		req.Header.Set("Authorization", "Bearer "+good)
		for _, origin := range origins {
			req.Header.Add("Origin", origin)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden || rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("cross-origin request permitted: status %d", rec.Code)
		}
	}
	sameOrigin := httptest.NewRequest(http.MethodPost, testResourceURL, nil)
	sameOrigin.Header.Set("Authorization", "Bearer "+good)
	sameOrigin.Header.Set("Origin", "https://mcp.example.test")
	sameOriginResult := httptest.NewRecorder()
	handler.ServeHTTP(sameOriginResult, sameOrigin)
	if sameOriginResult.Code != http.StatusNoContent {
		t.Fatalf("legitimate same-origin request refused: %d", sameOriginResult.Code)
	}
	if called.Load() != 2 {
		t.Fatalf("protected handler ran %d times", called.Load())
	}
}

func TestHTTPGuardDiscoveryAndConfigFailClosed(t *testing.T) {
	h := newTestHarness(t)
	guard := newTestHTTPGuard(t, h)
	rec := httptest.NewRecorder()
	guard.Discovery().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/.well-known/oauth-protected-resource/mcp", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("discovery status %d", rec.Code)
	}
	var data map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	var resource string
	var scopes []string
	if err := json.Unmarshal(data["resource"], &resource); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data["scopes_supported"], &scopes); err != nil {
		t.Fatal(err)
	}
	if resource != testResourceURL || len(scopes) != 1 || scopes[0] != "devices:list" {
		t.Fatalf("wrong audience or elevated discovery: %s", rec.Body.String())
	}
	if _, err := guard.Protect("shell:run", http.NotFoundHandler()); err == nil {
		t.Fatal("unsupported scope")
	}
	if _, err := guard.Protect("files:read", nil); err == nil {
		t.Fatal("nil handler")
	}
	if _, err := (*HTTPGuard)(nil).Protect("files:read", http.NotFoundHandler()); err == nil {
		t.Fatal("nil guard")
	}
	cfg := HTTPGuardConfig{
		ResourceID: testResourceURL, Issuer: testIssuer,
		Keys:   map[string]*rsa.PublicKey{testKeyID: &h.private.PublicKey},
		Scopes: []string{"devices:list"}, StepUpScopes: []string{"files:read"},
	}
	for _, mutate := range []func(*HTTPGuardConfig){
		func(c *HTTPGuardConfig) { c.ResourceID = "http://mcp.example.test/mcp" },
		func(c *HTTPGuardConfig) { c.Issuer = "http://identity.example.test" },
		func(c *HTTPGuardConfig) { c.Keys = nil },
		func(c *HTTPGuardConfig) { c.Scopes = []string{"shell:run"} },
		func(c *HTTPGuardConfig) { c.Scopes = []string{"devices:list", "devices:list"} },
	} {
		testConfig := cfg
		mutate(&testConfig)
		if bad, err := NewHTTPGuard(testConfig); err == nil || bad != nil {
			t.Fatal("unsafe config accepted")
		}
	}
	if _, ok := PrincipalFromContext(context.Background()); ok {
		t.Fatal("anonymous owner leaked")
	}
}

func TestHTTPGuardConcurrentIsolation(t *testing.T) {
	h := newTestHarness(t)
	guard := newTestHTTPGuard(t, h)
	var accepted atomic.Int32
	handler, err := guard.Protect("files:read", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := PrincipalFromContext(r.Context())
		if !ok || !principal.HasScope("files:read", h.now) {
			t.Error("unauthorized concurrent request")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		accepted.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	if err != nil {
		t.Fatal(err)
	}
	good := signHTTPClaims(t, h, "files:read", nil)
	wrong := signHTTPClaims(t, h, "devices:list", nil)
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, testResourceURL, nil)
			if i%2 == 0 {
				req.Header.Set("Authorization", "Bearer "+good)
			} else {
				req.Header.Set("Authorization", "Bearer "+wrong)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			want := http.StatusForbidden
			if i%2 == 0 {
				want = http.StatusNoContent
			}
			if rec.Code != want {
				t.Errorf("request %d: status %d, want %d", i, rec.Code, want)
			}
		}(i)
	}
	wg.Wait()
	if accepted.Load() != 32 {
		t.Fatalf("accepted %d, expected 32", accepted.Load())
	}
}
