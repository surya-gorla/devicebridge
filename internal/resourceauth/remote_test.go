package resourceauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

type providerFixture struct {
	t                      *testing.T
	h                      *testHarness
	server                 *httptest.Server
	clock                  atomic.Int64
	mu                     sync.Mutex
	keys                   []byte
	statuses               map[string]tokenStatus
	mode                   string
	jwksCalls, statusCalls atomic.Int32
	blocked                chan struct{}
}

func wireKey(key *rsa.PublicKey, kid string) map[string]any {
	return map[string]any{"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig", "key_ops": []string{"verify"},
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}
}

func (f *providerFixture) setKeys(keys ...map[string]any) {
	f.t.Helper()
	data, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		f.t.Fatal(err)
	}
	f.mu.Lock()
	f.keys = data
	f.mu.Unlock()
}

func newProviderFixture(t *testing.T) *providerFixture {
	t.Helper()
	f := &providerFixture{t: t, h: newTestHarness(t), statuses: map[string]tokenStatus{}, blocked: make(chan struct{}, 16)}
	f.clock.Store(f.h.now.Unix())
	f.setKeys(wireKey(&f.h.private.PublicKey, testKeyID))
	f.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		data := append([]byte(nil), f.keys...)
		mode := f.mode
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/jwks" {
			f.jwksCalls.Add(1)
			if mode == "keys-down" {
				http.Error(w, "provider unavailable", 503)
				return
			}
			if mode == "keys-redirect" {
				http.Redirect(w, r, f.server.URL+"/trap", http.StatusFound)
				return
			}
			_, _ = w.Write(data)
			return
		}
		if r.URL.Path != "/introspect" {
			t.Error("unexpected provider endpoint followed")
			http.NotFound(w, r)
			return
		}
		f.statusCalls.Add(1)
		user, password, ok := r.BasicAuth()
		user, _ = url.QueryUnescape(user)
		password, _ = url.QueryUnescape(password)
		if !ok || user != "bridge-resource" || password != "synthetic-provider-secret" || r.Method != http.MethodPost || r.URL.RawQuery != "" {
			t.Error("provider credentials, method or query contract failed")
			w.WriteHeader(401)
			return
		}
		if err := r.ParseForm(); err != nil || r.PostForm.Get("token_type_hint") != "access_token" {
			t.Error("introspection request malformed")
			w.WriteHeader(400)
			return
		}
		f.mu.Lock()
		status := f.statuses[r.PostForm.Get("token")]
		f.mu.Unlock()
		switch mode {
		case "status-down":
			http.Error(w, "synthetic-provider-secret", 503)
			return
		case "status-redirect":
			http.Redirect(w, r, f.server.URL+"/trap", http.StatusFound)
			return
		case "status-large":
			_, _ = io.WriteString(w, strings.Repeat(" ", maxProviderBody+1))
			return
		case "status-duplicate":
			_, _ = io.WriteString(w, `{"active":false,"active":true}`)
			return
		case "status-block":
			f.blocked <- struct{}{}
			<-r.Context().Done()
			return
		}
		_ = json.NewEncoder(w).Encode(status)
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *providerFixture) config() RemoteConfig {
	return RemoteConfig{Issuer: f.server.URL, Audience: testResourceURL, JWKSURL: f.server.URL + "/jwks",
		IntrospectionURL: f.server.URL + "/introspect", ClientID: "bridge-resource", ClientSecret: "synthetic-provider-secret",
		KeyCacheTTL: time.Minute, HTTPClient: f.server.Client(), Clock: func() time.Time { return time.Unix(f.clock.Load(), 0) }}
}

func (f *providerFixture) issue(key *rsa.PrivateKey, kid string) string {
	f.t.Helper()
	claims := f.h.validClaims()
	claims.Issuer = f.server.URL
	claims.Audience = jwt.ClaimStrings{testResourceURL}
	claims.Scope = "files:read"
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["typ"] = "at+jwt"
	token.Header["kid"] = kid
	raw, err := token.SignedString(key)
	if err != nil {
		f.t.Fatal(err)
	}
	f.mu.Lock()
	f.statuses[raw] = tokenStatus{Active: true, Issuer: claims.Issuer, Subject: claims.Subject, Audience: claims.Audience,
		Expires: claims.ExpiresAt.Unix(), ClientID: claims.ClientID, TokenID: claims.ID, Scope: claims.Scope}
	f.mu.Unlock()
	return raw
}

func newRemote(t *testing.T, f *providerFixture) *RemoteVerifier {
	t.Helper()
	v, err := NewRemoteVerifier(context.Background(), f.config())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	return v
}

func requireRemoteDenied(t *testing.T, v *RemoteVerifier, raw string) {
	t.Helper()
	claims, err := v.VerifyAccessToken(context.Background(), raw)
	if !errors.Is(err, pairing.ErrDenied) || claims.Owner.Valid() {
		t.Fatal("remote authorization did not fail closed")
	}
}

func TestRemoteVerifierRequiresLiveStatusAndBindsEveryResponse(t *testing.T) {
	f := newProviderFixture(t)
	v := newRemote(t, f)
	raw := f.issue(f.h.private, testKeyID)
	claims, err := v.VerifyAccessToken(context.Background(), raw)
	if err != nil || claims.TokenID == "" || claims.ClientID != "chat-client-1" || !claims.Owner.Valid() {
		t.Fatalf("valid provider token rejected: %v", err)
	}
	f.mu.Lock()
	valid := f.statuses[raw]
	f.mu.Unlock()
	for _, tc := range []struct {
		name   string
		mutate func(*tokenStatus)
	}{
		{"inactive", func(s *tokenStatus) { s.Active = false }},
		{"wrong issuer", func(s *tokenStatus) { s.Issuer = "https://other.example.test" }},
		{"wrong subject", func(s *tokenStatus) { s.Subject = "another-owner" }},
		{"wrong audience", func(s *tokenStatus) { s.Audience = jwt.ClaimStrings{"other-resource"} }},
		{"extra audience", func(s *tokenStatus) { s.Audience = jwt.ClaimStrings{testResourceURL, "other-resource"} }},
		{"wrong client", func(s *tokenStatus) { s.ClientID = "another-client" }},
		{"wrong token", func(s *tokenStatus) { s.TokenID = "another-token" }},
		{"changed expiry", func(s *tokenStatus) { s.Expires++ }},
		{"different scope", func(s *tokenStatus) { s.Scope = "devices:manage" }},
		{"duplicate scope", func(s *tokenStatus) { s.Scope = "files:read files:read" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := valid
			tc.mutate(&s)
			f.mu.Lock()
			f.statuses[raw] = s
			f.mu.Unlock()
			requireRemoteDenied(t, v, raw)
		})
	}
	f.mu.Lock()
	f.statuses[raw] = valid
	f.mu.Unlock()
	if _, err := v.VerifyAccessToken(context.Background(), raw); err != nil {
		t.Fatal(err)
	}
	if f.statusCalls.Load() != 12 || f.jwksCalls.Load() != 1 {
		t.Fatal("token status was cached or keys fetched unnecessarily")
	}
	before := f.statusCalls.Load()
	requireRemoteDenied(t, v, raw[:len(raw)-10]+"aaaaaaaaaa")
	if f.statusCalls.Load() != before {
		t.Fatal("invalid signature sent to introspection")
	}
	v.Close()
	requireRemoteDenied(t, v, raw)
}

func TestRemoteVerifierRotationAndExpiredCacheNeverFailOpen(t *testing.T) {
	f := newProviderFixture(t)
	v := newRemote(t, f)
	old := f.issue(f.h.private, testKeyID)
	second, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	newToken := f.issue(second, "rotation-2")
	f.setKeys(wireKey(&second.PublicKey, "rotation-2"))
	for i := 0; i < 5; i++ {
		requireRemoteDenied(t, v, newToken)
	}
	if f.jwksCalls.Load() != 1 {
		t.Fatal("untrusted unknown kid triggered refresh traffic")
	}
	f.clock.Add(61)
	if _, err := v.VerifyAccessToken(context.Background(), newToken); err != nil {
		t.Fatal("new trusted key did not rotate")
	}
	requireRemoteDenied(t, v, old)
	f.mu.Lock()
	f.mode = "keys-down"
	f.mu.Unlock()
	f.clock.Add(61)
	requireRemoteDenied(t, v, newToken)
	for i := 0; i < 5; i++ {
		requireRemoteDenied(t, v, newToken)
	}
	if f.jwksCalls.Load() != 3 {
		t.Fatal("failed refresh was not bounded")
	}
	f.mu.Lock()
	f.mode = ""
	f.mu.Unlock()
	f.clock.Add(2)
	if _, err := v.VerifyAccessToken(context.Background(), newToken); err != nil {
		t.Fatal("provider recovery failed")
	}
}

func TestRemoteVerifierNetworkFailuresAndCancellation(t *testing.T) {
	f := newProviderFixture(t)
	v := newRemote(t, f)
	raw := f.issue(f.h.private, testKeyID)
	for _, mode := range []string{"status-down", "status-redirect", "status-large", "status-duplicate"} {
		t.Run(mode, func(t *testing.T) { f.mu.Lock(); f.mode = mode; f.mu.Unlock(); requireRemoteDenied(t, v, raw) })
	}
	f.mu.Lock()
	f.mode = "status-block"
	f.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := v.VerifyAccessToken(ctx, raw); done <- err }()
	select {
	case <-f.blocked:
	case <-time.After(3 * time.Second):
		t.Fatal("provider request did not arrive")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, pairing.ErrDenied) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled provider call did not return")
	}
}

func TestProviderKeyParsingRejectsAmbiguousAndUnsafeSets(t *testing.T) {
	h := newTestHarness(t)
	good := wireKey(&h.private.PublicKey, testKeyID)
	data, _ := json.Marshal(map[string]any{"keys": []any{good}})
	if _, err := providerKeys(data); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"private", func(k map[string]any) { k["d"] = "private" }},
		{"case private", func(k map[string]any) { k["D"] = "private" }},
		{"case URL", func(k map[string]any) { k["X5U"] = "https://attacker.invalid/key" }},
		{"header URL", func(k map[string]any) { k["x5u"] = "https://attacker.invalid/key" }},
		{"encryption", func(k map[string]any) { k["use"] = "enc" }},
		{"other algorithm", func(k map[string]any) { k["alg"] = "HS256" }},
		{"sign operation", func(k map[string]any) { k["key_ops"] = []string{"sign"} }},
		{"duplicate operation", func(k map[string]any) { k["key_ops"] = []string{"verify", "verify"} }},
		{"weak key", func(k map[string]any) { k["n"] = "AQAB" }},
		{"wrong exponent", func(k map[string]any) { k["e"] = "Aw" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := wireKey(&h.private.PublicKey, testKeyID)
			tc.edit(k)
			b, _ := json.Marshal(map[string]any{"keys": []any{k}})
			if _, err := providerKeys(b); err == nil {
				t.Fatal("unsafe key accepted")
			}
		})
	}
	for _, raw := range []string{`{"keys":[],"keys":[]}`, `{"keys":[],"Keys":[]}`, `{"keys":[]} {}`, `{"keys":null}`} {
		if _, err := providerKeys([]byte(raw)); err == nil {
			t.Fatal("ambiguous/empty set accepted")
		}
	}
	duplicate, _ := json.Marshal(map[string]any{"keys": []any{good, good}})
	if _, err := providerKeys(duplicate); err == nil {
		t.Fatal("duplicate kid accepted")
	}
	enc := wireKey(&h.private.PublicKey, "encryption")
	enc["use"] = "enc"
	enc["alg"] = "RSA-OAEP-256"
	mixed, _ := json.Marshal(map[string]any{"keys": []any{good, enc}})
	if keys, err := providerKeys(mixed); err != nil || len(keys) != 1 {
		t.Fatal("unrelated encryption key entered signature trust")
	}
}

func TestRemoteVerifierPinnedConfigAndSharedHTTPGuard(t *testing.T) {
	f := newProviderFixture(t)
	for _, edit := range []func(*RemoteConfig){
		func(c *RemoteConfig) { c.JWKSURL = "http://identity.example.test/jwks" },
		func(c *RemoteConfig) { c.JWKSURL = "https://different.example.test/jwks" },
		func(c *RemoteConfig) { c.IntrospectionURL = f.server.URL + "/introspect?token=bad" },
		func(c *RemoteConfig) { c.ClientSecret = "" },
		func(c *RemoteConfig) { c.KeyCacheTTL = time.Hour },
		func(c *RemoteConfig) {
			c.HTTPClient = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
		},
	} {
		c := f.config()
		edit(&c)
		if v, err := NewRemoteVerifier(context.Background(), c); err == nil || v != nil {
			t.Fatal("unsafe provider configuration accepted")
		}
	}
	v := newRemote(t, f)
	cfg := HTTPGuardConfig{ResourceID: testResourceURL, Issuer: f.server.URL, Remote: v, Scopes: []string{"files:read"}, Clock: f.config().Clock}
	g, err := NewHTTPGuard(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h, err := g.Protect("files:read", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := PrincipalFromContext(r.Context()); !ok {
			t.Fatal("remote owner absent")
		}
		w.WriteHeader(204)
	}))
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, testResourceURL, nil)
	r.Header.Set("Authorization", "Bearer "+f.issue(f.h.private, testKeyID))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatalf("guard denied valid provider: %d", w.Code)
	}
	cfg.Issuer = "https://different.example.test"
	if _, err := NewHTTPGuard(cfg); err == nil {
		t.Fatal("guard/provider issuer mismatch accepted")
	}
	f.mu.Lock()
	f.mode = "keys-redirect"
	f.mu.Unlock()
	if _, err := NewRemoteVerifier(context.Background(), f.config()); err == nil {
		t.Fatal("provider redirect followed")
	}
}
