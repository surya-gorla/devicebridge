package resourceauth

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

func opaqueFixture(t *testing.T) (*providerFixture, *RemoteVerifier, string) {
	t.Helper()
	f := newProviderFixture(t)
	config := f.config()
	config.TokenMode, config.JWKSURL, config.KeyCacheTTL = OpaqueAccessToken, "", 0
	v, err := NewRemoteVerifier(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Close)
	raw := strings.Repeat("opaque-token-", 4)
	f.mu.Lock()
	f.statuses[raw] = tokenStatus{Active: true, Issuer: f.server.URL, Subject: "account-one",
		Audience: jwt.ClaimStrings{testResourceURL}, Expires: f.clock.Load() + 300,
		IssuedAt: f.clock.Load(), TokenType: "Bearer", ClientID: "native-client-one",
		TenantID: "tenant-one", PrincipalType: "user", Scope: "files:read devices:list"}
	f.mu.Unlock()
	return f, v, raw
}

func TestOpaqueIntrospectionExplicitProfileAndFreshRevocation(t *testing.T) {
	f, v, raw := opaqueFixture(t)
	claims, err := v.VerifyAccessToken(context.Background(), raw)
	if err != nil || !claims.Owner.Valid() || claims.Owner.Tenant != "tenant-one" ||
		claims.Issuer != f.server.URL || claims.Audience != testResourceURL ||
		!strings.HasPrefix(claims.TokenID, "it_") || len(claims.Scopes) != 2 {
		t.Fatalf("valid opaque profile rejected: %v", err)
	}
	if f.jwksCalls.Load() != 0 {
		t.Fatal("opaque mode fetched an unused JWT key set")
	}
	second, err := v.VerifyAccessToken(context.Background(), raw)
	if err != nil || second.TokenID != claims.TokenID || f.statusCalls.Load() != 2 {
		t.Fatal("opaque status was cached or token identity was unstable")
	}
	f.mu.Lock()
	status := f.statuses[raw]
	status.Active = false
	f.statuses[raw] = status
	f.mu.Unlock()
	requireRemoteDenied(t, v, raw)
	if f.statusCalls.Load() != 3 {
		t.Fatal("revocation did not perform a fresh status check")
	}
	// There is no transition to the local JWT parser when introspection fails.
	jwtRaw := f.issue(f.h.private, testKeyID)
	requireRemoteDenied(t, v, jwtRaw)
}

func TestOpaqueIntrospectionRejectsChangedAuthorityAndLifetime(t *testing.T) {
	f, v, raw := opaqueFixture(t)
	f.mu.Lock()
	valid := f.statuses[raw]
	f.mu.Unlock()
	tests := []struct {
		name   string
		mutate func(*tokenStatus)
	}{
		{"inactive", func(s *tokenStatus) { s.Active = false }},
		{"issuer", func(s *tokenStatus) { s.Issuer = "https://other.example" }},
		{"subject", func(s *tokenStatus) { s.Subject = "\x00" }},
		{"audience", func(s *tokenStatus) { s.Audience = jwt.ClaimStrings{"wrong-resource"} }},
		{"multi-audience", func(s *tokenStatus) { s.Audience = jwt.ClaimStrings{testResourceURL, "other"} }},
		{"expired", func(s *tokenStatus) { s.Expires = f.clock.Load() }},
		{"long-lived", func(s *tokenStatus) { s.Expires = s.IssuedAt + 3601 }},
		{"no-issue-time", func(s *tokenStatus) { s.IssuedAt = 0 }},
		{"future-issue-time", func(s *tokenStatus) { s.IssuedAt = f.clock.Load() + 1 }},
		{"future-not-before", func(s *tokenStatus) { s.NotBefore = f.clock.Load() + 1 }},
		{"negative-not-before", func(s *tokenStatus) { s.NotBefore = -1 }},
		{"type", func(s *tokenStatus) { s.TokenType = "Refresh" }},
		{"tenant", func(s *tokenStatus) { s.TenantID = "" }},
		{"service-account", func(s *tokenStatus) { s.PrincipalType = "service" }},
		{"client", func(s *tokenStatus) { s.ClientID = "http://attacker.example/client" }},
		{"no-scope", func(s *tokenStatus) { s.Scope = "" }},
		{"scope-duplicates", func(s *tokenStatus) { s.Scope = "files:read files:read" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			status := valid
			test.mutate(&status)
			f.mu.Lock()
			f.statuses[raw] = status
			f.mu.Unlock()
			requireRemoteDenied(t, v, raw)
		})
	}
	f.mu.Lock()
	f.statuses[raw] = valid
	f.mode = "status-down"
	f.mu.Unlock()
	requireRemoteDenied(t, v, raw)
}

func TestRemoteProviderConcurrencyIsBoundedAndCancellationReleasesSlots(t *testing.T) {
	f, v, raw := opaqueFixture(t)
	f.mu.Lock()
	f.mode = "status-block"
	f.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var workers sync.WaitGroup
	for range 16 {
		workers.Add(1)
		go func() {
			defer workers.Done()
			claims, err := v.VerifyAccessToken(ctx, raw)
			if !errors.Is(err, pairing.ErrDenied) || claims.Owner.Valid() {
				t.Error("canceled provider request retained authority")
			}
		}()
	}
	for range 16 {
		select {
		case <-f.blocked:
		case <-time.After(2 * time.Second):
			t.Fatal("provider concurrency fixture did not fill bounded slots")
		}
	}
	requireRemoteDenied(t, v, raw)
	if f.statusCalls.Load() != 16 {
		t.Fatal("overflow request reached provider")
	}
	cancel()
	workers.Wait()
	f.mu.Lock()
	f.mode = ""
	f.mu.Unlock()
	if _, err := v.VerifyAccessToken(context.Background(), raw); err != nil {
		t.Fatal("canceled requests leaked bounded verification slots")
	}
}

func TestOpaqueConfigurationCannotMixJWTTrustAnchors(t *testing.T) {
	f := newProviderFixture(t)
	config := f.config()
	config.TokenMode = OpaqueAccessToken
	if _, err := NewRemoteVerifier(context.Background(), config); err == nil {
		t.Fatal("opaque profile accepted JWT key configuration")
	}
	config.TokenMode = "auto"
	if _, err := NewRemoteVerifier(context.Background(), config); err == nil {
		t.Fatal("untrusted token-selected fallback configuration accepted")
	}
}

func TestOpaquePrincipalPreservesTheLaterIssueAndNotBeforeBound(t *testing.T) {
	f, verifier, raw := opaqueFixture(t)
	now := time.Unix(f.clock.Load(), 0)
	for _, notBefore := range []int64{now.Unix() - 5, now.Unix() - 90} {
		f.mu.Lock()
		status := f.statuses[raw]
		status.IssuedAt, status.NotBefore = now.Unix()-60, notBefore
		f.statuses[raw] = status
		f.mu.Unlock()
		owner, err := pairing.AuthorizeOwner(context.Background(), raw, verifier,
			pairing.TokenRequirements{Issuer: f.server.URL, Audience: testResourceURL}, now)
		if err != nil || !owner.HasScope("files:read", now) {
			t.Fatal("valid bounded opaque principal was denied")
		}
		lower := status.IssuedAt
		if notBefore > lower {
			lower = notBefore
		}
		if owner.HasScope("files:read", time.Unix(lower-1, 0)) {
			t.Fatal("an earlier downstream clock sample bypassed the original token lower bound")
		}
	}
}
