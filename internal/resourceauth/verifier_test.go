package resourceauth

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

const (
	testIssuer   = "https://identity.example.test"
	testAudience = "devicebridge:pairing"
	testKeyID    = "rsa-primary-1"
)

type testHarness struct {
	private  *rsa.PrivateKey
	verifier *Verifier
	now      time.Time
}

func newTestHarness(t *testing.T) *testHarness {
	t.Helper()
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	verifier, err := NewVerifier(Config{
		Issuer: testIssuer, Audience: testAudience,
		Keys:  map[string]*rsa.PublicKey{testKeyID: &private.PublicKey},
		Clock: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return &testHarness{private: private, verifier: verifier, now: now}
}

func (h *testHarness) validClaims() accessClaims {
	return accessClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: testIssuer, Subject: "human-owner-123",
			Audience:  jwt.ClaimStrings{testAudience},
			ExpiresAt: jwt.NewNumericDate(h.now.Add(20 * time.Minute)),
			NotBefore: jwt.NewNumericDate(h.now.Add(-time.Minute)),
			IssuedAt:  jwt.NewNumericDate(h.now.Add(-time.Minute)),
			ID:        "unique-access-token-123",
		},
		Scope:    "devices:list devices:manage",
		TenantID: "tenant-1", ClientID: "chat-client-1",
		PrincipalType: "user",
	}
}

func (h *testHarness) sign(t *testing.T, claims accessClaims, headers map[string]any) string {
	t.Helper()
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["typ"] = "at+jwt"
	token.Header["kid"] = testKeyID
	for key, value := range headers {
		token.Header[key] = value
	}
	raw, err := token.SignedString(h.private)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func deny(t *testing.T, verifier *Verifier, raw string) {
	t.Helper()
	claims, err := verifier.VerifyAccessToken(context.Background(), raw)
	if !errors.Is(err, pairing.ErrDenied) || claims.Owner.Valid() {
		t.Fatalf("unauthorized token accepted: claims=%+v err=%v", claims, err)
	}
}

func TestValidOwnerTokenWorksWithPairingBoundary(t *testing.T) {
	h := newTestHarness(t)
	raw := h.sign(t, h.validClaims(), nil)
	claims, err := h.verifier.VerifyAccessToken(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	if !claims.Owner.Valid() || claims.Owner.Tenant != "tenant-1" ||
		strings.Contains(claims.Owner.User, "human-owner-123") {
		t.Fatalf("incorrect or plaintext-derived identity: %+v", claims.Owner)
	}
	principal, err := pairing.AuthorizeOwner(
		context.Background(), raw, h.verifier,
		pairing.TokenRequirements{Issuer: testIssuer, Audience: testAudience}, h.now,
	)
	if err != nil || principal.Owner() != claims.Owner {
		t.Fatalf("externally verified owner did not pass authorized seam: %+v %v", principal.Owner(), err)
	}
	headers := map[string]any{"typ": "application/at+jwt"}
	if _, err := h.verifier.VerifyAccessToken(context.Background(), h.sign(t, h.validClaims(), headers)); err != nil {
		t.Fatalf("valid full access JWT media type rejected: %v", err)
	}
}

// A read-only AI client must not be forced to request unrelated device
// listing/management permissions just to read an owner-approved file.
// Authorization to a particular device still happens separately.
// The pairing consumer now understands files:read independently of devices:list.
// Verify the signed issuer-side scope survives the account-to-device boundary.
func TestIssuerSignedFileReadOnlyScopeAccepted(t *testing.T) {
	h := newTestHarness(t)
	claims := h.validClaims()
	claims.Scope = "files:read"
	raw := h.sign(t, claims, nil)
	verified, err := h.verifier.VerifyAccessToken(context.Background(), raw)
	if err != nil {
		t.Fatalf("valid files:read-only token rejected: %v", err)
	}
	if !verified.Owner.Valid() || len(verified.Scopes) != 1 || verified.Scopes[0] != "files:read" {
		t.Fatalf("read-only scope was modified or identity lost: %+v", verified)
	}
	principal, err := pairing.AuthorizeOwner(context.Background(), raw, h.verifier,
		pairing.TokenRequirements{Issuer: testIssuer, Audience: testAudience}, h.now)
	if err != nil || principal.Owner() != verified.Owner {
		t.Fatalf("signed files:read scope failed pairing verification: %+v, %v", principal.Owner(), err)
	}
}

func TestMandatoryClaimsIssuerAndAudienceAlwaysFailClosed(t *testing.T) {
	h := newTestHarness(t)
	for _, tc := range []struct {
		name   string
		mutate func(*accessClaims)
	}{
		{"wrong issuer", func(c *accessClaims) { c.Issuer = "https://other.example.test" }},
		{"missing issuer", func(c *accessClaims) { c.Issuer = "" }},
		{"wrong audience", func(c *accessClaims) { c.Audience = jwt.ClaimStrings{"other:resource"} }},
		{"multiple audiences", func(c *accessClaims) { c.Audience = jwt.ClaimStrings{testAudience, "other:resource"} }},
		{"missing audience", func(c *accessClaims) { c.Audience = nil }},
		{"expired", func(c *accessClaims) { c.ExpiresAt = jwt.NewNumericDate(h.now.Add(-time.Second)) }},
		{"expiry missing", func(c *accessClaims) { c.ExpiresAt = nil }},
		{"not yet valid", func(c *accessClaims) { c.NotBefore = jwt.NewNumericDate(h.now.Add(time.Minute)) }},
		{"nbf missing", func(c *accessClaims) { c.NotBefore = nil }},
		{"issued in future", func(c *accessClaims) { c.IssuedAt = jwt.NewNumericDate(h.now.Add(time.Minute)) }},
		{"iat missing", func(c *accessClaims) { c.IssuedAt = nil }},
		{"excess lifetime", func(c *accessClaims) { c.ExpiresAt = jwt.NewNumericDate(h.now.Add(90 * time.Minute)) }},
		{"expiry before issue", func(c *accessClaims) { c.ExpiresAt = jwt.NewNumericDate(h.now.Add(-2 * time.Minute)) }},
		{"subject missing", func(c *accessClaims) { c.Subject = "" }},
		{"subject control character", func(c *accessClaims) { c.Subject = "user\x00evil" }},
		{"human principal missing", func(c *accessClaims) { c.PrincipalType = "" }},
		{"client credentials principal", func(c *accessClaims) { c.PrincipalType = "service" }},
		{"tenant missing", func(c *accessClaims) { c.TenantID = "" }},
		{"tenant invalid", func(c *accessClaims) { c.TenantID = "Tenant Wrong" }},
		{"client id missing", func(c *accessClaims) { c.ClientID = "" }},
		{"jti missing", func(c *accessClaims) { c.ID = "" }},
		{"scope missing", func(c *accessClaims) { c.Scope = "" }},
		{"scope unrelated", func(c *accessClaims) { c.Scope = "files:write" }},
		{"scope duplicated", func(c *accessClaims) { c.Scope = "devices:list devices:list" }},
		{"scope malformed newline", func(c *accessClaims) { c.Scope = "devices:list\ndevices:manage" }},
		{"scope malformed repeated space", func(c *accessClaims) { c.Scope = "devices:list  devices:manage" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := h.validClaims()
			tc.mutate(&c)
			deny(t, h.verifier, h.sign(t, c, nil))
		})
	}
}

// The issuer, not the resource server, must have authenticated and registered
// each OAuth client. Client IDs may be plain strings or CIMD HTTPS URLs;
// accepting a signed URL-shaped claim must NEVER cause a network fetch.
func TestIssuerSignedClientIDFormats(t *testing.T) {
	h := newTestHarness(t)
	for _, tc := range []struct {
		name string
		id   string
	}{
		{"opaque", "chat-client-1"},
		{"opaque dotted", "12345.apps.googleusercontent.com"},
		{"CIMD path", "https://chat.example.test/.well-known/oauth-client.json"},
		{"CIMD custom port", "https://chat.example.test:443/oauth/client.json"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := h.validClaims()
			claims.ClientID = tc.id
			if _, err := h.verifier.VerifyAccessToken(context.Background(), h.sign(t, claims, nil)); err != nil {
				t.Fatalf("rejected a valid issuer-signed client ID: %v", err)
			}
		})
	}
	for _, tc := range []struct {
		name string
		id   string
	}{
		{"no client", ""},
		{"HTTP CIMD", "http://chat.example.test/client.json"},
		{"CIMD no path", "https://chat.example.test"},
		{"CIMD root", "https://chat.example.test/"},
		{"CIMD userinfo", "https://user:secret@chat.example.test/client.json"},
		{"CIMD fragment", "https://chat.example.test/client.json#fragment"},
		{"CIMD query", "https://chat.example.test/client.json?foo=bar"},
		{"CIMD path traversal", "https://chat.example.test/a/../client.json"},
		{"CIMD encoded slash", "https://chat.example.test/%2Fclient.json"},
		{"CIMD double slash", "https://chat.example.test/a//client.json"},
		{"CIMD header injection", "https://chat.example.test/client.json\r\nX-Evil:yes"},
		{"oversized", strings.Repeat("a", 1025)},
		{"opaque with space", "client name"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := h.validClaims()
			claims.ClientID = tc.id
			deny(t, h.verifier, h.sign(t, claims, nil))
		})
	}
}

func TestIDTokensUnknownKeysAndHeaderInjectionDenied(t *testing.T) {
	h := newTestHarness(t)
	for _, headers := range []map[string]any{
		{"typ": "JWT"},
		{"typ": "id+jwt"},
		{"typ": ""},
		{"kid": "untrusted-rsa-key"},
		{"kid": ""},
		{"jku": "https://attacker.example.test/key.json"},
		{"jwk": map[string]any{"kty": "RSA", "n": "fake"}},
		{"x5u": "https://attacker.example.test/cert.pem"},
		{"crit": []string{"unknown-extension"}},
	} {
		deny(t, h.verifier, h.sign(t, h.validClaims(), headers))
	}
	foreign, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, h.validClaims())
	token.Header["typ"] = "at+jwt"
	token.Header["kid"] = testKeyID
	bad, err := token.SignedString(foreign)
	if err != nil {
		t.Fatal(err)
	}
	deny(t, h.verifier, bad)
	hmac := jwt.NewWithClaims(jwt.SigningMethodHS256, h.validClaims())
	hmac.Header["typ"] = "at+jwt"
	hmac.Header["kid"] = testKeyID
	algConfusion, err := hmac.SignedString([]byte("never-a-valid-RS256-private-key"))
	if err != nil {
		t.Fatal(err)
	}
	deny(t, h.verifier, algConfusion)
}

func TestUntrustedTokenConfigAndSizeRejected(t *testing.T) {
	h := newTestHarness(t)
	for _, s := range []string{"", "x", "not-a-jwt", strings.Repeat("A", MaxTokenBytes+1)} {
		deny(t, h.verifier, s)
	}
	var nilVerifier *Verifier
	deny(t, nilVerifier, h.sign(t, h.validClaims(), nil))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := h.verifier.VerifyAccessToken(ctx, h.sign(t, h.validClaims(), nil)); !errors.Is(err, pairing.ErrDenied) {
		t.Fatalf("cancelled request still verified: %v", err)
	}
	if _, err := h.verifier.VerifyAccessToken(nil, h.sign(t, h.validClaims(), nil)); !errors.Is(err, pairing.ErrDenied) {
		t.Fatalf("nil context accepted: %v", err)
	}
	for _, cfg := range []Config{
		{},
		{Issuer: "http://insecure.example.test", Audience: testAudience, Keys: map[string]*rsa.PublicKey{testKeyID: &h.private.PublicKey}},
		{Issuer: testIssuer, Audience: "", Keys: map[string]*rsa.PublicKey{testKeyID: &h.private.PublicKey}},
		{Issuer: testIssuer, Audience: testAudience, Keys: nil},
		{Issuer: testIssuer, Audience: testAudience, Keys: map[string]*rsa.PublicKey{"bad key id": &h.private.PublicKey}},
		{Issuer: testIssuer, Audience: testAudience, Keys: map[string]*rsa.PublicKey{testKeyID: {N: big.NewInt(13), E: 65537}}},
		{Issuer: testIssuer, Audience: testAudience, Keys: map[string]*rsa.PublicKey{testKeyID: {N: h.private.N, E: 3}}},
	} {
		if verifier, err := NewVerifier(cfg); err == nil || verifier != nil {
			t.Fatalf("invalid authority setup accepted: %+v", cfg)
		}
	}
}

func TestPinnedKeyCopiedAndConcurrentVerification(t *testing.T) {
	h := newTestHarness(t)
	raw := h.sign(t, h.validClaims(), nil)
	original := new(big.Int).Set(h.private.PublicKey.N)
	h.private.PublicKey.N.SetInt64(123)
	if _, err := h.verifier.VerifyAccessToken(context.Background(), raw); err != nil {
		t.Fatalf("verifier depended on later mutable caller key: %v", err)
	}
	h.private.PublicKey.N.Set(original)
	const requests = 64
	var wait sync.WaitGroup
	failures := make(chan error, requests)
	for i := 0; i < requests; i++ {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, err := h.verifier.VerifyAccessToken(context.Background(), raw); err != nil {
				failures <- err
			}
		}()
	}
	wait.Wait()
	close(failures)
	for err := range failures {
		t.Errorf("concurrent verification failed: %v", err)
	}
}
