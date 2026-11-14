package opauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var fixedNow = time.Date(2026, 11, 14, 10, 0, 0, 0, time.UTC)
var oneDevice = Identity{Tenant: "team-a", Owner: "owner-a", Device: "demo-device", Workspace: "workspace-a"}

func setup(t *testing.T) (*Signer, *Verifier, ed25519.PrivateKey) {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(private, oneDevice)
	if err != nil {
		t.Fatal(err)
	}
	verify, err := NewVerifier(pub, oneDevice, func() time.Time { return fixedNow })
	if err != nil {
		t.Fatal(err)
	}
	return signer, verify, private
}
func permit(t *testing.T, signer *Signer, operation, filename string) string {
	t.Helper()
	raw, err := signer.Issue(operation, filename, fixedNow, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestOneUseSignedGrantAndIndependentOperations(t *testing.T) {
	signer, verifier, _ := setup(t)
	token := permit(t, signer, "read", "docs/hello.txt")
	if err := verifier.VerifyAndConsume(token, "read", "docs/hello.txt"); err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyAndConsume(token, "read", "docs/hello.txt"); !errors.Is(err, ErrReplay) {
		t.Fatalf("replayed permit accepted: %v", err)
	}
	list := permit(t, signer, "list", ".")
	if err := verifier.VerifyAndConsume(list, "list", "."); err != nil {
		t.Fatal(err)
	}
}

func TestDeniedWrongDeviceTenantOwnerWorkspaceAndKey(t *testing.T) {
	signer, _, key := setup(t)
	signed := permit(t, signer, "read", "hello.txt")
	pub := key.Public().(ed25519.PublicKey)
	for _, tc := range []struct {
		name   string
		mutate func(*Identity)
	}{
		{"tenant", func(i *Identity) { i.Tenant = "team-b" }},
		{"owner", func(i *Identity) { i.Owner = "owner-b" }},
		{"device", func(i *Identity) { i.Device = "other-device" }},
		{"workspace", func(i *Identity) { i.Workspace = "other-workspace" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := oneDevice
			tc.mutate(&i)
			v, err := NewVerifier(pub, i, nil)
			if err != nil {
				t.Fatal(err)
			}
			// Fixed time required to exercise identity mismatch, not expiry.
			v.now = func() time.Time { return fixedNow }
			if err := v.VerifyAndConsume(signed, "read", "hello.txt"); !errors.Is(err, ErrDenied) {
				t.Fatalf("cross-identity grant accepted: %v", err)
			}
		})
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVerifier(other, oneDevice, func() time.Time { return fixedNow })
	if err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyAndConsume(signed, "read", "hello.txt"); !errors.Is(err, ErrDenied) {
		t.Fatalf("wrong signature key accepted: %v", err)
	}
}

func TestDeniedDifferentOperationOrPathAndUnsafePaths(t *testing.T) {
	signer, v, _ := setup(t)
	g := permit(t, signer, "read", "allowed.txt")
	for _, tc := range []struct{ op, path string }{
		{"list", "allowed.txt"}, {"read", "other.txt"},
		{"read", "../outside"}, {"read", "/etc/passwd"},
		{"read", "C:/Windows/system.ini"}, {"read", "a\\b"},
		{"write", "allowed.txt"}, {"read", "."},
		{"read", ""}, {"read", "a//b"}, {"read", "a/../b"},
	} {
		if err := v.VerifyAndConsume(g, tc.op, tc.path); !errors.Is(err, ErrDenied) {
			t.Errorf("accepted operation %q path %q: %v", tc.op, tc.path, err)
		}
	}
	for _, path := range []string{"../outside", "/etc/passwd", "a\\b", "C:/Windows/system.ini", "a/../b", "a//b", "", strings.Repeat("a", 513)} {
		if _, err := signer.Issue("read", path, fixedNow, 10*time.Second); !errors.Is(err, ErrDenied) {
			t.Errorf("signer accepted unsafe path %q: %v", path, err)
		}
	}
	if _, err := signer.Issue("shell", "allowed.txt", fixedNow, 10*time.Second); !errors.Is(err, ErrDenied) {
		t.Fatalf("signer issued forbidden operation: %v", err)
	}
}

func TestExpiredFutureAndOverlongLifetime(t *testing.T) {
	signer, verifier, key := setup(t)
	for _, ttl := range []time.Duration{0, -time.Second, 500 * time.Millisecond, 61 * time.Second} {
		if _, err := signer.Issue("read", "a.txt", fixedNow, ttl); !errors.Is(err, ErrDenied) {
			t.Fatalf("accepted invalid TTL %v: %v", ttl, err)
		}
	}
	expired, err := signer.Issue("read", "a.txt", fixedNow.Add(-2*time.Minute), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyAndConsume(expired, "read", "a.txt"); !errors.Is(err, ErrDenied) {
		t.Fatalf("accepted expired token: %v", err)
	}
	future, err := signer.Issue("read", "a.txt", fixedNow.Add(time.Minute), 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyAndConsume(future, "read", "a.txt"); !errors.Is(err, ErrDenied) {
		t.Fatalf("accepted future token: %v", err)
	}

	claim := validClaims("read", "a.txt")
	claim.ExpiresAt = jwt.NewNumericDate(fixedNow.Add(2 * time.Minute))
	token := signDirect(t, key, claim, jwt.SigningMethodEdDSA, "devicebridge-operation+jwt")
	if err := verifier.VerifyAndConsume(token, "read", "a.txt"); !errors.Is(err, ErrDenied) {
		t.Fatalf("accepted token lifetime > 60s: %v", err)
	}
}

func validClaims(op, filename string) *Claims {
	return &Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    IssuerName,
			Subject:   subject(oneDevice),
			Audience:  jwt.ClaimStrings{audience(oneDevice.Device)},
			IssuedAt:  jwt.NewNumericDate(fixedNow),
			NotBefore: jwt.NewNumericDate(fixedNow),
			ExpiresAt: jwt.NewNumericDate(fixedNow.Add(30 * time.Second)),
			ID:        "0123456789abcdef0123456789abcdef",
		},
		Purpose: Purpose, Tenant: oneDevice.Tenant, Owner: oneDevice.Owner,
		Device: oneDevice.Device, Workspace: oneDevice.Workspace,
		Operation: op, Path: filename,
	}
}
func signDirect(t *testing.T, key any, c *Claims, method jwt.SigningMethod, typ string) string {
	t.Helper()
	token := jwt.NewWithClaims(method, c)
	token.Header["typ"] = typ
	signed, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestJwtAlgorithmKeyMixupTamperingAndAudienceDenial(t *testing.T) {
	_, v, private := setup(t)
	claims := validClaims("read", "foo.txt")
	tests := []struct {
		name   string
		change func(*Claims)
		typ    string
	}{
		{"wrong issuer", func(c *Claims) { c.Issuer = "another-issuer" }, "devicebridge-operation+jwt"},
		{"wrong audience", func(c *Claims) { c.Audience = jwt.ClaimStrings{"wrong"} }, "devicebridge-operation+jwt"},
		{"extra audience", func(c *Claims) { c.Audience = append(c.Audience, "other") }, "devicebridge-operation+jwt"},
		{"wrong subject", func(c *Claims) { c.Subject = "wrong" }, "devicebridge-operation+jwt"},
		{"wrong purpose", func(c *Claims) { c.Purpose = "access_token" }, "devicebridge-operation+jwt"},
		{"wrong type", func(c *Claims) {}, "JWT"},
		{"missing jti", func(c *Claims) { c.ID = "" }, "devicebridge-operation+jwt"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			copy := *claims
			tc.change(&copy)
			signed := signDirect(t, private, &copy, jwt.SigningMethodEdDSA, tc.typ)
			if err := v.VerifyAndConsume(signed, "read", "foo.txt"); !errors.Is(err, ErrDenied) {
				t.Fatalf("malformed claims accepted: %v", err)
			}
		})
	}
	hmac := signDirect(t, []byte("a test-only secret"), claims, jwt.SigningMethodHS256, "devicebridge-operation+jwt")
	if err := v.VerifyAndConsume(hmac, "read", "foo.txt"); !errors.Is(err, ErrDenied) {
		t.Fatalf("HMAC algorithm substituted for EdDSA: %v", err)
	}
	good := signDirect(t, private, claims, jwt.SigningMethodEdDSA, "devicebridge-operation+jwt")
	parts := strings.Split(good, ".")
	if len(parts) != 3 {
		t.Fatal("bad jwt")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 0x40
	tampered := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
	if err := v.VerifyAndConsume(tampered, "read", "foo.txt"); !errors.Is(err, ErrDenied) {
		t.Fatalf("tampered signature accepted: %v", err)
	}
	for _, other := range []string{"", "not-a-jwt", strings.Repeat("x", 5000)} {
		if err := v.VerifyAndConsume(other, "read", "foo.txt"); !errors.Is(err, ErrDenied) {
			t.Errorf("malformed grant accepted: %v", err)
		}
	}
}

func TestConcurrentReplayIsAtomic(t *testing.T) {
	signer, verifier, _ := setup(t)
	grant := permit(t, signer, "read", "hello.txt")
	const workers = 64
	var accepted atomic.Int64
	var replayed atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			switch err := verifier.VerifyAndConsume(grant, "read", "hello.txt"); {
			case err == nil:
				accepted.Add(1)
			case errors.Is(err, ErrReplay):
				replayed.Add(1)
			default:
				t.Errorf("unexpected outcome: %v", err)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 || replayed.Load() != workers-1 {
		t.Fatalf("accepted=%d replayed=%d", accepted.Load(), replayed.Load())
	}
}

func TestRevocationFailClosed(t *testing.T) {
	signer, verifier, _ := setup(t)
	g := permit(t, signer, "read", "test.txt")
	verifier.Revoke()
	if err := verifier.VerifyAndConsume(g, "read", "test.txt"); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revocation did not reject signed grant: %v", err)
	}
	if _, revoked := verifier.Inspect(); !revoked {
		t.Fatal("lost revocation flag")
	}
}

func TestMissingKeysOrTenantIdentityDenied(t *testing.T) {
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewSigner(private, Identity{}); err == nil {
		t.Fatal("missing identity accepted")
	}
	if _, err := NewSigner(nil, oneDevice); err == nil {
		t.Fatal("missing owner signing key accepted")
	}
	if _, err := NewVerifier(nil, oneDevice, nil); err == nil {
		t.Fatal("missing enrolled key accepted")
	}
	if _, err := NewVerifier(pub, Identity{}, nil); err == nil {
		t.Fatal("missing device identity accepted")
	}
}

func TestReplayCacheSaturationFailsClosed(t *testing.T) {
	signer, v, _ := setup(t)
	g := permit(t, signer, "read", "allowed.txt")
	// Populate the bounded cache with still-live IDs. This simulates a burst
	// without generating 4096 signed JWTs just to test the memory ceiling.
	for i := 0; i < maxReplayIDs; i++ {
		v.used[fmt.Sprintf("%032x", i)] = fixedNow.Add(time.Minute)
	}
	if err := v.VerifyAndConsume(g, "read", "allowed.txt"); !errors.Is(err, ErrFull) {
		t.Fatalf("full cache silently accepted a grant: %v", err)
	}
	// Expired replay IDs can be pruned; the new grant should then succeed.
	for key := range v.used {
		v.used[key] = fixedNow.Add(-time.Second)
	}
	if err := v.VerifyAndConsume(g, "read", "allowed.txt"); err != nil {
		t.Fatalf("failed to prune expired IDs and accept fresh grant: %v", err)
	}
}
