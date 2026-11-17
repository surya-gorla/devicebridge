package pairing

import (
	"context"
	"errors"
	"testing"
	"time"
)

type testTokenVerifier struct {
	token  string
	claims AccessClaims
	err    error
}

func (t testTokenVerifier) VerifyAccessToken(_ context.Context, token string) (AccessClaims, error) {
	if t.err != nil {
		return AccessClaims{}, t.err
	}
	if token != t.token {
		return AccessClaims{}, ErrDenied
	}
	return t.claims, nil
}
func verifiedForTest(t *testing.T, scopes ...string) VerifiedOwner {
	t.Helper()
	token := "synthetic-test-account-token-never-real"
	p, err := AuthorizeOwner(context.Background(), token, testTokenVerifier{
		token: token,
		claims: AccessClaims{Owner: testOwner, Issuer: "https://synthetic.example",
			Audience: "devicebridge:pairing", ExpiresAt: testNow.Add(time.Hour),
			NotBefore: testNow.Add(-time.Minute), Scopes: scopes},
	}, TokenRequirements{Issuer: "https://synthetic.example", Audience: "devicebridge:pairing"}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func TestVerifiedExternalPrincipalRequiredToApproveAndRevoke(t *testing.T) {
	c, _, _ := setup(t)
	pub, private := deviceKey(t)
	req, err := c.Begin(pub, "Laptop")
	if err != nil {
		t.Fatal(err)
	}
	zero := VerifiedOwner{}
	if _, err := c.Inspect(zero, req.UserCode); !errors.Is(err, ErrDenied) {
		t.Fatal("unverified inspector accepted")
	}
	if err := c.Approve(zero, req.UserCode, req.Fingerprint); !errors.Is(err, ErrDenied) {
		t.Fatal("unverified approver accepted")
	}
	if _, err := c.ListDevices(zero); !errors.Is(err, ErrDenied) {
		t.Fatal("unverified enumeration accepted")
	}
	listOnly := verifiedForTest(t, "devices:list")
	if err := c.Approve(listOnly, req.UserCode, req.Fingerprint); !errors.Is(err, ErrDenied) {
		t.Fatalf("list scope authorized enrollment: %v", err)
	}
	if _, err := c.Inspect(listOnly, req.UserCode); !errors.Is(err, ErrDenied) {
		t.Fatalf("list scope inspected pairing code: %v", err)
	}
	manager := verifiedForTest(t, "devices:manage")
	if _, err := c.ListDevices(manager); !errors.Is(err, ErrDenied) {
		t.Fatalf("manager scope enumerated devices without list scope: %v", err)
	}
	preview, err := c.Inspect(manager, req.UserCode)
	if err != nil || preview.Fingerprint != req.Fingerprint {
		t.Fatalf("authorized owner preview: %+v %v", preview, err)
	}
	if err := c.Approve(manager, req.UserCode, req.Fingerprint); err != nil {
		t.Fatal(err)
	}
	device := finish(t, c, req, private)
	// Merely listing an enrolled device or managing enrollment is not an
	// OAuth grant to read its files. A real MCP backend needs an additional
	// explicit files:read scope on the original, unexpired owner principal.
	for _, candidate := range []VerifiedOwner{zero, listOnly, manager} {
		if _, err := c.DeviceForWorkspaceRead(candidate, device.ID); !errors.Is(err, ErrDenied) {
			t.Fatalf("device-management identity bypassed files:read policy: %v", err)
		}
	}
	reader := verifiedForTest(t, "files:read")
	if got, err := c.DeviceForWorkspaceRead(reader, device.ID); err != nil || got.ID != device.ID {
		t.Fatalf("explicit read scope did not unlock own enrolled device: %+v %v", got, err)
	}
	// Read permission is deliberately independent of device inventory or
	// management: it must not grant enumeration, approval or revocation.
	if _, err := c.ListDevices(reader); !errors.Is(err, ErrDenied) {
		t.Fatalf("file read scope enumerated owner devices: %v", err)
	}
	if _, err := c.DeviceForOwner(reader, device.ID); !errors.Is(err, ErrDenied) {
		t.Fatalf("file read scope bypassed devices:list boundary: %v", err)
	}
	if err := c.Revoke(reader, device.ID); !errors.Is(err, ErrDenied) {
		t.Fatalf("file read scope revoked an enrolled device: %v", err)
	}
	if err := c.Revoke(listOnly, device.ID); !errors.Is(err, ErrDenied) {
		t.Fatalf("list-only principal revoked device: %v", err)
	}
	if _, err := c.DeviceForOwner(manager, device.ID); !errors.Is(err, ErrDenied) {
		t.Fatalf("management scope bypassed read-only listing policy: %v", err)
	}
	if got, err := c.DeviceForOwner(listOnly, device.ID); err != nil || got.ID != device.ID {
		t.Fatalf("listed device inaccessible to verified owner: %+v %v", got, err)
	}
	if err := c.Revoke(manager, device.ID); err != nil {
		t.Fatal(err)
	}
}
func TestTokenClaimsFailClosedAcrossIssuerAudienceExpiryAndScope(t *testing.T) {
	valid := AccessClaims{
		Owner: testOwner, Issuer: "https://synthetic.example",
		Audience: "devicebridge:pairing", ExpiresAt: testNow.Add(30 * time.Minute),
		NotBefore: testNow.Add(-time.Minute), Scopes: []string{"devices:manage"},
	}
	req := TokenRequirements{Issuer: "https://synthetic.example", Audience: "devicebridge:pairing"}
	for _, test := range []struct {
		name   string
		mutate func(*AccessClaims)
	}{
		{"wrong issuer", func(a *AccessClaims) { a.Issuer = "https://attacker.example" }},
		{"wrong audience", func(a *AccessClaims) { a.Audience = "other-resource" }},
		{"expired", func(a *AccessClaims) { a.ExpiresAt = testNow.Add(-time.Second) }},
		{"exact expiry", func(a *AccessClaims) { a.ExpiresAt = testNow }},
		{"not yet valid", func(a *AccessClaims) { a.NotBefore = testNow.Add(time.Minute) }},
		{"no scope", func(a *AccessClaims) { a.Scopes = nil }},
		{"unknown scope", func(a *AccessClaims) { a.Scopes = []string{"files:write"} }},
		{"missing tenant", func(a *AccessClaims) { a.Owner.Tenant = "" }},
		{"missing user", func(a *AccessClaims) { a.Owner.User = "" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			claims := valid
			test.mutate(&claims)
			_, err := AuthorizeOwner(context.Background(), "synthetic-authenticated-token",
				testTokenVerifier{token: "synthetic-authenticated-token", claims: claims}, req, testNow)
			if !errors.Is(err, ErrDenied) {
				t.Fatalf("invalid token claim accepted: %v", err)
			}
		})
	}
	_, err := AuthorizeOwner(context.Background(), "synthetic-authenticated-token",
		testTokenVerifier{token: "synthetic-authenticated-token", claims: valid},
		TokenRequirements{Issuer: req.Issuer, Audience: "other"}, testNow)
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("wrong resource requirements ignored: %v", err)
	}
}
func TestRejectedOrUnverifiedTokenNeverCreatesVerifiedOwner(t *testing.T) {
	claims := AccessClaims{Owner: testOwner, Issuer: "https://synthetic.example",
		Audience: "devicebridge:pairing", ExpiresAt: testNow.Add(time.Minute),
		Scopes: []string{"devices:manage"},
	}
	for _, token := range []string{"", "short", " wrong ", "new\nline", string(make([]byte, 9000))} {
		if p, err := AuthorizeOwner(context.Background(), token,
			testTokenVerifier{token: token, claims: claims},
			TokenRequirements{Issuer: claims.Issuer, Audience: claims.Audience}, testNow); err == nil || p.valid {
			t.Errorf("invalid token accepted (%d bytes) error=%v", len(token), err)
		}
	}
	if p, err := AuthorizeOwner(context.Background(), "synthetic-authenticated-token",
		testTokenVerifier{token: "something-else", claims: claims},
		TokenRequirements{Issuer: claims.Issuer, Audience: claims.Audience}, testNow); err == nil || p.valid {
		t.Fatal("token rejected by actual provider nevertheless authorized")
	}
	if p, err := AuthorizeOwner(context.Background(), "synthetic-authenticated-token",
		testTokenVerifier{err: errors.New("authentication provider unavailable")},
		TokenRequirements{Issuer: claims.Issuer, Audience: claims.Audience}, testNow); err == nil || p.valid {
		t.Fatal("failed IdP lookup was treated as authenticated")
	}
}

func TestVerifiedOwnerExpiresBeforeLaterDeviceManagementAction(t *testing.T) {
	c, clock, _ := setup(t)
	token := "synthetic-authenticated-owner-expiry"
	principal, err := AuthorizeOwner(context.Background(), token, testTokenVerifier{
		token: token, claims: AccessClaims{
			Owner: testOwner, Issuer: "https://synthetic.example",
			Audience:  "devicebridge:pairing",
			ExpiresAt: testNow.Add(15 * time.Second),
			Scopes:    []string{"devices:list", "devices:manage"},
		},
	}, TokenRequirements{
		Issuer: "https://synthetic.example", Audience: "devicebridge:pairing",
	}, testNow)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := deviceKey(t)
	request, err := c.Begin(pub, "Synthetic laptop")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Inspect(principal, request.UserCode); err != nil {
		t.Fatalf("fresh verified owner was blocked: %v", err)
	}
	// The exact same VerifiedOwner value must stop working after
	// its original external access token expires.
	*clock = testNow.Add(16 * time.Second)
	if _, err := c.Inspect(principal, request.UserCode); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired owner preview accepted: %v", err)
	}
	if err := c.Approve(principal, request.UserCode, request.Fingerprint); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired owner approved computer: %v", err)
	}
	if _, err := c.ListDevices(principal); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired owner enumerated computers: %v", err)
	}
	if _, err := c.DeviceForOwner(principal, "dev_0123456789abcdef0123456789abcdef"); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired owner fetched a device: %v", err)
	}
}

func TestVerifiedOwnerScopeRestrictionCannotGrantAuthority(t *testing.T) {
	now := time.Now()
	p := VerifiedOwner{owner: Owner{Tenant: "tenant", User: "owner"}, valid: true, canList: true, expiresAt: now.Add(time.Minute)}
	q := p.RestrictScopes("devices:list", "files:read", "devices:manage", "anything")
	if !q.HasScope("devices:list", now) || q.HasScope("files:read", now) || q.HasScope("devices:manage", now) || q.Owner() != p.Owner() {
		t.Fatal("restriction expanded or lost identity")
	}
	if p.RestrictScopes("files:read").Owner().Valid() {
		t.Fatal("empty effective authority retained identity")
	}
	if (VerifiedOwner{}).RestrictScopes("devices:list").HasScope("devices:list", now) {
		t.Fatal("unverified principal gained authority")
	}
	p.expiresAt = now.Add(-time.Second)
	if p.RestrictScopes("devices:list").HasScope("devices:list", now) {
		t.Fatal("restriction revived expiry")
	}
}
