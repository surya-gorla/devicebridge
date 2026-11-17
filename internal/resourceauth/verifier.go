// Package resourceauth verifies explicitly configured OAuth access tokens.
//
// Verifier checks pinned RS256 JWTs. RemoteVerifier adds bounded HTTPS key
// refresh and live introspection, or a separately configured opaque profile.
// Neither verifier is an authorization server or an account login flow.
// Trust anchors must be configured by the resource server operator.
package resourceauth

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math/big"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

const (
	MaxTokenBytes    = 8192
	MaxTokenLifetime = time.Hour
)

var safeID = regexp.MustCompile("^[A-Za-z0-9_-]{1,64}$")
var safeScope = regexp.MustCompile("^[A-Za-z0-9:._-]{1,128}$")
var opaqueClientID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:~-]{0,255}$`)

// Config pins the HTTPS issuer, exact intended resource audience and an
// operator-supplied key set. Never fetch keys from JWT header URLs or JWKs.
type Config struct {
	Issuer   string
	Audience string
	Keys     map[string]*rsa.PublicKey
	Clock    func() time.Time
}

// Verifier implements pairing.TokenVerifier, but cannot issue any tokens.
type Verifier struct {
	issuer   string
	audience string
	keys     map[string]*rsa.PublicKey
	now      func() time.Time
}

type accessClaims struct {
	jwt.RegisteredClaims
	Scope         string `json:"scope"`
	TenantID      string `json:"tenant_id"`
	ClientID      string `json:"client_id"`
	PrincipalType string `json:"principal_type"`
}

func NewVerifier(cfg Config) (*Verifier, error) {
	issuer, err := url.Parse(cfg.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" ||
		issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" {
		return nil, errors.New("a pinned absolute HTTPS issuer is required")
	}
	if cfg.Audience == "" || len(cfg.Audience) > 512 ||
		strings.TrimSpace(cfg.Audience) != cfg.Audience ||
		strings.ContainsAny(cfg.Audience, "\x00\r\n") ||
		len(cfg.Keys) == 0 || len(cfg.Keys) > 32 {
		return nil, errors.New("resource audience and pinned keys required")
	}
	keys := make(map[string]*rsa.PublicKey, len(cfg.Keys))
	for kid, key := range cfg.Keys {
		if !safeID.MatchString(kid) || key == nil || key.N == nil ||
			key.N.BitLen() < 2048 || key.N.BitLen() > 8192 ||
			key.E != 65537 {
			return nil, errors.New("invalid, weak or unsupported RS256 key")
		}
		keys[kid] = &rsa.PublicKey{N: new(big.Int).Set(key.N), E: key.E}
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	return &Verifier{issuer: cfg.Issuer, audience: cfg.Audience, keys: keys, now: clock}, nil
}

func validSubject(subject string) bool {
	if len(subject) < 1 || len(subject) > 256 ||
		!utf8.ValidString(subject) || strings.TrimSpace(subject) != subject {
		return false
	}
	for _, r := range subject {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// validClientID checks the representation of an issuer-signed client_id.
// An OAuth client ID may be opaque or an HTTPS Client ID Metadata Document URL.
// This validation does NOT authorize or register the client: the trusted IdP
// MUST validate client registration, redirect URIs, user consent and scopes.
// The resource server never fetches client metadata from the JWT.
func validClientID(raw string) bool {
	if opaqueClientID.MatchString(raw) {
		return true
	}
	if len(raw) < 12 || len(raw) > 1024 ||
		strings.TrimSpace(raw) != raw ||
		strings.ContainsAny(raw, "\x00\r\n\t") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" ||
		u.User != nil || u.Opaque != "" || u.Path == "" || u.Path == "/" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.RawFragment != "" || u.RawPath != "" || u.String() != raw ||
		strings.Contains(u.EscapedPath(), "%") {
		return false
	}
	for _, segment := range strings.Split(strings.TrimPrefix(u.Path, "/"), "/") {
		if segment == "." || segment == ".." || segment == "" {
			return false
		}
	}
	return true
}

func parseScopes(scope string) ([]string, bool) {
	if len(scope) == 0 || len(scope) > 1024 {
		return nil, false
	}
	all := strings.Split(scope, " ")
	if len(all) > 32 {
		return nil, false
	}
	seen := make(map[string]struct{}, len(all))
	hasAllowedScope := false
	for _, s := range all {
		if !safeScope.MatchString(s) {
			return nil, false
		}
		if _, duplicate := seen[s]; duplicate {
			return nil, false
		}
		seen[s] = struct{}{}
		if s == "devices:list" || s == "devices:manage" || s == "files:read" {
			hasAllowedScope = true
		}
	}
	return all, hasAllowedScope
}

// VerifyAccessToken accepts ONLY RFC 9068-shaped JWT access tokens from an
// operator-pinned issuer/key. It rejects ID tokens, unsigned tokens,
// cross-resource audiences and service-to-service tokens masquerading as a
// human owner. The latter requires an explicitly configured issuer claim:
// principal_type=user (NOT standardized by RFC 9068).
//
// This does not check remote account revocation; live IdP introspection or
// a short-lived token/revocation cache is still a production integration gate.
func (v *Verifier) VerifyAccessToken(ctx context.Context, raw string) (pairing.AccessClaims, error) {
	var denied pairing.AccessClaims
	if v == nil || ctx == nil || ctx.Err() != nil ||
		len(raw) < 32 || len(raw) > MaxTokenBytes ||
		strings.TrimSpace(raw) != raw ||
		strings.ContainsAny(raw, "\x00\r\n") {
		return denied, pairing.ErrDenied
	}
	now := v.now().UTC()
	claims := new(accessClaims)
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithIssuer(v.issuer),
		jwt.WithAudience(v.audience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithNotBeforeRequired(),
		jwt.WithStrictDecoding(),
		jwt.WithTimeFunc(func() time.Time { return now }),
	)
	token, err := parser.ParseWithClaims(raw, claims, func(token *jwt.Token) (any, error) {
		if len(token.Header) != 3 {
			return nil, pairing.ErrDenied
		}
		typ, ok := token.Header["typ"].(string)
		if !ok || (typ != "at+jwt" && typ != "application/at+jwt") {
			return nil, pairing.ErrDenied
		}
		if token.Header["alg"] != "RS256" {
			return nil, pairing.ErrDenied
		}
		kid, ok := token.Header["kid"].(string)
		if !ok || !safeID.MatchString(kid) {
			return nil, pairing.ErrDenied
		}
		key := v.keys[kid]
		if key == nil {
			return nil, pairing.ErrDenied
		}
		return key, nil
	})
	if err != nil || token == nil || !token.Valid {
		return denied, pairing.ErrDenied
	}
	if claims.ExpiresAt == nil || claims.IssuedAt == nil || claims.NotBefore == nil ||
		!claims.ExpiresAt.Time.After(claims.IssuedAt.Time) ||
		claims.ExpiresAt.Time.Sub(claims.IssuedAt.Time) > MaxTokenLifetime ||
		now.Before(claims.IssuedAt.Time) ||
		!validSubject(claims.Subject) ||
		len(claims.Audience) != 1 || claims.Audience[0] != v.audience ||
		claims.PrincipalType != "user" ||
		!validClientID(claims.ClientID) ||
		len(claims.ID) < 1 || len(claims.ID) > 128 {
		return denied, pairing.ErrDenied
	}
	scopes, ok := parseScopes(claims.Scope)
	if !ok {
		return denied, pairing.ErrDenied
	}
	subHash := sha256.Sum256([]byte(claims.Issuer + "\x00" + claims.Subject))
	owner := pairing.Owner{
		Tenant: claims.TenantID,
		User:   "u_" + hex.EncodeToString(subHash[:16]),
	}
	if !owner.Valid() {
		return denied, pairing.ErrDenied
	}
	return pairing.AccessClaims{
		Owner: owner, Issuer: claims.Issuer, Audience: v.audience,
		ExpiresAt: claims.ExpiresAt.Time,
		NotBefore: claims.NotBefore.Time,
		Scopes:    scopes,
		TokenID:   claims.ID,
		ClientID:  claims.ClientID,
	}, nil
}

var _ pairing.TokenVerifier = (*Verifier)(nil)
