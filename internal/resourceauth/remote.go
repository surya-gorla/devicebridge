package resourceauth

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/MicahParks/jwkset"
	"github.com/golang-jwt/jwt/v5"
	"github.com/surya-gorla/devicebridge/internal/pairing"
	"golang.org/x/sync/semaphore"
)

const maxProviderBody = 64 << 10

// TokenMode is an operator choice, never negotiated from an untrusted token.
type TokenMode string

const (
	JWTAccessToken    TokenMode = "jwt"
	OpaqueAccessToken TokenMode = "opaque"
)

// RemoteConfig is operator configuration, never derived from a token or client.
// The provider must implement the documented access-token and introspection profile.
type RemoteConfig struct {
	Issuer, Audience          string
	JWKSURL, IntrospectionURL string
	ClientID, ClientSecret    string
	KeyCacheTTL               time.Duration
	HTTPClient                *http.Client
	Clock                     func() time.Time
	TokenMode                 TokenMode
}

type RemoteVerifier struct {
	issuer, audience, jwksURL, introspectionURL string
	clientID, clientSecret                      string
	client                                      *http.Client
	ttl                                         time.Duration
	now                                         func() time.Time
	mu                                          sync.Mutex
	current                                     *Verifier
	expires, retryAfter                         time.Time
	refresh                                     *semaphore.Weighted
	requests                                    *semaphore.Weighted
	closed                                      atomic.Bool
	mode                                        TokenMode
}

func pinnedEndpoint(raw, issuer string) bool {
	u, err := url.Parse(raw)
	i, issuerErr := url.Parse(issuer)
	return err == nil && issuerErr == nil && u.Scheme == "https" && u.Host != "" &&
		u.Host == i.Host && i.Scheme == "https" && u.User == nil && u.Opaque == "" &&
		u.Path != "" && u.RawPath == "" && u.RawQuery == "" && !u.ForceQuery &&
		u.Fragment == "" && u.RawFragment == "" && u.String() == raw &&
		!strings.ContainsAny(raw, "\x00\r\n\t") && len(raw) <= 2048
}

func providerClient(given *http.Client) (*http.Client, error) {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return nil, errors.New("provider client requires a TLS HTTP transport")
	}
	if given != nil && given.Transport != nil {
		var ok bool
		base, ok = given.Transport.(*http.Transport)
		if !ok {
			return nil, errors.New("provider client requires a TLS HTTP transport")
		}
	}
	transport := base.Clone()
	transport.Proxy = nil
	transport.DisableCompression = true
	transport.MaxResponseHeaderBytes = 16 << 10
	transport.ResponseHeaderTimeout = 3 * time.Second
	transport.TLSHandshakeTimeout = 3 * time.Second
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	} else if transport.TLSClientConfig.InsecureSkipVerify {
		return nil, errors.New("provider TLS verification cannot be disabled")
	} else {
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
		if transport.TLSClientConfig.MinVersion < tls.VersionTLS12 {
			transport.TLSClientConfig.MinVersion = tls.VersionTLS12
		}
	}
	return &http.Client{Transport: transport, Timeout: 3 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// NewRemoteVerifier pins the provider's token profile and authenticated
// introspection endpoint. JWT mode additionally fetches a bounded initial key
// set and checks the JWT signature before asking for live token status.
func NewRemoteVerifier(ctx context.Context, cfg RemoteConfig) (*RemoteVerifier, error) {
	if cfg.TokenMode == "" {
		cfg.TokenMode = JWTAccessToken
	}
	if cfg.TokenMode != JWTAccessToken && cfg.TokenMode != OpaqueAccessToken {
		return nil, errors.New("explicit supported provider token mode required")
	}
	issuer, issuerErr := url.Parse(cfg.Issuer)
	if ctx == nil || ctx.Err() != nil || issuerErr != nil || issuer.Scheme != "https" ||
		issuer.Hostname() == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.ForceQuery ||
		issuer.Fragment != "" || issuer.RawFragment != "" || issuer.RawPath != "" || issuer.Opaque != "" ||
		issuer.String() != cfg.Issuer || strings.ContainsAny(cfg.Issuer, "\x00\r\n\t") || len(cfg.Issuer) > 2048 ||
		!pinnedEndpoint(cfg.IntrospectionURL, cfg.Issuer) ||
		cfg.Audience == "" || len(cfg.Audience) > 512 || strings.TrimSpace(cfg.Audience) != cfg.Audience ||
		strings.ContainsAny(cfg.Audience, "\x00\r\n") || !opaqueClientID.MatchString(cfg.ClientID) ||
		len(cfg.ClientSecret) < 16 || len(cfg.ClientSecret) > 1024 || strings.ContainsAny(cfg.ClientSecret, "\x00\r\n") {
		return nil, errors.New("pinned HTTPS provider endpoints and client credentials required")
	}
	if cfg.TokenMode == JWTAccessToken && !pinnedEndpoint(cfg.JWKSURL, cfg.Issuer) ||
		cfg.TokenMode == OpaqueAccessToken && (cfg.JWKSURL != "" || cfg.KeyCacheTTL != 0) {
		return nil, errors.New("provider key configuration must match its token mode")
	}
	if cfg.KeyCacheTTL == 0 {
		cfg.KeyCacheTTL = time.Minute
	}
	if cfg.KeyCacheTTL < time.Second || cfg.KeyCacheTTL > 5*time.Minute {
		return nil, errors.New("key cache lifetime must be between one second and five minutes")
	}
	client, err := providerClient(cfg.HTTPClient)
	if err != nil {
		return nil, err
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	v := &RemoteVerifier{issuer: cfg.Issuer, audience: cfg.Audience,
		jwksURL: cfg.JWKSURL, introspectionURL: cfg.IntrospectionURL,
		clientID: cfg.ClientID, clientSecret: cfg.ClientSecret,
		client: client, ttl: cfg.KeyCacheTTL, now: clock, mode: cfg.TokenMode,
		refresh: semaphore.NewWeighted(1), requests: semaphore.NewWeighted(16)}
	if cfg.TokenMode == JWTAccessToken {
		if _, err := v.snapshot(ctx); err != nil {
			client.CloseIdleConnections()
			return nil, errors.New("identity-provider key initialization failed")
		}
	}
	return v, nil
}

func readProviderResponse(response *http.Response) ([]byte, error) {
	defer response.Body.Close()
	media, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if response.StatusCode != http.StatusOK || err != nil ||
		(media != "application/json" && media != "application/jwk-set+json") ||
		response.ContentLength > maxProviderBody || response.Header.Get("Content-Encoding") != "" {
		return nil, pairing.ErrDenied
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxProviderBody+1))
	if err != nil || len(data) > maxProviderBody || !utf8.Valid(data) {
		return nil, pairing.ErrDenied
	}
	return data, nil
}

func uniqueJSON(data []byte, target any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 12 {
			return pairing.ErrDenied
		}
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delimiter, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		seen := map[string]bool{}
		for decoder.More() {
			if delimiter == '{' {
				name, err := decoder.Token()
				if err != nil {
					return err
				}
				key, ok := name.(string)
				key = strings.ToLower(key)
				if !ok || seen[key] {
					return pairing.ErrDenied
				}
				seen[key] = true
			}
			if err := walk(depth + 1); err != nil {
				return err
			}
		}
		_, err = decoder.Token()
		return err
	}
	if err := walk(0); err != nil {
		return pairing.ErrDenied
	}
	if _, err := decoder.Token(); err != io.EOF {
		return pairing.ErrDenied
	}
	if err := json.Unmarshal(data, target); err != nil {
		return pairing.ErrDenied
	}
	return nil
}

func providerKeys(data []byte) (map[string]*rsa.PublicKey, error) {
	var document struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := uniqueJSON(data, &document); err != nil || len(document.Keys) == 0 || len(document.Keys) > 32 {
		return nil, pairing.ErrDenied
	}
	keys := make(map[string]*rsa.PublicKey)
	seen := make(map[string]bool)
	for _, raw := range document.Keys {
		var parameters map[string]json.RawMessage
		if err := json.Unmarshal(raw, &parameters); err != nil {
			return nil, pairing.ErrDenied
		}
		for name := range parameters {
			switch name {
			case "kty", "kid", "alg", "use", "key_ops", "n", "e", "x5c", "x5t", "x5t#S256", "crv", "x", "y":
			default:
				return nil, pairing.ErrDenied
			}
		}
		var m jwkset.JWKMarshal
		if err := json.Unmarshal(raw, &m); err != nil || !safeID.MatchString(m.KID) || seen[m.KID] {
			return nil, pairing.ErrDenied
		}
		seen[m.KID] = true
		if m.KTY != jwkset.KtyRSA || m.ALG != jwkset.AlgRS256 || m.USE != jwkset.UseSig {
			continue
		}
		if len(m.KEYOPS) > 1 || len(m.KEYOPS) == 1 && m.KEYOPS[0] != jwkset.KeyOpsVerify {
			return nil, pairing.ErrDenied
		}
		key, err := jwkset.NewJWKFromRawJSON(raw, jwkset.JWKMarshalOptions{}, jwkset.JWKValidateOptions{StrictPadding: true})
		if err != nil {
			return nil, pairing.ErrDenied
		}
		public, ok := key.Key().(*rsa.PublicKey)
		if !ok || public.N == nil || public.N.BitLen() < 2048 || public.N.BitLen() > 8192 || public.E != 65537 {
			return nil, pairing.ErrDenied
		}
		keys[m.KID] = public
	}
	if len(keys) == 0 {
		return nil, pairing.ErrDenied
	}
	return keys, nil
}

func (v *RemoteVerifier) snapshot(ctx context.Context) (*Verifier, error) {
	if v.closed.Load() {
		return nil, pairing.ErrDenied
	}
	if err := v.refresh.Acquire(ctx, 1); err != nil {
		return nil, pairing.ErrDenied
	}
	defer v.refresh.Release(1)
	v.mu.Lock()
	current, expires, retry := v.current, v.expires, v.retryAfter
	v.mu.Unlock()
	now := v.now()
	if current != nil && now.Before(expires) && !v.closed.Load() {
		return current, nil
	}
	if now.Before(retry) {
		return nil, pairing.ErrDenied
	}
	v.mu.Lock()
	v.current = nil
	v.retryAfter = now.Add(time.Second)
	v.mu.Unlock()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, pairing.ErrDenied
	}
	request.Header.Set("Accept", "application/jwk-set+json, application/json")
	response, err := v.client.Do(request)
	if err != nil {
		return nil, pairing.ErrDenied
	}
	data, err := readProviderResponse(response)
	if err != nil {
		return nil, err
	}
	keys, err := providerKeys(data)
	if err != nil {
		return nil, err
	}
	current, err = NewVerifier(Config{Issuer: v.issuer, Audience: v.audience, Keys: keys, Clock: v.now})
	if err != nil {
		return nil, pairing.ErrDenied
	}
	v.mu.Lock()
	v.current, v.expires = current, now.Add(v.ttl)
	v.mu.Unlock()
	return current, nil
}

type tokenStatus struct {
	Active        bool             `json:"active"`
	Issuer        string           `json:"iss"`
	Subject       string           `json:"sub"`
	Audience      jwt.ClaimStrings `json:"aud"`
	Expires       int64            `json:"exp"`
	ClientID      string           `json:"client_id"`
	TokenID       string           `json:"jti"`
	Scope         string           `json:"scope"`
	IssuedAt      int64            `json:"iat"`
	NotBefore     int64            `json:"nbf"`
	TokenType     string           `json:"token_type"`
	TenantID      string           `json:"tenant_id"`
	PrincipalType string           `json:"principal_type"`
}

func (v *RemoteVerifier) VerifyAccessToken(ctx context.Context, raw string) (pairing.AccessClaims, error) {
	var denied pairing.AccessClaims
	if v == nil || ctx == nil || v.closed.Load() || ctx.Err() != nil || len(raw) < 32 || len(raw) > MaxTokenBytes ||
		strings.TrimSpace(raw) != raw || strings.ContainsAny(raw, "\x00\r\n") || !v.requests.TryAcquire(1) {
		return denied, pairing.ErrDenied
	}
	defer v.requests.Release(1)
	var claims pairing.AccessClaims
	if v.mode == JWTAccessToken {
		verifier, err := v.snapshot(ctx)
		if err != nil {
			return denied, pairing.ErrDenied
		}
		claims, err = verifier.VerifyAccessToken(ctx, raw)
		if err != nil {
			return denied, pairing.ErrDenied
		}
	}
	form := url.Values{"token": {raw}, "token_type_hint": {"access_token"}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, v.introspectionURL, strings.NewReader(form.Encode()))
	if err != nil {
		return denied, pairing.ErrDenied
	}
	request.SetBasicAuth(url.QueryEscape(v.clientID), url.QueryEscape(v.clientSecret))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	response, err := v.client.Do(request)
	if err != nil {
		return denied, pairing.ErrDenied
	}
	data, err := readProviderResponse(response)
	var fields map[string]json.RawMessage
	if err != nil || uniqueJSON(data, &fields) != nil {
		return denied, pairing.ErrDenied
	}
	required := []string{"active", "iss", "sub", "aud", "exp", "client_id", "scope"}
	if v.mode == OpaqueAccessToken {
		required = append(required, "iat", "token_type", "tenant_id", "principal_type")
	} else {
		required = append(required, "jti")
	}
	for _, name := range required {
		if fields[name] == nil {
			return denied, pairing.ErrDenied
		}
	}
	var status tokenStatus
	if json.Unmarshal(data, &status) != nil || !status.Active {
		return denied, pairing.ErrDenied
	}
	if v.mode == OpaqueAccessToken {
		claims, err = v.opaqueClaims(status, raw)
		if err != nil || ctx.Err() != nil || v.closed.Load() {
			return denied, pairing.ErrDenied
		}
		return claims, nil
	}
	if status.Issuer != claims.Issuer || !validSubject(status.Subject) ||
		len(status.Audience) != 1 || status.Audience[0] != claims.Audience ||
		status.Expires != claims.ExpiresAt.Unix() || status.ClientID != claims.ClientID ||
		status.TokenID != claims.TokenID || !v.now().Before(claims.ExpiresAt) {
		return denied, pairing.ErrDenied
	}
	hash := sha256.Sum256([]byte(status.Issuer + "\x00" + status.Subject))
	if "u_"+hex.EncodeToString(hash[:16]) != claims.Owner.User {
		return denied, pairing.ErrDenied
	}
	scopes, ok := parseScopes(status.Scope)
	if !ok {
		return denied, pairing.ErrDenied
	}
	actual, expected := append([]string(nil), scopes...), append([]string(nil), claims.Scopes...)
	sort.Strings(actual)
	sort.Strings(expected)
	if strings.Join(actual, " ") != strings.Join(expected, " ") {
		return denied, pairing.ErrDenied
	}
	if ctx.Err() != nil || v.closed.Load() {
		return denied, pairing.ErrDenied
	}
	return claims, nil
}

// Opaque tokens are authenticated only by the pinned provider's live,
// credential-protected introspection response. There is no JWT fallback and
// no locally cached positive response. Tenant and human-account claims are a
// required provider extension, not inferred from arbitrary client input.
func (v *RemoteVerifier) opaqueClaims(status tokenStatus, raw string) (pairing.AccessClaims, error) {
	var denied pairing.AccessClaims
	now := v.now().UTC()
	issued, expires := time.Unix(status.IssuedAt, 0), time.Unix(status.Expires, 0)
	if status.Issuer != v.issuer || !validSubject(status.Subject) ||
		len(status.Audience) != 1 || status.Audience[0] != v.audience ||
		!validClientID(status.ClientID) || status.PrincipalType != "user" || status.TokenType != "Bearer" ||
		status.IssuedAt <= 0 || status.NotBefore < 0 || !expires.After(issued) ||
		expires.Sub(issued) > MaxTokenLifetime || now.Before(issued) || !now.Before(expires) ||
		status.NotBefore > status.Expires || status.NotBefore > now.Unix() {
		return denied, pairing.ErrDenied
	}
	scopes, ok := parseScopes(status.Scope)
	if !ok {
		return denied, pairing.ErrDenied
	}
	subHash := sha256.Sum256([]byte(v.issuer + "\x00" + status.Subject))
	owner := pairing.Owner{Tenant: status.TenantID, User: "u_" + hex.EncodeToString(subHash[:16])}
	if !owner.Valid() {
		return denied, pairing.ErrDenied
	}
	tokenHash := sha256.Sum256([]byte(raw))
	notBefore := issued
	if status.NotBefore > status.IssuedAt {
		notBefore = time.Unix(status.NotBefore, 0)
	}
	return pairing.AccessClaims{Owner: owner, Issuer: v.issuer, Audience: v.audience,
		ExpiresAt: expires, NotBefore: notBefore, Scopes: scopes,
		ClientID: status.ClientID, TokenID: "it_" + hex.EncodeToString(tokenHash[:])}, nil
}

func (v *RemoteVerifier) Close() {
	if v != nil {
		v.closed.Store(true)
		v.client.CloseIdleConnections()
	}
}

var _ pairing.TokenVerifier = (*RemoteVerifier)(nil)
