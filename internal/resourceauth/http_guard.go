package resourceauth

import (
	"context"
	"crypto/rsa"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/surya-gorla/devicebridge/internal/oauthmeta"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

// HTTPGuardConfig pins discovery and access-token verification to the SAME
// resource and issuer. No authorization server, listener or device is created.
type HTTPGuardConfig struct {
	ResourceID   string
	Issuer       string
	Keys         map[string]*rsa.PublicKey
	Remote       *RemoteVerifier
	Scopes       []string
	StepUpScopes []string
	Clock        func() time.Time
}

type HTTPGuard struct {
	metadata     *oauthmeta.Endpoint
	verifier     pairing.TokenVerifier
	requirements pairing.TokenRequirements
	path         string
	host         string
	origin       string
	resourceID   string
	initialScope string
	scopes       map[string]bool
	scopeNames   []string
	now          func() time.Time
}

type principalContextKey struct{}

// PrincipalFromContext exposes only an already-verified opaque owner principal.
// Handlers must still enforce device enrollment and one-use owner approval.
func PrincipalFromContext(ctx context.Context) (pairing.VerifiedOwner, bool) {
	if ctx == nil {
		return pairing.VerifiedOwner{}, false
	}
	principal, ok := ctx.Value(principalContextKey{}).(pairing.VerifiedOwner)
	return principal, ok
}

func NewHTTPGuard(cfg HTTPGuardConfig) (*HTTPGuard, error) {
	metadata, err := oauthmeta.New(oauthmeta.Config{
		ResourceID: cfg.ResourceID, AuthorizationServer: cfg.Issuer,
		Scopes: cfg.Scopes, StepUpScopes: cfg.StepUpScopes,
	})
	if err != nil {
		return nil, err
	}
	var verifier pairing.TokenVerifier
	if cfg.Remote != nil {
		if len(cfg.Keys) != 0 || cfg.Remote.issuer != cfg.Issuer || cfg.Remote.audience != cfg.ResourceID {
			return nil, errors.New("remote verifier must match the pinned resource and issuer")
		}
		verifier = cfg.Remote
	} else {
		verifier, err = NewVerifier(Config{
			Issuer: cfg.Issuer, Audience: cfg.ResourceID,
			Keys: cfg.Keys, Clock: cfg.Clock,
		})
		if err != nil {
			return nil, err
		}
	}
	resource, err := url.Parse(cfg.ResourceID)
	if err != nil {
		return nil, err
	}
	now := cfg.Clock
	if now == nil {
		now = time.Now
	}
	path := resource.Path
	if path == "" {
		path = "/"
	}
	scopes := make(map[string]bool, len(cfg.Scopes)+len(cfg.StepUpScopes))
	for _, scope := range cfg.Scopes {
		scopes[scope] = true
	}
	for _, scope := range cfg.StepUpScopes {
		scopes[scope] = true
	}
	for scope := range scopes {
		if scope != "devices:list" && scope != "devices:manage" && scope != "files:read" {
			return nil, errors.New("unsupported protected resource scope")
		}
	}
	return &HTTPGuard{
		metadata: metadata, verifier: verifier,
		requirements: pairing.TokenRequirements{Issuer: cfg.Issuer, Audience: cfg.ResourceID},
		host:         resource.Host, origin: resource.Scheme + "://" + resource.Host,
		path: path, scopes: scopes, now: now,
		resourceID: cfg.ResourceID, initialScope: cfg.Scopes[0],
		scopeNames: append(append([]string(nil), cfg.Scopes...), cfg.StepUpScopes...),
	}, nil
}

// ResourceID is the exact audience and endpoint bound to this guard.
func (g *HTTPGuard) ResourceID() string {
	if g == nil {
		return ""
	}
	return g.resourceID
}

// Discovery publishes only RFC 9728 metadata. It does not authenticate callers.
func (g *HTTPGuard) Discovery() http.Handler {
	if g == nil {
		return http.NotFoundHandler()
	}
	return g.metadata
}

// Protect is an offline-testable HTTP resource authorization seam. It performs
// signature/claim verification on EVERY HTTP request; neither a session cookie
// nor a previous successful request grants ongoing authority. It is not a
// complete public MCP service, TLS ingress, or production revocation adapter.
func (g *HTTPGuard) Protect(scope string, next http.Handler) (http.Handler, error) {
	if g == nil || !g.scopes[scope] {
		return nil, errors.New("unconfigured or unsupported protected resource scope")
	}
	return g.protect(scope, scope, next)
}

// ProtectRoute applies the same verifier, audience, header and origin policy
// to one additional operator-owned route. route is fixed by server code, never
// selected by the requesting client. It does not change the OAuth resource ID
// or rewrite the incoming request to impersonate the MCP endpoint.
func (g *HTTPGuard) ProtectRoute(scope, route string, next http.Handler) (http.Handler, error) {
	if g == nil || !g.scopes[scope] || route == "" || len(route) > 128 ||
		!strings.HasPrefix(route, "/") || path.Clean(route) != route ||
		strings.ContainsAny(route, "\\%?#\x00\r\n\t ") {
		return nil, errors.New("configured scope and canonical server-owned route required")
	}
	return g.protectRoute(scope, scope, route, next)
}

// Authenticate verifies each HTTP request without choosing a tool's scope.
// The next handler must enforce the specific scope for every operation.
func (g *HTTPGuard) Authenticate(next http.Handler) (http.Handler, error) {
	if g == nil {
		return nil, errors.New("configured resource guard required")
	}
	return g.protect("", g.initialScope, next)
}

func (g *HTTPGuard) protect(scope, challengeScope string, next http.Handler) (http.Handler, error) {
	if g == nil {
		return nil, errors.New("configured resource guard required")
	}
	return g.protectRoute(scope, challengeScope, g.path, next)
}

func (g *HTTPGuard) protectRoute(scope, challengeScope, route string, next http.Handler) (http.Handler, error) {
	if g == nil || g.metadata == nil || g.verifier == nil || next == nil || !g.scopes[challengeScope] {
		return nil, errors.New("configured resource guard and handler required")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r == nil || r.URL == nil || r.Host != g.host || r.URL.Path != route ||
			r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.NotFound(w, r)
			return
		}
		// Modern MCP HTTP also requires Host/Origin validation. A browser
		// Origin must be the configured protected-resource origin; non-browser
		// clients ordinarily omit this header. Never grant cross-origin access.
		origins := r.Header.Values("Origin")
		if len(origins) > 0 && (len(origins) != 1 || origins[0] != g.origin) {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		values := r.Header.Values("Authorization")
		if len(values) != 1 || len(values[0]) < 8 || len(values[0]) > MaxTokenBytes+7 ||
			!strings.EqualFold(values[0][:7], "Bearer ") {
			_ = g.metadata.WriteUnauthorized(w, challengeScope)
			return
		}
		token := values[0][7:]
		if token == "" || strings.TrimSpace(token) != token ||
			strings.ContainsAny(token, " \t,") {
			_ = g.metadata.WriteUnauthorized(w, challengeScope)
			return
		}
		principal, err := pairing.AuthorizeOwner(
			r.Context(), token, g.verifier, g.requirements, g.now(),
		)
		if err != nil {
			_ = g.metadata.WriteUnauthorized(w, challengeScope)
			return
		}
		principal = principal.RestrictScopes(g.scopeNames...)
		allowed := scope != "" && principal.HasScope(scope, g.now())
		if scope == "" {
			for configured := range g.scopes {
				allowed = allowed || principal.HasScope(configured, g.now())
			}
		}
		if !allowed {
			_ = g.metadata.WriteInsufficientScope(w, challengeScope)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), principalContextKey{}, principal)))
	}), nil
}
