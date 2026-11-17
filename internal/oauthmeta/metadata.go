// Package oauthmeta publishes OAuth protected-resource discovery metadata.
// It does not issue tokens, authenticate callers, or authorize device access.
package oauthmeta

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

const WellKnownPath = "/.well-known/oauth-protected-resource"

var (
	scopePattern = regexp.MustCompile(`^[a-z][a-z0-9:_-]{0,63}$`)
	// Resource URL paths are intentionally limited to plain URL segments.
	// Encoded separators, dot segments and query strings are not supported.
	resourcePathPattern = regexp.MustCompile(`^/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*$`)
)

// Config binds metadata to one canonical MCP HTTPS resource and one trusted
// authorization-server issuer. ResourceID must exactly match the URL clients
// use for the protected MCP endpoint (for example https://host.example/mcp).
// A resource path is permitted but must consist of plain, unescaped segments.
type Config struct {
	ResourceID          string
	AuthorizationServer string
	// Scopes is the minimal basic-access scope set exposed in discovery.
	// Clients may request all of it during initial account linking.
	Scopes []string
	// StepUpScopes are additional resource scopes that MAY be challenged
	// by an independently enforcing authorization layer. They are not
	// advertised as default permissions in scopes_supported.
	StepUpScopes []string
}

type document struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
}

// Endpoint is immutable after construction; it contains only public metadata.
type Endpoint struct {
	resourceID          string
	authorizationServer string
	metadataURL         string
	metadataPath        string
	body                []byte
	scopes              map[string]struct{}
}

func validHTTPS(raw string, resource bool) bool {
	if raw == "" || len(raw) > 2048 || strings.TrimSpace(raw) != raw ||
		strings.ContainsAny(raw, "\x00\r\n\t") {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" ||
		u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.ForceQuery ||
		u.Fragment != "" || u.RawFragment != "" || u.String() != raw {
		return false
	}
	if resource && (u.RawPath != "" || (u.Path != "" && !resourcePathPattern.MatchString(u.Path))) {
		return false
	}
	// Reject encoded resource paths even if net/url has normalized their
	// decoded representation; differing path interpretations break binding.
	if resource && strings.Contains(u.EscapedPath(), "%") {
		return false
	}
	return true
}

func New(cfg Config) (*Endpoint, error) {
	if !validHTTPS(cfg.ResourceID, true) || !validHTTPS(cfg.AuthorizationServer, false) ||
		len(cfg.Scopes) == 0 || len(cfg.Scopes)+len(cfg.StepUpScopes) > 32 {
		return nil, errors.New("invalid OAuth protected-resource configuration")
	}
	u, err := url.Parse(cfg.ResourceID)
	if err != nil {
		return nil, errors.New("invalid OAuth resource URL")
	}
	metadataPath := WellKnownPath + u.Path
	metadataURL := u.Scheme + "://" + u.Host + metadataPath
	known := make(map[string]struct{}, len(cfg.Scopes)+len(cfg.StepUpScopes))
	scopes := make([]string, 0, len(cfg.Scopes))
	for _, scope := range cfg.Scopes {
		if !scopePattern.MatchString(scope) {
			return nil, errors.New("invalid OAuth scope")
		}
		if _, exists := known[scope]; exists {
			return nil, errors.New("duplicate OAuth scope")
		}
		known[scope] = struct{}{}
		scopes = append(scopes, scope)
	}
	// Step-up scopes can be mentioned in a later 401 challenge, but MUST
	// NOT be published as scopes_supported and requested by default.
	for _, scope := range cfg.StepUpScopes {
		if !scopePattern.MatchString(scope) {
			return nil, errors.New("invalid OAuth step-up scope")
		}
		if _, exists := known[scope]; exists {
			return nil, errors.New("duplicate OAuth scope")
		}
		known[scope] = struct{}{}
	}
	data, err := json.Marshal(document{
		Resource: cfg.ResourceID, AuthorizationServers: []string{cfg.AuthorizationServer},
		ScopesSupported: scopes,
	})
	if err != nil {
		return nil, fmt.Errorf("encode OAuth metadata: %w", err)
	}
	return &Endpoint{
		resourceID:          cfg.ResourceID,
		authorizationServer: cfg.AuthorizationServer,
		metadataURL:         metadataURL,
		metadataPath:        metadataPath,
		body:                append(data, '\n'),
		scopes:              known,
	}, nil
}

// ServeHTTP is a public discovery handler, NOT a public token validation or
// authorization endpoint. Attach it only at the exact well-known path
// derived from ResourceID, e.g. /.well-known/oauth-protected-resource/mcp.
func (e *Endpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if e == nil || r == nil || r.URL == nil || r.URL.Path != e.metadataPath {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method == http.MethodGet {
		_, _ = w.Write(e.body)
	}
}

// ResourceID is the immutable, exact OAuth resource identifier advertised
// by this metadata document. Never substitute the origin for a path resource.
func (e *Endpoint) ResourceID() string {
	if e == nil {
		return ""
	}
	return e.resourceID
}

// AuthorizationServer is the pinned issuer advertised by this metadata.
func (e *Endpoint) AuthorizationServer() string {
	if e == nil {
		return ""
	}
	return e.authorizationServer
}

// CanChallenge reports whether a scope was explicitly configured.
// It does not authorize a user, account, client or physical device.
func (e *Endpoint) CanChallenge(scope string) bool {
	if e == nil {
		return false
	}
	_, ok := e.scopes[scope]
	return ok
}

// WriteUnauthorized writes a discoverable RFC 9728 Bearer challenge only for
// a configured scope. It never determines whether a caller is authorized.
// The caller must first fail token/permission verification independently.
func (e *Endpoint) WriteUnauthorized(w http.ResponseWriter, scope string) error {
	if e == nil {
		return errors.New("missing OAuth metadata endpoint")
	}
	if !e.CanChallenge(scope) {
		return errors.New("OAuth challenge scope is not configured")
	}
	w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer resource_metadata=%q, scope=%q", e.metadataURL, scope))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusUnauthorized)
	return nil
}
