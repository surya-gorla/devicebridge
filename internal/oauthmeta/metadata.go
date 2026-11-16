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

var scopePattern = regexp.MustCompile(`^[a-z][a-z0-9:_-]{0,63}$`)

// Config binds metadata to one canonical MCP HTTPS resource and one trusted
// authorization-server issuer. The resource ID must be an origin, without a
// path, query or fragment; per-path resource IDs are not supported yet.
type Config struct {
	ResourceID          string
	AuthorizationServer string
	Scopes              []string
}

type document struct {
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	ScopesSupported      []string `json:"scopes_supported"`
}

// Endpoint is immutable after construction; it contains only public metadata.
type Endpoint struct {
	metadataURL string
	body        []byte
	scopes      map[string]struct{}
}

func validHTTPS(raw string, requireOrigin bool) bool {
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
	if requireOrigin && (u.Path != "" || u.RawPath != "") {
		return false
	}
	return true
}

func New(cfg Config) (*Endpoint, error) {
	if !validHTTPS(cfg.ResourceID, true) || !validHTTPS(cfg.AuthorizationServer, false) ||
		len(cfg.Scopes) == 0 || len(cfg.Scopes) > 32 {
		return nil, errors.New("invalid OAuth protected-resource configuration")
	}
	known := make(map[string]struct{}, len(cfg.Scopes))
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
	data, err := json.Marshal(document{
		Resource: cfg.ResourceID, AuthorizationServers: []string{cfg.AuthorizationServer},
		ScopesSupported: scopes,
	})
	if err != nil {
		return nil, fmt.Errorf("encode OAuth metadata: %w", err)
	}
	return &Endpoint{
		metadataURL: cfg.ResourceID + WellKnownPath,
		body:        append(data, '\n'),
		scopes:      known,
	}, nil
}

// ServeHTTP is a public discovery handler, NOT a public token validation or
// authorization endpoint. Attach it only at WellKnownPath on the MCP router.
func (e *Endpoint) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if e == nil || r.URL.Path != WellKnownPath {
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

// WriteUnauthorized writes a discoverable RFC 9728 Bearer challenge only for
// a configured scope. It never determines whether a caller is authorized.
// The caller must first fail token/permission verification independently.
func (e *Endpoint) WriteUnauthorized(w http.ResponseWriter, scope string) error {
	if e == nil {
		return errors.New("missing OAuth metadata endpoint")
	}
	if _, ok := e.scopes[scope]; !ok {
		return errors.New("OAuth challenge scope is not configured")
	}
	w.Header().Set("WWW-Authenticate", fmt.Sprintf("Bearer resource_metadata=%q, scope=%q", e.metadataURL, scope))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusUnauthorized)
	return nil
}
