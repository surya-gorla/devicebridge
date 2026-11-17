package oauthmcp

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/oauthmeta"
	"github.com/surya-gorla/devicebridge/internal/pairing"
	"github.com/surya-gorla/devicebridge/internal/resourceauth"
)

const (
	syntheticIssuer   = "https://identity.example.test"
	syntheticResource = "https://mcp.example.test/mcp"
	syntheticKID      = "test-rs256-issuer"
)

type syntheticFixture struct {
	server  *httptest.Server
	key     *rsa.PrivateKey
	now     time.Time
	handler http.Handler
}

func newSyntheticFixture(t *testing.T) *syntheticFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	validator, err := resourceauth.NewVerifier(resourceauth.Config{
		Issuer: syntheticIssuer, Audience: syntheticResource,
		Keys: map[string]*rsa.PublicKey{syntheticKID: &key.PublicKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	metadata, err := oauthmeta.New(oauthmeta.Config{
		ResourceID: syntheticResource, AuthorizationServer: syntheticIssuer,
		Scopes: []string{"devices:list"}, StepUpScopes: []string{"files:read"},
	})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewLocalHandler(validator, pairing.TokenRequirements{
		Issuer: syntheticIssuer, Audience: syntheticResource,
	}, metadata)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	return &syntheticFixture{server: server, key: key, now: now, handler: handler}
}

func (f *syntheticFixture) sign(t *testing.T, mutations map[string]any) string {
	t.Helper()
	claims := jwt.MapClaims{
		"iss": syntheticIssuer, "aud": syntheticResource,
		"exp":            f.now.Add(20 * time.Minute).Unix(),
		"iat":            f.now.Add(-time.Minute).Unix(),
		"nbf":            f.now.Add(-time.Minute).Unix(),
		"sub":            "synthetic-owner-1",
		"jti":            "synthetic-jwt-id",
		"scope":          "devices:list",
		"tenant_id":      "synthetic-tenant",
		"client_id":      "synthetic-chat-client",
		"principal_type": "user",
	}
	for name, value := range mutations {
		if value == nil {
			delete(claims, name)
		} else {
			claims[name] = value
		}
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["typ"] = "at+jwt"
	token.Header["kid"] = syntheticKID
	raw, err := token.SignedString(f.key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f *syntheticFixture) send(t *testing.T, path, method, token string, changes func(*http.Request)) (int, http.Header, []byte) {
	t.Helper()
	body := ""
	if method == http.MethodPost {
		body = `{"jsonrpc":"2.0","method":"tools/list","id":1}`
	}
	req, err := http.NewRequest(method, f.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if changes != nil {
		changes(req)
	}
	client := &http.Client{Timeout: 4 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	value, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, value
}

func TestProtectedResourceDiscoveryDoesNotAdvertiseStepUpAsDefault(t *testing.T) {
	f := newSyntheticFixture(t)
	code, headers, body := f.send(t, oauthmeta.WellKnownPath+"/mcp", http.MethodGet, "", nil)
	if code != http.StatusOK || headers.Get("Cache-Control") != "no-store" {
		t.Fatalf("missing public local-only discovery: HTTP %d", code)
	}
	var metadata struct {
		Resource        string   `json:"resource"`
		Servers         []string `json:"authorization_servers"`
		ScopesSupported []string `json:"scopes_supported"`
	}
	if err := json.Unmarshal(body, &metadata); err != nil {
		t.Fatal(err)
	}
	if metadata.Resource != syntheticResource || len(metadata.Servers) != 1 ||
		metadata.Servers[0] != syntheticIssuer ||
		len(metadata.ScopesSupported) != 1 || metadata.ScopesSupported[0] != "devices:list" {
		t.Fatal("invalid or overprivileged OAuth discovery document")
	}
	for _, path := range []string{"/.well-known/oauth-protected-resource", "/mcp/other"} {
		code, _, _ := f.send(t, path, http.MethodGet, "", nil)
		if code != http.StatusNotFound {
			t.Fatalf("disclosed unexpected path %s, HTTP %d", path, code)
		}
	}
}

func TestUnauthenticatedAndInsufficientlyScopedMCPRequestsChallenge(t *testing.T) {
	f := newSyntheticFixture(t)
	wanted := `Bearer resource_metadata="https://mcp.example.test/.well-known/oauth-protected-resource/mcp", scope="devices:list"`
	tests := []struct {
		name  string
		token string
		edit  func(*http.Request)
	}{
		{"missing bearer", "", nil},
		{"valid file-only bearer cannot list devices", f.sign(t, map[string]any{"scope": "files:read"}), nil},
		{"unrecognized scope", f.sign(t, map[string]any{"scope": "file:delete"}), nil},
		{"expired JWT", f.sign(t, map[string]any{"exp": f.now.Add(-time.Minute).Unix()}), nil},
		{"wrong issuer", f.sign(t, map[string]any{"iss": "https://attacker.example.test"}), nil},
		{"wrong resource audience", f.sign(t, map[string]any{"aud": "https://other.example.test/mcp"}), nil},
		{"service principal", f.sign(t, map[string]any{"principal_type": "service"}), nil},
		{"malformed token", "not-a-jwt-token", nil},
		{"duplicate bearer header", f.sign(t, nil), func(r *http.Request) { r.Header.Add("Authorization", "Bearer invalid") }},
		{"wrong authorization scheme", f.sign(t, nil), func(r *http.Request) { r.Header.Set("Authorization", "Basic ignored") }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, headers, body := f.send(t, "/mcp", http.MethodPost, tc.token, tc.edit)
			if code != http.StatusUnauthorized || headers.Get("WWW-Authenticate") != wanted ||
				headers.Get("Cache-Control") != "no-store" || len(body) != 0 {
				t.Fatalf("request not rejected with exact discoverable OAuth challenge: HTTP %d", code)
			}
		})
	}
}

func TestSyntheticMCPOnlyAllowsLocalPeersAndOrigins(t *testing.T) {
	f := newSyntheticFixture(t)
	token := f.sign(t, nil)
	for _, tc := range []struct {
		name string
		edit func(*http.Request)
	}{
		{"spoofed host", func(r *http.Request) { r.Host = "evil.example.test:1234" }},
		{"evil origin", func(r *http.Request) { r.Header.Set("Origin", "http://evil.example.test") }},
		{"wrong origin port", func(r *http.Request) { r.Header.Set("Origin", "http://127.0.0.1:65000") }},
		{"duplicate origins", func(r *http.Request) {
			r.Header.Add("Origin", f.server.URL)
			r.Header.Add("Origin", "http://evil.example.test")
		}},
		{"repeated valid origin", func(r *http.Request) {
			r.Header.Add("Origin", f.server.URL)
			r.Header.Add("Origin", f.server.URL)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, _, _ := f.send(t, "/mcp", http.MethodPost, token, tc.edit)
			if code != http.StatusForbidden {
				t.Fatalf("unsafe host/origin accepted: HTTP %d", code)
			}
		})
	}
	// A public socket peer must be rejected even when a malicious caller
	// spoofs a loopback Host and has a structurally valid signed JWT.
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:5353/mcp",
		strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
	req.RemoteAddr = "198.51.100.9:5353"
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("nonloopback peer accepted despite spoofed Host: %d", rec.Code)
	}
}

type syntheticBearerTransport struct {
	token string
	base  http.RoundTripper
}

func (x syntheticBearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	copy := req.Clone(req.Context())
	copy.Header.Set("Authorization", "Bearer "+x.token)
	return x.base.RoundTrip(copy)
}

func TestSignedAccountTokenWorksWithOfficialModernMCPClient(t *testing.T) {
	f := newSyntheticFixture(t)
	token := f.sign(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "synthetic-oauth-client", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: f.server.URL + "/mcp", DisableStandaloneSSE: true,
		HTTPClient: &http.Client{Transport: syntheticBearerTransport{
			token: token, base: http.DefaultTransport,
		}},
	}, nil)
	if err != nil {
		t.Fatalf("official MCP SDK login seam refused a valid signed resource token: %v", err)
	}
	defer session.Close()
	if session.InitializeResult().ProtocolVersion != "2026-07-28" {
		t.Fatal("modern MCP protocol not negotiated")
	}
	tools, err := session.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 1 || tools.Tools[0].Name != "devicebridge_status" {
		t.Fatalf("unexpected tool list in synthetic OAuth route: %+v %v", tools, err)
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "devicebridge_status", Arguments: map[string]any{},
	})
	if err != nil || result == nil || result.IsError {
		t.Fatalf("valid status tool call was denied: %+v %v", result, err)
	}
	value, ok := result.StructuredContent.(map[string]any)
	if !ok || value["status"] != "ready" || value["access"] != "synthetic-only, no devices" {
		t.Fatalf("unexpected synthetic-only tool response shape: %#v", result.StructuredContent)
	}
	if len(tools.Tools) != 1 {
		t.Fatal("a computer tool was unexpectedly published")
	}
	for _, forbidden := range []string{"read_text_file", "list_directory", "run_shell"} {
		result, err := session.CallTool(ctx, &mcp.CallToolParams{
			Name: forbidden, Arguments: map[string]any{"path": "synthetic.txt"},
		})
		if err == nil && result != nil && !result.IsError {
			t.Fatalf("signed status token unexpectedly executed unavailable tool %q", forbidden)
		}
	}
}

func TestLocalOAuthConstructorFailsClosed(t *testing.T) {
	f := newSyntheticFixture(t)
	verifier, err := resourceauth.NewVerifier(resourceauth.Config{
		Issuer: syntheticIssuer, Audience: syntheticResource,
		Keys: map[string]*rsa.PublicKey{syntheticKID: &f.key.PublicKey},
	})
	if err != nil {
		t.Fatal(err)
	}
	requirements := pairing.TokenRequirements{
		Issuer: syntheticIssuer, Audience: syntheticResource,
	}
	metadata := func(resource, issuer string, scopes []string) *oauthmeta.Endpoint {
		t.Helper()
		e, err := oauthmeta.New(oauthmeta.Config{
			ResourceID: resource, AuthorizationServer: issuer, Scopes: scopes,
		})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	for _, tc := range []struct {
		name     string
		verifier pairing.TokenVerifier
		req      pairing.TokenRequirements
		meta     *oauthmeta.Endpoint
	}{
		{"no verifier", nil, requirements, metadata(syntheticResource, syntheticIssuer, []string{"devices:list"})},
		{"no requirements", verifier, pairing.TokenRequirements{}, metadata(syntheticResource, syntheticIssuer, []string{"devices:list"})},
		{"no metadata", verifier, requirements, nil},
		{"wrong advertised issuer", verifier, requirements, metadata(syntheticResource, "https://wrong-idp.example.test", []string{"devices:list"})},
		{"wrong advertised resource", verifier, requirements, metadata("https://other.example.test/mcp", syntheticIssuer, []string{"devices:list"})},
		{"no required challenge scope", verifier, requirements, metadata(syntheticResource, syntheticIssuer, []string{"files:read"})},
		{"wrong MCP endpoint path", verifier, pairing.TokenRequirements{Issuer: syntheticIssuer, Audience: "https://mcp.example.test/other"}, metadata("https://mcp.example.test/other", syntheticIssuer, []string{"devices:list"})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if handler, err := NewLocalHandler(tc.verifier, tc.req, tc.meta); err == nil || handler != nil {
				t.Fatal("unsafe or incomplete local OAuth resource-server configuration accepted")
			}
		})
	}
}
