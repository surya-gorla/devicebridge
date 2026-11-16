package oauthmeta

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func fixture(t *testing.T) *Endpoint {
	t.Helper()
	e, err := New(Config{
		ResourceID:          "https://mcp.example.test",
		AuthorizationServer: "https://identity.example.test/tenant/v1",
		Scopes:              []string{"devices:list", "files:read", "devices:manage"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestDiscoveryAndChallenge(t *testing.T) {
	e := fixture(t)
	request := httptest.NewRequest(http.MethodGet, WellKnownPath, nil)
	response := httptest.NewRecorder()
	e.ServeHTTP(response, request)
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != "application/json" ||
		response.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected discovery response: %d headers=%v", response.Code, response.Header())
	}
	var data document
	if err := json.Unmarshal(response.Body.Bytes(), &data); err != nil {
		t.Fatal(err)
	}
	if data.Resource != "https://mcp.example.test" || len(data.AuthorizationServers) != 1 ||
		data.AuthorizationServers[0] != "https://identity.example.test/tenant/v1" ||
		len(data.ScopesSupported) != 3 || data.ScopesSupported[0] != "devices:list" {
		t.Fatalf("unexpected discovery document: %+v", data)
	}
	unauthorized := httptest.NewRecorder()
	if err := e.WriteUnauthorized(unauthorized, "files:read"); err != nil {
		t.Fatal(err)
	}
	if unauthorized.Code != http.StatusUnauthorized || unauthorized.Body.Len() != 0 ||
		unauthorized.Header().Get("WWW-Authenticate") !=
			"Bearer resource_metadata=\"https://mcp.example.test/.well-known/oauth-protected-resource\", scope=\"files:read\"" {
		t.Fatalf("bad OAuth challenge: %d %v", unauthorized.Code, unauthorized.Header())
	}
}

func TestRejectMalformedOrUnconfiguredMetadata(t *testing.T) {
	good := Config{ResourceID: "https://mcp.example.test", AuthorizationServer: "https://id.example.test/v1", Scopes: []string{"files:read"}}
	cases := []Config{
		{},
		{ResourceID: "http://mcp.example.test", AuthorizationServer: good.AuthorizationServer, Scopes: good.Scopes},
		{ResourceID: "https://mcp.example.test/mcp", AuthorizationServer: good.AuthorizationServer, Scopes: good.Scopes},
		{ResourceID: "https://mcp.example.test?x=1", AuthorizationServer: good.AuthorizationServer, Scopes: good.Scopes},
		{ResourceID: "https://user:pass@mcp.example.test", AuthorizationServer: good.AuthorizationServer, Scopes: good.Scopes},
		{ResourceID: "https://mcp.example.test", AuthorizationServer: "http://id.example.test", Scopes: good.Scopes},
		{ResourceID: good.ResourceID, AuthorizationServer: "https://id.example.test#fragment", Scopes: good.Scopes},
		{ResourceID: good.ResourceID, AuthorizationServer: good.AuthorizationServer},
		{ResourceID: good.ResourceID, AuthorizationServer: good.AuthorizationServer, Scopes: []string{"files:read", "files:read"}},
		{ResourceID: good.ResourceID, AuthorizationServer: good.AuthorizationServer, Scopes: []string{"files:read\r\nInjected:yes"}},
		{ResourceID: good.ResourceID, AuthorizationServer: good.AuthorizationServer, Scopes: []string{"files:read scope"}},
	}
	for i, cfg := range cases {
		if e, err := New(cfg); err == nil || e != nil {
			t.Errorf("case %d accepted invalid config: %+v", i, cfg)
		}
	}
}

func TestHandlerRejectsUnexpectedMethodAndPath(t *testing.T) {
	e := fixture(t)
	for _, tc := range []struct {
		method, path string
		status       int
	}{
		{http.MethodPost, WellKnownPath, http.StatusMethodNotAllowed},
		{http.MethodGet, "/mcp", http.StatusNotFound},
		{http.MethodHead, WellKnownPath, http.StatusOK},
	} {
		rec := httptest.NewRecorder()
		e.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != tc.status {
			t.Errorf("%s %s => %d, expected %d", tc.method, tc.path, rec.Code, tc.status)
		}
		if tc.method == http.MethodHead && rec.Body.Len() != 0 {
			t.Error("HEAD returned a body")
		}
	}
}

func TestChallengeDoesNotAcceptArbitraryOrInjectedScopes(t *testing.T) {
	e := fixture(t)
	for _, scope := range []string{"", "shell:run", "files:read\r\nX-Evil: 1"} {
		rec := httptest.NewRecorder()
		if err := e.WriteUnauthorized(rec, scope); err == nil {
			t.Errorf("invalid challenge scope %q accepted", scope)
		}
		if rec.Header().Get("WWW-Authenticate") != "" || rec.Code != http.StatusOK {
			t.Error("failed challenge unexpectedly modified an HTTP response")
		}
	}
}

func TestConstructorDefensivelyCopiesScopes(t *testing.T) {
	scopes := []string{"files:read"}
	e, err := New(Config{ResourceID: "https://mcp.example.test", AuthorizationServer: "https://id.example.test", Scopes: scopes})
	if err != nil {
		t.Fatal(err)
	}
	scopes[0] = "shell:run"
	rec := httptest.NewRecorder()
	if err := e.WriteUnauthorized(rec, "shell:run"); err == nil {
		t.Fatal("caller mutated endpoint scope policy")
	}
	if !strings.Contains(string(e.body), "files:read") {
		t.Fatal("caller mutation changed serialized metadata")
	}
}
