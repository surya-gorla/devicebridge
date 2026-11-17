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
		ResourceID:          "https://mcp.example.test/mcp",
		AuthorizationServer: "https://identity.example.test/tenant/v1",
		Scopes:              []string{"devices:list"},
		StepUpScopes:        []string{"files:read", "devices:manage"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestDiscoveryAndChallenge(t *testing.T) {
	e := fixture(t)
	request := httptest.NewRequest(http.MethodGet, WellKnownPath+"/mcp", nil)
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
	if data.Resource != "https://mcp.example.test/mcp" || len(data.AuthorizationServers) != 1 ||
		data.AuthorizationServers[0] != "https://identity.example.test/tenant/v1" ||
		len(data.ScopesSupported) != 1 || data.ScopesSupported[0] != "devices:list" {
		t.Fatalf("unexpected discovery document: %+v", data)
	}
	unauthorized := httptest.NewRecorder()
	if err := e.WriteUnauthorized(unauthorized, "files:read"); err != nil {
		t.Fatal(err)
	}
	if unauthorized.Code != http.StatusUnauthorized || unauthorized.Body.Len() != 0 ||
		unauthorized.Header().Get("WWW-Authenticate") !=
			"Bearer resource_metadata=\"https://mcp.example.test/.well-known/oauth-protected-resource/mcp\", scope=\"files:read\"" {
		t.Fatalf("bad OAuth challenge: %d %v", unauthorized.Code, unauthorized.Header())
	}
}

func TestRejectMalformedOrUnconfiguredMetadata(t *testing.T) {
	good := Config{ResourceID: "https://mcp.example.test", AuthorizationServer: "https://id.example.test/v1", Scopes: []string{"files:read"}}
	cases := []Config{
		{},
		{ResourceID: "http://mcp.example.test", AuthorizationServer: good.AuthorizationServer, Scopes: good.Scopes},
		{ResourceID: "https://mcp.example.test/mcp/../other", AuthorizationServer: good.AuthorizationServer, Scopes: good.Scopes},
		{ResourceID: "https://mcp.example.test/mcp//files", AuthorizationServer: good.AuthorizationServer, Scopes: good.Scopes},
		{ResourceID: "https://mcp.example.test/mcp/", AuthorizationServer: good.AuthorizationServer, Scopes: good.Scopes},
		{ResourceID: "https://mcp.example.test/%6dcp", AuthorizationServer: good.AuthorizationServer, Scopes: good.Scopes},
		{ResourceID: "https://mcp.example.test/mcp%2Ffiles", AuthorizationServer: good.AuthorizationServer, Scopes: good.Scopes},
		{ResourceID: "https://mcp.example.test?x=1", AuthorizationServer: good.AuthorizationServer, Scopes: good.Scopes},
		{ResourceID: "https://user:pass@mcp.example.test", AuthorizationServer: good.AuthorizationServer, Scopes: good.Scopes},
		{ResourceID: "https://mcp.example.test", AuthorizationServer: "http://id.example.test", Scopes: good.Scopes},
		{ResourceID: good.ResourceID, AuthorizationServer: "https://id.example.test#fragment", Scopes: good.Scopes},
		{ResourceID: good.ResourceID, AuthorizationServer: good.AuthorizationServer},
		{ResourceID: good.ResourceID, AuthorizationServer: good.AuthorizationServer, Scopes: []string{"files:read", "files:read"}},
		{ResourceID: good.ResourceID, AuthorizationServer: good.AuthorizationServer,
			Scopes: []string{"files:read"}, StepUpScopes: []string{"files:read"}},
		{ResourceID: good.ResourceID, AuthorizationServer: good.AuthorizationServer,
			Scopes: []string{"files:read"}, StepUpScopes: []string{"devices:manage", "devices:manage"}},
		{ResourceID: good.ResourceID, AuthorizationServer: good.AuthorizationServer,
			Scopes: []string{"files:read"}, StepUpScopes: []string{"run:shell\r\nAttack:1"}},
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
		{http.MethodPost, WellKnownPath + "/mcp", http.StatusMethodNotAllowed},
		{http.MethodGet, WellKnownPath, http.StatusNotFound},
		{http.MethodGet, "/mcp", http.StatusNotFound},
		{http.MethodHead, WellKnownPath + "/mcp", http.StatusOK},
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

func TestInsufficientScopeRequiresConfiguredScope(t *testing.T) {
	e := fixture(t)
	for _, scope := range []string{"files:read", "devices:list"} {
		r := httptest.NewRecorder()
		if err := e.WriteInsufficientScope(r, scope); err != nil {
			t.Fatal(err)
		}
		if r.Code != http.StatusForbidden ||
			!strings.Contains(r.Header().Get("WWW-Authenticate"), "error=\"insufficient_scope\"") ||
			!strings.Contains(r.Header().Get("WWW-Authenticate"), "scope=\""+scope+"\"") ||
			r.Header().Get("Cache-Control") != "no-store" || r.Body.Len() != 0 {
			t.Fatalf("invalid RFC 6750 response: %d %v", r.Code, r.Header())
		}
	}
	for _, scope := range []string{"shell:run", "files:read\r\nInjected: 1"} {
		r := httptest.NewRecorder()
		if err := e.WriteInsufficientScope(r, scope); err == nil {
			t.Fatal("unconfigured scope accepted")
		}
		if r.Code != http.StatusOK || r.Header().Get("WWW-Authenticate") != "" {
			t.Fatal("failed guard changed response")
		}
	}
}

func TestStepUpScopeIsChallengeOnly(t *testing.T) {
	e := fixture(t)
	var data document
	if err := json.Unmarshal(e.body, &data); err != nil {
		t.Fatal(err)
	}
	if len(data.ScopesSupported) != 1 || data.ScopesSupported[0] != "devices:list" {
		t.Fatalf("initial discovery leaked elevated scopes: %v", data.ScopesSupported)
	}
	for _, stepup := range []string{"files:read", "devices:manage"} {
		t.Run(stepup, func(t *testing.T) {
			rec := httptest.NewRecorder()
			if err := e.WriteUnauthorized(rec, stepup); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusUnauthorized ||
				!strings.Contains(rec.Header().Get("WWW-Authenticate"), `scope="`+stepup+`"`) {
				t.Fatalf("step-up challenge not scoped correctly: %d %v", rec.Code, rec.Header())
			}
		})
	}
}

func TestConstructorDefensivelyCopiesScopes(t *testing.T) {
	scopes := []string{"devices:list"}
	stepup := []string{"files:read"}
	e, err := New(Config{ResourceID: "https://mcp.example.test", AuthorizationServer: "https://id.example.test", Scopes: scopes, StepUpScopes: stepup})
	if err != nil {
		t.Fatal(err)
	}
	scopes[0] = "shell:run"
	stepup[0] = "shell:run"
	rec := httptest.NewRecorder()
	if err := e.WriteUnauthorized(rec, "shell:run"); err == nil {
		t.Fatal("caller mutated endpoint scope policy")
	}
	if !strings.Contains(string(e.body), "devices:list") || strings.Contains(string(e.body), "files:read") {
		t.Fatal("caller mutation changed serialized metadata")
	}
}

// A protected resource at /mcp must not advertise a document whose resource
// identifier names only the origin: RFC 9728 clients reject that mismatch.
func TestEndpointPathBindingAndRootCompatibility(t *testing.T) {
	cases := []struct {
		resource     string
		metadataPath string
	}{
		{"https://mcp.example.test", WellKnownPath},
		{"https://mcp.example.test/mcp", WellKnownPath + "/mcp"},
		{"https://mcp.example.test/public/mcp", WellKnownPath + "/public/mcp"},
	}
	for _, tc := range cases {
		t.Run(tc.resource, func(t *testing.T) {
			e, err := New(Config{
				ResourceID:          tc.resource,
				AuthorizationServer: "https://id.example.test",
				Scopes:              []string{"files:read"},
			})
			if err != nil {
				t.Fatal(err)
			}
			if e.metadataURL != "https://mcp.example.test"+tc.metadataPath {
				t.Fatalf("unexpected discovery URL %q", e.metadataURL)
			}
			r := httptest.NewRecorder()
			e.ServeHTTP(r, httptest.NewRequest(http.MethodGet, tc.metadataPath, nil))
			if r.Code != http.StatusOK {
				t.Fatalf("discovery status: %d", r.Code)
			}
			var document struct {
				Resource string `json:"resource"`
			}
			if err := json.Unmarshal(r.Body.Bytes(), &document); err != nil {
				t.Fatal(err)
			}
			if document.Resource != tc.resource {
				t.Fatalf("resource mismatch %q != %q", document.Resource, tc.resource)
			}
			denied := httptest.NewRecorder()
			if err := e.WriteUnauthorized(denied, "files:read"); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(denied.Header().Get("WWW-Authenticate"), `resource_metadata="`+e.metadataURL+`"`) {
				t.Errorf("wrong challenge URL %q", denied.Header().Get("WWW-Authenticate"))
			}
		})
	}
}
