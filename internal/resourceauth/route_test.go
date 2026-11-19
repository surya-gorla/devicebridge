package resourceauth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestManagementRouteRetainsResourceAudienceAndHTTPBoundary(t *testing.T) {
	h := newTestHarness(t)
	guard := newTestHTTPGuard(t, h)
	called := 0
	route := "/owner/enrollment/approve"
	protected, err := guard.ProtectRoute("devices:manage", route, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		principal, ok := PrincipalFromContext(r.Context())
		if !ok || !principal.HasScope("devices:manage", h.now) || r.URL.Path != route {
			t.Error("incorrect principal or rewritten request")
		}
		called++
		w.WriteHeader(http.StatusNoContent)
	}))
	if err != nil {
		t.Fatal(err)
	}
	valid := signHTTPClaims(t, h, "devices:manage", nil)
	for _, test := range []struct {
		name, target, token, origin string
		duplicate                   bool
		status                      int
	}{
		{"valid", "https://mcp.example.test" + route, valid, "", false, 204},
		{"wrong route", testResourceURL, valid, "", false, 404},
		{"query", "https://mcp.example.test" + route + "?x=1", valid, "", false, 404},
		{"foreign host", "https://elsewhere.test" + route, valid, "", false, 404},
		{"anonymous", "https://mcp.example.test" + route, "", "", false, 401},
		{"duplicate header", "https://mcp.example.test" + route, valid, "", true, 401},
		{"foreign origin", "https://mcp.example.test" + route, valid, "https://attacker.test", false, 403},
		{"read scope", "https://mcp.example.test" + route, signHTTPClaims(t, h, "files:read", nil), "", false, 403},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodPost, test.target, nil)
			if test.token != "" {
				request.Header.Set("Authorization", "Bearer "+test.token)
			}
			if test.duplicate {
				request.Header.Add("Authorization", "Bearer "+test.token)
			}
			if test.origin != "" {
				request.Header.Set("Origin", test.origin)
			}
			out := httptest.NewRecorder()
			protected.ServeHTTP(out, request)
			if out.Code != test.status {
				t.Fatalf("status %d, want %d", out.Code, test.status)
			}
			if test.status == 401 && !strings.Contains(out.Header().Get("WWW-Authenticate"), "oauth-protected-resource/mcp") {
				t.Fatal("challenge changed protected resource")
			}
		})
	}
	if called != 1 {
		t.Fatalf("unauthorized handler calls: %d", called)
	}
	for _, route := range []string{"", "//owner", "relative", "/owner/../mcp", "/owner%2fmcp", "/owner?x", "/owner#x", "/owner\\mcp"} {
		if _, err := guard.ProtectRoute("devices:manage", route, http.NotFoundHandler()); err == nil {
			t.Fatalf("accepted ambiguous route %q", route)
		}
	}
}
