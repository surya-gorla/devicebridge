package resourceauth

import (
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAuthenticateKeepsToolScopesSeparate(t *testing.T) {
	h := newTestHarness(t)
	g := newTestHTTPGuard(t, h)
	if g.ResourceID() != testResourceURL || (*HTTPGuard)(nil).ResourceID() != "" {
		t.Fatal("resource audience was not preserved")
	}
	var observed string
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, ok := PrincipalFromContext(r.Context())
		if !ok {
			t.Fatal("verified principal missing")
		}
		observed = ""
		for _, scope := range []string{"devices:list", "files:read", "devices:manage"} {
			if p.HasScope(scope, h.now) {
				observed += scope + " "
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})
	handler, err := g.Authenticate(next)
	if err != nil {
		t.Fatal(err)
	}
	for _, scope := range []string{"devices:list", "files:read", "devices:manage"} {
		r := httptest.NewRequest(http.MethodPost, testResourceURL, nil)
		r.Header.Set("Authorization", "Bearer "+signHTTPClaims(t, h, scope, nil))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusNoContent || observed != scope+" " {
			t.Fatalf("scope changed at authentication: status=%d observed=%q", w.Code, observed)
		}
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, testResourceURL, nil))
	if w.Code != http.StatusUnauthorized || !strings.Contains(w.Header().Get("WWW-Authenticate"), `scope="devices:list"`) {
		t.Fatal("anonymous request lacks configured discovery challenge")
	}
	if _, err := g.Authenticate(nil); err == nil {
		t.Fatal("nil handler accepted")
	}
	if _, err := (*HTTPGuard)(nil).Authenticate(next); err == nil {
		t.Fatal("nil guard accepted")
	}

	listingOnly, err := NewHTTPGuard(HTTPGuardConfig{
		ResourceID: testResourceURL, Issuer: testIssuer,
		Keys:   map[string]*rsa.PublicKey{testKeyID: &h.private.PublicKey},
		Scopes: []string{"devices:list"}, Clock: func() time.Time { return h.now },
	})
	if err != nil {
		t.Fatal(err)
	}
	limited, err := listingOnly.Authenticate(next)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, testResourceURL, nil)
	r.Header.Set("Authorization", "Bearer "+signHTTPClaims(t, h, "files:read", nil))
	w = httptest.NewRecorder()
	limited.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden {
		t.Fatal("unconfigured recognized scope accepted")
	}
	r.Header.Set("Authorization", "Bearer "+signHTTPClaims(t, h, "devices:list files:read devices:manage", nil))
	w = httptest.NewRecorder()
	limited.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent || observed != "devices:list " {
		t.Fatal("unconfigured authority leaked through a mixed-scope token")
	}
}
