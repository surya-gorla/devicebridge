package gateway

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func call(t *testing.T, payload string) (int, map[string]any) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/mcp", strings.NewReader(payload))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	w := httptest.NewRecorder()
	NewHandler().ServeHTTP(w, r)
	var v map[string]any
	if w.Code == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
	}
	return w.Code, v
}
func TestInitialize(t *testing.T) {
	code, v := call(t, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if code != 200 || v["result"] == nil {
		t.Fatalf("code=%d, result=%v", code, v)
	}
}
func TestListAndCall(t *testing.T) {
	for _, p := range []string{
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"devicebridge_status","arguments":{}}}`,
	} {
		code, v := call(t, p)
		if code != 200 || v["result"] == nil {
			t.Fatalf("code=%d, result=%v", code, v)
		}
	}
}
func TestUnknownTool(t *testing.T) {
	code, v := call(t, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"run_shell"}}`)
	if code != 200 || v["error"] == nil {
		t.Fatalf("expected rejection, got %d %v", code, v)
	}
}
func TestOversizedBody(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/mcp", strings.NewReader(strings.Repeat("x", maxBody+1)))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json, text/event-stream")
	w := httptest.NewRecorder()
	NewHandler().ServeHTTP(w, r)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d", w.Code)
	}
}
func TestReadiness(t *testing.T) {
	w := httptest.NewRecorder()
	NewHandler().ServeHTTP(w, httptest.NewRequest("GET", "/readyz", nil))
	if w.Code != 200 {
		t.Fatalf("got %d", w.Code)
	}
}

func TestLegacyTransportSecurity(t *testing.T) {
	tests := []struct {
		name        string
		contentType string
		accept      string
		origin      string
		version     string
		payload     string
		want        int
	}{
		{"bad content type", "text/plain;application/json", "application/json, text/event-stream", "", "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, 415},
		{"no accept", "application/json", "", "", "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, 406},
		{"evil origin", "application/json", "application/json, text/event-stream", "http://evil.test", "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, 403},
		{"bad version", "application/json", "application/json, text/event-stream", "", "2026-07-28", `{"jsonrpc":"2.0","id":1,"method":"ping"}`, 400},
		{"malformed json", "application/json", "application/json, text/event-stream", "", "", `{"jsonrpc":`, 400},
		{"bad id", "application/json", "application/json, text/event-stream", "", "", `{"jsonrpc":"2.0","id":true,"method":"ping"}`, 400},
		{"null id valid", "application/json", "application/json, text/event-stream", "", "", `{"jsonrpc":"2.0","id":null,"method":"ping"}`, 200},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/mcp", strings.NewReader(tc.payload))
			req.Header.Set("Content-Type", tc.contentType)
			if tc.accept != "" {
				req.Header.Set("Accept", tc.accept)
			}
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			if tc.version != "" {
				req.Header.Set("MCP-Protocol-Version", tc.version)
			}
			rec := httptest.NewRecorder()
			NewHandler().ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status=%d want=%d body=%s", rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}
