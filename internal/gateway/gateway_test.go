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
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(payload))
	r.Header.Set("Content-Type", "application/json")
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
	r := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(strings.Repeat("x", maxBody+1)))
	r.Header.Set("Content-Type", "application/json")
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
