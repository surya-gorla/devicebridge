package mcplocal

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/agent"
)

const testSecret = "test-mcp-local-dev-token-32-bytes-minimum"

type bearerTransport struct {
	base http.RoundTripper
}

func (t bearerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	clone := req.Clone(req.Context())
	clone.Header.Set("Authorization", "Bearer "+testSecret)
	return t.base.RoundTrip(clone)
}

func setupLocalSDK(t *testing.T) (string, *mcp.ClientSession, string) {
	t.Helper()
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "allowed.txt"), []byte("safe fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	files, err := agent.OpenFiles(root, agent.DefaultMaxReadBytes, agent.DefaultMaxEntries)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = files.Close() })
	handler, err := NewHandler(files, testSecret)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	client := mcp.NewClient(&mcp.Implementation{Name: "devicebridge-local-test", Version: "1"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             server.URL + "/mcp",
		DisableStandaloneSSE: true,
		HTTPClient:           &http.Client{Transport: bearerTransport{base: http.DefaultTransport}},
	}, nil)
	if err != nil {
		t.Fatalf("official MCP client failed to connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return server.URL, session, root
}

func TestOfficialSDKModernMCPAndReadOnlyWorkflow(t *testing.T) {
	_, session, _ := setupLocalSDK(t)
	init := session.InitializeResult()
	if init == nil || init.ProtocolVersion != "2026-07-28" {
		t.Fatalf("unexpected negotiated MCP revision: %+v", init)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	found := make(map[string]bool)
	for _, tool := range tools.Tools {
		found[tool.Name] = true
	}
	if len(found) != 3 || !found["devicebridge_status"] || !found["list_directory"] || !found["read_text_file"] {
		t.Fatalf("unexpected offered tools: %v", found)
	}

	dirResult, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "list_directory", Arguments: map[string]any{"path": "."},
	})
	if err != nil || dirResult.IsError {
		t.Fatalf("directory tool call failed: result=%+v error=%v", dirResult, err)
	}
	entries := dirResult.StructuredContent.(map[string]any)["entries"].([]any)
	if len(entries) != 1 || entries[0].(map[string]any)["name"] != "allowed.txt" {
		t.Fatalf("unexpected directory contents: %#v", entries)
	}

	readResult, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "read_text_file", Arguments: map[string]any{"path": "allowed.txt"},
	})
	if err != nil || readResult.IsError {
		t.Fatalf("read tool call failed: result=%+v error=%v", readResult, err)
	}
	content := readResult.StructuredContent.(map[string]any)["content"]
	if content != "safe fixture\n" {
		t.Fatalf("unexpected file content: %#v", content)
	}

	status, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "devicebridge_status", Arguments: map[string]any{}})
	if err != nil || status.IsError {
		t.Fatalf("status tool failed: result=%+v err=%v", status, err)
	}
	if status.StructuredContent.(map[string]any)["access"] != "local-only, read-only" {
		t.Fatalf("status claimed incorrect access: %+v", status)
	}
}

func TestReadToolDeniesOutsideWorkspaceAndDangerousTypes(t *testing.T) {
	_, session, root := setupLocalSDK(t)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("PRIVATE_DATA_NEVER_RETURN"), 0600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "shortcut")); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "large.txt"), bytes.Repeat([]byte("x"), int(agent.DefaultMaxReadBytes)+1), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "binary.dat"), []byte{0xff, 0xfe, 0xfd}, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	paths := []string{"../secret.txt", "/etc/passwd", "large.txt", "binary.dat", ""}
	if runtime.GOOS != "windows" {
		paths = append(paths, "shortcut")
	}
	for _, name := range paths {
		t.Run(strings.ReplaceAll(name, "/", "_"), func(t *testing.T) {
			res, err := session.CallTool(ctx, &mcp.CallToolParams{
				Name: "read_text_file", Arguments: map[string]any{"path": name},
			})
			if err != nil {
				t.Fatalf("tool call should return bounded tool error, got protocol error %v", err)
			}
			if !res.IsError {
				t.Fatalf("unsafe path unexpectedly accepted: %q result=%+v", name, res)
			}
			for _, c := range res.Content {
				if text, ok := c.(*mcp.TextContent); ok && strings.Contains(text.Text, "PRIVATE_DATA_NEVER_RETURN") {
					t.Fatal("secret leaked into tool output")
				}
			}
		})
	}
}

func TestHTTPHostOriginAndOversizeSafety(t *testing.T) {
	root := t.TempDir()
	f, err := agent.OpenFiles(root, agent.DefaultMaxReadBytes, agent.DefaultMaxEntries)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	handler, err := NewHandler(f, testSecret)
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name, host, origin string
		want               int
	}{
		{"bad-host", "evil.example:8082", "", http.StatusForbidden},
		{"bad-origin", "127.0.0.1:8082", "http://evil.example", http.StatusForbidden},
		{"wrong-port", "127.0.0.1:8082", "http://127.0.0.1:9999", http.StatusForbidden},
		{"null-origin", "127.0.0.1:8082", "null", http.StatusForbidden},
		{"same-origin", "127.0.0.1:8082", "http://127.0.0.1:8082", http.StatusOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8082/readyz", nil)
			req.Host = tc.host
			if tc.origin != "" {
				req.Header.Set("Origin", tc.origin)
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("status %d want %d", rec.Code, tc.want)
			}
		})
	}
}

func TestNilWorkspaceCannotStart(t *testing.T) {
	if h, err := NewHandler(nil, testSecret); err == nil || h != nil {
		t.Fatalf("nil workspace accepted: %v", err)
	}
}

func TestDevelopmentTokenDeniedByDefault(t *testing.T) {
	root := t.TempDir()
	files, err := agent.OpenFiles(root, agent.DefaultMaxReadBytes, agent.DefaultMaxEntries)
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	if _, err := NewHandler(files, "short"); err == nil {
		t.Fatal("weak token accepted")
	}
	handler, err := NewHandler(files, testSecret)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"", "Bearer invalid-development-token-00000"} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8082/mcp", strings.NewReader("{}"))
		if v != "" {
			req.Header.Set("Authorization", v)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("token rejected code=%d", rec.Code)
		}
	}
}

func TestSDKRequestSizeAndInvalidJSONTransport(t *testing.T) {
	root := t.TempDir()
	files, err := agent.OpenFiles(root, agent.DefaultMaxReadBytes, agent.DefaultMaxEntries)
	if err != nil {
		t.Fatal(err)
	}
	defer files.Close()
	handler, err := NewHandler(files, testSecret)
	if err != nil {
		t.Fatal(err)
	}
	makeRequest := func(payload string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8082/mcp", strings.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+testSecret)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("MCP-Protocol-Version", "2026-07-28")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}
	large := makeRequest(strings.Repeat("X", maxRequestBody+1))
	if large.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized request returned %d, expected 413", large.Code)
	}
	invalid := makeRequest("{invalid")
	if invalid.Code < 400 {
		t.Fatalf("invalid JSON unexpectedly accepted: status %d, body=%s", invalid.Code, invalid.Body.String())
	}
}

func TestReadToolDoesNotAcceptWritesOrCommands(t *testing.T) {
	_, session, _ := setupLocalSDK(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*4)
	defer cancel()
	for _, name := range []string{"run_shell", "write_file", "delete_file", "execute_command"} {
		_, err := session.CallTool(ctx, &mcp.CallToolParams{
			Name:      name,
			Arguments: map[string]any{"path": "allowed.txt", "command": "echo hi"},
		})
		if err == nil {
			t.Fatalf("unsafe/unimplemented tool was accepted: %s", name)
		}
	}
}

// The backend must be replaceable without reimplementing MCP. This test
// deliberately has no os.Root and no access to the test machine's files.
type mockWorkspace struct {
	readPath string
	listPath string
}

func (m *mockWorkspace) ReadFile(_ context.Context, path, approval string) ([]byte, error) {
	m.readPath = path
	if path != "demo.txt" {
		return nil, os.ErrPermission
	}
	return []byte("from a simulated remote backend"), nil
}
func (m *mockWorkspace) ListDir(_ context.Context, path, approval string) ([]agent.Entry, error) {
	m.listPath = path
	return []agent.Entry{{Name: "demo.txt"}}, nil
}

func TestMCPProtocolBackendCanBeSwappedSafely(t *testing.T) {
	if _, err := NewHandlerWithBackend(nil, testSecret); err == nil {
		t.Fatal("missing backend was accepted")
	}
	backend := &mockWorkspace{}
	handler, err := NewHandlerWithBackend(backend, testSecret)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(handler)
	defer server.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "devicebridge-backend-contract-test", Version: "1"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             server.URL + "/mcp",
		DisableStandaloneSSE: true,
		HTTPClient:           &http.Client{Transport: bearerTransport{base: http.DefaultTransport}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	read, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "read_text_file", Arguments: map[string]any{"path": "demo.txt"}})
	if err != nil || read.IsError {
		t.Fatalf("read=%+v error=%v", read, err)
	}
	if backend.readPath != "demo.txt" {
		t.Fatalf("backend did not receive read path: %q", backend.readPath)
	}
	if got := read.StructuredContent.(map[string]any)["content"]; got != "from a simulated remote backend" {
		t.Fatalf("unexpected result: %v", got)
	}
	listed, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_directory", Arguments: map[string]any{"path": "."}})
	if err != nil || listed.IsError || backend.listPath != "." {
		t.Fatalf("list=%+v error=%v", listed, err)
	}
}
