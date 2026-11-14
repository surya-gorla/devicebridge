package demorpc_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
)

const testToken = "devicebridge-demo-integration-device-token-32-plus"
const testMCPToken = "devicebridge-demo-integration-mcp-token-32-plus"

type authorizedTransport struct{ base http.RoundTripper }

func (t authorizedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	r.Header.Set("Authorization", "Bearer "+testMCPToken)
	return t.base.RoundTrip(r)
}

func newHarness(t *testing.T) (*demorpc.Broker, *httptest.Server, string) {
	t.Helper()
	b, err := demorpc.NewBroker(testToken)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := b.Handler(testMCPToken)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)
	fixture, err := demodevice.CreateFixture()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(fixture) })
	return b, ts, fixture
}

func connectOfficialClient(t *testing.T, ts *httptest.Server) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "devicebridge-demo-client", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           &http.Client{Transport: authorizedTransport{base: http.DefaultTransport}},
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func startDemoDevice(t *testing.T, b *demorpc.Broker, ts *httptest.Server, fixture string) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = demodevice.Run(ctx, strings.Replace(ts.URL, "http://", "ws://", 1)+"/devices/connect", testToken, fixture)
	}()
	deadline := time.Now().Add(4 * time.Second)
	for !b.Connected() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !b.Connected() {
		cancel()
		t.Fatal("synthetic device did not connect")
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("demo agent did not exit")
		}
	})
	return cancel
}

func TestRealSDKToSeparateSyntheticDeviceReadAndDeny(t *testing.T) {
	b, ts, fixture := newHarness(t)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "sensitive.txt"), []byte("SECRET_MUST_NOT_RETURN"), 0600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(outside, "sensitive.txt"), filepath.Join(fixture, "escape")); err != nil {
			t.Fatal(err)
		}
	}
	cancelDevice := startDemoDevice(t, b, ts, fixture)
	session := connectOfficialClient(t, ts)
	if p := session.InitializeResult().ProtocolVersion; p != "2026-07-28" {
		t.Fatalf("wrong protocol %q", p)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	tools, err := session.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 3 {
		t.Fatalf("tools=%+v err=%v", tools, err)
	}
	read, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "read_text_file", Arguments: map[string]any{"path": "hello.txt"},
	})
	if err != nil || read.IsError {
		t.Fatalf("read failed: %+v err=%v", read, err)
	}
	got := read.StructuredContent.(map[string]any)["content"].(string)
	if !strings.Contains(got, "synthetic DeviceBridge computer") {
		t.Fatalf("unexpected content %q", got)
	}
	list, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "list_directory", Arguments: map[string]any{"path": "."},
	})
	if err != nil || list.IsError {
		t.Fatalf("list failed %+v err=%v", list, err)
	}
	entries := list.StructuredContent.(map[string]any)["entries"].([]any)
	found := false
	for _, entry := range entries {
		if entry.(map[string]any)["name"] == "hello.txt" {
			found = true
		}
	}
	if !found {
		t.Fatal("synthetic file not listed")
	}

	for _, path := range []string{"../../sensitive.txt", "/etc/passwd", "escape", "missing.txt"} {
		if path == "escape" && runtime.GOOS == "windows" {
			continue
		}
		result, err := session.CallTool(ctx, &mcp.CallToolParams{
			Name: "read_text_file", Arguments: map[string]any{"path": path},
		})
		if err != nil || !result.IsError {
			t.Errorf("unauthorized %q should be a tool error: res=%+v err=%v", path, result, err)
		}
		for _, c := range result.Content {
			if text, ok := c.(*mcp.TextContent); ok && strings.Contains(text.Text, "SECRET_MUST_NOT_RETURN") {
				t.Fatalf("sensitive file leaked from %q", path)
			}
		}
	}
	_, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "run_shell", Arguments: map[string]any{"command": "rm"}})
	if err == nil {
		t.Fatal("unimplemented shell tool accepted")
	}

	cancelDevice()
	deadline := time.Now().Add(3 * time.Second)
	for b.Connected() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if b.Connected() {
		t.Fatal("broker failed to close stale device session")
	}
	offline, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "read_text_file", Arguments: map[string]any{"path": "hello.txt"},
	})
	if err != nil || !offline.IsError {
		t.Fatalf("offline operation unexpectedly succeeded: res=%+v err=%v", offline, err)
	}
}

func TestCallsReturnBoundedErrorsWhenOffline(t *testing.T) {
	_, ts, _ := newHarness(t)
	session := connectOfficialClient(t, ts)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "list_directory", Arguments: map[string]any{"path": "."}})
	if err != nil || !res.IsError {
		t.Fatalf("offline call: res=%+v err=%v", res, err)
	}
}

func TestSyntheticDeviceHandshakeFailures(t *testing.T) {
	b, ts, fixture := newHarness(t)
	startDemoDevice(t, b, ts, fixture)
	wsURL := strings.Replace(ts.URL, "http://", "ws://", 1) + "/devices/connect"
	for _, tc := range []struct {
		token, id, origin string
		want              int
	}{
		{"", demorpc.DeviceID, "", 401},
		{"wrong-token", demorpc.DeviceID, "", 401},
		{testToken, "other-device", "", 400},
		{testToken, demorpc.DeviceID, "", 409},
		{testToken, demorpc.DeviceID, "http://evil.example", 403},
	} {
		header := http.Header{}
		if tc.token != "" {
			header.Set("Authorization", "Bearer "+tc.token)
		}
		header.Set("X-Device-ID", tc.id)
		if tc.origin != "" {
			header.Set("Origin", tc.origin)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		conn, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: header})
		cancel()
		if conn != nil {
			conn.CloseNow()
		}
		if err == nil || resp == nil || resp.StatusCode != tc.want {
			t.Fatalf("token=%q id=%q origin=%q: got status=%v err=%v; want=%d", tc.token, tc.id, tc.origin, resp, err, tc.want)
		}
	}
}

func TestInvalidBrokerConfiguration(t *testing.T) {
	if _, err := demorpc.NewBroker("short"); err == nil {
		t.Fatal("short demo token allowed")
	}
}

func TestConcurrentSyntheticReadsKeepOperationResponsesSeparate(t *testing.T) {
	b, ts, fixture := newHarness(t)
	startDemoDevice(t, b, ts, fixture)
	session := connectOfficialClient(t, ts)
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	const count = 24
	var wg sync.WaitGroup
	errs := make(chan error, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := session.CallTool(ctx, &mcp.CallToolParams{
				Name: "read_text_file", Arguments: map[string]any{"path": "hello.txt"},
			})
			if err != nil {
				errs <- err
				return
			}
			if res.IsError {
				errs <- fmt.Errorf("synthetic request unexpectedly returned tool error")
				return
			}
			result, ok := res.StructuredContent.(map[string]any)
			if !ok || result["bytes"] != float64(46) {
				errs <- fmt.Errorf("invalid correlated result: %#v", res.StructuredContent)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestMCPAndDeviceTokensCannotBeInterchanged(t *testing.T) {
	b, err := demorpc.NewBroker(testToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Handler(testToken); err == nil {
		t.Fatal("same credential accepted for both trust roles")
	}
	handler, err := b.Handler(testMCPToken)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(handler)
	defer ts.Close()

	request, err := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+testToken)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("device token authorized as MCP client: %d", response.StatusCode)
	}

	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+testMCPToken)
	headers.Set("X-Device-ID", demorpc.DeviceID)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	wsURL := strings.Replace(ts.URL, "http://", "ws://", 1) + "/devices/connect"
	conn, response, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: headers})
	if conn != nil {
		conn.CloseNow()
	}
	if err == nil || response == nil || response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("MCP token authorized as device: resp=%v err=%v", response, err)
	}
}
