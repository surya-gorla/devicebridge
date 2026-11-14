package demorpc_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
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
	"github.com/surya-gorla/devicebridge/internal/opauth"
)

const testDeviceToken = "devicebridge-demo-test-device-token-32-characters"
const testMCPToken = "devicebridge-demo-test-mcp-token-32-characters"

type authorizedTransport struct{ base http.RoundTripper }

func (t authorizedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	copy := req.Clone(req.Context())
	copy.Header.Set("Authorization", "Bearer "+testMCPToken)
	return t.base.RoundTrip(copy)
}

type harness struct {
	b        *demorpc.Broker
	ts       *httptest.Server
	fixture  string
	signer   *opauth.Signer
	verifier *opauth.Verifier
	private  ed25519.PrivateKey
	identity opauth.Identity
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	b, err := demorpc.NewBroker(testDeviceToken)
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
	identity, err := demodevice.DemoIdentity(fixture)
	if err != nil {
		t.Fatal(err)
	}
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := opauth.NewSigner(private, identity)
	if err != nil {
		t.Fatal(err)
	}
	stateDir, err := os.MkdirTemp(t.TempDir(), "private-device-state-")
	if err != nil {
		t.Fatal(err)
	}
	state, err := opauth.OpenBoltReplayStore(filepath.Join(stateDir, "permissions.db"), pub, identity)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = state.Close() })
	verifier, err := opauth.NewDurableVerifier(pub, identity, nil, state)
	if err != nil {
		t.Fatal(err)
	}
	return &harness{b: b, ts: ts, fixture: fixture, signer: signer, verifier: verifier, private: private, identity: identity}
}
func (h *harness) grant(t *testing.T, operation, path string) string {
	t.Helper()
	token, err := h.signer.Issue(operation, path, time.Now(), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return token
}
func (h *harness) client(t *testing.T) *mcp.ClientSession {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "devicebridge-authorized-demo-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             h.ts.URL + "/mcp",
		HTTPClient:           &http.Client{Transport: authorizedTransport{base: http.DefaultTransport}},
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}
func (h *harness) startDevice(t *testing.T) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = demodevice.Run(ctx, strings.Replace(h.ts.URL, "http://", "ws://", 1)+"/devices/connect", testDeviceToken, h.fixture, h.verifier)
	}()
	deadline := time.Now().Add(4 * time.Second)
	for !h.b.Connected() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !h.b.Connected() {
		cancel()
		t.Fatal("synthetic device failed to connect")
	}
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("synthetic agent did not stop")
		}
	})
	return cancel
}
func call(ctx context.Context, client *mcp.ClientSession, name, path, grant string) (*mcp.CallToolResult, error) {
	return client.CallTool(ctx, &mcp.CallToolParams{
		Name: name, Arguments: map[string]any{"path": path, "approval": grant},
	})
}
func assertDenied(t *testing.T, result *mcp.CallToolResult, err error) {
	t.Helper()
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("operation should return a tool denial, result=%+v err=%v", result, err)
	}
}

func TestOfficialSDKOwnerSignedReadAndList(t *testing.T) {
	h := newHarness(t)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("PRIVATE_OUTSIDE"), 0600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(h.fixture, "escape")); err != nil {
			t.Fatal(err)
		}
	}
	cancelDevice := h.startDevice(t)
	client := h.client(t)
	if p := client.InitializeResult().ProtocolVersion; p != "2026-07-28" {
		t.Fatalf("MCP version=%q", p)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tools, err := client.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 3 {
		t.Fatalf("tools=%+v err=%v", tools, err)
	}
	read, err := call(ctx, client, "read_text_file", "hello.txt", h.grant(t, "read", "hello.txt"))
	if err != nil || read.IsError {
		t.Fatalf("authorized read failed: %+v error=%v", read, err)
	}
	content := read.StructuredContent.(map[string]any)["content"]
	if !strings.Contains(content.(string), "synthetic DeviceBridge computer") {
		t.Fatalf("unexpected file: %#v", content)
	}
	list, err := call(ctx, client, "list_directory", ".", h.grant(t, "list", "."))
	if err != nil || list.IsError {
		t.Fatalf("authorized list failed: %+v error=%v", list, err)
	}
	found := false
	for _, item := range list.StructuredContent.(map[string]any)["entries"].([]any) {
		if item.(map[string]any)["name"] == "hello.txt" {
			found = true
		}
	}
	if !found {
		t.Fatal("synthetic file not listed")
	}
	// Without an owner grant, even an otherwise valid read must be rejected.
	noGrant, err := call(ctx, client, "read_text_file", "hello.txt", "")
	assertDenied(t, noGrant, err)

	wrongPath := h.grant(t, "read", "hello.txt")
	for _, filename := range []string{"../../secret.txt", "/etc/passwd", "missing.txt"} {
		res, err := call(ctx, client, "read_text_file", filename, wrongPath)
		assertDenied(t, res, err)
	}
	if runtime.GOOS != "windows" {
		res, err := call(ctx, client, "read_text_file", "escape", h.grant(t, "read", "escape"))
		assertDenied(t, res, err)
	}
	_, err = client.CallTool(ctx, &mcp.CallToolParams{Name: "run_shell", Arguments: map[string]any{"command": "ls"}})
	if err == nil {
		t.Fatal("unimplemented shell command accepted")
	}

	cancelDevice()
	until := time.Now().Add(2 * time.Second)
	for h.b.Connected() && time.Now().Before(until) {
		time.Sleep(10 * time.Millisecond)
	}
	if h.b.Connected() {
		t.Fatal("lost broker cleanup after disconnect")
	}
	offline, err := call(ctx, client, "read_text_file", "hello.txt", h.grant(t, "read", "hello.txt"))
	assertDenied(t, offline, err)
}

func TestSameSignedGrantCannotBeReplayedAndRevocationFailsClosed(t *testing.T) {
	h := newHarness(t)
	h.startDevice(t)
	client := h.client(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	once := h.grant(t, "read", "hello.txt")
	first, err := call(ctx, client, "read_text_file", "hello.txt", once)
	if err != nil || first.IsError {
		t.Fatalf("first call denied: %+v err=%v", first, err)
	}
	replay, err := call(ctx, client, "read_text_file", "hello.txt", once)
	assertDenied(t, replay, err)
	if err := h.verifier.Revoke(); err != nil {
		t.Fatal(err)
	}
	revoked, err := call(ctx, client, "read_text_file", "hello.txt", h.grant(t, "read", "hello.txt"))
	assertDenied(t, revoked, err)
}

func TestDeviceDeniesWrongTenantOwnerWorkspaceOrKey(t *testing.T) {
	h := newHarness(t)
	h.startDevice(t)
	client := h.client(t)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	for _, tc := range []struct {
		name   string
		change func(*opauth.Identity)
	}{
		{"tenant", func(i *opauth.Identity) { i.Tenant = "other-tenant" }},
		{"owner", func(i *opauth.Identity) { i.Owner = "other-owner" }},
		{"workspace", func(i *opauth.Identity) { i.Workspace = "other-workspace" }},
		{"device", func(i *opauth.Identity) { i.Device = "other-device" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := h.identity
			tc.change(&id)
			signer, err := opauth.NewSigner(h.private, id)
			if err != nil {
				t.Fatal(err)
			}
			token, err := signer.Issue("read", "hello.txt", time.Now(), 30*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			result, err := call(ctx, client, "read_text_file", "hello.txt", token)
			assertDenied(t, result, err)
		})
	}
	_, otherPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := opauth.NewSigner(otherPrivate, h.identity)
	if err != nil {
		t.Fatal(err)
	}
	forged, err := signer.Issue("read", "hello.txt", time.Now(), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	result, err := call(ctx, client, "read_text_file", "hello.txt", forged)
	assertDenied(t, result, err)
}

func TestOfflineDeviceStillNeedsOwnerGrant(t *testing.T) {
	h := newHarness(t)
	client := h.client(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	result, err := call(ctx, client, "list_directory", ".", h.grant(t, "list", "."))
	assertDenied(t, result, err)
}

func TestSimulatedConnectionHandshakeSecurity(t *testing.T) {
	h := newHarness(t)
	h.startDevice(t)
	wsURL := strings.Replace(h.ts.URL, "http://", "ws://", 1) + "/devices/connect"
	for _, tc := range []struct {
		token, id, origin string
		want              int
	}{
		{"", demorpc.DeviceID, "", 401},
		{"bad-device-credential", demorpc.DeviceID, "", 401},
		{testDeviceToken, "other-device", "", 400},
		{testDeviceToken, demorpc.DeviceID, "", 409},
		{testDeviceToken, demorpc.DeviceID, "http://evil.example", 403},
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
			t.Fatalf("handshake status=%v err=%v; expected %d", resp, err, tc.want)
		}
	}
}
func TestBrokerDoesNotShareClientAndDeviceCredentials(t *testing.T) {
	b, err := demorpc.NewBroker(testDeviceToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Handler(testDeviceToken); err == nil {
		t.Fatal("same token for two roles accepted")
	}
	handler, err := b.Handler(testMCPToken)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(handler)
	defer ts.Close()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testDeviceToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("device token used at MCP: status=%d", resp.StatusCode)
	}
	header := http.Header{}
	header.Set("Authorization", "Bearer "+testMCPToken)
	header.Set("X-Device-ID", demorpc.DeviceID)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	url := strings.Replace(ts.URL, "http://", "ws://", 1) + "/devices/connect"
	conn, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: header})
	if conn != nil {
		conn.CloseNow()
	}
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("MCP token accepted as device: resp=%v err=%v", resp, err)
	}
}

func TestTwentyFourParallelReadsEachUseDistinctSignedPermit(t *testing.T) {
	h := newHarness(t)
	h.startDevice(t)
	client := h.client(t)
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	const count = 24
	var wg sync.WaitGroup
	errCh := make(chan error, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			token, err := h.signer.Issue("read", "hello.txt", time.Now(), 30*time.Second)
			if err != nil {
				errCh <- err
				return
			}
			res, err := call(ctx, client, "read_text_file", "hello.txt", token)
			if err != nil {
				errCh <- err
				return
			}
			if res == nil || res.IsError {
				errCh <- errors.New("unexpected tool failure")
				return
			}
			result, ok := res.StructuredContent.(map[string]any)
			if !ok || result["bytes"] != float64(46) {
				errCh <- fmt.Errorf("mismatched result: %#v", res.StructuredContent)
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}
}
