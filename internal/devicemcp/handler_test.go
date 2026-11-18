package devicemcp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/agent"
	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/oauthmeta"
	"github.com/surya-gorla/devicebridge/internal/opauth"
	"github.com/surya-gorla/devicebridge/internal/pairedlink"
	"github.com/surya-gorla/devicebridge/internal/pairing"
	"github.com/surya-gorla/devicebridge/internal/resourceauth"
)

const (
	testIssuer = "https://synthetic-identity.example.test"
	testKeyID  = "synthetic-issuer-key"
	allScopes  = "devices:list files:read devices:manage"
)

type testClock struct{ nanos atomic.Int64 }

func (c *testClock) now() time.Time          { return time.Unix(0, c.nanos.Load()).UTC() }
func (c *testClock) advance(d time.Duration) { c.nanos.Add(int64(d)) }

type harness struct {
	clock       *testClock
	key         *rsa.PrivateKey
	resource    string
	guard       *resourceauth.HTTPGuard
	handler     http.Handler
	server      *httptest.Server
	relayServer *httptest.Server
	coordinator *pairing.Coordinator
	relay       *pairedlink.Server
	owner       pairing.VerifiedOwner
	device      pairing.Device
	deviceKey   ed25519.PrivateKey
	fixture     string
	signer      *opauth.Signer
	verifier    *opauth.Verifier
	state       *opauth.BoltReplayStore
}

func privateDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp(t.TempDir(), "private-state-")
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func newHarness(t *testing.T, startDevice bool, configure ...func(*harness, *Config)) *harness {
	t.Helper()
	h := &harness{clock: &testClock{}}
	h.clock.nanos.Store(time.Now().UTC().Truncate(time.Second).UnixNano())
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	h.key = key
	h.server = httptest.NewUnstartedServer(nil)
	t.Cleanup(h.server.Close)
	h.resource = "https://" + h.server.Listener.Addr().String() + "/mcp"
	h.guard, err = resourceauth.NewHTTPGuard(resourceauth.HTTPGuardConfig{
		ResourceID: h.resource, Issuer: testIssuer,
		Keys:   map[string]*rsa.PublicKey{testKeyID: &key.PublicKey},
		Scopes: []string{"devices:list"}, StepUpScopes: []string{"files:read", "devices:manage"}, Clock: h.clock.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	h.coordinator, err = pairing.InitializeCoordinator(filepath.Join(privateDir(t), "pairing.db"), h.clock.now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.coordinator.Close() })
	h.owner = h.authorize(t, h.sign(t, nil))
	h.device, h.deviceKey = h.enroll(t, h.owner)
	h.relay, err = pairedlink.NewServer(h.coordinator)
	if err != nil {
		t.Fatal(err)
	}
	h.relayServer = httptest.NewServer(h.relay.Handler())
	t.Cleanup(h.relayServer.Close)
	h.fixture, err = demodevice.CreateFixture()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(h.fixture) })
	identity, err := demodevice.DemoIdentityForDevice(h.fixture, h.device.Owner.Tenant, h.device.Owner.User, h.device.ID)
	if err != nil {
		t.Fatal(err)
	}
	ownerPub, ownerKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	h.signer, err = opauth.NewSigner(ownerKey, identity)
	if err != nil {
		t.Fatal(err)
	}
	h.state, err = opauth.OpenBoltReplayStore(filepath.Join(privateDir(t), "permissions.db"), ownerPub, identity)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.state.Close() })
	h.verifier, err = opauth.NewDurableVerifier(ownerPub, identity, h.clock.now, h.state)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Guard: h.guard, Coordinator: h.coordinator, Relay: h.relay, Clock: h.clock.now}
	for _, setup := range configure {
		setup(h, &cfg)
	}
	h.handler, err = NewLocalHandler(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.server.Config.Handler = h.handler
	h.server.StartTLS()
	if startDevice {
		h.startDevice(t)
	}
	return h
}

func (h *harness) sign(t *testing.T, mutations map[string]any) string {
	t.Helper()
	now := h.clock.now()
	claims := jwt.MapClaims{
		"iss": testIssuer, "aud": h.resource, "sub": "synthetic-owner", "tenant_id": "synthetic-tenant",
		"scope": allScopes, "client_id": "synthetic-mcp-client", "principal_type": "user", "jti": "synthetic-token-id",
		"iat": now.Add(-time.Minute).Unix(), "nbf": now.Add(-time.Minute).Unix(), "exp": now.Add(20 * time.Minute).Unix(),
	}
	for key, value := range mutations {
		claims[key] = value
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["typ"] = "at+jwt"
	token.Header["kid"] = testKeyID
	raw, err := token.SignedString(h.key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (h *harness) authorize(t *testing.T, token string) pairing.VerifiedOwner {
	t.Helper()
	verifier, err := resourceauth.NewVerifier(resourceauth.Config{
		Issuer: testIssuer, Audience: h.resource, Keys: map[string]*rsa.PublicKey{testKeyID: &h.key.PublicKey}, Clock: h.clock.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := pairing.AuthorizeOwner(context.Background(), token, verifier, pairing.TokenRequirements{Issuer: testIssuer, Audience: h.resource}, h.clock.now())
	if err != nil {
		t.Fatal(err)
	}
	return owner
}

func (h *harness) enroll(t *testing.T, owner pairing.VerifiedOwner) (pairing.Device, ed25519.PrivateKey) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	start, err := h.coordinator.Begin(pub, "Synthetic fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.coordinator.Approve(owner, start.UserCode, start.Fingerprint); err != nil {
		t.Fatal(err)
	}
	proof, err := pairing.EnrollmentProof(key, start.DeviceSecret, start.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	device, err := h.coordinator.Finish(start.DeviceSecret, proof)
	if err != nil {
		t.Fatal(err)
	}
	return device, key
}

func (h *harness) endpoint() string {
	return "ws" + strings.TrimPrefix(h.relayServer.URL, "http") + "/paired/connect"
}

func (h *harness) startDevice(t *testing.T) {
	t.Helper()
	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- pairedlink.RunSyntheticDevice(ctx, h.endpoint(), h.device.ID, h.fixture, h.device.Owner.Tenant, h.device.Owner.User, h.deviceKey, h.verifier)
	}()
	t.Cleanup(func() {
		stop()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("synthetic executor did not stop")
		}
	})
	waitFor(t, func() bool { return h.relay.IsConnected(h.device.ID) })
}

func waitFor(t *testing.T, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("bounded synthetic condition did not become true")
}

func (h *harness) grant(t *testing.T, operation, path string) string {
	t.Helper()
	token, err := h.signer.Issue(operation, path, h.clock.now(), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

func (h *harness) consumed(t *testing.T) int {
	t.Helper()
	n, revoked, err := h.state.State()
	if err != nil || revoked {
		t.Fatal("unexpected replay-store state")
	}
	return n
}

type bearerTransport struct {
	token atomic.Value
	base  http.RoundTripper
}

func (x *bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	copy := r.Clone(r.Context())
	copy.Header.Set("Authorization", "Bearer "+x.token.Load().(string))
	// An attacker-controlled old session header has no authority in stateless
	// mode. Including it on all test requests also exercises that boundary.
	copy.Header.Set("Mcp-Session-Id", "same-untrusted-session-for-all-clients")
	return x.base.RoundTrip(copy)
}

func (h *harness) client(t *testing.T, token string) (*mcp.ClientSession, *bearerTransport) {
	t.Helper()
	transport := &bearerTransport{base: h.server.Client().Transport}
	transport.token.Store(token)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "signed-integration-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: h.resource, DisableStandaloneSSE: true, HTTPClient: &http.Client{Transport: transport},
	}, nil)
	if err != nil {
		t.Fatalf("official MCP client failed to connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session, transport
}

func call(client *mcp.ClientSession, name string, args any) (*mcp.CallToolResult, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	return client.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
}

func arguments(id, path, approval string) map[string]any {
	return map[string]any{"device_id": id, "path": path, "approval": approval}
}

func requireDenied(t *testing.T, result *mcp.CallToolResult, err error) {
	t.Helper()
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("expected generic MCP denial, protocol error=%v", err)
	}
	if result.StructuredContent != nil {
		t.Fatal("denied tool disclosed structured result")
	}
}

func requireRead(t *testing.T, result *mcp.CallToolResult, err error) {
	t.Helper()
	if err != nil || result == nil || result.IsError {
		t.Fatalf("approved fixture read failed, protocol error=%v", err)
	}
	out := result.StructuredContent.(map[string]any)
	if out["bytes"] != float64(46) || !strings.Contains(out["content"].(string), "synthetic DeviceBridge computer") {
		t.Fatal("unexpected fixture result")
	}
}

func TestRealJWTToMCPToEnrolledDeviceWithIndependentPermission(t *testing.T) {
	h := newHarness(t, true)
	client, _ := h.client(t, h.sign(t, nil))
	if client.InitializeResult().ProtocolVersion != "2026-07-28" {
		t.Fatal("unexpected MCP protocol negotiation")
	}
	listed, err := call(client, "list_devices", struct{}{})
	if err != nil || listed.IsError {
		t.Fatal("device listing failed")
	}
	devices := listed.StructuredContent.(map[string]any)["devices"].([]any)
	if len(devices) != 1 {
		t.Fatal("wrong number of owned devices")
	}
	device := devices[0].(map[string]any)
	if device["id"] != h.device.ID || len(device) != 3 {
		t.Fatal("device output leaked enrollment or account fields")
	}
	result, err := call(client, "read_text_file", arguments(h.device.ID, "hello.txt", h.grant(t, "read", "hello.txt")))
	requireRead(t, result, err)
	result, err = call(client, "list_directory", arguments(h.device.ID, ".", h.grant(t, "list", ".")))
	if err != nil || result.IsError {
		t.Fatal("signed directory listing failed")
	}
	if h.consumed(t) != 2 {
		t.Fatal("each file operation must consume its own permission")
	}
}

func TestToolScopesAndCrossOwnerSelectionCannotBorrowAccess(t *testing.T) {
	h := newHarness(t, true)
	permission := h.grant(t, "read", "hello.txt")
	for _, tc := range []struct {
		name   string
		claims map[string]any
		id     string
	}{
		{"listing only", map[string]any{"scope": "devices:list"}, h.device.ID},
		{"management only", map[string]any{"scope": "devices:manage"}, h.device.ID},
		{"other tenant", map[string]any{"tenant_id": "other-tenant"}, h.device.ID},
		{"other owner", map[string]any{"sub": "other-owner"}, h.device.ID},
		{"unknown device", nil, "dev_0123456789abcdef0123456789abcdef"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, _ := h.client(t, h.sign(t, tc.claims))
			result, err := call(client, "read_text_file", arguments(tc.id, "hello.txt", permission))
			requireDenied(t, result, err)
		})
	}
	if h.consumed(t) != 0 {
		t.Fatal("unauthorized request reached permission consumption")
	}
	readOnly, _ := h.client(t, h.sign(t, map[string]any{"scope": "files:read"}))
	result, err := call(readOnly, "list_devices", struct{}{})
	requireDenied(t, result, err)
	result, err = call(readOnly, "read_text_file", arguments(h.device.ID, "hello.txt", permission))
	requireRead(t, result, err)
}

func TestAbsentWrongAndReplayedOwnerPermissionDenied(t *testing.T) {
	h := newHarness(t, true)
	client, _ := h.client(t, h.sign(t, nil))
	for _, permission := range []string{"", "not-a-signed-grant", h.grant(t, "list", "."), h.grant(t, "read", "other.txt")} {
		result, err := call(client, "read_text_file", arguments(h.device.ID, "hello.txt", permission))
		requireDenied(t, result, err)
	}
	if h.consumed(t) != 0 {
		t.Fatal("wrong operation or path consumed a permission")
	}
	permission := h.grant(t, "read", "hello.txt")
	result, err := call(client, "read_text_file", arguments(h.device.ID, "hello.txt", permission))
	requireRead(t, result, err)
	result, err = call(client, "read_text_file", arguments(h.device.ID, "hello.txt", permission))
	requireDenied(t, result, err)
	if h.consumed(t) != 1 {
		t.Fatal("replayed operation altered permission accounting")
	}
}

func TestLiveRevocationDeniesAuthenticatedMCP(t *testing.T) {
	h := newHarness(t, true)
	client, _ := h.client(t, h.sign(t, nil))
	permission := h.grant(t, "read", "hello.txt")
	if err := h.coordinator.Revoke(h.owner, h.device.ID); err != nil {
		t.Fatal(err)
	}
	result, err := call(client, "read_text_file", arguments(h.device.ID, "hello.txt", permission))
	requireDenied(t, result, err)
	if h.consumed(t) != 0 {
		t.Fatal("revoked device consumed an owner permission")
	}
	waitFor(t, func() bool { return !h.relay.IsConnected(h.device.ID) })
}

func TestEachRequestReauthenticatesAndConcurrentClientsDoNotSharePrincipal(t *testing.T) {
	h := newHarness(t, true)
	ownerToken := h.sign(t, nil)
	otherToken := h.sign(t, map[string]any{"sub": "other-owner"})
	ownerClient, transport := h.client(t, ownerToken)
	otherClient, _ := h.client(t, otherToken)
	permission := h.grant(t, "read", "hello.txt")
	transport.token.Store(otherToken)
	result, err := call(ownerClient, "read_text_file", arguments(h.device.ID, "hello.txt", permission))
	requireDenied(t, result, err)
	transport.token.Store("invalid-bearer-after-successful-initialize")
	if _, err := call(ownerClient, "list_devices", struct{}{}); err == nil {
		t.Fatal("old MCP session bypassed HTTP bearer verification")
	}
	// An HTTP authentication error terminates this SDK client's connection.
	// Establish a fresh client for simultaneous requests; token replacement
	// on the previously initialized client was already checked above.
	ownerClient, _ = h.client(t, ownerToken)
	var wg sync.WaitGroup
	results := make(chan bool, 16)
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			result, err := call(ownerClient, "list_devices", struct{}{})
			if err != nil || result == nil || result.IsError {
				results <- false
				return
			}
			devices := result.StructuredContent.(map[string]any)["devices"].([]any)
			results <- len(devices) == 1 && devices[0].(map[string]any)["id"] == h.device.ID
		}()
		go func() {
			defer wg.Done()
			result, err := call(otherClient, "read_text_file", arguments(h.device.ID, "hello.txt", permission))
			results <- err == nil && result != nil && result.IsError && result.StructuredContent == nil
		}()
	}
	wg.Wait()
	close(results)
	for ok := range results {
		if !ok {
			t.Fatal("concurrent caller obtained or lost another caller's authority")
		}
	}
	if h.consumed(t) != 0 {
		t.Fatal("unauthorized concurrent caller consumed permission")
	}
	result, err = call(ownerClient, "read_text_file", arguments(h.device.ID, "hello.txt", permission))
	requireRead(t, result, err)
}

func TestMalformedToolArgumentsCannotReachDevice(t *testing.T) {
	h := newHarness(t, true)
	client, _ := h.client(t, h.sign(t, nil))
	permission := h.grant(t, "read", "hello.txt")
	for _, args := range []any{
		map[string]any{"path": "hello.txt", "approval": permission},
		map[string]any{"device_id": h.device.ID, "path": 42, "approval": permission},
		map[string]any{"device_id": h.device.ID, "path": "hello.txt", "approval": permission, "tenant_id": "synthetic-tenant"},
		arguments(h.device.ID, "../hello.txt", permission),
		arguments(h.device.ID, "/hello.txt", permission),
		arguments(h.device.ID, "a/../hello.txt", permission),
		arguments(h.device.ID, strings.Repeat("a", 513), permission),
		arguments(h.device.ID, "hello.txt", strings.Repeat("x", 4097)),
		arguments("wrong-device-format", "hello.txt", permission),
	} {
		result, err := call(client, "read_text_file", args)
		requireDenied(t, result, err)
	}
	if h.consumed(t) != 0 {
		t.Fatal("malformed MCP input consumed permission")
	}
}

func (h *harness) request(t *testing.T, method, path, token, body string, edit func(*http.Request)) (int, http.Header, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, h.server.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if edit != nil {
		edit(req)
	}
	client := h.server.Client()
	client.Timeout = 4 * time.Second
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 128<<10))
	if err != nil {
		t.Fatal(err)
	}
	return response.StatusCode, response.Header, data
}

func TestDiscoveryAndHTTPBoundaryBeforeSDK(t *testing.T) {
	h := newHarness(t, false)
	metadataPath := oauthmeta.WellKnownPath + "/mcp"
	code, headers, data := h.request(t, http.MethodGet, metadataPath, "", "", nil)
	var metadata map[string]any
	if code != http.StatusOK || json.Unmarshal(data, &metadata) != nil || metadata["resource"] != h.resource || headers.Get("Cache-Control") != "no-store" {
		t.Fatal("pinned discovery unavailable")
	}
	scopes := metadata["scopes_supported"].([]any)
	if len(scopes) != 1 || scopes[0] != "devices:list" {
		t.Fatal("discovery escalates default access")
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	code, headers, _ = h.request(t, http.MethodPost, "/mcp", "", body, nil)
	if code != http.StatusUnauthorized || !strings.Contains(headers.Get("WWW-Authenticate"), "resource_metadata=") || !strings.Contains(headers.Get("WWW-Authenticate"), `scope="devices:list"`) {
		t.Fatal("missing standard resource challenge")
	}
	for _, claims := range []map[string]any{
		{"iss": "https://other.example.test"}, {"aud": "https://other.example.test/mcp"},
		{"exp": h.clock.now().Add(-time.Second).Unix()}, {"scope": "file:delete"}, {"principal_type": "service"},
	} {
		code, _, _ := h.request(t, http.MethodPost, "/mcp", h.sign(t, claims), body, nil)
		if code != http.StatusUnauthorized {
			t.Fatal("invalid signed identity reached SDK")
		}
	}
	parts := strings.Split(h.sign(t, nil), ".")
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	signature[0] ^= 1
	parts[2] = base64.RawURLEncoding.EncodeToString(signature)
	code, _, _ = h.request(t, http.MethodPost, "/mcp", strings.Join(parts, "."), body, nil)
	if code != http.StatusUnauthorized {
		t.Fatal("wrong RSA signature reached SDK")
	}
	for _, path := range []string{"/", "/mcp/", "/mcp?x=1", "/mcp?", "/%6dcp", metadataPath + "?x=1", oauthmeta.WellKnownPath, metadataPath + "/"} {
		code, _, _ := h.request(t, http.MethodPost, path, h.sign(t, nil), body, nil)
		if code != http.StatusNotFound {
			t.Fatalf("unexpected route accepted: %s (%d)", path, code)
		}
	}
	for _, edit := range []func(*http.Request){
		func(r *http.Request) { r.Header.Set("Origin", "https://untrusted.example.test") },
		func(r *http.Request) { r.Header.Add("Origin", h.server.URL); r.Header.Add("Origin", h.server.URL) },
		func(r *http.Request) { r.Host = "untrusted.example.test:443" },
	} {
		code, _, _ := h.request(t, http.MethodPost, "/mcp", h.sign(t, nil), body, edit)
		if code != http.StatusForbidden {
			t.Fatal("untrusted origin or host accepted")
		}
	}
	code, _, _ = h.request(t, http.MethodGet, metadataPath, "", "", func(r *http.Request) { r.Host = "localhost:1" })
	if code != http.StatusNotFound {
		t.Fatal("discovery accepted an alternate loopback host")
	}
	req := httptest.NewRequest(http.MethodPost, h.resource, strings.NewReader(body))
	req.RemoteAddr = "198.51.100.9:4567"
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatal("public peer reached handler through loopback Host")
	}
	code, _, _ = h.request(t, http.MethodPost, "/mcp", h.sign(t, nil), strings.Repeat(" ", maxRequestBytes)+body, nil)
	if code != http.StatusRequestEntityTooLarge {
		t.Fatalf("body limit not enforced: %d", code)
	}
	for _, malformed := range []string{`{"jsonrpc":`, `[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]`} {
		code, _, _ = h.request(t, http.MethodPost, "/mcp", h.sign(t, nil), malformed, func(r *http.Request) { r.Header.Set("MCP-Protocol-Version", "2026-07-28") })
		if code != http.StatusBadRequest {
			t.Fatalf("malformed or batched JSON-RPC accepted: %d", code)
		}
	}
	code, _, _ = h.request(t, http.MethodPost, metadataPath, "", "", nil)
	if code != http.StatusMethodNotAllowed {
		t.Fatal("discovery accepted a mutation method")
	}
	if h.consumed(t) != 0 {
		t.Fatal("HTTP rejection executed a device operation")
	}
}

func TestMissingDependenciesAndNonLoopbackConfigurationRejected(t *testing.T) {
	h := newHarness(t, false)
	for _, cfg := range []Config{
		{}, {Coordinator: h.coordinator, Relay: h.relay},
		{Guard: h.guard, Relay: h.relay}, {Guard: h.guard, Coordinator: h.coordinator},
	} {
		if handler, err := NewLocalHandler(cfg); err == nil || handler != nil {
			t.Fatal("incomplete security configuration accepted")
		}
	}
	for _, resource := range []string{"https://device.example.test/mcp", "https://127.0.0.1:9443/other"} {
		guard, err := resourceauth.NewHTTPGuard(resourceauth.HTTPGuardConfig{
			ResourceID: resource, Issuer: testIssuer, Keys: map[string]*rsa.PublicKey{testKeyID: &h.key.PublicKey}, Scopes: []string{"devices:list"},
		})
		if err != nil {
			t.Fatal(err)
		}
		if handler, err := NewLocalHandler(Config{Guard: guard, Coordinator: h.coordinator, Relay: h.relay}); err == nil || handler != nil {
			t.Fatal("public or alternate-path local handler configured")
		}
	}
}

type gatedBody struct {
	io.Reader
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *gatedBody) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.entered); <-b.release })
	return b.Reader.Read(p)
}
func (*gatedBody) Close() error { return nil }

func TestExpiryAfterJWTVerificationBeforeMCPDispatch(t *testing.T) {
	h := newHarness(t, true)
	permission := h.grant(t, "read", "hello.txt")
	args, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{
		"name": "read_text_file", "arguments": arguments(h.device.ID, "hello.txt", permission),
		"_meta": map[string]any{mcp.MetaKeyProtocolVersion: "2026-07-28", mcp.MetaKeyClientInfo: map[string]any{"name": "expiry-test", "version": "1"}, mcp.MetaKeyClientCapabilities: map[string]any{}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	body := &gatedBody{Reader: strings.NewReader(string(args)), entered: make(chan struct{}), release: make(chan struct{})}
	req := httptest.NewRequest(http.MethodPost, h.resource, body)
	req.RemoteAddr = "127.0.0.1:4567"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("MCP-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", "read_text_file")
	req.Header.Set("Authorization", "Bearer "+h.sign(t, map[string]any{"exp": h.clock.now().Add(time.Second).Unix()}))
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() { defer close(done); h.handler.ServeHTTP(rec, req) }()
	select {
	case <-body.entered:
	case <-time.After(2 * time.Second):
		close(body.release)
		t.Fatal("request did not pass JWT verification")
	}
	h.clock.advance(2 * time.Second)
	close(body.release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("expired MCP request did not finish")
	}
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"isError":true`) || h.consumed(t) != 0 {
		t.Fatalf("expected expired-principal tool denial: HTTP %d, consumed permissions %d", rec.Code, h.consumed(t))
	}
	client, _ := h.client(t, h.sign(t, nil))
	result, err := call(client, "read_text_file", arguments(h.device.ID, "hello.txt", permission))
	requireRead(t, result, err)
}

// This controlled peer uses the same real device-key proof and on-device
// verifier/executor as RunSyntheticDevice. Only result delivery is gated.
func (h *harness) delayedPeer(t *testing.T) (*websocket.Conn, *agent.Files) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, h.endpoint(), &websocket.DialOptions{HTTPHeader: http.Header{"X-Device-Id": []string{h.device.ID}}, CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	var challenge pairedlink.Message
	if err := wsjson.Read(ctx, conn, &challenge); err != nil {
		t.Fatal(err)
	}
	proof, err := pairing.ConnectionProof(h.deviceKey, h.device.ID, challenge.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	if err := wsjson.Write(ctx, conn, pairedlink.Message{Type: "proof", DeviceID: h.device.ID, Signature: base64.RawURLEncoding.EncodeToString(proof)}); err != nil {
		t.Fatal(err)
	}
	var ready pairedlink.Message
	if err := wsjson.Read(ctx, conn, &ready); err != nil || ready.Type != "ready" {
		t.Fatal("device proof refused")
	}
	files, err := agent.OpenFiles(h.fixture, agent.DefaultMaxReadBytes, agent.DefaultMaxEntries)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = files.Close() })
	if err := h.verifier.CheckDurableState(); err != nil {
		t.Fatal(err)
	}
	if err := wsjson.Write(ctx, conn, demorpc.Message{Type: "executor_ready", DeviceID: h.device.ID}); err != nil {
		t.Fatal(err)
	}
	var executorReady demorpc.Message
	if err := wsjson.Read(ctx, conn, &executorReady); err != nil || executorReady.Type != "executor_ready" || executorReady.DeviceID != h.device.ID {
		t.Fatal("prepared executor readiness refused")
	}
	waitFor(t, func() bool { return h.relay.IsConnected(h.device.ID) })
	return conn, files
}

func TestExpiryOrRevocationAfterDeviceExecutionWithholdsResult(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		t.Run(map[bool]string{false: "expiry", true: "revocation"}[revoke], func(t *testing.T) {
			h := newHarness(t, false)
			conn, files := h.delayedPeer(t)
			client, _ := h.client(t, h.sign(t, map[string]any{"exp": h.clock.now().Add(time.Second).Unix()}))
			permission := h.grant(t, "read", "hello.txt")
			type outcome struct {
				result *mcp.CallToolResult
				err    error
			}
			done := make(chan outcome, 1)
			go func() {
				result, err := call(client, "read_text_file", arguments(h.device.ID, "hello.txt", permission))
				done <- outcome{result, err}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			var request demorpc.Message
			if err := wsjson.Read(ctx, conn, &request); err != nil {
				t.Fatal(err)
			}
			result := demodevice.Execute(files, h.verifier, request)
			result.DeviceID = h.device.ID
			if result.Error != "" || result.Content == "" || h.consumed(t) != 1 {
				t.Fatal("approved synthetic execution did not happen before result gate")
			}
			if revoke {
				if err := h.coordinator.Revoke(h.owner, h.device.ID); err != nil {
					t.Fatal(err)
				}
			} else {
				h.clock.advance(2 * time.Second)
			}
			// Revocation may disconnect before this write; either path must deny
			// output to the formerly authorized request.
			writeErr := wsjson.Write(ctx, conn, result)
			if writeErr != nil && !revoke {
				t.Fatal(writeErr)
			}
			select {
			case got := <-done:
				requireDenied(t, got.result, got.err)
			case <-time.After(3 * time.Second):
				t.Fatal("stale operation did not return")
			}
		})
	}
}
