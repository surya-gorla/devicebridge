package pairedlink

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

	"github.com/coder/websocket/wsjson"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/mcplocal"
	"github.com/surya-gorla/devicebridge/internal/opauth"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

const localMCPToken = "synthetic-readonly-mcp-test-token-longer-than-32-bytes"

type syntheticBearer struct{ base http.RoundTripper }

func (x syntheticBearer) RoundTrip(req *http.Request) (*http.Response, error) {
	copy := req.Clone(req.Context())
	copy.Header.Set("Authorization", "Bearer "+localMCPToken)
	return x.base.RoundTrip(copy)
}

type fullHarness struct {
	f            *pairingFixture
	fixture      string
	identity     opauth.Identity
	signer       *opauth.Signer
	verifier     *opauth.Verifier
	state        *opauth.BoltReplayStore
	ownerPrivate ed25519.PrivateKey
	server       *httptest.Server
	client       *mcp.ClientSession
	stop         context.CancelFunc
	agentDone    chan error
}

func fullSetup(t *testing.T) *fullHarness {
	return fullSetupWithHeartbeat(t, syntheticHeartbeatInterval, defaultIdleTimeout)
}

func fullSetupWithHeartbeat(t *testing.T, interval, idleTimeout time.Duration) *fullHarness {
	t.Helper()
	f := newFixture(t)
	// Configured before any enrolled WebSocket connection, so the reader
	// observes a fixed deadline without racing test-time modifications.
	f.server.idleTimeout = idleTimeout
	root, err := demodevice.CreateFixture()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	identity, err := demodevice.DemoIdentityForDevice(
		root, f.device.Owner.Tenant, f.device.Owner.User, f.device.ID,
	)
	if err != nil {
		t.Fatal(err)
	}
	pub, ownerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := opauth.NewSigner(ownerPrivate, identity)
	if err != nil {
		t.Fatal(err)
	}
	stateDir, err := os.MkdirTemp(t.TempDir(), "private-approval-state-")
	if err != nil {
		t.Fatal(err)
	}
	store, err := opauth.OpenBoltReplayStore(filepath.Join(stateDir, "permissions.db"), pub, identity)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	verifier, err := opauth.NewDurableVerifier(pub, identity, nil, store)
	if err != nil {
		t.Fatal(err)
	}
	runnerContext, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runSyntheticDeviceWithHeartbeat(
			runnerContext, f.url, f.device.ID, root,
			f.device.Owner.Tenant, f.device.Owner.User, f.private, verifier, interval,
		)
	}()
	t.Cleanup(func() {
		stop()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("synthetic device runner failed to exit")
		}
	})
	waitUntil(t, func() bool { return f.server.IsConnected(f.device.ID) })
	backend, err := f.server.WorkspaceForAccount(f.owner, f.device.ID)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := mcplocal.NewHandlerWithBackend(backend, localMCPToken)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "devicebridge-end-to-end-test", Version: "1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             srv.URL + "/mcp",
		DisableStandaloneSSE: true,
		HTTPClient:           &http.Client{Transport: syntheticBearer{base: http.DefaultTransport}},
	}, nil)
	if err != nil {
		t.Fatalf("official MCP client could not connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return &fullHarness{
		f: f, fixture: root, identity: identity, signer: signer,
		verifier: verifier, state: store, ownerPrivate: ownerPrivate,
		server: srv, client: session, stop: stop, agentDone: done,
	}
}
func (h *fullHarness) grant(t *testing.T, op, path string) string {
	t.Helper()
	token, err := h.signer.Issue(op, path, time.Now(), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return token
}
func (h *fullHarness) call(ctx context.Context, name, path, grant string) (*mcp.CallToolResult, error) {
	return h.client.CallTool(ctx, &mcp.CallToolParams{
		Name: name, Arguments: map[string]any{"path": path, "approval": grant},
	})
}
func denyResult(t *testing.T, result *mcp.CallToolResult, err error) {
	t.Helper()
	if err != nil || result == nil || !result.IsError {
		t.Fatalf("unsafe MCP operation was not denied: result=%+v error=%v", result, err)
	}
}

func TestFullOfficialMCPToEnrolledWebSocketToSignedSyntheticFile(t *testing.T) {
	h := fullSetup(t)
	if got := h.client.InitializeResult().ProtocolVersion; got != "2026-07-28" {
		t.Fatalf("MCP protocol not negotiated: %s", got)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	tools, err := h.client.ListTools(ctx, nil)
	if err != nil || len(tools.Tools) != 3 {
		t.Fatalf("MCP offered unexpected tools: %+v err=%v", tools, err)
	}
	read, err := h.call(ctx, "read_text_file", "hello.txt", h.grant(t, "read", "hello.txt"))
	if err != nil || read.IsError {
		t.Fatalf("approved file read failed: res=%+v err=%v", read, err)
	}
	value := read.StructuredContent.(map[string]any)
	if value["bytes"] != float64(46) || !strings.Contains(value["content"].(string), "synthetic DeviceBridge computer") {
		t.Fatalf("unexpected signed file read contents: %#v", value)
	}
	list, err := h.call(ctx, "list_directory", ".", h.grant(t, "list", "."))
	if err != nil || list.IsError {
		t.Fatalf("approved listing failed: res=%+v err=%v", list, err)
	}
	entries := list.StructuredContent.(map[string]any)["entries"].([]any)
	found := false
	for _, item := range entries {
		if item.(map[string]any)["name"] == "hello.txt" {
			found = true
		}
	}
	if !found {
		t.Fatal("approved synthetic file absent from directory")
	}
	if h.f.server.ConnectedCount() != 1 {
		t.Fatal("registered device connection vanished after authorized calls")
	}
}

// A broker that closes sockets after a short read-idle timeout used to
// disconnect a perfectly healthy agent during quiet periods. The synthetic
// agent must keep the authorized WebSocket alive without performing any file
// operation or consuming a signed grant just to send a heartbeat.
func TestSyntheticHeartbeatKeepsIdleSessionAliveAndAllowsLaterRead(t *testing.T) {
	h := fullSetupWithHeartbeat(t, 40*time.Millisecond, 300*time.Millisecond)
	// More than three broker idle deadlines, without any MCP operation.
	time.Sleep(1100 * time.Millisecond)
	if !h.f.server.IsConnected(h.f.device.ID) || h.f.server.ConnectedCount() != 1 {
		t.Fatal("idle enrolled device disconnected despite heartbeat")
	}
	if n, revoked, err := h.state.State(); err != nil || revoked || n != 0 {
		t.Fatalf("heartbeat consumed an owner grant or altered revocation state: %d %v %v", n, revoked, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	for i := 0; i < 8; i++ {
		res, err := h.call(ctx, "read_text_file", "hello.txt", h.grant(t, "read", "hello.txt"))
		if err != nil || res == nil || res.IsError {
			t.Fatalf("heartbeat interfered with independent authorized read %d: %+v %v", i, res, err)
		}
		time.Sleep(45 * time.Millisecond)
	}
	if n, revoked, err := h.state.State(); err != nil || revoked || n != 8 {
		t.Fatalf("heartbeat changed one-use grant accounting: count=%d revoked=%v err=%v", n, revoked, err)
	}
}

// A malformed heartbeat acknowledgment from the broker must never be
// interpreted as either a valid keepalive or a device operation. Closing that
// connection also must not consume any owner-signed one-use permission.
func TestSyntheticHeartbeatRejectsMalformedPong(t *testing.T) {
	for _, tc := range []struct {
		name  string
		frame demorpc.Message
	}{
		{"wrong device", demorpc.Message{Type: "pong", DeviceID: "dev_fedcba9876543210fedcba9876543210"}},
		{"unrecognized payload field", demorpc.Message{Type: "pong", Error: "synthetic-forged-pong"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := fullSetupWithHeartbeat(t, 40*time.Millisecond, 300*time.Millisecond)
			h.f.server.mu.Lock()
			session := h.f.server.active[h.f.device.ID]
			h.f.server.mu.Unlock()
			if session == nil {
				t.Fatal("synthetic enrolled device did not connect")
			}
			frame := tc.frame
			if frame.DeviceID == "" {
				frame.DeviceID = h.f.device.ID
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := session.writeMu.Acquire(ctx, 1); err != nil {
				t.Fatal(err)
			}
			err := wsjson.Write(ctx, session.conn, frame)
			session.writeMu.Release(1)
			if err != nil {
				t.Fatalf("failed to inject synthetic malformed pong: %v", err)
			}
			waitUntil(t, func() bool { return !h.f.server.IsConnected(h.f.device.ID) })
			if n, revoked, err := h.state.State(); err != nil || revoked || n != 0 {
				t.Fatalf("malformed pong changed owner-grant state: %d %v %v", n, revoked, err)
			}
		})
	}
}

func TestFullMCPDeniesNoGrantReplayedGrantOrOtherOperation(t *testing.T) {
	h := fullSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	res, err := h.call(ctx, "read_text_file", "hello.txt", "")
	denyResult(t, res, err)
	g := h.grant(t, "read", "hello.txt")
	first, err := h.call(ctx, "read_text_file", "hello.txt", g)
	if err != nil || first.IsError {
		t.Fatalf("first authorized action rejected: %+v %v", first, err)
	}
	replay, err := h.call(ctx, "read_text_file", "hello.txt", g)
	denyResult(t, replay, err)
	wrongPath, err := h.call(ctx, "read_text_file", "other.txt", h.grant(t, "read", "hello.txt"))
	denyResult(t, wrongPath, err)
	wrongOperation, err := h.call(ctx, "list_directory", "hello.txt", h.grant(t, "read", "hello.txt"))
	denyResult(t, wrongOperation, err)
	_, err = h.client.CallTool(ctx, &mcp.CallToolParams{Name: "run_shell", Arguments: map[string]any{"command": "echo x"}})
	if err == nil {
		t.Fatal("unimplemented shell tool accepted")
	}
}

func TestFullMCPEnforcesWorkspaceAndOwnerIdentity(t *testing.T) {
	h := fullSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "sensitive.txt"), []byte("MUST_NEVER_LEAK_PRIVATE_DATA"), 0600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Symlink(filepath.Join(outside, "sensitive.txt"), filepath.Join(h.fixture, "escape")); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{"../sensitive.txt", "/etc/passwd", "missing.txt", "escape"} {
		if path == "escape" && runtime.GOOS == "windows" {
			continue
		}
		approved := path
		// For traversal/absolute paths the signer itself refuses to issue
		// a grant. Use a valid signed file but request a different path.
		if path == "../sensitive.txt" || path == "/etc/passwd" {
			approved = "hello.txt"
		}
		res, err := h.call(ctx, "read_text_file", path, h.grant(t, "read", approved))
		denyResult(t, res, err)
		for _, item := range res.Content {
			if text, ok := item.(*mcp.TextContent); ok && strings.Contains(text.Text, "MUST_NEVER_LEAK_PRIVATE_DATA") {
				t.Fatal("outside synthetic file contents leaked into result")
			}
		}
	}
	for _, change := range []func(*opauth.Identity){
		func(i *opauth.Identity) { i.Tenant = "other-tenant" },
		func(i *opauth.Identity) { i.Owner = "other-owner" },
		func(i *opauth.Identity) { i.Device = "dev_0123456789abcdef0123456789abcdef" },
		func(i *opauth.Identity) { i.Workspace = "ws_unauthorized" },
	} {
		copy := h.identity
		change(&copy)
		otherSigner, err := opauth.NewSigner(h.ownerPrivate, copy)
		if err != nil {
			t.Fatal(err)
		}
		grant, err := otherSigner.Issue("read", "hello.txt", time.Now(), 30*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		result, err := h.call(ctx, "read_text_file", "hello.txt", grant)
		denyResult(t, result, err)
	}
	otherPrincipal, err := pairing.AuthorizeOwner(context.Background(),
		"synthetic-authenticated-account-test-token",
		fakeOwnerAuth{owner: pairing.Owner{Tenant: "attacker-tenant", User: "attacker"}},
		pairing.TokenRequirements{Issuer: "https://fake-idp.invalid", Audience: "devicebridge:paired-test"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.f.server.WorkspaceForAccount(otherPrincipal, h.f.device.ID); !errors.Is(err, ErrOwnerDenied) {
		t.Fatalf("cross-owner MCP workspace granted: %v", err)
	}
	if _, err := h.f.server.WorkspaceForAccount(pairing.VerifiedOwner{}, h.f.device.ID); !errors.Is(err, ErrOwnerDenied) {
		t.Fatalf("unverified caller gained device access: %v", err)
	}
}

func TestFullMCPParallelApprovedOperationsStayCorrelated(t *testing.T) {
	h := fullSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	const n = 24
	errs := make(chan error, n)
	var group sync.WaitGroup
	for i := 0; i < n; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			grant, err := h.signer.Issue("read", "hello.txt", time.Now(), 30*time.Second)
			if err != nil {
				errs <- err
				return
			}
			res, err := h.call(ctx, "read_text_file", "hello.txt", grant)
			if err != nil || res == nil || res.IsError {
				errs <- fmt.Errorf("parallel call failed: %v", err)
				return
			}
			content, ok := res.StructuredContent.(map[string]any)
			if !ok || content["bytes"] != float64(46) {
				errs <- fmt.Errorf("incorrect correlated reply: %#v", res.StructuredContent)
			}
		}()
	}
	group.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestFullMCPRevocationDisconnectsAndDeniesOperations(t *testing.T) {
	h := fullSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if err := h.f.coordinator.Revoke(h.f.owner, h.f.device.ID); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return h.f.server.ConnectedCount() == 0 })
	res, err := h.call(ctx, "read_text_file", "hello.txt", h.grant(t, "read", "hello.txt"))
	denyResult(t, res, err)
}

func TestSyntheticRunnerRefusesWrongOwnerBindingOrMemoryOnlyState(t *testing.T) {
	h := fullSetup(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	mem, err := opauth.NewVerifier(h.ownerPrivate.Public().(ed25519.PublicKey), h.identity, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := RunSyntheticDevice(ctx, h.f.url, h.f.device.ID, h.fixture, h.identity.Tenant, h.identity.Owner, h.f.private, mem); err == nil {
		t.Fatal("non-durable verifier accepted on enrolled device")
	}
	if err := RunSyntheticDevice(ctx, h.f.url, h.f.device.ID, h.fixture, "attacker-tenant", h.identity.Owner, h.f.private, h.verifier); err == nil {
		t.Fatal("device ran against mismatched tenant")
	}
	if err := RunSyntheticDevice(ctx, h.f.url, h.f.device.ID, "/etc", h.identity.Tenant, h.identity.Owner, h.f.private, h.verifier); err == nil {
		t.Fatal("device escaped synthetic temporary folder")
	}
}
