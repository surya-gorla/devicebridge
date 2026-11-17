package devicemcp

import (
	"context"
	"crypto/rsa"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket/wsjson"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/operationlog"
	"github.com/surya-gorla/devicebridge/internal/resourceauth"
)

const recoveryOperationID = "0123456789abcdef0123456789abcdef"

func recoveryHarness(t *testing.T, startDevice bool) (*harness, *operationlog.Store, string) {
	t.Helper()
	var store *operationlog.Store
	var workspaceID string
	h := newHarness(t, startDevice, func(h *harness, cfg *Config) {
		var err error
		store, err = operationlog.Initialize(filepath.Join(privateDir(t), "operations.db"), "synthetic-mcp", 64)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = store.Close() })
		identity, err := demodevice.DemoIdentityForDevice(h.fixture, h.device.Owner.Tenant, h.device.Owner.User, h.device.ID)
		if err != nil {
			t.Fatal(err)
		}
		workspaceID = identity.Workspace
		cfg.OperationStore, cfg.WorkspaceID = store, workspaceID
	})
	return h, store, workspaceID
}

func recoveryArgs(id, path, approval, operationID string) map[string]any {
	args := arguments(id, path, approval)
	args["operation_id"] = operationID
	return args
}

func statusArguments(id, operationID string) map[string]any {
	return map[string]any{"device_id": id, "operation_id": operationID}
}

func assertMetadataOnly(t *testing.T, metadata map[string]any) {
	t.Helper()
	allowed := map[string]bool{"id": true, "state": true, "created_at": true, "updated_at": true, "reason": true, "outcome_sha256": true, "outcome_bytes": true}
	for key := range metadata {
		if !allowed[key] {
			t.Fatalf("operation metadata leaked field %q", key)
		}
	}
}

func TestOptionalRecoveryDeduplicatesConcurrentMCPRequestsWithoutContentReplay(t *testing.T) {
	h, _, _ := recoveryHarness(t, true)
	client, _ := h.client(t, h.sign(t, nil))
	permission := h.grant(t, "read", "hello.txt")
	args := recoveryArgs(h.device.ID, "hello.txt", permission, recoveryOperationID)
	type outcome struct {
		result *mcp.CallToolResult
		err    error
	}
	outcomes := make(chan outcome, 8)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			result, err := call(client, "read_text_file", args)
			outcomes <- outcome{result, err}
		}()
	}
	wg.Wait()
	close(outcomes)
	winners := 0
	for outcome := range outcomes {
		if outcome.err != nil || outcome.result == nil || outcome.result.IsError {
			t.Fatal("identical concurrent recovery request failed")
		}
		result := outcome.result.StructuredContent.(map[string]any)
		metadata := result["operation"].(map[string]any)
		assertMetadataOnly(t, metadata)
		if metadata["id"] != recoveryOperationID {
			t.Fatal("incorrect operation ID")
		}
		if result["duplicate"] == true {
			if _, ok := result["content"]; ok {
				t.Fatal("duplicate replayed stored file content")
			}
			if _, ok := result["bytes"]; ok {
				t.Fatal("duplicate implied a new file result")
			}
		} else {
			winners++
			requireRead(t, outcome.result, outcome.err)
			if metadata["state"] != "completed" {
				t.Fatal("initial file result lacks committed completion")
			}
		}
	}
	if winners != 1 || h.consumed(t) != 1 {
		t.Fatal("duplicate MCP calls executed more than once")
	}
	status, err := call(client, "operation_status", statusArguments(h.device.ID, recoveryOperationID))
	if err != nil || status.IsError {
		t.Fatal("completed metadata unavailable")
	}
	metadata := status.StructuredContent.(map[string]any)
	assertMetadataOnly(t, metadata)
	if metadata["state"] != "completed" || len(metadata["outcome_sha256"].(string)) != 64 {
		t.Fatal("completion receipt missing")
	}
	result, err := call(client, "read_text_file", recoveryArgs(h.device.ID, "hello.txt", h.grant(t, "read", "hello.txt"), recoveryOperationID))
	requireDenied(t, result, err)
	if h.consumed(t) != 1 {
		t.Fatal("conflicting reuse consumed the replacement grant")
	}
	listID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	listArgs := recoveryArgs(h.device.ID, ".", h.grant(t, "list", "."), listID)
	result, err = call(client, "list_directory", listArgs)
	if err != nil || result.IsError || result.StructuredContent.(map[string]any)["entries"] == nil {
		t.Fatal("initial durable directory listing failed")
	}
	result, err = call(client, "list_directory", listArgs)
	if err != nil || result.IsError {
		t.Fatal("duplicate directory status failed")
	}
	listed := result.StructuredContent.(map[string]any)
	if listed["duplicate"] != true || listed["entries"] != nil {
		t.Fatal("duplicate directory result replayed entries")
	}
	if h.consumed(t) != 2 {
		t.Fatal("duplicate directory listing consumed another permission")
	}
}

func TestRecoveryMetadataRequiresCurrentAccountScopeDeviceAndStorage(t *testing.T) {
	h, store, _ := recoveryHarness(t, true)
	client, _ := h.client(t, h.sign(t, nil))
	result, err := call(client, "read_text_file", recoveryArgs(h.device.ID, "hello.txt", h.grant(t, "read", "hello.txt"), recoveryOperationID))
	requireRead(t, result, err)
	otherDevice, _ := h.enroll(t, h.owner)
	for _, tc := range []struct {
		name   string
		claims map[string]any
		id     string
	}{
		{"listing only", map[string]any{"scope": "devices:list"}, h.device.ID},
		{"other owner", map[string]any{"sub": "other-owner"}, h.device.ID},
		{"other tenant", map[string]any{"tenant_id": "other-tenant"}, h.device.ID},
		{"other owned device", nil, otherDevice.ID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, _ := h.client(t, h.sign(t, tc.claims))
			result, err := call(client, "operation_status", statusArguments(tc.id, recoveryOperationID))
			requireDenied(t, result, err)
		})
	}
	readOnly, _ := h.client(t, h.sign(t, map[string]any{"scope": "files:read"}))
	result, err = call(readOnly, "operation_status", statusArguments(h.device.ID, recoveryOperationID))
	if err != nil || result.IsError {
		t.Fatal("file-only owner could not read its metadata")
	}
	for _, args := range []any{
		statusArguments(h.device.ID, "not-a-random-operation-id"),
		statusArguments(h.device.ID, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
		map[string]any{"device_id": h.device.ID, "operation_id": recoveryOperationID, "workspace_id": "forged-workspace"},
	} {
		result, err := call(readOnly, "operation_status", args)
		requireDenied(t, result, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	result, err = call(readOnly, "operation_status", statusArguments(h.device.ID, recoveryOperationID))
	requireDenied(t, result, err)
	result, err = call(readOnly, "read_text_file", recoveryArgs(h.device.ID, "hello.txt", h.grant(t, "read", "hello.txt"), "cccccccccccccccccccccccccccccccc"))
	requireDenied(t, result, err)
	if h.consumed(t) != 1 {
		t.Fatal("unavailable operation store dispatched new work")
	}
}

func TestRecoveryStatusDeniedAfterExpiryAndRevocation(t *testing.T) {
	h, _, _ := recoveryHarness(t, true)
	client, _ := h.client(t, h.sign(t, map[string]any{"exp": h.clock.now().Add(time.Second).Unix()}))
	result, err := call(client, "read_text_file", recoveryArgs(h.device.ID, "hello.txt", h.grant(t, "read", "hello.txt"), recoveryOperationID))
	requireRead(t, result, err)
	h.clock.advance(2 * time.Second)
	if _, err := call(client, "operation_status", statusArguments(h.device.ID, recoveryOperationID)); err == nil {
		t.Fatal("expired JWT queried operation metadata")
	}
	fresh, _ := h.client(t, h.sign(t, nil))
	if err := h.coordinator.Revoke(h.owner, h.device.ID); err != nil {
		t.Fatal(err)
	}
	result, err = call(fresh, "operation_status", statusArguments(h.device.ID, recoveryOperationID))
	requireDenied(t, result, err)
}

func TestCancelledDispatchedMCPReportsUnknownWithoutAutomaticReplay(t *testing.T) {
	h, store, workspaceID := recoveryHarness(t, false)
	conn, files := h.delayedPeer(t)
	client, _ := h.client(t, h.sign(t, nil))
	permission := h.grant(t, "read", "hello.txt")
	args := recoveryArgs(h.device.ID, "hello.txt", permission, recoveryOperationID)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := client.CallTool(ctx, &mcp.CallToolParams{Name: "read_text_file", Arguments: args})
		done <- err
	}()
	peerCtx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	var request demorpc.Message
	if err := wsjson.Read(peerCtx, conn, &request); err != nil {
		t.Fatal(err)
	}
	response := demodevice.Execute(files, h.verifier, request)
	if response.Error != "" || response.Content == "" || h.consumed(t) != 1 {
		t.Fatal("controlled fixture did not execute before cancellation")
	}
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("cancelled result unexpectedly succeeded")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("MCP cancellation did not return promptly")
	}
	scope := operationlog.Scope{Tenant: h.device.Owner.Tenant, Owner: h.device.Owner.User, Device: h.device.ID, Workspace: workspaceID}
	waitFor(t, func() bool {
		status, err := store.Status(scope, recoveryOperationID)
		return err == nil && status.State == operationlog.Unknown
	})
	fresh, _ := h.client(t, h.sign(t, nil))
	result, err := call(fresh, "operation_status", statusArguments(h.device.ID, recoveryOperationID))
	if err != nil || result.IsError {
		t.Fatal("unknown operation metadata unavailable")
	}
	metadata := result.StructuredContent.(map[string]any)
	assertMetadataOnly(t, metadata)
	if metadata["state"] != "unknown" || metadata["reason"] != "outcome_unverified" {
		t.Fatal("cancelled dispatched work was represented as definitely stopped")
	}
	result, err = call(fresh, "read_text_file", args)
	if err != nil || result.IsError {
		t.Fatal("identical unknown operation could not be queried by retry")
	}
	duplicate := result.StructuredContent.(map[string]any)
	if duplicate["duplicate"] != true || duplicate["content"] != nil || duplicate["operation"].(map[string]any)["state"] != "unknown" || h.consumed(t) != 1 {
		t.Fatal("unknown operation automatically replayed or disclosed content")
	}
}

func TestConfiguredScopeAllowlistReachesToolBoundary(t *testing.T) {
	h := newHarness(t, true, func(h *harness, cfg *Config) {
		guard, err := resourceauth.NewHTTPGuard(resourceauth.HTTPGuardConfig{
			ResourceID: h.resource, Issuer: testIssuer, Keys: map[string]*rsa.PublicKey{testKeyID: &h.key.PublicKey}, Scopes: []string{"devices:list"}, Clock: h.clock.now,
		})
		if err != nil {
			t.Fatal(err)
		}
		cfg.Guard = guard
	})
	client, _ := h.client(t, h.sign(t, nil)) // Signed files:read is present, but unconfigured here.
	result, err := call(client, "list_devices", struct{}{})
	if err != nil || result.IsError {
		t.Fatal("configured listing scope lost")
	}
	result, err = call(client, "read_text_file", arguments(h.device.ID, "hello.txt", h.grant(t, "read", "hello.txt")))
	requireDenied(t, result, err)
	if h.consumed(t) != 0 {
		t.Fatal("unconfigured signed scope reached device")
	}
}
