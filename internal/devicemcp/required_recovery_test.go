package devicemcp

import (
	"context"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket/wsjson"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/operationlog"
	"github.com/surya-gorla/devicebridge/internal/resourceauth"
)

const requiredJournalNamespace = "required-mcp-recovery"

type requiredFixture struct {
	h                   *harness
	store               *operationlog.Store
	filename, workspace string
	frames              atomic.Int64
}

func newRequiredFixture(t *testing.T, required bool) *requiredFixture {
	t.Helper()
	f := &requiredFixture{}
	f.h = newHarness(t, false, func(h *harness, cfg *Config) {
		f.filename = filepath.Join(privateDir(t), "operations.db")
		var err error
		f.store, err = operationlog.Initialize(f.filename, requiredJournalNamespace, 64)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.store.Close() })
		identity, err := demodevice.DemoIdentityForDevice(h.fixture, h.device.Owner.Tenant, h.device.Owner.User, h.device.ID)
		if err != nil {
			t.Fatal(err)
		}
		f.workspace = identity.Workspace
		cfg.OperationStore, cfg.WorkspaceID = f.store, f.workspace
		cfg.RequireDurableOperations = required
	})
	conn, files := f.h.delayedPeer(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		for {
			var request demorpc.Message
			if err := wsjson.Read(ctx, conn, &request); err != nil {
				done <- err
				return
			}
			f.frames.Add(1)
			response := demodevice.Execute(files, f.h.verifier, request)
			response.DeviceID = f.h.device.ID
			if err := wsjson.Write(ctx, conn, response); err != nil {
				done <- err
				return
			}
		}
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("counted device peer did not stop")
		}
	})
	return f
}

func TestRequiredDurableRejectsUntrackedSDKCalls(t *testing.T) {
	for _, tc := range []struct{ tool, operation, path string }{
		{"read_text_file", "read", "hello.txt"},
		{"list_directory", "list", "."},
	} {
		for _, empty := range []bool{false, true} {
			name := tc.operation + "/omitted"
			if empty {
				name = tc.operation + "/empty"
			}
			t.Run(name, func(t *testing.T) {
				f := newRequiredFixture(t, true)
				client, _ := f.h.client(t, f.h.sign(t, nil))
				permission := f.h.grant(t, tc.operation, tc.path)
				args := arguments(f.h.device.ID, tc.path, permission)
				if empty {
					args["operation_id"] = ""
				}
				result, err := call(client, tc.tool, args)
				if err != nil || result == nil || !result.IsError {
					t.Fatalf("untracked request was not denied: protocol_error=%v, device_frames=%d, consumed=%d", err, f.frames.Load(), f.h.consumed(t))
				}
				requireDenied(t, result, err)
				if f.frames.Load() != 0 || f.h.consumed(t) != 0 {
					t.Fatal("invalid operation ID dispatched a device frame or consumed approval")
				}
				// The exact same approval remains usable for explicitly tracked work.
				args["operation_id"] = recoveryOperationID
				result, err = call(client, tc.tool, args)
				if err != nil || result == nil || result.IsError {
					t.Fatal("tracked positive control failed")
				}
				out := result.StructuredContent.(map[string]any)
				metadata := out["operation"].(map[string]any)
				if metadata["state"] != "completed" || f.frames.Load() != 1 || f.h.consumed(t) != 1 {
					t.Fatal("tracked positive control lacks one completed device operation")
				}
			})
		}
	}
}

func TestRequiredDurableConfigurationAndHandlerBoundary(t *testing.T) {
	f := newRequiredFixture(t, true)
	base := Config{Guard: f.h.guard, Coordinator: f.h.coordinator, Relay: f.h.relay,
		Clock: f.h.clock.now, OperationStore: f.store, WorkspaceID: f.workspace, RequireDurableOperations: true}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.OperationStore, c.WorkspaceID = nil, "" },
		func(c *Config) { c.OperationStore = nil },
		func(c *Config) { c.WorkspaceID = "" },
		func(c *Config) { c.WorkspaceID = "invalid workspace" },
	} {
		cfg := base
		mutate(&cfg)
		if handler, err := NewLocalHandler(cfg); err == nil || handler != nil {
			t.Fatal("required recovery accepted missing or invalid storage/workspace configuration")
		}
	}

	// Authenticate through the existing guard but call each tool handler without
	// the SDK's schema layer. Omitted/empty struct IDs must still be rejected.
	s := &service{coordinator: f.h.coordinator, relay: f.h.relay, now: f.h.clock.now,
		operations: f.store, workspaceID: f.workspace, requireDurable: true}
	for _, operation := range []string{"read", "list"} {
		path := "hello.txt"
		if operation == "list" {
			path = "."
		}
		input := fileArgs{DeviceID: f.h.device.ID, Path: path, Approval: f.h.grant(t, operation, path)}
		var called bool
		var denied error
		handler, err := f.h.guard.Authenticate(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			if operation == "read" {
				_, _, denied = s.readFile(r.Context(), nil, input)
			} else {
				_, _, denied = s.listDirectory(r.Context(), nil, input)
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		request := httptest.NewRequest(http.MethodPost, f.h.resource, nil).WithContext(ctx)
		request.Header.Set("Authorization", "Bearer "+f.h.sign(t, nil))
		handler.ServeHTTP(httptest.NewRecorder(), request)
		cancel()
		if !called || denied != errDenied || f.frames.Load() != 0 || f.h.consumed(t) != 0 {
			t.Fatal("handler relied only on schema validation for required journal identity")
		}
	}
}

func TestRequiredDurableSDKResultsAndRestartRecovery(t *testing.T) {
	f := newRequiredFixture(t, true)
	client, _ := f.h.client(t, f.h.sign(t, nil))
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	tools, err := client.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, tool := range tools.Tools {
		if tool.Name != "read_text_file" && tool.Name != "list_directory" {
			continue
		}
		encoded, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		var schema struct{ Required []string }
		if json.Unmarshal(encoded, &schema) != nil || !slices.Contains(schema.Required, "operation_id") {
			t.Fatal("SDK tool schema did not advertise its required operation ID")
		}
		found++
	}
	if found != 2 {
		t.Fatal("required read/list schemas missing")
	}
	readArgs := recoveryArgs(f.h.device.ID, "hello.txt", f.h.grant(t, "read", "hello.txt"), recoveryOperationID)
	listID := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	listArgs := recoveryArgs(f.h.device.ID, ".", f.h.grant(t, "list", "."), listID)
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"read_text_file", readArgs}, {"list_directory", listArgs},
	} {
		result, err := call(client, tc.tool, tc.args)
		if tc.tool == "read_text_file" {
			requireRead(t, result, err)
		} else if err != nil || result == nil || result.IsError || result.StructuredContent.(map[string]any)["entries"] == nil {
			t.Fatal("required durable list failed")
		}
		metadata := result.StructuredContent.(map[string]any)["operation"].(map[string]any)
		assertMetadataOnly(t, metadata)
		if metadata["state"] != "completed" || metadata["id"] != tc.args["operation_id"] {
			t.Fatal("initial result lacks its committed operation receipt")
		}
	}
	if f.frames.Load() != 2 || f.h.consumed(t) != 2 {
		t.Fatal("positive operations did not dispatch exactly once each")
	}
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	f.h.server.Close()
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := operationlog.OpenExisting(f.filename, requiredJournalNamespace, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	// Rebuild only the MCP side around the reopened journal. The enrolled peer
	// remains available, making any accidental recovery reexecution observable.
	resumed := *f.h
	resumed.server = httptest.NewUnstartedServer(nil)
	t.Cleanup(resumed.server.Close)
	resumed.resource = "https://" + resumed.server.Listener.Addr().String() + "/mcp"
	resumed.guard, err = resourceauth.NewHTTPGuard(resourceauth.HTTPGuardConfig{
		ResourceID: resumed.resource, Issuer: testIssuer,
		Keys:   map[string]*rsa.PublicKey{testKeyID: &resumed.key.PublicKey},
		Scopes: []string{"devices:list"}, StepUpScopes: []string{"files:read", "devices:manage"}, Clock: resumed.clock.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	resumed.handler, err = NewLocalHandler(Config{Guard: resumed.guard, Coordinator: resumed.coordinator,
		Relay: resumed.relay, Clock: resumed.clock.now, OperationStore: reopened,
		WorkspaceID: f.workspace, RequireDurableOperations: true})
	if err != nil {
		t.Fatal(err)
	}
	resumed.server.Config.Handler = resumed.handler
	resumed.server.StartTLS()
	resumed.clock.advance(time.Minute) // File permissions are now expired.
	fresh, _ := resumed.client(t, resumed.sign(t, nil))
	for _, id := range []string{recoveryOperationID, listID} {
		result, err := call(fresh, "operation_status", statusArguments(resumed.device.ID, id))
		if err != nil || result == nil || result.IsError {
			t.Fatal("reopened journal metadata unavailable through SDK")
		}
		metadata := result.StructuredContent.(map[string]any)
		assertMetadataOnly(t, metadata)
		if metadata["state"] != "completed" || metadata["id"] != id {
			t.Fatal("reopened journal lost completed outcome")
		}
	}
	for _, tc := range []struct {
		tool string
		args map[string]any
	}{
		{"read_text_file", readArgs}, {"list_directory", listArgs},
	} {
		result, err := call(fresh, tc.tool, tc.args)
		if err != nil || result == nil || result.IsError {
			t.Fatal("identical recovered request did not return metadata")
		}
		out := result.StructuredContent.(map[string]any)
		if out["duplicate"] != true || out["content"] != nil || out["bytes"] != nil || out["entries"] != nil {
			t.Fatal("recovery replayed file content or reported new execution")
		}
	}
	if f.frames.Load() != 2 || f.h.consumed(t) != 2 {
		t.Fatal("recovered status or duplicate request dispatched another operation")
	}
}

func TestRequiredDurableClosedJournalCannotFallBack(t *testing.T) {
	f := newRequiredFixture(t, true)
	client, _ := f.h.client(t, f.h.sign(t, nil))
	if err := f.store.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ tool, operation, path string }{
		{"read_text_file", "read", "hello.txt"}, {"list_directory", "list", "."},
	} {
		args := recoveryArgs(f.h.device.ID, tc.path, f.h.grant(t, tc.operation, tc.path), recoveryOperationID)
		result, err := call(client, tc.tool, args)
		requireDenied(t, result, err)
	}
	if f.frames.Load() != 0 || f.h.consumed(t) != 0 {
		t.Fatal("closed required journal fell back to device execution")
	}
}

func TestOptionalRecoveryPreservesUntrackedSDKCalls(t *testing.T) {
	f := newRequiredFixture(t, false)
	client, _ := f.h.client(t, f.h.sign(t, nil))
	result, err := call(client, "read_text_file", arguments(f.h.device.ID, "hello.txt", f.h.grant(t, "read", "hello.txt")))
	requireRead(t, result, err)
	result, err = call(client, "list_directory", arguments(f.h.device.ID, ".", f.h.grant(t, "list", ".")))
	if err != nil || result == nil || result.IsError || result.StructuredContent.(map[string]any)["operation"] != nil {
		t.Fatal("optional recovery no longer permits its legacy untracked path")
	}
	if f.frames.Load() != 2 || f.h.consumed(t) != 2 {
		t.Fatal("legacy optional calls did not execute once each")
	}
}
