package pairedlink

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket/wsjson"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/operationlog"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

func durableStore(t *testing.T) (*operationlog.Store, string) {
	t.Helper()
	dir, err := os.MkdirTemp(t.TempDir(), "private-outcomes-")
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(dir, "operations.db")
	store, err := operationlog.Initialize(filename, "pairedlink-test", 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, filename
}

func durableFor(t *testing.T, f *pairingFixture, workspace string, store *operationlog.Store) *DurableWorkspace {
	t.Helper()
	backend, err := f.server.DurableWorkspaceForAccount(f.owner, f.device.ID, workspace, store)
	if err != nil {
		t.Fatal(err)
	}
	return backend
}

func durableID(n int) string { return fmt.Sprintf("%032x", n) }

func TestDurableReadAndListReturnOnceAndRecoverMetadata(t *testing.T) {
	h := fullSetup(t)
	store, filename := durableStore(t)
	backend := durableFor(t, h.f, h.identity.Workspace, store)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	type call struct {
		id, operation, path, grant string
		status                     operationlog.Status
	}
	calls := []call{
		{id: durableID(1), operation: "read", path: "hello.txt", grant: h.grant(t, "read", "hello.txt")},
		{id: durableID(2), operation: "list", path: ".", grant: h.grant(t, "list", ".")},
	}
	for i := range calls {
		c := &calls[i]
		first, err := backend.Execute(ctx, c.id, c.operation, c.path, c.grant)
		if err != nil || first.Duplicate || first.Status.State != operationlog.Completed || len(first.Status.OutcomeSHA256) != 64 {
			t.Fatalf("initial durable operation failed: %+v %v", first.Status, err)
		}
		if c.operation == "read" && len(first.Content) != 46 || c.operation == "list" && len(first.Entries) == 0 {
			t.Fatal("initial operation lost its bounded response")
		}
		c.status = first.Status
		duplicate, err := backend.Execute(ctx, c.id, c.operation, c.path, c.grant)
		if err != nil || !duplicate.Duplicate || duplicate.Status != first.Status || len(duplicate.Content) != 0 || len(duplicate.Entries) != 0 {
			t.Fatalf("duplicate replayed content or changed metadata: %+v %v", duplicate.Status, err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := operationlog.OpenExisting(filename, "pairedlink-test", 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	backend = durableFor(t, h.f, h.identity.Workspace, reopened)
	for _, c := range calls {
		status, err := backend.Status(ctx, c.id)
		if err != nil || status != c.status {
			t.Fatalf("restart lost metadata: %+v %v", status, err)
		}
		duplicate, err := backend.Execute(ctx, c.id, c.operation, c.path, c.grant)
		if err != nil || !duplicate.Duplicate || len(duplicate.Content) != 0 || len(duplicate.Entries) != 0 {
			t.Fatalf("restart replayed an operation: %+v %v", duplicate.Status, err)
		}
	}
	if n, revoked, err := h.state.State(); err != nil || revoked || n != 2 {
		t.Fatalf("duplicates altered device permission consumption: count=%d revoked=%v error=%v", n, revoked, err)
	}
}

func TestDurableConcurrentDuplicateAndFingerprintConflict(t *testing.T) {
	h := fullSetup(t)
	store, _ := durableStore(t)
	backend := durableFor(t, h.f, h.identity.Workspace, store)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	grant := h.grant(t, "read", "hello.txt")
	var originals atomic.Int32
	var group sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < 24; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			result, err := backend.Execute(ctx, durableID(1), "read", "hello.txt", grant)
			if err != nil {
				t.Errorf("duplicate failed: %v", err)
				return
			}
			if !result.Duplicate {
				originals.Add(1)
				if result.Status.State != operationlog.Completed || len(result.Content) != 46 {
					t.Error("winning execution did not complete")
				}
			} else if len(result.Content) != 0 || len(result.Entries) != 0 {
				t.Error("duplicate received file content")
			}
		}()
	}
	close(start)
	group.Wait()
	if originals.Load() != 1 {
		t.Fatalf("duplicate executions won %d times", originals.Load())
	}
	for _, c := range []struct{ operation, path, grant string }{
		{"read", "other.txt", grant}, {"list", "hello.txt", grant}, {"read", "hello.txt", h.grant(t, "read", "hello.txt")},
	} {
		result, err := backend.Execute(ctx, durableID(1), c.operation, c.path, c.grant)
		if !errors.Is(err, operationlog.ErrConflict) || result.Status.ID != "" || len(result.Content) != 0 {
			t.Fatalf("fingerprint conflict admitted: %+v %v", result.Status, err)
		}
	}
	if n, revoked, err := h.state.State(); err != nil || revoked || n != 1 {
		t.Fatalf("duplicates or conflicts consumed extra grants: %d %v %v", n, revoked, err)
	}
}

func TestDurableCancellationBeforeDispatchLeavesGrantUnused(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		t.Run(fmt.Sprint(deadline), func(t *testing.T) {
			h := fullSetup(t)
			store, _ := durableStore(t)
			backend := durableFor(t, h.f, h.identity.Workspace, store)
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			h.f.server.mu.Lock()
			session := h.f.server.active[h.f.device.ID]
			h.f.server.mu.Unlock()
			if err := session.writeMu.Acquire(ctx, 1); err != nil {
				t.Fatal(err)
			}
			locked := true
			defer func() {
				if locked {
					session.writeMu.Release(1)
				}
			}()
			requestCtx, stop := context.WithCancel(ctx)
			if deadline {
				stop()
				requestCtx, stop = context.WithTimeout(ctx, time.Second)
			}
			defer stop()
			grant := h.grant(t, "read", "hello.txt")
			type result struct {
				response OperationResult
				err      error
			}
			done := make(chan result, 1)
			go func() {
				response, err := backend.Execute(requestCtx, durableID(1), "read", "hello.txt", grant)
				done <- result{response, err}
			}()
			waitUntil(t, func() bool {
				session.mu.Lock()
				defer session.mu.Unlock()
				return len(session.pending) == 1
			})
			status, err := backend.Status(ctx, durableID(1))
			if err != nil || status.State != operationlog.Queued {
				t.Fatalf("waiting writer already marked dispatch: %+v %v", status, err)
			}
			if !deadline {
				stop()
			}
			<-requestCtx.Done()
			got := <-done
			wantReason := operationlog.CancelledBeforeDispatch
			if deadline {
				wantReason = operationlog.DeadlineBeforeDispatch
			}
			if !errors.Is(got.err, requestCtx.Err()) || got.response.Status.State != operationlog.Failed || got.response.Status.Reason != wantReason {
				t.Fatalf("cancelled queued work has unsafe status: %+v %v", got.response.Status, got.err)
			}
			duplicate, err := backend.Execute(ctx, durableID(1), "read", "hello.txt", grant)
			if err != nil || !duplicate.Duplicate || duplicate.Status.State != operationlog.Failed {
				t.Fatalf("cancelled ID became executable: %+v %v", duplicate.Status, err)
			}
			if n, _, err := h.state.State(); err != nil || n != 0 {
				t.Fatalf("cancelled request consumed a grant: %d %v", n, err)
			}
			session.writeMu.Release(1)
			locked = false
			response, err := backend.Execute(ctx, durableID(2), "read", "hello.txt", grant)
			if err != nil || response.Status.State != operationlog.Completed {
				t.Fatalf("explicit new-ID retry could not use unconsumed grant: %+v %v", response.Status, err)
			}
		})
	}
}

// These cases use a manually controlled, enrolled WebSocket peer. They do not
// claim on-device execution; real one-use grant enforcement is tested above.
func TestDurableUncertainDispatchNeverRetriesAfterCancelDisconnectOrStoreLoss(t *testing.T) {
	for _, cause := range []string{"cancel", "disconnect", "store-close"} {
		t.Run(cause, func(t *testing.T) {
			f := newFixture(t)
			store, filename := durableStore(t)
			backend := durableFor(t, f, "synthetic-workspace", store)
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			client, err := Connect(ctx, f.url, f.device.ID, f.private)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = client.Close() }()
			announceTestExecutor(t, ctx, f, client)
			grant := strings.Repeat("A", 16) + "." + strings.Repeat("B", 16) + "." + strings.Repeat("C", 16)
			requestCtx, stop := context.WithCancel(ctx)
			defer stop()
			type result struct {
				response OperationResult
				err      error
			}
			done := make(chan result, 1)
			go func() {
				response, err := backend.Execute(requestCtx, durableID(1), "read", "synthetic.txt", grant)
				done <- result{response, err}
			}()
			var request demorpc.Message
			if err := wsjson.Read(ctx, client.conn, &request); err != nil {
				t.Fatal(err)
			}
			if request.ID != durableID(1) || request.Type != "request" {
				t.Fatal("unexpected request envelope")
			}
			status, err := backend.Status(ctx, request.ID)
			if err != nil || status.State != operationlog.Dispatching {
				t.Fatalf("request bytes left before durable dispatch: %+v %v", status, err)
			}
			switch cause {
			case "cancel":
				// This case tests cancellation while awaiting a result and
				// then sends a late result on the still-usable connection.
				// Receiving bytes does not mean the sender finished Write:
				// synchronize with its writer before canceling. Cancellation
				// during Write has a separate deterministic transport test.
				f.server.mu.Lock()
				session := f.server.active[f.device.ID]
				f.server.mu.Unlock()
				if session == nil {
					t.Fatal("ready executor disappeared before cancellation")
				}
				if err := session.writeMu.Acquire(ctx, 1); err != nil {
					t.Fatal(err)
				}
				session.writeMu.Release(1)
				stop()
			case "disconnect":
				_ = client.Close()
			case "store-close":
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
				if err := wsjson.Write(ctx, client.conn, demorpc.Message{Type: "result", DeviceID: f.device.ID, ID: request.ID, Content: "synthetic result withheld after commit failure"}); err != nil {
					t.Fatal(err)
				}
			}
			got := <-done
			if got.err == nil || len(got.response.Content) != 0 || len(got.response.Entries) != 0 {
				t.Fatalf("uncertain operation disclosed content: %+v %v", got.response.Status, got.err)
			}
			if cause == "store-close" {
				if !errors.Is(got.err, operationlog.ErrUnavailable) {
					t.Fatalf("closed store returned %v", got.err)
				}
				reopened, err := operationlog.OpenExisting(filename, "pairedlink-test", 64)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = reopened.Close() })
				backend = durableFor(t, f, "synthetic-workspace", reopened)
			} else if got.response.Status.State != operationlog.Unknown {
				t.Fatalf("possibly dispatched operation is not unknown: %+v", got.response.Status)
			}
			if cause == "cancel" {
				if !errors.Is(got.err, context.Canceled) {
					t.Fatalf("cancel returned %v", got.err)
				}
				// Late results are not a supported reconciliation path.
				if err := wsjson.Write(ctx, client.conn, demorpc.Message{Type: "result", DeviceID: f.device.ID, ID: request.ID, Content: "late synthetic result"}); err != nil {
					t.Fatal(err)
				}
			}
			if cause == "disconnect" {
				if !errors.Is(got.err, ErrOffline) {
					t.Fatalf("uncancelled disconnect returned %v", got.err)
				}
				waitUntil(t, func() bool { return !f.server.IsConnected(f.device.ID) })
				client, err = Connect(ctx, f.url, f.device.ID, f.private)
				if err != nil {
					t.Fatal(err)
				}
				announceTestExecutor(t, ctx, f, client)
			}
			duplicate, err := backend.Execute(ctx, durableID(1), "read", "synthetic.txt", grant)
			if err != nil || !duplicate.Duplicate || duplicate.Status.State != operationlog.Unknown {
				t.Fatalf("uncertain duplicate was retried: %+v %v", duplicate.Status, err)
			}
			// A re-dispatch would be received as a request instead of this pong.
			if err := client.Ping(ctx); err != nil {
				t.Fatalf("duplicate emitted unexpected request: %v", err)
			}
			status, err = backend.Status(ctx, durableID(1))
			if err != nil || status.State != operationlog.Unknown {
				t.Fatalf("late outcome reconciled silently: %+v %v", status, err)
			}
		})
	}
}

func TestDurableDeviceRejectionIsBoundedFailure(t *testing.T) {
	h := fullSetup(t)
	store, _ := durableStore(t)
	backend := durableFor(t, h.f, h.identity.Workspace, store)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	grant := h.grant(t, "read", "hello.txt")
	result, err := backend.Execute(ctx, durableID(1), "read", "different-synthetic.txt", grant)
	if !errors.Is(err, ErrDeviceRejected) || result.Status.State != operationlog.Failed || result.Status.Reason != operationlog.DeviceRejected {
		t.Fatalf("signed grant for a different path accepted: %+v %v", result.Status, err)
	}
	duplicate, err := backend.Execute(ctx, durableID(1), "read", "different-synthetic.txt", grant)
	if err != nil || !duplicate.Duplicate || duplicate.Status.State != operationlog.Failed {
		t.Fatalf("rejected operation retried: %+v %v", duplicate.Status, err)
	}
	if n, _, err := h.state.State(); err != nil || n != 0 {
		t.Fatalf("mismatched grant consumed: %d %v", n, err)
	}
}

func TestDurableStatusAndExecutionReauthorizeOwnerDeviceAndWorkspace(t *testing.T) {
	var nanos atomic.Int64
	nanos.Store(time.Now().UnixNano())
	f := newFixtureWithClock(t, func() time.Time { return time.Unix(0, nanos.Load()).UTC() })
	store, _ := durableStore(t)
	backend := durableFor(t, f, "synthetic-workspace", store)
	ctx := context.Background()
	grant := strings.Repeat("A", 16) + "." + strings.Repeat("B", 16) + "." + strings.Repeat("C", 16)
	// No device connection is required to retrieve an offline, failed attempt.
	result, err := backend.Execute(ctx, durableID(1), "read", "synthetic.txt", grant)
	if !errors.Is(err, ErrOffline) || result.Status.State != operationlog.Failed {
		t.Fatalf("offline operation status incorrect: %+v %v", result.Status, err)
	}
	for _, owner := range []pairing.Owner{{Tenant: "other-tenant", User: f.owner.Owner().User}, {Tenant: f.owner.Owner().Tenant, User: "other-owner"}} {
		principal, err := pairing.AuthorizeOwner(ctx, "synthetic-authenticated-account-test-token", fakeOwnerAuth{owner: owner}, pairing.TokenRequirements{Issuer: "https://fake-idp.invalid", Audience: "devicebridge:paired-test"}, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.server.DurableWorkspaceForAccount(principal, f.device.ID, "synthetic-workspace", store); !errors.Is(err, ErrOwnerDenied) {
			t.Fatalf("cross-owner durable workspace accepted: %v", err)
		}
	}
	if _, err := f.server.DurableWorkspaceForAccount(f.owner, "dev_fedcba9876543210fedcba9876543210", "synthetic-workspace", store); !errors.Is(err, ErrOwnerDenied) {
		t.Fatalf("unrelated device accepted: %v", err)
	}
	otherWorkspace := durableFor(t, f, "other-workspace", store)
	if status, err := otherWorkspace.Status(ctx, durableID(1)); !errors.Is(err, operationlog.ErrNotFound) || status.ID != "" {
		t.Fatalf("cross-workspace status leaked: %+v %v", status, err)
	}
	if result, err := otherWorkspace.Execute(ctx, durableID(1), "read", "synthetic.txt", grant); !errors.Is(err, operationlog.ErrConflict) || result.Status.ID != "" {
		t.Fatalf("cross-workspace ID reused: %+v %v", result.Status, err)
	}
	nanos.Store(time.Now().Add(2 * time.Hour).UnixNano())
	if status, err := backend.Status(ctx, durableID(1)); !errors.Is(err, ErrOwnerDenied) || status.ID != "" {
		t.Fatalf("expired identity read metadata: %+v %v", status, err)
	}
	if result, err := backend.Execute(ctx, durableID(1), "read", "synthetic.txt", grant); !errors.Is(err, ErrOwnerDenied) || result.Status.ID != "" {
		t.Fatalf("expired identity reused completion: %+v %v", result.Status, err)
	}
	nanos.Store(time.Now().UnixNano())
	if err := f.coordinator.Revoke(f.owner, f.device.ID); err != nil {
		t.Fatal(err)
	}
	if status, err := backend.Status(ctx, durableID(1)); !errors.Is(err, ErrOwnerDenied) || status.ID != "" {
		t.Fatalf("revoked device metadata leaked: %+v %v", status, err)
	}
}

func TestDurableMissingJournalNeverDispatches(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unlink of an open journal is a Unix failure injection")
	}
	h := fullSetup(t)
	store, filename := durableStore(t)
	backend := durableFor(t, h.f, h.identity.Workspace, store)
	if err := os.Remove(filename); err != nil {
		t.Fatal(err)
	}
	result, err := backend.Execute(context.Background(), durableID(1), "read", "hello.txt", h.grant(t, "read", "hello.txt"))
	if !errors.Is(err, operationlog.ErrUnavailable) || result.Status.ID != "" {
		t.Fatalf("missing journal allowed execution: %+v %v", result.Status, err)
	}
	if n, _, err := h.state.State(); err != nil || n != 0 {
		t.Fatalf("journal loss consumed an owner grant: %d %v", n, err)
	}
}
