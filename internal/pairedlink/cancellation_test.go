package pairedlink

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCancelledQueuedOperationDoesNotDispatch(t *testing.T) {
	for _, deadline := range []bool{false, true} {
		name := "cancelled"
		if deadline {
			name = "deadline"
		}
		t.Run(name, func(t *testing.T) {
			h := fullSetup(t)
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			backend, err := h.f.server.WorkspaceForAccount(h.f.owner, h.f.device.ID)
			if err != nil {
				t.Fatal(err)
			}
			h.f.server.mu.Lock()
			session := h.f.server.active[h.f.device.ID]
			h.f.server.mu.Unlock()
			if session == nil {
				t.Fatal("enrolled device is not connected")
			}
			if err := session.writeMu.Acquire(ctx, 1); err != nil {
				t.Fatal(err)
			}
			locked := true
			defer func() {
				if locked {
					session.writeMu.Release(1)
				}
			}()

			grant := h.grant(t, "read", "hello.txt")
			requestCtx, cancelRequest := context.WithCancel(ctx)
			if deadline {
				cancelRequest()
				requestCtx, cancelRequest = context.WithTimeout(ctx, time.Second)
			}
			defer cancelRequest()
			done := make(chan error, 1)
			go func() {
				_, err := backend.ReadFile(requestCtx, "hello.txt", grant)
				done <- err
			}()
			waitUntil(t, func() bool {
				session.mu.Lock()
				defer session.mu.Unlock()
				return len(session.pending) == 1
			})
			if !deadline {
				cancelRequest()
			}
			<-requestCtx.Done()
			select {
			case err := <-done:
				if !errors.Is(err, requestCtx.Err()) {
					t.Fatalf("queued operation returned %v, want %v", err, requestCtx.Err())
				}
			case <-time.After(time.Second):
				t.Fatal("cancelled operation waited for the device writer")
			}
			session.mu.Lock()
			pending := len(session.pending)
			session.mu.Unlock()
			if pending != 0 {
				t.Fatalf("cancelled operation retained %d pending requests", pending)
			}
			if n, revoked, err := h.state.State(); err != nil || revoked || n != 0 {
				t.Fatalf("unsent operation consumed permission: %d %v %v", n, revoked, err)
			}

			session.writeMu.Release(1)
			locked = false
			content, err := backend.ReadFile(ctx, "hello.txt", grant)
			if err != nil || len(content) == 0 {
				t.Fatalf("later authorized read failed: %v", err)
			}
			if n, revoked, err := h.state.State(); err != nil || revoked || n != 1 {
				t.Fatalf("later read did not consume exactly one permission: %d %v %v", n, revoked, err)
			}
		})
	}
}
