package pairedlink

import (
	"context"
	"errors"
	"os"
	"runtime"
	"testing"
	"time"
)

func TestLiveEnrollmentHistoryLossDisconnectsIdleDevice(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("open-file unlink failure injection runs on Unix")
	}
	for _, replace := range []bool{false, true} {
		name := "missing"
		if replace {
			name = "replacement"
		}
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			client, err := Connect(ctx, f.url, f.device.ID, f.private)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			backend, err := f.server.WorkspaceForAccount(f.owner, f.device.ID)
			if err != nil {
				t.Fatal(err)
			}
			saved := f.dbFile + ".saved"
			if err := os.Rename(f.dbFile, saved); err != nil {
				t.Fatal(err)
			}
			if replace {
				data, err := os.ReadFile(saved)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(f.dbFile, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			// Count the actual session map. No request or ping triggers this;
			// the existing periodic storage/revocation watcher must close it.
			waitUntil(t, func() bool { return f.server.ConnectedCount() == 0 })
			if _, err := backend.ReadFile(ctx, "synthetic.txt", "synthetic-unused-grant"); !errors.Is(err, ErrOwnerDenied) {
				t.Fatalf("lost history allowed later file dispatch: %v", err)
			}
			if replace {
				if err := os.Remove(f.dbFile); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Rename(saved, f.dbFile); err != nil {
				t.Fatal(err)
			}
			if next, err := Connect(ctx, f.url, f.device.ID, f.private); err == nil {
				_ = next.Close()
				t.Fatal("restored pathname silently re-enabled device connection")
			}
		})
	}
}
