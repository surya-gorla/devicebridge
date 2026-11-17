package pairing

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestLiveCoordinatorHistoryLossIsSticky(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native Windows open-file deletion policy and ACLs need separate execution")
	}
	for _, change := range []string{"missing", "replacement", "directory", "symlink", "file-mode", "directory-mode"} {
		t.Run(change, func(t *testing.T) {
			c, _, filename := setup(t)
			request, private := startApproved(t, c, testOwner)
			device := finish(t, c, request, private)
			principal := verifiedForTest(t, "files:read")
			if _, err := c.DeviceForWorkspaceRead(principal, device.ID); err != nil {
				t.Fatal(err)
			}
			dir := filepath.Dir(filename)
			var restore func() error
			switch change {
			case "missing", "replacement", "symlink":
				saved := filename + ".saved"
				if err := os.Rename(filename, saved); err != nil {
					t.Fatal(err)
				}
				restore = func() error {
					if change != "missing" {
						if err := os.Remove(filename); err != nil {
							return err
						}
					}
					return os.Rename(saved, filename)
				}
				if change == "replacement" {
					data, err := os.ReadFile(saved)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filename, data, 0600); err != nil {
						t.Fatal(err)
					}
				} else if change == "symlink" {
					if err := os.Symlink(saved, filename); err != nil {
						t.Fatal(err)
					}
				}
			case "directory":
				saved := dir + ".saved"
				if err := os.Rename(dir, saved); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
				data, err := os.ReadFile(filepath.Join(saved, "pairing.db"))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filename, data, 0600); err != nil {
					t.Fatal(err)
				}
				restore = func() error {
					if err := os.RemoveAll(dir); err != nil {
						return err
					}
					return os.Rename(saved, dir)
				}
			case "file-mode":
				if err := os.Chmod(filename, 0644); err != nil {
					t.Fatal(err)
				}
				restore = func() error { return os.Chmod(filename, 0600) }
			case "directory-mode":
				if err := os.Chmod(dir, 0755); err != nil {
					t.Fatal(err)
				}
				restore = func() error { return os.Chmod(dir, 0700) }
			}
			if active, err := c.IsDeviceActive(device.ID); !errors.Is(err, ErrStorage) || active {
				t.Errorf("changed history retained device authorization: active=%v error=%v", active, err)
			}
			if record, err := c.DeviceForWorkspaceRead(principal, device.ID); !errors.Is(err, ErrStorage) || record.ID != "" {
				t.Errorf("changed history allowed file authorization: device=%s error=%v", record.ID, err)
			}
			if _, err := c.StartConnectionChallenge(device.ID); !errors.Is(err, ErrStorage) {
				t.Errorf("changed history accepted a connection challenge: %v", err)
			}
			if err := restore(); err != nil {
				t.Fatal(err)
			}
			if active, err := c.IsDeviceActive(device.ID); !errors.Is(err, ErrStorage) || active {
				t.Errorf("restoring pathname silently resumed authorization: active=%v error=%v", active, err)
			}
			if _, err := c.DeviceForWorkspaceRead(principal, device.ID); !errors.Is(err, ErrStorage) {
				t.Errorf("restoring pathname resumed file authorization: %v", err)
			}
		})
	}
}

func TestClosedCoordinatorDeniesAllDeviceAuthority(t *testing.T) {
	c, _, _ := setup(t)
	request, private := startApproved(t, c, testOwner)
	device := finish(t, c, request, private)
	principal := verifiedForTest(t, "files:read")
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if active, err := c.IsDeviceActive(device.ID); err == nil || active {
		t.Fatalf("closed history retained active device: %v %v", active, err)
	}
	if _, err := c.DeviceForWorkspaceRead(principal, device.ID); err == nil {
		t.Fatal("closed history allowed file authorization")
	}
	if _, err := c.StartConnectionChallenge(device.ID); err == nil {
		t.Fatal("closed history allowed handshake")
	}
}

func TestCoordinatorCorruptionRemainsDeniedAfterInPlaceRepair(t *testing.T) {
	c, _, filename := setup(t)
	request, private := startApproved(t, c, testOwner)
	device := finish(t, c, request, private)
	principal := verifiedForTest(t, "files:read")
	if err := c.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(metaBucket).Delete([]byte("version"))
	}); err != nil {
		t.Fatal(err)
	}
	if active, err := c.IsDeviceActive(device.ID); !errors.Is(err, ErrStorage) || active {
		t.Fatalf("corrupt schema retained authority: %v %v", active, err)
	}
	// A deliberately privileged fixture repair bypasses the failed wrapper.
	// Restoring bytes must not re-enable that live authorization handle.
	if err := c.db.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(metaBucket).Put([]byte("version"), []byte(dbVersion))
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DeviceForWorkspaceRead(principal, device.ID); !errors.Is(err, ErrStorage) {
		t.Fatalf("repair silently resumed failed authorization handle: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenCoordinator(filename, func() time.Time { return testNow })
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.DeviceForWorkspaceRead(principal, device.ID); err != nil {
		t.Fatalf("explicit reopen of repaired existing history failed: %v", err)
	}
}

func TestCoordinatorRejectsAlreadyTruncatedHistoryBeforeMappedRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix truncation failure injection")
	}
	c, _, filename := setup(t)
	request, private := startApproved(t, c, testOwner)
	device := finish(t, c, request, private)
	if err := os.Truncate(filename, 4096); err != nil {
		t.Fatal(err)
	}
	if active, err := c.IsDeviceActive(device.ID); !errors.Is(err, ErrStorage) || active {
		t.Fatalf("truncated history reached mapped data: %v %v", active, err)
	}
}

func TestCoordinatorInitializeHasOneExclusiveWinner(t *testing.T) {
	dir, err := os.MkdirTemp(t.TempDir(), "private-exclusive-")
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(dir, "pairing.db")
	var group sync.WaitGroup
	opened := make(chan *Coordinator, 12)
	start := make(chan struct{})
	for i := 0; i < 12; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			coordinator, err := InitializeCoordinator(filename, func() time.Time { return testNow })
			if err == nil {
				opened <- coordinator
			}
		}()
	}
	close(start)
	group.Wait()
	close(opened)
	var winner *Coordinator
	count := 0
	for coordinator := range opened {
		count++
		if winner == nil {
			winner = coordinator
		} else {
			_ = coordinator.Close()
		}
	}
	if count != 1 {
		t.Fatalf("initialization returned %d successful coordinators", count)
	}
	defer winner.Close()
	request, private := startApproved(t, winner, testOwner)
	device := finish(t, winner, request, private)
	if active, err := winner.IsDeviceActive(device.ID); err != nil || !active {
		t.Fatalf("racing initialization damaged winning history: %v %v", active, err)
	}
}

func TestCoordinatorDetectsHistoryLossBeforeReturningTransaction(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix rename failure injection")
	}
	for _, write := range []bool{false, true} {
		name := "read"
		if write {
			name = "write"
		}
		t.Run(name, func(t *testing.T) {
			c, _, filename := setup(t)
			request, private := startApproved(t, c, testOwner)
			device := finish(t, c, request, private)
			method := c.db.View
			if write {
				method = c.db.Update
			}
			saved := filename + ".saved"
			err := method(func(tx *bolt.Tx) error {
				if tx.Bucket(devicesBucket).Get([]byte(device.ID)) == nil {
					t.Fatal("missing fixture enrollment")
				}
				return os.Rename(filename, saved)
			})
			if !errors.Is(err, ErrStorage) {
				t.Fatalf("transaction returned success after losing history: %v", err)
			}
			if err := os.Rename(saved, filename); err != nil {
				t.Fatal(err)
			}
			if active, err := c.IsDeviceActive(device.ID); !errors.Is(err, ErrStorage) || active {
				t.Fatalf("restored post-transaction history resumed authority: %v %v", active, err)
			}
		})
	}
}
