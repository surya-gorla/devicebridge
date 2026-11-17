package opauth

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestLiveReplayUnlinkDeniesGrant(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows denies unlinking this open database; this test exercises Unix pathname loss")
	}
	_, signer, _, verifier, filename := newDiskHarness(t)
	grant := permit(t, signer, "read", "file.txt")
	if err := os.Remove(filename); err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyAndConsume(grant, "read", "file.txt"); !errors.Is(err, ErrStateFailed) {
		t.Fatalf("deleted replay database authorized a new grant: %v", err)
	}
	if _, err := os.Stat(filename); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("deleted replay database recreated: %v", err)
	}
}

func TestReplayDescriptorOpenRejectsInitializationRaces(t *testing.T) {
	for _, change := range []string{"new-file-appears", "existing-file-disappears", "existing-file-replaced", "existing-file-truncated", "parent-replaced"} {
		t.Run(change, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "private")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			filename := filepath.Join(dir, "permissions.db")
			directory, err := replayPathInfo(dir)
			if err != nil {
				t.Fatal(err)
			}
			store := &BoltReplayStore{filename: filename, directory: directory}
			var existing os.FileInfo
			fixture := bytes.Repeat([]byte("fixture"), 1024)
			if change == "existing-file-disappears" || change == "existing-file-replaced" || change == "existing-file-truncated" {
				if err := os.WriteFile(filename, fixture, 0600); err != nil {
					t.Fatal(err)
				}
				existing, err = replayPathInfo(filename)
				if err != nil {
					t.Fatal(err)
				}
				if change == "existing-file-truncated" {
					if err := os.Truncate(filename, 4096); err != nil {
						t.Fatal(err)
					}
				} else {
					// Move rather than unlink the original so inode reuse cannot
					// make this deterministic preflight/open race ambiguous.
					if err := os.Rename(filename, filename+".original"); err != nil {
						t.Fatal(err)
					}
				}
			}
			if change == "new-file-appears" || change == "existing-file-replaced" {
				if err := os.WriteFile(filename, fixture, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if change == "parent-replaced" {
				if err := os.Rename(dir, dir+".original"); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(dir, 0700); err != nil {
					t.Fatal(err)
				}
			}
			opened, err := store.openFile(existing)
			if opened != nil {
				opened.Close()
			}
			if !errors.Is(err, ErrStateFailed) || opened != nil {
				t.Fatalf("initialization race accepted: %v", err)
			}
			if change == "new-file-appears" || change == "existing-file-replaced" {
				data, err := os.ReadFile(filename)
				if err != nil || !bytes.Equal(data, fixture) {
					t.Fatalf("racing existing file changed: %v", err)
				}
			} else if change == "existing-file-truncated" {
				if info, err := os.Stat(filename); err != nil || info.Size() != 4096 {
					t.Fatalf("failed open changed truncated file: %v", err)
				}
			} else if _, err := os.Stat(filename); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("failed open created an empty database: %v", err)
			}
		})
	}
}

func TestReplayEmptyExistingFileIsNotInitialized(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, initialize := range []bool{false, true} {
		dir, err := os.MkdirTemp(t.TempDir(), "private-")
		if err != nil {
			t.Fatal(err)
		}
		filename := filepath.Join(dir, "permissions.db")
		if err := os.WriteFile(filename, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if store, err := openBoltReplayStore(filename, pub, oneDevice, initialize); !errors.Is(err, ErrStateFailed) || store != nil {
			if store != nil {
				store.Close()
			}
			t.Fatalf("empty existing state initialized: %v", err)
		}
		info, err := os.Stat(filename)
		if err != nil || info.Size() != 0 {
			t.Fatalf("bbolt modified the rejected empty file: %v", err)
		}
	}
}

func TestLiveReplayParentAndPermissionsStayFailed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix path mutation and permission semantics; this does not validate Windows ACLs")
	}
	for _, change := range []string{"parent", "file-mode", "directory-mode", "file-symlink", "directory-symlink"} {
		t.Run(change, func(t *testing.T) {
			_, _, store, _, filename := newDiskHarness(t)
			dir := filepath.Dir(filename)
			restore := func() {}
			switch change {
			case "parent", "directory-symlink":
				original := dir + ".original"
				if err := os.Rename(dir, original); err != nil {
					t.Fatal(err)
				}
				if change == "parent" {
					if err := os.Mkdir(dir, 0700); err != nil {
						t.Fatal(err)
					}
				} else if err := os.Symlink(original, dir); err != nil {
					t.Fatal(err)
				}
				restore = func() {
					if err := os.Remove(dir); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(original, dir); err != nil {
						t.Fatal(err)
					}
				}
			case "file-mode", "directory-mode":
				target, mode := filename, os.FileMode(0600)
				if change == "directory-mode" {
					target, mode = dir, 0700
				}
				if err := os.Chmod(target, mode|0044); err != nil {
					t.Fatal(err)
				}
				restore = func() {
					if err := os.Chmod(target, mode); err != nil {
						t.Fatal(err)
					}
				}
			case "file-symlink":
				original := filename + ".original"
				if err := os.Rename(filename, original); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(original, filename); err != nil {
					t.Fatal(err)
				}
				restore = func() {
					if err := os.Remove(filename); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(original, filename); err != nil {
						t.Fatal(err)
					}
				}
			}
			if count, revoked, err := store.State(); !errors.Is(err, ErrStateFailed) || count != 0 || !revoked {
				t.Fatalf("unsafe live state reported usable: count=%d revoked=%t err=%v", count, revoked, err)
			}
			restore()
			if err := store.Revoke(); !errors.Is(err, ErrStateFailed) {
				t.Fatalf("restoration revived failed store: %v", err)
			}
		})
	}
}

func TestLiveReplayTruncationDeniedBeforeMappedAccess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows mapped-file truncation policy is not exercised here")
	}
	_, _, store, _, filename := newDiskHarness(t)
	if err := os.Truncate(filename, 4096); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.State(); !errors.Is(err, ErrStateFailed) {
		t.Fatalf("truncated database reached mapped pages: %v", err)
	}
}

func TestReplayPathLossDuringTransactionIsNotAcknowledged(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows denies renaming this open database; this test exercises Unix transaction interleaving")
	}
	for _, write := range []bool{false, true} {
		_, _, store, _, filename := newDiskHarness(t)
		original := filename + ".original"
		err := store.transaction(write, func(tx *bolt.Tx) error {
			if err := os.Rename(filename, original); err != nil {
				t.Fatal(err)
			}
			if write {
				return tx.Bucket(metadataBucket).Put(revokedField, []byte("1"))
			}
			return store.checkBinding(tx.Bucket(metadataBucket))
		})
		if !errors.Is(err, ErrStateFailed) {
			t.Fatalf("transaction acknowledged a lost pathname: %v", err)
		}
		if err := os.Rename(original, filename); err != nil {
			t.Fatal(err)
		}
		if _, _, err := store.State(); !errors.Is(err, ErrStateFailed) {
			t.Fatalf("restoring post-transaction loss revived store: %v", err)
		}
	}
}

func TestReplaySchemaFailureStaysFailedAfterRepair(t *testing.T) {
	_, _, store, _, _ := newDiskHarness(t)
	if err := store.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(metadataBucket).Delete(bindingField)
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.State(); !errors.Is(err, ErrStateFailed) {
		t.Fatalf("corrupt binding accepted: %v", err)
	}
	if err := store.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(metadataBucket).Put(bindingField, store.binding[:])
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Consume("0123456789abcdef0123456789abcdef", fixedNow.Add(30*time.Second), fixedNow); !errors.Is(err, ErrStateFailed) {
		t.Fatalf("repair revived failed store: %v", err)
	}
}

func TestLiveReplayPathLossAndReplacementStayFailed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows denies renaming this open database; this test exercises Unix pathname replacement")
	}
	for _, change := range []string{"missing", "replacement"} {
		for _, first := range []string{"consume", "revoke", "state"} {
			t.Run(change+"/"+first, func(t *testing.T) {
				pub, signer, store, verifier, filename := newDiskHarness(t)
				used := permit(t, signer, "read", "file.txt")
				if err := verifier.VerifyAndConsume(used, "read", "file.txt"); err != nil {
					t.Fatal(err)
				}
				pending := permit(t, signer, "read", "file.txt")
				invoke := func(method string) error {
					switch method {
					case "consume":
						return verifier.VerifyAndConsume(pending, "read", "file.txt")
					case "revoke":
						return store.Revoke()
					default:
						_, _, err := store.State()
						return err
					}
				}
				original := filename + ".original"
				if err := os.Rename(filename, original); err != nil {
					t.Fatal(err)
				}
				if change == "replacement" {
					// Even an exact copy with the same binding and replay history
					// must not hide that the active database lost its pathname.
					data, err := os.ReadFile(original)
					if err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filename, data, 0600); err != nil {
						t.Fatal(err)
					}
				}
				if err := invoke(first); !errors.Is(err, ErrStateFailed) {
					t.Fatalf("%s accepted %s replay path: %v", first, change, err)
				}
				if change == "replacement" {
					if err := os.Remove(filename); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Rename(original, filename); err != nil {
					t.Fatal(err)
				}
				for _, method := range []string{"consume", "revoke", "state"} {
					if err := invoke(method); !errors.Is(err, ErrStateFailed) {
						t.Fatalf("restoring pathname revived %s: %v", method, err)
					}
				}
				if err := store.Close(); err != nil {
					t.Fatal(err)
				}
				reopened, err := OpenExistingBoltReplayStore(filename, pub, oneDevice)
				if err != nil {
					t.Fatal(err)
				}
				defer reopened.Close()
				if count, revoked, err := reopened.State(); err != nil || count != 1 || revoked {
					t.Fatalf("failed methods changed restored durable state: count=%d revoked=%t err=%v", count, revoked, err)
				}
			})
		}
	}
}
