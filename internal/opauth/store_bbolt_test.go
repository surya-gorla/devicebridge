package opauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func newDiskHarness(t *testing.T) (ed25519.PublicKey, *Signer, *BoltReplayStore, *Verifier, string) {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := NewSigner(private, oneDevice)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(t.TempDir(), "devicebridge-private-state-")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "permissions.db")
	store, err := OpenBoltReplayStore(file, pub, oneDevice)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	v, err := NewDurableVerifier(pub, oneDevice, func() time.Time { return fixedNow }, store)
	if err != nil {
		t.Fatal(err)
	}
	return pub, signer, store, v, file
}

func TestDurableOneUseGrantSurvivesClosingAndReopeningDB(t *testing.T) {
	pub, signer, store, v, file := newDiskHarness(t)
	token := permit(t, signer, "read", "file.txt")
	if err := v.VerifyAndConsume(token, "read", "file.txt"); err != nil {
		t.Fatal(err)
	}
	n, revoked, err := store.State()
	if err != nil || n != 1 || revoked {
		t.Fatalf("state=%d revoked=%t err=%v", n, revoked, err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := OpenExistingBoltReplayStore(file, pub, oneDevice)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	next, err := NewDurableVerifier(pub, oneDevice, func() time.Time { return fixedNow }, again)
	if err != nil {
		t.Fatal(err)
	}
	if err := next.VerifyAndConsume(token, "read", "file.txt"); !errors.Is(err, ErrReplay) {
		t.Fatalf("grant reused after restart: %v", err)
	}
	fresh := permit(t, signer, "read", "file.txt")
	if err := next.VerifyAndConsume(fresh, "read", "file.txt"); err != nil {
		t.Fatal(err)
	}
}

func TestPersistentRevocationAndCorruptedStorageFailClosed(t *testing.T) {
	pub, signer, store, v, file := newDiskHarness(t)
	pending := permit(t, signer, "read", "file.txt")
	if err := v.Revoke(); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := OpenExistingBoltReplayStore(file, pub, oneDevice)
	if err != nil {
		t.Fatal(err)
	}
	next, err := NewDurableVerifier(pub, oneDevice, func() time.Time { return fixedNow }, again)
	if err != nil {
		t.Fatal(err)
	}
	if err := next.VerifyAndConsume(pending, "read", "file.txt"); !errors.Is(err, ErrRevoked) {
		t.Fatalf("previously approved operation was allowed after revocation and restart: %v", err)
	}
	if _, revoked := next.Inspect(); !revoked {
		t.Fatal("lost revocation status")
	}
	if err := again.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("not-a-valid-bbolt-database"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenBoltReplayStore(file, pub, oneDevice); err == nil {
		t.Fatal("silently recovered corrupt permissions database")
	}
}

func TestPinnedOwnerAndWorkspaceCannotOpenAnotherStateFile(t *testing.T) {
	pub, _, store, _, file := newDiskHarness(t)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	bad := oneDevice
	bad.Workspace = "other-workspace"
	if _, err := OpenBoltReplayStore(file, pub, bad); err == nil {
		t.Fatal("other workspace reused state")
	}
	bad = oneDevice
	bad.Owner = "another-owner"
	if _, err := OpenBoltReplayStore(file, pub, bad); err == nil {
		t.Fatal("other owner reused state")
	}
	wrongPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenBoltReplayStore(file, wrongPub, oneDevice); err == nil {
		t.Fatal("other public key reused state")
	}
}

func TestConcurrentSignedGrantConsumedExactlyOnceAfterDiskCommit(t *testing.T) {
	_, signer, store, v, _ := newDiskHarness(t)
	const racers = 64
	grant := permit(t, signer, "read", "file.txt")
	var accepted, rejected atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := v.VerifyAndConsume(grant, "read", "file.txt")
			switch {
			case err == nil:
				accepted.Add(1)
			case errors.Is(err, ErrReplay):
				rejected.Add(1)
			default:
				t.Errorf("unexpected disk approval failure: %v", err)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 || rejected.Load() != racers-1 {
		t.Fatalf("atomic consume failed: accepted=%d replayed=%d", accepted.Load(), rejected.Load())
	}
	if n, _, err := store.State(); err != nil || n != 1 {
		t.Fatalf("expected exactly one durable used nonce, got %d error=%v", n, err)
	}
}

func TestClockRollbackCannotReauthorizeExpiredRecords(t *testing.T) {
	pub, signer, store, v, file := newDiskHarness(t)
	original := permit(t, signer, "read", "file.txt")
	if err := v.VerifyAndConsume(original, "read", "file.txt"); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	again, err := OpenExistingBoltReplayStore(file, pub, oneDevice)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	before := fixedNow.Add(-30 * time.Second)
	wrongClock, err := NewDurableVerifier(pub, oneDevice, func() time.Time { return before }, again)
	if err != nil {
		t.Fatal(err)
	}
	token, err := signer.Issue("read", "file.txt", before, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := wrongClock.VerifyAndConsume(token, "read", "file.txt"); !errors.Is(err, ErrClockRollback) {
		t.Fatalf("clock rollback was permitted: %v", err)
	}
}

func TestReplayCacheBoundAndExpiryPruning(t *testing.T) {
	_, signer, store, v, _ := newDiskHarness(t)
	// Bulk create records in a single transaction to avoid thousands of
	// unrelated signatures. This tests the store capacity boundary directly.
	err := store.db.Update(func(tx *bolt.Tx) error {
		used := tx.Bucket(usedBucket)
		for i := 0; i < maxReplayIDs; i++ {
			if err := used.Put([]byte(fmt.Sprintf("%032x", i)), []byte{0, 0, 0, 0, 0, 0, 0, 0}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	fresh := permit(t, signer, "read", "file.txt")
	if err := v.VerifyAndConsume(fresh, "read", "file.txt"); err != nil {
		t.Fatalf("expired records could not be pruned: %v", err)
	}
	// Saturate again with unexpired records; new grant must fail closed.
	err = store.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(usedBucket)
		for i := 0; i < maxReplayIDs; i++ {
			key := []byte(fmt.Sprintf("%032x", i))
			exp := make([]byte, 8)
			binary.BigEndian.PutUint64(exp, uint64(fixedNow.Add(30*time.Second).Unix()))
			if err := b.Put(key, exp); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	next := permit(t, signer, "read", "file.txt")
	if err := v.VerifyAndConsume(next, "read", "file.txt"); !errors.Is(err, ErrFull) {
		t.Fatalf("full active replay cache did not fail closed: %v", err)
	}
}

func TestExclusiveDatabaseLockAndClosedHandle(t *testing.T) {
	pub, signer, store, v, file := newDiskHarness(t)
	start := time.Now()
	if _, err := OpenBoltReplayStore(file, pub, oneDevice); err == nil {
		t.Fatal("second process could open same permission state file")
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("exclusive-lock timeout unbounded")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	grant := permit(t, signer, "read", "file.txt")
	if err := v.VerifyAndConsume(grant, "read", "file.txt"); err == nil {
		t.Fatal("closed state database silently allowed file access")
	}
}

func TestStateFileSymlinksAndLoosePermissionsDenied(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows permission and symlink semantics differ")
	}
	pub, _, _, _, _ := newDiskHarness(t)
	dir, err := os.MkdirTemp(t.TempDir(), "devicebridge-private-state-")
	if err != nil {
		t.Fatal(err)
	}
	original := filepath.Join(dir, "private-file")
	if err := os.WriteFile(original, []byte("unrelated"), 0600); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "permissions.db")
	if err := os.Symlink(original, target); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenBoltReplayStore(target, pub, oneDevice); err == nil {
		t.Fatal("state file symlink accepted")
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("unrelated"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenBoltReplayStore(target, pub, oneDevice); err == nil {
		t.Fatal("world-readable state accepted")
	}
}

func TestAbruptProcessExitKeepsSignedGrantConsumed(t *testing.T) {
	const childEnv = "DEVICEBRIDGE_DURABLE_CHILD"
	if os.Getenv(childEnv) == "yes" {
		rawPub, err := hex.DecodeString(os.Getenv("DEVICEBRIDGE_DURABLE_PUB"))
		if err != nil {
			os.Exit(88)
		}
		dir := os.Getenv("DEVICEBRIDGE_DURABLE_PATH")
		store, err := OpenBoltReplayStore(dir, ed25519.PublicKey(rawPub), oneDevice)
		if err != nil {
			os.Exit(89)
		}
		v, err := NewDurableVerifier(ed25519.PublicKey(rawPub), oneDevice, func() time.Time { return fixedNow }, store)
		if err != nil {
			os.Exit(90)
		}
		if err := v.VerifyAndConsume(os.Getenv("DEVICEBRIDGE_DURABLE_GRANT"), "read", "file.txt"); err != nil {
			os.Exit(91)
		}
		// Intentionally skip all defers and database Close: simulate a
		// crash immediately after a successfully committed authorization.
		os.Exit(42)
	}
	pub, signer, store, _, file := newDiskHarness(t)
	token := permit(t, signer, "read", "file.txt")
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(os.Args[0], "-test.run=^TestAbruptProcessExitKeepsSignedGrantConsumed$")
	command.Env = append(os.Environ(),
		childEnv+"=yes",
		"DEVICEBRIDGE_DURABLE_PUB="+hex.EncodeToString(pub),
		"DEVICEBRIDGE_DURABLE_PATH="+file,
		"DEVICEBRIDGE_DURABLE_GRANT="+token,
	)
	output, err := command.CombinedOutput()
	var status *exec.ExitError
	if !errors.As(err, &status) || status.ExitCode() != 42 {
		t.Fatalf("crash subprocess did not commit: err=%v output=%s", err, output)
	}
	again, err := OpenExistingBoltReplayStore(file, pub, oneDevice)
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	v, err := NewDurableVerifier(pub, oneDevice, func() time.Time { return fixedNow }, again)
	if err != nil {
		t.Fatal(err)
	}
	if err := v.VerifyAndConsume(token, "read", "file.txt"); !errors.Is(err, ErrReplay) {
		t.Fatalf("previously consumed grant accepted after abrupt exit: %v", err)
	}
}

func TestStoreRejectsMalformedUninitializedMetadata(t *testing.T) {
	pub, _, store, _, file := newDiskHarness(t)
	// Simulate an incomplete or tampered metadata record.
	if err := store.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(metadataBucket).Delete(bindingField)
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenBoltReplayStore(file, pub, oneDevice); err == nil {
		t.Fatal("mismatched or missing metadata was reset silently")
	}
}

func TestCorruptStorageDirectoryRefused(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Relative path and files outside a private parent are invalid.
	if _, err := OpenBoltReplayStore("permissions.db", pub, oneDevice); err == nil {
		t.Fatal("relative state path accepted")
	}
	if _, err := OpenBoltReplayStore(filepath.Join(t.TempDir(), "wrong-name.db"), pub, oneDevice); err == nil {
		t.Fatal("unrecognized file name accepted")
	}
	if _, err := OpenBoltReplayStore(filepath.Join(t.TempDir(), "nonexistent", "permissions.db"), pub, oneDevice); err == nil {
		t.Fatal("missing parent directory accepted")
	}
	if _, err := OpenBoltReplayStore(filepath.Join(t.TempDir(), "permissions.db"), nil, oneDevice); err == nil {
		t.Fatal("missing owner public key accepted")
	}
}

func TestOrdinaryDeviceStartupWillNotCreateMissingState(t *testing.T) {
	pub, signer, store, _, file := newDiskHarness(t)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	grant := permit(t, signer, "read", "file.txt")
	if _, err := OpenExistingBoltReplayStore(file, pub, oneDevice); !errors.Is(err, ErrStateFailed) {
		t.Fatalf("missing database was silently reinitialized: %v", err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatalf("missing database unexpectedly recreated: %v", err)
	}
	_ = grant
}
