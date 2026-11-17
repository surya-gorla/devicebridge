package operationlog

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/surya-gorla/devicebridge/internal/opcontract"
	bolt "go.etcd.io/bbolt"
)

func fixtureRequest() opcontract.Request {
	return opcontract.Request{
		Tenant: "synthetic-tenant", Owner: "synthetic-owner", Device: "dev_0123456789abcdef0123456789abcdef", Workspace: "synthetic-workspace",
		Operation: "read", Path: "synthetic-private-file.txt",
		Approval: strings.Repeat("A", 16) + "." + strings.Repeat("B", 16) + "." + strings.Repeat("C", 16),
	}
}

func fixtureOperation(t *testing.T, n int) Operation {
	t.Helper()
	op, err := NewOperation(fmt.Sprintf("%032x", n), fixtureRequest())
	if err != nil {
		t.Fatal(err)
	}
	return op
}

func fixtureStore(t *testing.T, limit int) (*Store, string) {
	t.Helper()
	dir, err := os.MkdirTemp(t.TempDir(), "private-operations-")
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(dir, "operations.db")
	store, err := Initialize(filename, "synthetic-service", limit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, filename
}

func TestConcurrentDuplicateClaimsAndDispatchAreSingleWinner(t *testing.T) {
	store, _ := fixtureStore(t, 4)
	op := fixtureOperation(t, 1)
	var claims, dispatches atomic.Int32
	var group sync.WaitGroup
	for i := 0; i < 48; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			status, created, err := store.Begin(op)
			if err != nil || status.ID != op.id {
				t.Errorf("claim failed: status=%+v error=%v", status, err)
			}
			if created {
				claims.Add(1)
			}
			_, err = store.MarkDispatch(op)
			if err == nil {
				dispatches.Add(1)
			} else if !errors.Is(err, ErrTransition) {
				t.Errorf("unexpected dispatch denial: %v", err)
			}
		}()
	}
	group.Wait()
	if claims.Load() != 1 || dispatches.Load() != 1 {
		t.Fatalf("multiple claims or dispatch permits: claims=%d dispatches=%d", claims.Load(), dispatches.Load())
	}
	if _, err := store.Complete(op, []byte("synthetic result")); err != nil {
		t.Fatal(err)
	}
	status, created, err := store.Begin(op)
	if err != nil || created || status.State != Completed {
		t.Fatalf("completed duplicate claimed again: %+v %v %v", status, created, err)
	}
	if _, err := store.MarkDispatch(op); !errors.Is(err, ErrTransition) {
		t.Fatalf("completed operation dispatched again: %v", err)
	}
}

func TestCanonicalConflictAndPrivateScope(t *testing.T) {
	store, _ := fixtureStore(t, 8)
	op := fixtureOperation(t, 1)
	if _, _, err := store.Begin(op); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*opcontract.Request){
		"tenant":    func(r *opcontract.Request) { r.Tenant = "other-tenant" },
		"owner":     func(r *opcontract.Request) { r.Owner = "other-owner" },
		"device":    func(r *opcontract.Request) { r.Device = "dev_fedcba9876543210fedcba9876543210" },
		"workspace": func(r *opcontract.Request) { r.Workspace = "other-workspace" },
		"operation": func(r *opcontract.Request) { r.Operation = "list" },
		"path":      func(r *opcontract.Request) { r.Path = "other-synthetic.txt" },
		"approval":  func(r *opcontract.Request) { r.Approval += "x" },
	} {
		t.Run(name, func(t *testing.T) {
			request := fixtureRequest()
			change(&request)
			other, err := NewOperation(op.id, request)
			if err != nil {
				t.Fatal(err)
			}
			if status, created, err := store.Begin(other); !errors.Is(err, ErrConflict) || created || status.ID != "" {
				t.Fatalf("conflicting request admitted or metadata leaked: %+v %v %v", status, created, err)
			}
			if _, err := store.MarkDispatch(other); !errors.Is(err, ErrConflict) {
				t.Fatalf("conflicting request changed state: %v", err)
			}
			if other.scope != op.scope {
				if status, err := store.Status(other.scope, op.id); !errors.Is(err, ErrNotFound) || status.ID != "" {
					t.Fatalf("cross-scope metadata returned: %+v %v", status, err)
				}
			}
		})
	}
}

func TestTerminalOutcomesAndStorageBounds(t *testing.T) {
	store, filename := fixtureStore(t, 3)
	completed, unknown, failed := fixtureOperation(t, 1), fixtureOperation(t, 2), fixtureOperation(t, 3)
	for _, op := range []Operation{completed, unknown, failed} {
		if _, _, err := store.Begin(op); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := store.Begin(fixtureOperation(t, 4)); !errors.Is(err, ErrCapacity) {
		t.Fatalf("capacity allowed forgetting old IDs: %v", err)
	}
	if _, err := store.MarkDispatch(completed); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Complete(completed, make([]byte, MaxResultBytes+1)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unbounded result admitted: %v", err)
	}
	outcome := []byte("SYNTHETIC_PRIVATE_RESULT_MUST_NOT_BE_STORED")
	status, err := store.Complete(completed, outcome)
	want := sha256.Sum256(outcome)
	if err != nil || status.OutcomeSHA256 != hex.EncodeToString(want[:]) || status.OutcomeBytes != len(outcome) {
		t.Fatalf("outcome digest incorrect: %+v %v", status, err)
	}
	if _, err := store.Complete(completed, outcome); err != nil {
		t.Fatalf("identical completion was not idempotent: %v", err)
	}
	if _, err := store.Complete(completed, []byte("changed outcome")); !errors.Is(err, ErrConflict) {
		t.Fatalf("completed result changed: %v", err)
	}
	if _, err := store.MarkDispatch(unknown); err != nil {
		t.Fatal(err)
	}
	if _, err := store.MarkUnknown(unknown); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Complete(unknown, outcome); !errors.Is(err, ErrTransition) {
		t.Fatalf("unknown outcome silently reconciled: %v", err)
	}
	if _, err := store.MarkDispatch(unknown); !errors.Is(err, ErrTransition) {
		t.Fatalf("unknown operation retried: %v", err)
	}
	if _, err := store.FailBeforeDispatch(failed, CancelledBeforeDispatch); err != nil {
		t.Fatal(err)
	}
	if _, err := store.MarkDispatch(failed); !errors.Is(err, ErrTransition) {
		t.Fatalf("cancelled operation retried: %v", err)
	}
	if _, err := store.FailBeforeDispatch(completed, Reason("unbounded private exception")); !errors.Is(err, ErrInvalid) {
		t.Fatalf("arbitrary diagnostic accepted: %v", err)
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	request := fixtureRequest()
	for _, secret := range [][]byte{outcome, []byte(request.Path), []byte(request.Approval)} {
		if bytes.Contains(data, secret) {
			t.Fatal("journal retained a raw path, permission or result")
		}
	}
	encoded, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{request.Tenant, request.Owner, request.Device, request.Workspace, request.Path, request.Approval, string(outcome)} {
		if bytes.Contains(encoded, []byte(secret)) {
			t.Fatal("public status contained private request fields")
		}
	}
}

func TestExplicitInitializationAndExistingOnlyStartup(t *testing.T) {
	store, filename := fixtureStore(t, 4)
	if other, err := Initialize(filename, "synthetic-service", 4); !errors.Is(err, ErrConflict) || other != nil {
		t.Fatalf("initialization overwrote an existing journal: %v", err)
	}
	if other, err := OpenExisting(filename, "synthetic-service", 4); !errors.Is(err, ErrUnavailable) || other != nil {
		t.Fatalf("second opener acquired a live journal: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for _, config := range []struct {
		namespace string
		limit     int
	}{{"another-service", 4}, {"synthetic-service", 3}} {
		if other, err := OpenExisting(filename, config.namespace, config.limit); !errors.Is(err, ErrUnavailable) || other != nil {
			t.Fatalf("mismatched journal accepted: %v", err)
		}
	}
	if err := os.Remove(filename); err != nil {
		t.Fatal(err)
	}
	if other, err := OpenExisting(filename, "synthetic-service", 4); !errors.Is(err, ErrUnavailable) || other != nil {
		t.Fatalf("startup recreated missing history: %v", err)
	}
	if _, err := os.Stat(filename); !os.IsNotExist(err) {
		t.Fatalf("failed startup created a journal: %v", err)
	}
}

func TestLostOrReplacedActiveStoreFailsSticky(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows denies unlinking this open database; native ACL checks are a separate gate")
	}
	for _, replacement := range []bool{false, true} {
		t.Run(fmt.Sprint(replacement), func(t *testing.T) {
			store, filename := fixtureStore(t, 4)
			op := fixtureOperation(t, 1)
			if _, _, err := store.Begin(op); err != nil {
				t.Fatal(err)
			}
			original := filename + ".moved"
			if err := os.Rename(filename, original); err != nil {
				t.Fatal(err)
			}
			if replacement {
				data, err := os.ReadFile(original)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filename, data, 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := store.MarkDispatch(op); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("lost identity permitted dispatch: %v", err)
			}
			if replacement {
				if err := os.Remove(filename); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Rename(original, filename); err != nil {
				t.Fatal(err)
			}
			if _, err := store.Status(op.scope, op.id); !errors.Is(err, ErrUnavailable) {
				t.Fatalf("restored path silently reset failed store: %v", err)
			}
		})
	}
}

func TestCorruptJournalRefusesStartup(t *testing.T) {
	for name, corrupt := range map[string]func(*bolt.Tx) error{
		"missing bucket": func(tx *bolt.Tx) error { return tx.DeleteBucket(recordsBucket) },
		"wrong version": func(tx *bolt.Tx) error {
			return tx.Bucket(metadataBucket).Put([]byte("format"), []byte("other-version"))
		},
		"record count": func(tx *bolt.Tx) error { return tx.Bucket(metadataBucket).Put([]byte("count"), number(0)) },
		"record bytes": func(tx *bolt.Tx) error { return tx.Bucket(metadataBucket).Put([]byte("bytes"), number(1)) },
		"truncated record": func(tx *bolt.Tx) error {
			key, _ := tx.Bucket(recordsBucket).Cursor().First()
			return tx.Bucket(recordsBucket).Put(key, []byte("{"))
		},
		"unexpected bucket": func(tx *bolt.Tx) error { _, err := tx.CreateBucket([]byte("other")); return err },
		"unknown state": func(tx *bolt.Tx) error {
			rows := tx.Bucket(recordsBucket)
			key, value := rows.Cursor().First()
			data := bytes.Replace(value, []byte(`"queued"`), []byte(`"broken"`), 1)
			return rows.Put(key, data)
		},
	} {
		t.Run(name, func(t *testing.T) {
			store, filename := fixtureStore(t, 4)
			if _, _, err := store.Begin(fixtureOperation(t, 1)); err != nil {
				t.Fatal(err)
			}
			if err := store.Close(); err != nil {
				t.Fatal(err)
			}
			db, err := bolt.Open(filename, 0600, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := db.Update(corrupt); err != nil {
				t.Fatal(err)
			}
			if err := db.Close(); err != nil {
				t.Fatal(err)
			}
			if other, err := OpenExisting(filename, "synthetic-service", 4); !errors.Is(err, ErrUnavailable) || other != nil {
				t.Fatalf("corrupt history accepted: %v", err)
			}
		})
	}
	store, filename := fixtureStore(t, 4)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, make([]byte, 8192), 0600); err != nil {
		t.Fatal(err)
	}
	if other, err := OpenExisting(filename, "synthetic-service", 4); !errors.Is(err, ErrUnavailable) || other != nil {
		t.Fatalf("invalid database accepted: %v", err)
	}
}

func TestAlreadyTruncatedActiveJournalFailsBeforeMappedRead(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("native Windows open-file truncation policy is not exercised here")
	}
	store, filename := fixtureStore(t, 4)
	op := fixtureOperation(t, 1)
	if _, _, err := store.Begin(op); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filename, 4096); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Status(op.scope, op.id); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("truncated journal reached mapped data: %v", err)
	}
}

func TestPrivateModeSymlinkAndInvalidInputs(t *testing.T) {
	store, filename := fixtureStore(t, 4)
	if _, _, err := store.Begin(Operation{}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unconstructed operation accepted: %v", err)
	}
	for _, id := range []string{"", "../escape", strings.Repeat("a", 31), strings.Repeat("G", 32), strings.Repeat("a", 33)} {
		if _, err := NewOperation(id, fixtureRequest()); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid operation ID accepted: %v", err)
		}
	}
	if _, err := store.Status(Scope{}, strings.Repeat("a", 32)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unbound status accepted: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Chmod(filename, 0644); err != nil {
		t.Fatal(err)
	}
	if other, err := OpenExisting(filename, "synthetic-service", 4); !errors.Is(err, ErrUnavailable) || other != nil {
		t.Fatalf("publicly readable journal accepted: %v", err)
	}
	if err := os.Chmod(filename, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filename, filename+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filename+".real", filename); err != nil {
		t.Fatal(err)
	}
	if other, err := OpenExisting(filename, "synthetic-service", 4); !errors.Is(err, ErrUnavailable) || other != nil {
		t.Fatalf("symlink journal accepted: %v", err)
	}
}

// The helper exits without Store.Close or deferred cleanup, after acknowledged
// commits. This proves process-crash recovery, not physical power-loss behavior.
func TestAbruptProcessExitDoesNotReplayDispatch(t *testing.T) {
	if os.Getenv("DEVICEBRIDGE_OPERATIONLOG_CRASH_CHILD") == "1" {
		filename := os.Getenv("DEVICEBRIDGE_OPERATIONLOG_CRASH_PATH")
		store, err := Initialize(filename, "synthetic-service", 4)
		if err != nil {
			t.Fatal(err)
		}
		for n := 1; n <= 3; n++ {
			op := fixtureOperation(t, n)
			if _, _, err := store.Begin(op); err != nil {
				t.Fatal(err)
			}
			if n >= 2 {
				if _, err := store.MarkDispatch(op); err != nil {
					t.Fatal(err)
				}
			}
			if n == 3 {
				if _, err := store.Complete(op, []byte("synthetic-completion")); err != nil {
					t.Fatal(err)
				}
			}
		}
		os.Exit(23)
	}
	dir, err := os.MkdirTemp(t.TempDir(), "private-crash-")
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(dir, "operations.db")
	command := exec.Command(os.Args[0], "-test.run=^TestAbruptProcessExitDoesNotReplayDispatch$")
	command.Env = append(os.Environ(), "DEVICEBRIDGE_OPERATIONLOG_CRASH_CHILD=1", "DEVICEBRIDGE_OPERATIONLOG_CRASH_PATH="+filename)
	output, err := command.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 23 {
		t.Fatalf("crash helper failed: %v\n%s", err, output)
	}
	store, err := OpenExisting(filename, "synthetic-service", 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	for i, state := range []State{Failed, Unknown, Completed} {
		op := fixtureOperation(t, i+1)
		status, created, err := store.Begin(op)
		if err != nil || created || status.State != state {
			t.Fatalf("recovery changed retry safety: %+v created=%v error=%v", status, created, err)
		}
		if _, err := store.MarkDispatch(op); !errors.Is(err, ErrTransition) {
			t.Fatalf("recovered operation was executable: %v", err)
		}
	}
}
