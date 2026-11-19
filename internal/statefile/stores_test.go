package statefile_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/surya-gorla/devicebridge/internal/opauth"
	"github.com/surya-gorla/devicebridge/internal/operationlog"
	"github.com/surya-gorla/devicebridge/internal/pairing"
	"github.com/surya-gorla/devicebridge/internal/statefile"
	bolt "go.etcd.io/bbolt"
)

type authorityCase struct {
	name string
	open func(string, bool) (io.Closer, func() error, error)
}

func authorityCases(t *testing.T) []authorityCase {
	t.Helper()
	public, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	identity := opauth.Identity{Tenant: "test-tenant", Owner: "test-owner", Device: "dev_0123456789abcdef0123456789abcdef", Workspace: "test-workspace"}
	strict := statefile.Options{RequirePrivateCustody: true}
	return []authorityCase{
		{"pairing.db", func(file string, initialize bool) (io.Closer, func() error, error) {
			var store *pairing.Coordinator
			var err error
			if initialize {
				store, err = pairing.InitializeCoordinator(file, nil, strict)
			} else {
				store, err = pairing.OpenCoordinator(file, nil, strict)
			}
			return store, func() error { _, _, err := store.ReadyState(); return err }, err
		}},
		{"operations.db", func(file string, initialize bool) (io.Closer, func() error, error) {
			var store *operationlog.Store
			var err error
			if initialize {
				store, err = operationlog.Initialize(file, "test-service", 4, strict)
			} else {
				store, err = operationlog.OpenExisting(file, "test-service", 4, strict)
			}
			return store, func() error {
				_, err := store.Status(operationlog.Scope{Tenant: identity.Tenant, Owner: identity.Owner, Device: identity.Device, Workspace: identity.Workspace}, "0123456789abcdef0123456789abcdef")
				if errors.Is(err, operationlog.ErrNotFound) {
					return nil
				}
				return err
			}, err
		}},
		{"permissions.db", func(file string, initialize bool) (io.Closer, func() error, error) {
			var store *opauth.BoltReplayStore
			var err error
			if initialize {
				store, err = opauth.OpenBoltReplayStore(file, public, identity, strict)
			} else {
				store, err = opauth.OpenExistingBoltReplayStore(file, public, identity, strict)
			}
			return store, func() error { _, _, err := store.State(); return err }, err
		}},
	}
}

func TestPrivateAuthorityStoresLifecycleAndMissingState(t *testing.T) {
	for _, test := range authorityCases(t) {
		t.Run(test.name, func(t *testing.T) {
			directory := privateTestDirectory(t)
			filename := filepath.Join(directory, test.name)
			store, check, err := test.open(filename, true)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			if check() != nil {
				t.Fatal("new private authority state unavailable")
			}
			if other, _, err := test.open(filename, false); err == nil {
				other.Close()
				t.Fatal("second writer opened live authority state")
			}
			if store.Close() != nil || store.Close() != nil {
				t.Fatal("idempotent authority-store close failed")
			}
			store, check, err = test.open(filename, false)
			if err != nil || check() != nil {
				t.Fatal("private authority state did not reopen after failed competing open")
			}
			if store.Close() != nil || os.Remove(filename) != nil {
				t.Fatal("closed authority file remained held")
			}
			if other, _, err := test.open(filename, false); err == nil {
				other.Close()
				t.Fatal("existing-only startup recreated missing authority state")
			}
			if _, err := os.Lstat(filename); !errors.Is(err, os.ErrNotExist) {
				t.Fatal("failed existing-only startup left a replacement file")
			}
			if os.Rename(directory, directory+"-closed") != nil {
				t.Fatal("failed open leaked parent custody")
			}
		})
	}
}

func TestPrivateAuthorityStoresRejectExistingAliasesAndProtectionChanges(t *testing.T) {
	for _, test := range authorityCases(t) {
		t.Run(test.name, func(t *testing.T) {
			filename := filepath.Join(privateTestDirectory(t), test.name)
			store, _, err := test.open(filename, true)
			if err != nil {
				t.Fatal(err)
			}
			if store.Close() != nil {
				t.Fatal("fixture authority store did not close")
			}
			before, err := os.ReadFile(filename)
			if err != nil {
				t.Fatal(err)
			}
			alias := filepath.Join(t.TempDir(), "authority-alias")
			if os.Link(filename, alias) != nil {
				t.Fatal("hard-link control failed")
			}
			if other, _, err := test.open(filename, false); err == nil {
				other.Close()
				t.Fatal("hard-linked existing authority store accepted")
			}
			if os.Remove(alias) != nil {
				t.Fatal("hard-link control cleanup failed")
			}
			changeTestProtection(t, filename, true)
			protection := testProtection(t, filename)
			if other, _, err := test.open(filename, false); err == nil {
				other.Close()
				t.Fatal("broad existing authority-file protection accepted")
			}
			after, err := os.ReadFile(filename)
			if err != nil || !bytes.Equal(before, after) || protection != testProtection(t, filename) {
				t.Fatal("rejected startup repaired permissions or changed authority history")
			}
			// Only this test's explicit cleanup restores the control's metadata.
			changeTestProtection(t, filename, false)
		})
	}
}

func TestPrivateAuthorityStoresLatchLiveProtectionFailure(t *testing.T) {
	for _, test := range authorityCases(t) {
		t.Run(test.name, func(t *testing.T) {
			filename := filepath.Join(privateTestDirectory(t), test.name)
			store, check, err := test.open(filename, true)
			if err != nil {
				t.Fatal(err)
			}
			defer store.Close()
			changeTestProtection(t, filename, true)
			if check() == nil {
				t.Fatal("live authority-file protection change was ignored")
			}
			changeTestProtection(t, filename, false)
			if check() == nil {
				t.Fatal("restored protection revived the failed live authority store")
			}
		})
	}
}

func TestPrivateAuthorityStoresLeaveMalformedExistingStateUntouched(t *testing.T) {
	for _, test := range authorityCases(t) {
		for _, size := range []int{0, 4096} {
			name := test.name + "/empty"
			if size != 0 {
				name = test.name + "/corrupt"
			}
			t.Run(name, func(t *testing.T) {
				directory := privateTestDirectory(t)
				filename := filepath.Join(directory, test.name)
				file, custody, err := statefile.Open(filename, true, fixturePathInfo(t, directory), nil, math.MaxInt64)
				if err != nil {
					t.Fatal("private malformed-state control creation failed")
				}
				before := bytes.Repeat([]byte{0x5a}, size)
				if _, err := file.Write(before); err != nil || file.Close() != nil || custody.Close() != nil {
					t.Fatal("private malformed-state control did not close")
				}
				if other, _, err := test.open(filename, false); err == nil {
					other.Close()
					t.Fatal("malformed existing authority state was accepted or reinitialized")
				}
				after, err := os.ReadFile(filename)
				if err != nil || !bytes.Equal(before, after) {
					t.Fatal("failed open changed malformed authority history")
				}
				if os.Rename(directory, directory+"-closed") != nil {
					t.Fatal("failed database initialization leaked custody")
				}
			})
		}
	}
}

func TestPrivateAuthorityBboltHookSupportsExistingWritesAndGrowth(t *testing.T) {
	directory := privateTestDirectory(t)
	filename := filepath.Join(directory, "permissions.db")
	dir := fixturePathInfo(t, directory)
	for pass := range 2 {
		var existing os.FileInfo
		if pass > 0 {
			existing = fixturePathInfo(t, filename)
		}
		var custody *statefile.Custody
		options := &bolt.Options{OpenFile: func(string, int, os.FileMode) (*os.File, error) {
			var file *os.File
			var err error
			file, custody, err = statefile.Open(filename, pass == 0, dir, existing, math.MaxInt64)
			return file, err
		}}
		db, err := bolt.Open(filename, 0600, options)
		if err != nil {
			custody.Close()
			t.Fatal("private bbolt open failed")
		}
		err = db.Update(func(tx *bolt.Tx) error {
			bucket, err := tx.CreateBucketIfNotExists([]byte("fixture"))
			if err != nil {
				return err
			}
			return bucket.Put([]byte("growth"), bytes.Repeat([]byte{byte(pass + 1)}, 700<<10))
		})
		if err != nil || custody.Check() != nil || db.Sync() != nil {
			db.Close()
			custody.Close()
			t.Fatal("private existing read/write handle or database-specific size bound failed")
		}
		if db.Close() != nil || custody.Close() != nil {
			t.Fatal("private bbolt close failed")
		}
	}
}

// Capture native IDs immediately, before an exclusive DB descriptor exists.
// Plain Windows os.Stat defers that lookup until a later SameFile call.
func fixturePathInfo(t *testing.T, path string) os.FileInfo {
	t.Helper()
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	info, err := root.Lstat(filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	return info
}
