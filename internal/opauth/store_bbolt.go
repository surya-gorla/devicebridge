package opauth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"time"

	bolt "go.etcd.io/bbolt"
)

// BoltReplayStore persists the device's used grant IDs, key/identity binding,
// time high-water mark, and owner revocation. The database is single-process:
// a second opener must fail on its short file-lock timeout rather than serve
// an untracked duplicate device.
//
// Only a disposable synthetic device uses this store today. This is NOT
// a replacement for account authorization, keychain enrollment or backups.
type BoltReplayStore struct {
	db      *bolt.DB
	binding [32]byte
}

var (
	ErrStateMismatch = errors.New("device authorization state belongs to another owner, device or workspace")
	ErrClockRollback = errors.New("device clock moved backwards; authorization is blocked")
	ErrStateFailed   = errors.New("device authorization state unavailable")
)

var (
	metadataBucket = []byte("v1-metadata")
	usedBucket     = []byte("v1-used-grants")
	bindingField   = []byte("binding")
	versionField   = []byte("format")
	revokedField   = []byte("revoked")
	clockField     = []byte("last-unix-second")
)

const durableVersion = "devicebridge-synthetic-replay-v1"

func stateBinding(ownerKey ed25519.PublicKey, id Identity) [32]byte {
	payload := []byte("devicebridge-synthetic-replay-v1\x00")
	for _, s := range []string{id.Tenant, id.Owner, id.Device, id.Workspace} {
		payload = append(payload, []byte(s)...)
		payload = append(payload, 0)
	}
	payload = append(payload, ownerKey...)
	return sha256.Sum256(payload)
}

// OpenBoltReplayStore binds a permissions.db file to the pinned owner key
// and exact local device identity. Missing or malformed existing state is
// rejected, not reinitialized. NoSync is intentionally left FALSE.
// OpenBoltReplayStore initializes a NEW owner-approved state file or opens
// an existing one. Only the explicit local enrollment action may call this.
func OpenBoltReplayStore(filename string, ownerKey ed25519.PublicKey, id Identity) (*BoltReplayStore, error) {
	return openBoltReplayStore(filename, ownerKey, id, true)
}

// OpenExistingBoltReplayStore is required on EVERY ordinary device startup.
// Deleting the database must NEVER recreate an empty permission history.
func OpenExistingBoltReplayStore(filename string, ownerKey ed25519.PublicKey, id Identity) (*BoltReplayStore, error) {
	return openBoltReplayStore(filename, ownerKey, id, false)
}
func openBoltReplayStore(filename string, ownerKey ed25519.PublicKey, id Identity, allowInitialize bool) (*BoltReplayStore, error) {
	if !filepath.IsAbs(filename) || filepath.Base(filename) != "permissions.db" ||
		!id.Valid() || len(ownerKey) != ed25519.PublicKeySize {
		return nil, ErrStateFailed
	}
	parent := filepath.Dir(filename)
	directory, err := os.Stat(parent)
	if err != nil || !directory.IsDir() {
		return nil, ErrStateFailed
	}
	if runtime.GOOS != "windows" && directory.Mode().Perm()&0077 != 0 {
		return nil, errors.New("permission state directory must be private (0700)")
	}
	existing := false
	if info, err := os.Lstat(filename); err == nil {
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return nil, ErrStateFailed
		}
		if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("permission state database must be private (0600)")
		}
		existing = true
	} else if !os.IsNotExist(err) {
		return nil, ErrStateFailed
	}
	if !allowInitialize && !existing {
		return nil, ErrStateFailed
	}
	options := &bolt.Options{
		Timeout: 500 * time.Millisecond,
		NoSync:  false, NoFreelistSync: false, NoGrowSync: false,
	}
	if !allowInitialize {
		// Do not follow the default bbolt O_CREATE path on ordinary
		// startup. A missing file (even after stat) must cause an error.
		options.OpenFile = func(path string, flags int, mode os.FileMode) (*os.File, error) {
			root, err := os.OpenRoot(parent)
			if err != nil {
				return nil, err
			}
			defer root.Close()
			return root.OpenFile(filepath.Base(path), os.O_RDWR, mode)
		}
	}
	db, err := bolt.Open(filename, 0600, options)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStateFailed, err)
	}
	store := &BoltReplayStore{db: db, binding: stateBinding(ownerKey, id)}
	var check error
	if existing {
		check = db.View(func(tx *bolt.Tx) error {
			meta := tx.Bucket(metadataBucket)
			used := tx.Bucket(usedBucket)
			if meta == nil || used == nil {
				return ErrStateMismatch
			}
			return store.checkBinding(meta)
		})
	} else {
		check = db.Update(func(tx *bolt.Tx) error {
			meta, err := tx.CreateBucket(metadataBucket)
			if err != nil {
				return err
			}
			if _, err := tx.CreateBucket(usedBucket); err != nil {
				return err
			}
			if err := meta.Put(bindingField, store.binding[:]); err != nil {
				return err
			}
			if err := meta.Put(versionField, []byte(durableVersion)); err != nil {
				return err
			}
			if err := meta.Put(revokedField, []byte("0")); err != nil {
				return err
			}
			var highwater [8]byte
			return meta.Put(clockField, highwater[:])
		})
	}
	if check != nil {
		_ = db.Close()
		return nil, fmt.Errorf("%w: %v", ErrStateFailed, check)
	}
	return store, nil
}

func (s *BoltReplayStore) checkBinding(meta *bolt.Bucket) error {
	seen := meta.Get(bindingField)
	if len(seen) != len(s.binding) || subtle.ConstantTimeCompare(seen, s.binding[:]) != 1 ||
		string(meta.Get(versionField)) != durableVersion ||
		(len(meta.Get(revokedField)) != 1 ||
			(meta.Get(revokedField)[0] != '0' && meta.Get(revokedField)[0] != '1')) ||
		len(meta.Get(clockField)) != 8 {
		return ErrStateMismatch
	}
	return nil
}

// Consume reserves a valid signed grant BEFORE file access. The replay
// record and last-seen clock time commit in the SAME synchronous transaction.
// Failed disk writes do not authorize an operation.
func (s *BoltReplayStore) Consume(grantID string, expiry, now time.Time) error {
	if !grantIDPattern.MatchString(grantID) || !now.Before(expiry) ||
		expiry.Sub(now) > MaxGrantAge {
		return ErrDenied
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		meta, used := tx.Bucket(metadataBucket), tx.Bucket(usedBucket)
		if meta == nil || used == nil {
			return ErrStateFailed
		}
		if err := s.checkBinding(meta); err != nil {
			return err
		}
		if meta.Get(revokedField)[0] == '1' {
			return ErrRevoked
		}
		last := binary.BigEndian.Uint64(meta.Get(clockField))
		if now.Unix() < 0 || uint64(now.Unix()) < last {
			return ErrClockRollback
		}
		if used.Get([]byte(grantID)) != nil {
			return ErrReplay
		}
		// Preserve a bounded replay set. Only fully expired grants may be
		// discarded, and JWT validation rejects them before reaching here.
		if count := used.Stats().KeyN; count >= maxReplayIDs {
			removed := 0
			cursor := used.Cursor()
			for k, v := cursor.First(); k != nil; k, v = cursor.Next() {
				if len(v) != 8 {
					return ErrStateFailed
				}
				raw := binary.BigEndian.Uint64(v)
				if raw > math.MaxInt64 {
					return ErrStateFailed
				}
				expires := int64(raw)
				if expires <= now.Unix() {
					if err := cursor.Delete(); err != nil {
						return err
					}
					removed++
				}
			}
			// Stats() inside a write transaction can reflect the earlier
			// pages, so use the known deletion count instead of requerying it.
			if count-removed >= maxReplayIDs {
				return ErrFull
			}
		}
		var deadline [8]byte
		binary.BigEndian.PutUint64(deadline[:], uint64(expiry.Unix()))
		if err := used.Put([]byte(grantID), deadline[:]); err != nil {
			return err
		}
		var watermark [8]byte
		binary.BigEndian.PutUint64(watermark[:], uint64(now.Unix()))
		return meta.Put(clockField, watermark[:])
	})
}

// Revoke writes a sticky, durable denial. This method is intended for a
// trusted owner-controlled local action after the device process has stopped.
func (s *BoltReplayStore) Revoke() error {
	return s.db.Update(func(tx *bolt.Tx) error {
		meta := tx.Bucket(metadataBucket)
		if meta == nil {
			return ErrStateFailed
		}
		if err := s.checkBinding(meta); err != nil {
			return err
		}
		return meta.Put(revokedField, []byte("1"))
	})
}

func (s *BoltReplayStore) State() (replayCount int, revoked bool, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		meta, used := tx.Bucket(metadataBucket), tx.Bucket(usedBucket)
		if meta == nil || used == nil {
			return ErrStateFailed
		}
		if e := s.checkBinding(meta); e != nil {
			return e
		}
		revoked = meta.Get(revokedField)[0] == '1'
		replayCount = used.Stats().KeyN
		return nil
	})
	return
}
func (s *BoltReplayStore) Close() error { return s.db.Close() }

func (s *BoltReplayStore) Matches(pub ed25519.PublicKey, id Identity) bool {
	if !id.Valid() || len(pub) != ed25519.PublicKeySize {
		return false
	}
	wanted := stateBinding(pub, id)
	return subtle.ConstantTimeCompare(wanted[:], s.binding[:]) == 1
}
