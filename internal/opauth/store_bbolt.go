package opauth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/surya-gorla/devicebridge/internal/statefile"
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
	mu        sync.Mutex
	db        *bolt.DB
	binding   [32]byte
	filename  string
	file      os.FileInfo
	directory os.FileInfo
	fileSize  int64
	failed    bool
	private   bool
	custody   *statefile.Custody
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
func OpenBoltReplayStore(filename string, ownerKey ed25519.PublicKey, id Identity, custodyOptions ...statefile.Options) (*BoltReplayStore, error) {
	return openBoltReplayStore(filename, ownerKey, id, true, custodyOptions...)
}

// OpenExistingBoltReplayStore is required on EVERY ordinary device startup.
// Deleting the database must NEVER recreate an empty permission history.
func OpenExistingBoltReplayStore(filename string, ownerKey ed25519.PublicKey, id Identity, custodyOptions ...statefile.Options) (*BoltReplayStore, error) {
	return openBoltReplayStore(filename, ownerKey, id, false, custodyOptions...)
}
func openBoltReplayStore(filename string, ownerKey ed25519.PublicKey, id Identity, allowInitialize bool, custodyOptions ...statefile.Options) (*BoltReplayStore, error) {
	private, err := statefile.Required(custodyOptions...)
	if err != nil {
		return nil, ErrStateFailed
	}
	if !filepath.IsAbs(filename) || filepath.Base(filename) != "permissions.db" ||
		!id.Valid() || len(ownerKey) != ed25519.PublicKeySize {
		return nil, ErrStateFailed
	}
	parent := filepath.Dir(filename)
	directory, err := replayPathInfo(parent)
	if err != nil || !directory.IsDir() || directory.Mode()&os.ModeSymlink != 0 {
		return nil, ErrStateFailed
	}
	if !privateReplayMode(directory) {
		return nil, errors.New("permission state directory must be private (0700)")
	}
	var existing os.FileInfo
	if info, err := replayPathInfo(filename); err == nil {
		if !info.Mode().IsRegular() || info.Size() < 4096 {
			return nil, ErrStateFailed
		}
		if !privateReplayMode(info) {
			return nil, errors.New("permission state database must be private (0600)")
		}
		existing = info
	} else if !os.IsNotExist(err) {
		return nil, ErrStateFailed
	}
	if !allowInitialize && existing == nil {
		return nil, ErrStateFailed
	}
	store := &BoltReplayStore{binding: stateBinding(ownerKey, id), filename: filename, directory: directory, private: private}
	complete := false
	defer func() {
		if !complete {
			store.custody.Close()
		}
	}()
	options := &bolt.Options{
		Timeout: 500 * time.Millisecond,
		NoSync:  false, NoFreelistSync: false, NoGrowSync: false,
	}
	// Override bbolt's O_CREATE on every path. New explicit enrollment uses
	// exclusive creation; an existing file may never be silently recreated.
	options.OpenFile = func(requestedPath string, requestedFlags int, requestedMode os.FileMode) (*os.File, error) {
		if private && (store.custody != nil || requestedPath != filename || requestedFlags != os.O_RDWR|os.O_CREATE || requestedMode != 0600) {
			return nil, ErrStateFailed
		}
		return store.openFile(existing)
	}
	db, err := bolt.Open(filename, 0600, options)
	if err != nil {
		return nil, ErrStateFailed
	}
	store.db = db
	if !store.sameFile() {
		_ = db.Close()
		return nil, ErrStateFailed
	}
	var check error
	if existing != nil {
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
	if check != nil || !store.sameFile() {
		_ = db.Close()
		return nil, ErrStateFailed
	}
	complete = true
	return store, nil
}

// openFile pins the actual descriptor identity and checks the parent captured
// before opening. A nil existing identity is allowed only on explicit initial
// enrollment, and O_EXCL makes an intervening file creation a denial.
func (s *BoltReplayStore) openFile(existing os.FileInfo) (*os.File, error) {
	root, err := os.OpenRoot(filepath.Dir(s.filename))
	if err != nil {
		return nil, ErrStateFailed
	}
	defer root.Close()
	directory, err := root.Stat(".")
	if err != nil || !directory.IsDir() || !privateReplayMode(directory) || !os.SameFile(directory, s.directory) {
		return nil, ErrStateFailed
	}
	flags := os.O_RDWR
	if existing == nil {
		flags |= os.O_CREATE | os.O_EXCL
	}
	var file *os.File
	if s.private {
		file, s.custody, err = statefile.Open(s.filename, existing == nil, s.directory, existing, math.MaxInt64)
	} else {
		file, err = root.OpenFile(filepath.Base(s.filename), flags, 0600)
	}
	if err != nil {
		return nil, ErrStateFailed
	}
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !privateReplayMode(info) ||
		(existing != nil && (info.Size() < 4096 || info.Size() < existing.Size() || !os.SameFile(info, existing))) {
		file.Close()
		return nil, ErrStateFailed
	}
	s.file = info
	s.fileSize = info.Size()
	return file, nil
}

func privateReplayMode(info os.FileInfo) bool {
	// Legacy lab behavior only. The composed runtime additionally requires
	// statefile custody, including native parent/leaf ACL and live handle checks.
	return runtime.GOOS == "windows" || info.Mode().Perm()&0077 == 0
}

// Root.Lstat captures Windows file identity from a handle immediately. Plain
// os.Lstat defers file-ID lookup until SameFile, using a zero-sharing open that
// can conflict with bbolt's already-open file and can resolve a replaced path.
func replayPathInfo(path string) (os.FileInfo, error) {
	parent, name := filepath.Dir(path), filepath.Base(path)
	if parent == path {
		name = "."
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Lstat(name)
}

func (s *BoltReplayStore) sameFile() bool {
	if s.private && s.custody.Check() != nil {
		return false
	}
	directory, err := replayPathInfo(filepath.Dir(s.filename))
	if err != nil || !directory.IsDir() || directory.Mode()&os.ModeSymlink != 0 ||
		!privateReplayMode(directory) || !os.SameFile(directory, s.directory) {
		return false
	}
	file, err := replayPathInfo(s.filename)
	if err != nil || !file.Mode().IsRegular() || !privateReplayMode(file) ||
		file.Size() < 4096 || file.Size() < s.fileSize || !os.SameFile(file, s.file) {
		return false
	}
	// bbolt only grows its file. Refuse an already-observed truncation before
	// reading mapped pages. Concurrent privileged modification between a check
	// and mapped access, or rollback to an older valid database after restart,
	// is not prevented by these process-local identity checks.
	s.fileSize = file.Size()
	return true
}

// transaction never acknowledges work against an unlinked/replaced database.
// Once identity or storage validation fails, restoring a pathname cannot revive
// this instance. A deliberate close/reopen must revalidate durable state.
func (s *BoltReplayStore) transaction(write bool, action func(*bolt.Tx) error) error {
	if s == nil {
		return ErrStateFailed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.db == nil || !s.sameFile() {
		s.failed = true
		return ErrStateFailed
	}
	var err error
	if write {
		err = s.db.Update(action)
	} else {
		err = s.db.View(action)
	}
	if !s.sameFile() {
		s.failed = true
		return ErrStateFailed
	}
	switch {
	case err == nil, errors.Is(err, ErrDenied), errors.Is(err, ErrReplay),
		errors.Is(err, ErrRevoked), errors.Is(err, ErrFull), errors.Is(err, ErrClockRollback):
		return err
	default:
		s.failed = true
		return ErrStateFailed
	}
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
	return s.transaction(true, func(tx *bolt.Tx) error {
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
	return s.transaction(true, func(tx *bolt.Tx) error {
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
	err = s.transaction(false, func(tx *bolt.Tx) error {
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
	if err != nil {
		// Never return successful-looking state from a transaction whose
		// storage identity was lost before the result could be acknowledged.
		return 0, true, err
	}
	return
}

func (s *BoltReplayStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failed = true
	if s.db == nil {
		return s.custody.Close()
	}
	err := s.db.Close()
	s.db = nil
	custodyErr := s.custody.Close()
	if err != nil || custodyErr != nil {
		return ErrStateFailed
	}
	return nil
}

func (s *BoltReplayStore) Matches(pub ed25519.PublicKey, id Identity) bool {
	if !id.Valid() || len(pub) != ed25519.PublicKeySize {
		return false
	}
	wanted := stateBinding(pub, id)
	return subtle.ConstantTimeCompare(wanted[:], s.binding[:]) == 1
}
