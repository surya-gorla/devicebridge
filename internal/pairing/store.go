package pairing

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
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

const dbVersion = "devicebridge-synthetic-enrollment-v1"

var (
	metaBucket       = []byte("meta")
	pendingBucket    = []byte("pending")
	codesBucket      = []byte("codes")
	devicesBucket    = []byte("devices")
	knownKeysBucket  = []byte("device-public-keys")
	rateBucket       = []byte("owner-code-attempts")
	challengesBucket = []byte("device-challenges")
)

// Coordinator persists synthetic enrollment and revocation, but trusts the
// Owner argument to come from a separately authenticated resource server.
// Do NOT expose these methods directly via unauthenticated HTTP routes.
type Coordinator struct {
	db  *coordinatorDB
	now func() time.Time
}

// coordinatorDB keeps an open descriptor from outliving its trusted pathname.
// Every existing enrollment/revocation call passes through View or Update. A
// detected storage failure is sticky; restoring a pathname cannot repair this
// live handle or silently resume device authorization.
type coordinatorDB struct {
	mu        sync.Mutex
	db        *bolt.DB
	filename  string
	file      os.FileInfo
	directory os.FileInfo
	fileSize  int64
	failed    bool
	private   bool
	custody   *statefile.Custody
}

func privateStateMode(info os.FileInfo) bool {
	return runtime.GOOS == "windows" || info.Mode().Perm()&0077 == 0
}

// Root.Lstat immediately captures a stable identity on Windows, where ordinary
// os.Lstat defers it until SameFile and can conflict with a live database handle.
func statePathInfo(name string) (os.FileInfo, error) {
	parent, base := filepath.Dir(name), filepath.Base(name)
	if parent == name {
		base = "."
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return root.Lstat(base)
}

func (s *coordinatorDB) sameFile() bool {
	if s.private && s.custody.Check() != nil {
		return false
	}
	directory, err := statePathInfo(filepath.Dir(s.filename))
	if err != nil || !directory.IsDir() || !privateStateMode(directory) || !os.SameFile(directory, s.directory) {
		return false
	}
	file, err := statePathInfo(s.filename)
	if err != nil || !file.Mode().IsRegular() || !privateStateMode(file) ||
		file.Size() < 4096 || file.Size() < s.fileSize || !os.SameFile(file, s.file) {
		return false
	}
	// bbolt never shrinks its live file. Refuse an already-observed truncation
	// before accessing mapped pages. Concurrent privileged file mutation and
	// restoration of older valid backups remain outside this guarantee.
	s.fileSize = file.Size()
	return true
}

func (s *coordinatorDB) transaction(write bool, action func(*bolt.Tx) error) error {
	if s == nil {
		return ErrStorage
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.db == nil || !s.sameFile() {
		s.failed = true
		return ErrStorage
	}
	checked := func(tx *bolt.Tx) error {
		if err := checkSchema(tx); err != nil {
			return err
		}
		return action(tx)
	}
	var err error
	if write {
		err = s.db.Update(checked)
	} else {
		err = s.db.View(checked)
	}
	if !s.sameFile() {
		s.failed = true
		return ErrStorage
	}
	switch {
	case err == nil, errors.Is(err, ErrDenied), errors.Is(err, ErrPending), errors.Is(err, ErrExpired),
		errors.Is(err, ErrRateLimited), errors.Is(err, ErrConflict), errors.Is(err, ErrRevoked):
		return err
	default:
		s.failed = true
		return ErrStorage
	}
}

func (s *coordinatorDB) View(action func(*bolt.Tx) error) error   { return s.transaction(false, action) }
func (s *coordinatorDB) Update(action func(*bolt.Tx) error) error { return s.transaction(true, action) }
func (s *coordinatorDB) Close() error {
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
		return ErrStorage
	}
	return nil
}

type pending struct {
	Name        string `json:"name"`
	PublicKey   []byte `json:"public_key"`
	CodeHash    string `json:"code_hash"`
	Fingerprint string `json:"fingerprint"`
	Challenge   string `json:"challenge"`
	Expires     int64  `json:"expires"`
	Approved    bool   `json:"approved"`
	Owner       Owner  `json:"owner"`
	// Only account-bound enrollment sets this. Legacy local fixtures leave it
	// absent; a network adapter must use BeginForAccount instead of Begin.
	ExpectedOwner *Owner `json:"expected_owner,omitempty"`
}
type rateLimit struct {
	WindowEnds int64 `json:"window_ends"`
	Attempts   int   `json:"attempts"`
}
type connectionChallenge struct {
	Value    string `json:"value"`
	Expires  int64  `json:"expires"`
	Attempts int    `json:"attempts"`
}

// InitializeCoordinator creates a fresh local enrollment DB as an explicit
// operator action. Ordinary runtime must use OpenCoordinator instead.
func InitializeCoordinator(filename string, clock func() time.Time, custodyOptions ...statefile.Options) (*Coordinator, error) {
	return openCoordinator(filename, clock, true, custodyOptions...)
}
func OpenCoordinator(filename string, clock func() time.Time, custodyOptions ...statefile.Options) (*Coordinator, error) {
	return openCoordinator(filename, clock, false, custodyOptions...)
}
func openCoordinator(filename string, clock func() time.Time, initialize bool, custodyOptions ...statefile.Options) (*Coordinator, error) {
	private, err := statefile.Required(custodyOptions...)
	if err != nil {
		return nil, ErrStorage
	}
	if !filepath.IsAbs(filename) || filepath.Base(filename) != "pairing.db" {
		return nil, ErrStorage
	}
	dir := filepath.Dir(filename)
	fi, err := statePathInfo(dir)
	if err != nil || !fi.IsDir() {
		return nil, ErrStorage
	}
	if !privateStateMode(fi) {
		return nil, errors.New("pairing state directory must be private")
	}
	if clock == nil {
		clock = time.Now
	}
	existing := false
	var existingFile os.FileInfo
	if fi, err := statePathInfo(filename); err == nil {
		if !fi.Mode().IsRegular() || fi.Mode()&os.ModeSymlink != 0 || fi.Size() < 4096 {
			return nil, ErrStorage
		}
		if !privateStateMode(fi) {
			return nil, errors.New("pairing state file must be private")
		}
		existing = true
		existingFile = fi
	} else if !os.IsNotExist(err) {
		return nil, ErrStorage
	}
	if initialize && existing {
		return nil, ErrConflict
	}
	if !initialize && !existing {
		return nil, ErrStorage
	}
	options := &bolt.Options{Timeout: 400 * time.Millisecond, NoSync: false, NoFreelistSync: false, NoGrowSync: false}
	guard := &coordinatorDB{filename: filename, directory: fi, private: private}
	complete := false
	defer func() {
		if !complete {
			guard.custody.Close()
		}
	}()
	options.OpenFile = func(requestedPath string, requestedFlags int, requestedMode os.FileMode) (*os.File, error) {
		// bbolt also exposes copy helpers using this hook. These stores do not
		// support them; they must not replace the one live custody object.
		if private && (guard.custody != nil || requestedPath != filename || requestedFlags != os.O_RDWR|os.O_CREATE || requestedMode != 0600) {
			return nil, ErrStorage
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			return nil, err
		}
		defer root.Close()
		rootInfo, err := root.Stat(".")
		if err != nil || !os.SameFile(rootInfo, guard.directory) {
			return nil, ErrStorage
		}
		flags := os.O_RDWR
		if initialize {
			flags |= os.O_CREATE | os.O_EXCL
		}
		// Existing-only runtime never invokes bbolt's default O_CREATE path.
		var file *os.File
		if private {
			file, guard.custody, err = statefile.Open(filename, initialize, guard.directory, existingFile, math.MaxInt64)
		} else {
			file, err = root.OpenFile("pairing.db", flags, 0600)
		}
		if err != nil {
			return nil, err
		}
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || !privateStateMode(info) ||
			(!initialize && (info.Size() < 4096 || info.Size() < existingFile.Size() || !os.SameFile(info, existingFile))) {
			file.Close()
			return nil, ErrStorage
		}
		guard.file = info
		guard.fileSize = info.Size()
		return file, nil
	}
	db, err := bolt.Open(filename, 0600, options)
	if err != nil {
		return nil, ErrStorage
	}
	guard.db = db
	if !guard.sameFile() {
		db.Close()
		return nil, ErrStorage
	}
	if initialize {
		err = db.Update(func(tx *bolt.Tx) error {
			meta, e := tx.CreateBucket(metaBucket)
			if e != nil {
				return e
			}
			if e := meta.Put([]byte("version"), []byte(dbVersion)); e != nil {
				return e
			}
			for _, bucket := range [][]byte{pendingBucket, codesBucket, devicesBucket, knownKeysBucket, rateBucket, challengesBucket} {
				if _, e = tx.CreateBucket(bucket); e != nil {
					return e
				}
			}
			return nil
		})
	} else {
		err = db.View(func(tx *bolt.Tx) error { return checkSchema(tx) })
	}
	if err != nil {
		db.Close()
		return nil, ErrStorage
	}
	if err := guard.View(func(tx *bolt.Tx) error { return checkSchema(tx) }); err != nil {
		db.Close()
		return nil, ErrStorage
	}
	complete = true
	return &Coordinator{db: guard, now: clock}, nil
}
func checkSchema(tx *bolt.Tx) error {
	meta := tx.Bucket(metaBucket)
	if meta == nil || string(meta.Get([]byte("version"))) != dbVersion {
		return ErrStorage
	}
	for _, name := range [][]byte{pendingBucket, codesBucket, devicesBucket, knownKeysBucket, rateBucket, challengesBucket} {
		if tx.Bucket(name) == nil {
			return ErrStorage
		}
	}
	return nil
}

func (c *Coordinator) Close() error { return c.db.Close() }

func encode(v any) ([]byte, error) { return json.Marshal(v) }
func decode(data []byte, target any) error {
	if len(data) == 0 || len(data) > 8192 {
		return ErrStorage
	}
	if err := json.Unmarshal(data, target); err != nil {
		return ErrStorage
	}
	return nil
}

// Begin is called by a local device that already generated its private key.
// It creates independent 256-bit device secret, 60-bit display-only code and
// 256-bit enrollment challenge. Only the *hashes* of the first two are stored.
func (c *Coordinator) Begin(public ed25519.PublicKey, name string) (StartResult, error) {
	return c.begin(public, name, nil)
}

// BeginForAccount pins this enrollment to the already verified requesting
// account. A leaked display code cannot be claimed by a different account.
func (c *Coordinator) BeginForAccount(principal VerifiedOwner, public ed25519.PublicKey, name string) (StartResult, error) {
	if c == nil || !principal.HasScope("devices:manage", c.now()) {
		return StartResult{}, ErrDenied
	}
	owner := principal.Owner()
	return c.begin(public, name, &owner)
}

func (c *Coordinator) begin(public ed25519.PublicKey, name string, expected *Owner) (StartResult, error) {
	var out StartResult
	if len(public) != ed25519.PublicKeySize || !validName(name) {
		return out, ErrDenied
	}
	secret, err := randomSecret()
	if err != nil {
		return out, err
	}
	challenge, err := randomSecret()
	if err != nil {
		return out, err
	}
	now := c.now().UTC()
	expires := now.Add(PairingTTL)
	secretHash := hashString(secret)
	keyHash := hashString(hex.EncodeToString(public))
	err = c.db.Update(func(tx *bolt.Tx) error {
		if err := checkSchema(tx); err != nil {
			return err
		}
		if expected != nil {
			if err := recordAttempt(tx, *expected, now); err != nil {
				return err
			}
		}
		if tx.Bucket(knownKeysBucket).Get(keyHash) != nil {
			return ErrConflict
		}
		pendingBucketHandle := tx.Bucket(pendingBucket)
		// Expired sessions can be dropped, but only together with their
		// code index, keeping pending and lookup indexes consistent.
		removed := 0
		cursor := pendingBucketHandle.Cursor()
		for k, v := cursor.First(); k != nil; k, v = cursor.Next() {
			var row pending
			if err := decode(v, &row); err != nil {
				return err
			}
			if row.Expires <= now.Unix() {
				codeKey, err := hex.DecodeString(row.CodeHash)
				if err != nil {
					return ErrStorage
				}
				if err := tx.Bucket(codesBucket).Delete(codeKey); err != nil {
					return err
				}
				if err := cursor.Delete(); err != nil {
					return err
				}
				removed++
			}
		}
		if pendingBucketHandle.Stats().KeyN-removed >= MaxPending {
			return ErrRateLimited
		}
		var code string
		var codeHash []byte
		for i := 0; i < 8; i++ {
			code, err = randomCode()
			if err != nil {
				return err
			}
			codeHash = hashString(code)
			if tx.Bucket(codesBucket).Get(codeHash) == nil {
				break
			}
		}
		if tx.Bucket(codesBucket).Get(codeHash) != nil {
			return ErrConflict
		}
		row := pending{
			Name: name, PublicKey: append([]byte(nil), public...),
			CodeHash:      hex.EncodeToString(codeHash),
			Fingerprint:   fingerprint(public),
			Challenge:     challenge,
			Expires:       expires.Unix(),
			ExpectedOwner: expected,
		}
		value, err := encode(row)
		if err != nil {
			return err
		}
		if err := pendingBucketHandle.Put(secretHash, value); err != nil {
			return err
		}
		if err := tx.Bucket(codesBucket).Put(codeHash, secretHash); err != nil {
			return err
		}
		out = StartResult{DeviceSecret: secret, UserCode: code, Fingerprint: row.Fingerprint, Challenge: challenge, ExpiresAt: expires}
		return nil
	})
	return out, err
}

type Preview struct {
	Name        string
	Fingerprint string
	ExpiresAt   time.Time
}

func verifiedLookup(tx *bolt.Tx, code string, now time.Time) (pending, []byte, error) {
	var row pending
	if len(code) != 14 || code[4] != '-' || code[9] != '-' {
		return row, nil, ErrDenied
	}
	// Reject case folds/ambiguous input: displays must match the device code.
	for _, r := range code {
		if r == '-' {
			continue
		}
		if !(r >= 'A' && r <= 'Z' || r >= '2' && r <= '7') {
			return row, nil, ErrDenied
		}
	}
	key := tx.Bucket(codesBucket).Get(hashString(code))
	if key == nil {
		return row, nil, ErrDenied
	}
	record := tx.Bucket(pendingBucket).Get(key)
	if err := decode(record, &row); err != nil {
		return row, nil, ErrStorage
	}
	if now.Unix() >= row.Expires {
		return row, nil, ErrExpired
	}
	if len(row.PublicKey) != ed25519.PublicKeySize || row.Challenge == "" {
		return row, nil, ErrStorage
	}
	if row.Fingerprint != fingerprint(row.PublicKey) {
		return row, nil, ErrStorage
	}
	return row, append([]byte(nil), key...), nil
}
func ownerKey(owner Owner) []byte { return []byte(owner.Tenant + "\x00" + owner.User) }
func recordAttempt(tx *bolt.Tx, owner Owner, now time.Time) error {
	bucket := tx.Bucket(rateBucket)
	var row rateLimit
	if entry := bucket.Get(ownerKey(owner)); entry != nil {
		if err := decode(entry, &row); err != nil {
			return err
		}
	}
	if row.WindowEnds <= now.Unix() {
		row = rateLimit{WindowEnds: now.Add(RateWindow).Unix()}
	}
	row.Attempts++
	bytes, err := encode(row)
	if err != nil {
		return err
	}
	if err := bucket.Put(ownerKey(owner), bytes); err != nil {
		return err
	}
	if row.Attempts > MaxAttemptsPerOwner {
		return ErrRateLimited
	}
	return nil
}

// Inspect is called *only after external owner authentication*. It consumes
// a rate-limit attempt so browsing leaked user codes is not unlimited.
func (c *Coordinator) inspect(owner Owner, code string) (Preview, error) {
	var out Preview
	if !owner.Valid() {
		return out, ErrDenied
	}
	now := c.now().UTC()
	var decision error
	err := c.db.Update(func(tx *bolt.Tx) error {
		if err := checkSchema(tx); err != nil {
			return err
		}
		if e := recordAttempt(tx, owner, now); e != nil {
			if errors.Is(e, ErrRateLimited) {
				decision = e
				return nil
			}
			return e
		}
		row, _, e := verifiedLookup(tx, code, now)
		if e != nil {
			decision = e
			return nil
		}
		if row.Approved {
			decision = ErrConflict
			return nil
		}
		if row.ExpectedOwner != nil && *row.ExpectedOwner != owner {
			decision = ErrDenied
			return nil
		}
		out = Preview{Name: row.Name, Fingerprint: row.Fingerprint, ExpiresAt: time.Unix(row.Expires, 0).UTC()}
		return nil
	})
	if err != nil {
		return Preview{}, err
	}
	return out, decision
}

// Approve requires a verified account identity and a human-checked key
// fingerprint. The code alone NEVER approves a computer.
func (c *Coordinator) approve(owner Owner, code, displayedFingerprint string) error {
	if !owner.Valid() || len(displayedFingerprint) != 16 {
		return ErrDenied
	}
	now := c.now().UTC()
	var decision error
	err := c.db.Update(func(tx *bolt.Tx) error {
		if err := checkSchema(tx); err != nil {
			return err
		}
		if e := recordAttempt(tx, owner, now); e != nil {
			if errors.Is(e, ErrRateLimited) {
				decision = e
				return nil
			}
			return e
		}
		row, key, e := verifiedLookup(tx, code, now)
		if e != nil {
			decision = e
			return nil
		}
		if row.Approved {
			decision = ErrConflict
			return nil
		}
		if row.ExpectedOwner != nil && *row.ExpectedOwner != owner {
			decision = ErrDenied
			return nil
		}
		if subtle.ConstantTimeCompare([]byte(displayedFingerprint), []byte(row.Fingerprint)) != 1 {
			decision = ErrDenied
			return nil
		}
		row.Approved = true
		row.Owner = owner
		value, e := encode(row)
		if e != nil {
			return e
		}
		return tx.Bucket(pendingBucket).Put(key, value)
	})
	if err != nil {
		return err
	}
	return decision
}
