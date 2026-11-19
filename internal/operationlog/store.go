package operationlog

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/surya-gorla/devicebridge/internal/statefile"
	bolt "go.etcd.io/bbolt"
)

var (
	metadataBucket = []byte("operation-metadata-v1")
	recordsBucket  = []byte("operation-records-v1")
)

const (
	storeVersion     = "devicebridge-operation-outcomes-v1"
	maxDatabaseBytes = 16 << 20
)

// Store is a single-process journal. It never evicts an operation ID: reaching
// its explicit capacity denies new work instead of making old IDs executable.
type Store struct {
	mu        sync.Mutex
	db        *bolt.DB
	filename  string
	file      os.FileInfo
	fileSize  int64
	directory os.FileInfo
	namespace string
	limit     int
	failed    bool
	private   bool
	custody   *statefile.Custody
}

// Initialize is an explicit provisioning action; it refuses an existing file.
func Initialize(filename, namespace string, maxRecords int, custodyOptions ...statefile.Options) (*Store, error) {
	return openStore(filename, namespace, maxRecords, true, custodyOptions...)
}

// OpenExisting never creates a missing journal. Recovery makes unfinished
// dispatches unknown and unfinished queued work failed; neither is retried.
func OpenExisting(filename, namespace string, maxRecords int, custodyOptions ...statefile.Options) (*Store, error) {
	return openStore(filename, namespace, maxRecords, false, custodyOptions...)
}

func openStore(filename, namespace string, limit int, initialize bool, custodyOptions ...statefile.Options) (*Store, error) {
	private, err := statefile.Required(custodyOptions...)
	if err != nil {
		return nil, ErrUnavailable
	}
	if !filepath.IsAbs(filename) || filepath.Base(filename) != "operations.db" ||
		!namePattern.MatchString(namespace) || limit < 1 || limit > MaxRecords {
		return nil, ErrInvalid
	}
	dir := filepath.Dir(filename)
	directory, err := statePathInfo(dir)
	if err != nil || !directory.IsDir() || directory.Mode()&os.ModeSymlink != 0 || !privateMode(directory) {
		return nil, ErrUnavailable
	}
	var existingFile os.FileInfo
	if info, err := statePathInfo(filename); err == nil {
		if initialize {
			return nil, ErrConflict
		}
		if !info.Mode().IsRegular() || !privateMode(info) || info.Size() < 4096 || info.Size() > maxDatabaseBytes {
			return nil, ErrUnavailable
		}
		existingFile = info
	} else if !initialize || !os.IsNotExist(err) {
		return nil, ErrUnavailable
	}
	store := &Store{filename: filename, directory: directory, namespace: namespace, limit: limit, private: private}
	complete := false
	defer func() {
		if !complete {
			store.custody.Close()
		}
	}()
	options := &bolt.Options{Timeout: 250 * time.Millisecond, MaxSize: maxDatabaseBytes, NoSync: false, NoFreelistSync: false, NoGrowSync: false}
	options.OpenFile = func(requestedPath string, requestedFlags int, requestedMode os.FileMode) (*os.File, error) {
		if private && (store.custody != nil || requestedPath != filename || requestedFlags != os.O_RDWR|os.O_CREATE || requestedMode != 0600) {
			return nil, ErrUnavailable
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			return nil, err
		}
		defer root.Close()
		rootInfo, err := root.Stat(".")
		if err != nil || !os.SameFile(rootInfo, directory) {
			return nil, ErrUnavailable
		}
		flags := os.O_RDWR
		if initialize {
			flags |= os.O_CREATE | os.O_EXCL
		}
		var file *os.File
		if private {
			file, store.custody, err = statefile.Open(filename, initialize, directory, existingFile, maxDatabaseBytes)
		} else {
			file, err = root.OpenFile("operations.db", flags, 0600)
		}
		if err != nil {
			return nil, err
		}
		info, err := file.Stat()
		if err != nil || !info.Mode().IsRegular() || !privateMode(info) ||
			(!initialize && (info.Size() < 4096 || info.Size() < existingFile.Size() || !os.SameFile(info, existingFile))) {
			file.Close()
			return nil, ErrUnavailable
		}
		store.file = info
		store.fileSize = info.Size()
		return file, nil
	}
	db, err := bolt.Open(filename, 0600, options)
	if err != nil {
		return nil, ErrUnavailable
	}
	store.db = db
	if !store.sameFile() {
		db.Close()
		return nil, ErrUnavailable
	}
	if initialize {
		err = db.Update(func(tx *bolt.Tx) error {
			meta, err := tx.CreateBucket(metadataBucket)
			if err != nil {
				return err
			}
			if _, err = tx.CreateBucket(recordsBucket); err != nil {
				return err
			}
			for key, value := range map[string][]byte{
				"format": []byte(storeVersion), "namespace": []byte(namespace),
				"limit": number(uint64(limit)), "count": number(0), "bytes": number(0),
			} {
				if err := meta.Put([]byte(key), value); err != nil {
					return err
				}
			}
			return nil
		})
	} else {
		err = db.View(func(tx *bolt.Tx) error {
			var invalid bool
			for checkErr := range tx.Check() {
				invalid = invalid || checkErr != nil
			}
			if invalid {
				return ErrUnavailable
			}
			return nil
		})
	}
	if err == nil {
		err = store.recover()
	}
	if err != nil {
		db.Close()
		return nil, ErrUnavailable
	}
	complete = true
	return store, nil
}

func privateMode(info os.FileInfo) bool {
	return runtime.GOOS == "windows" || info.Mode().Perm()&0077 == 0
}

// Root.Lstat captures file identity from an opened handle on Windows. Plain
// os.Lstat defers that lookup until SameFile and may encounter sharing conflicts
// with the live database or observe a different object at a reused pathname.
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

func (s *Store) sameFile() bool {
	if s.private && s.custody.Check() != nil {
		return false
	}
	directory, err := statePathInfo(filepath.Dir(s.filename))
	if err != nil || !directory.IsDir() || !privateMode(directory) || !os.SameFile(directory, s.directory) {
		return false
	}
	file, err := statePathInfo(s.filename)
	if err != nil || !file.Mode().IsRegular() || !privateMode(file) ||
		file.Size() < 4096 || file.Size() < s.fileSize || file.Size() > maxDatabaseBytes || !os.SameFile(file, s.file) {
		return false
	}
	// bbolt grows this file but never shrinks it. Detect an already-observed
	// truncation before touching mapped pages; concurrent privileged mutation
	// of an open database remains outside its storage safety contract.
	s.fileSize = file.Size()
	return true
}

type transaction struct {
	metadata *bolt.Bucket
	records  *bolt.Bucket
	count    uint64
	total    uint64
}

func (s *Store) checkedTransaction(tx *bolt.Tx) (transaction, error) {
	var buckets int
	if err := tx.ForEach(func(name []byte, _ *bolt.Bucket) error {
		buckets++
		if !bytes.Equal(name, metadataBucket) && !bytes.Equal(name, recordsBucket) {
			return ErrUnavailable
		}
		return nil
	}); err != nil || buckets != 2 {
		return transaction{}, ErrUnavailable
	}
	meta, rows := tx.Bucket(metadataBucket), tx.Bucket(recordsBucket)
	if meta == nil || rows == nil || meta.Stats().KeyN != 5 ||
		string(meta.Get([]byte("format"))) != storeVersion || string(meta.Get([]byte("namespace"))) != s.namespace {
		return transaction{}, ErrUnavailable
	}
	values := make([]uint64, 0, 3)
	for _, key := range []string{"limit", "count", "bytes"} {
		data := meta.Get([]byte(key))
		if len(data) != 8 {
			return transaction{}, ErrUnavailable
		}
		values = append(values, binary.BigEndian.Uint64(data))
	}
	if values[0] != uint64(s.limit) || values[1] > uint64(s.limit) ||
		values[2] > uint64(s.limit*maxRecordBytes) || uint64(rows.Stats().KeyN) != values[1] {
		return transaction{}, ErrUnavailable
	}
	var total uint64
	if err := rows.ForEach(func(key, value []byte) error {
		if !idPattern.Match(key) || len(value) == 0 || len(value) > maxRecordBytes {
			return ErrUnavailable
		}
		total += uint64(len(value))
		return nil
	}); err != nil || total != values[2] {
		return transaction{}, ErrUnavailable
	}
	return transaction{metadata: meta, records: rows, count: values[1], total: values[2]}, nil
}

func (s *Store) transaction(write bool, action func(transaction) error) error {
	if s == nil {
		return ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failed || s.db == nil || !s.sameFile() {
		s.failed = true
		return ErrUnavailable
	}
	work := func(tx *bolt.Tx) error {
		checked, err := s.checkedTransaction(tx)
		if err != nil {
			return err
		}
		return action(checked)
	}
	var err error
	if write {
		err = s.db.Update(work)
	} else {
		err = s.db.View(work)
	}
	if !s.sameFile() {
		s.failed = true
		return ErrUnavailable
	}
	switch {
	case err == nil, errors.Is(err, ErrInvalid), errors.Is(err, ErrConflict),
		errors.Is(err, ErrNotFound), errors.Is(err, ErrCapacity), errors.Is(err, ErrTransition):
		return err
	default:
		s.failed = true
		return ErrUnavailable
	}
}

func readRecord(data []byte) (record, error) {
	var r record
	if len(data) == 0 || len(data) > maxRecordBytes {
		return r, ErrUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&r); err != nil || !r.valid() {
		return record{}, ErrUnavailable
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return record{}, ErrUnavailable
	}
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, data) {
		return record{}, ErrUnavailable
	}
	return r, nil
}

func number(value uint64) []byte {
	var data [8]byte
	binary.BigEndian.PutUint64(data[:], value)
	return data[:]
}

func (tx transaction) write(r record) error {
	if !r.valid() {
		return ErrUnavailable
	}
	data, err := json.Marshal(r)
	if err != nil || len(data) > maxRecordBytes {
		return ErrUnavailable
	}
	key := []byte(r.ID)
	old := tx.records.Get(key)
	count := binary.BigEndian.Uint64(tx.metadata.Get([]byte("count")))
	total := binary.BigEndian.Uint64(tx.metadata.Get([]byte("bytes")))
	if uint64(len(old)) > total {
		return ErrUnavailable
	}
	if old == nil {
		count++
	}
	total = total - uint64(len(old)) + uint64(len(data))
	limit := binary.BigEndian.Uint64(tx.metadata.Get([]byte("limit")))
	if count > limit || total > limit*maxRecordBytes {
		return ErrCapacity
	}
	if err := tx.records.Put(key, data); err != nil {
		return err
	}
	if err := tx.metadata.Put([]byte("count"), number(count)); err != nil {
		return err
	}
	return tx.metadata.Put([]byte("bytes"), number(total))
}

func (s *Store) recover() error {
	return s.transaction(true, func(tx transaction) error {
		var rows []record
		var total uint64
		if err := tx.records.ForEach(func(key, value []byte) error {
			r, err := readRecord(value)
			if err != nil || r.ID != string(key) {
				return ErrUnavailable
			}
			total += uint64(len(value))
			if r.State == Queued || r.State == Dispatching {
				rows = append(rows, r)
			}
			return nil
		}); err != nil || total != tx.total {
			return ErrUnavailable
		}
		for _, r := range rows {
			if r.State == Queued {
				r.State, r.Reason = Failed, InterruptedBeforeDispatch
			} else {
				r.State, r.Reason = Unknown, OutcomeUnverified
			}
			if now := time.Now().UTC(); now.After(r.UpdatedAt) {
				r.UpdatedAt = now
			}
			if err := tx.write(r); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Store) Close() error {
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
		return ErrUnavailable
	}
	return nil
}
