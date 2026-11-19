//go:build windows

package keycustody

import (
	"os"
	"runtime"

	"golang.org/x/sys/windows"
)

// OpenDatabaseFile is a bounded authority-database adapter, not a key/marker
// API. It returns a read/write handle for bbolt, allows attribute/read sharing
// for pathname checks, and denies write/delete sharing. Existing files are
// never created, repaired or permission-widened. bbolt owns the returned file;
// the caller must retain this PrivateDirectory until bbolt has closed it.
func (d *PrivateDirectory) OpenDatabaseFile(name string, create bool, maxBytes int64) (*os.File, error) {
	if d == nil {
		return nil, ErrClosed
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if d.closed || maxBytes < 4096 || !databaseName(name) || !d.store.sameEffectiveUser() {
		return nil, ErrDenied
	}
	dir := d.handles[len(d.handles)-1]
	if err := d.store.validate(dir, true, true); err != nil {
		return nil, err
	}
	h, err := d.store.relativeWithAccess(dir, name, false, create, windows.FILE_SHARE_READ, true)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(h), "private-authority-database")
	if file == nil {
		windows.CloseHandle(h)
		return nil, ErrUnavailable
	}
	if err := d.store.validateBounded(h, false, true, maxBytes); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

func databaseName(name string) bool {
	return name == "pairing.db" || name == "operations.db" || name == "permissions.db"
}

// CheckDatabaseFile validates the borrowed live DB descriptor and private
// parent, including owner, exact protected DACL, link count and file type.
// Native sharing does not exclude owner WRITE_DAC, so every guarded transaction
// must check before and after use and latch an observed failure.
func (d *PrivateDirectory) CheckDatabaseFile(file *os.File, maxBytes int64) error {
	if d == nil || file == nil {
		return ErrClosed
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if d.closed || maxBytes < 4096 || !d.store.sameEffectiveUser() {
		return ErrDenied
	}
	if err := d.store.validate(d.handles[len(d.handles)-1], true, true); err != nil {
		return err
	}
	return d.store.validateBounded(windows.Handle(file.Fd()), false, true, maxBytes)
}
