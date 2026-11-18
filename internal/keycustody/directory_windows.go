//go:build windows

package keycustody

import (
	"io"
	"os"
	"runtime"
	"strings"
	"sync"

	"golang.org/x/sys/windows"
)

// PrivateDirectory holds an owner-only directory and its non-reparse parents
// open without delete sharing. This reuses the key vault's exact native path
// and DACL checks for runtime state; it does not contain or expose a key.
type PrivateDirectory struct {
	mu        sync.Mutex
	closed    bool
	handles   []windows.Handle
	store     *windowsStorage
	directory string
}

var _ io.Closer = (*PrivateDirectory)(nil)

func (d *PrivateDirectory) Close() error {
	if d != nil {
		d.mu.Lock()
		defer d.mu.Unlock()
		if !d.closed {
			d.closed = true
			closeHandles(d.handles)
		}
	}
	return nil
}

// OpenPrivateDirectory never initializes a missing directory.
func OpenPrivateDirectory(directory string) (*PrivateDirectory, error) {
	return privateDirectory(directory, false)
}

// InitializePrivateDirectory exclusively creates a new current-user-only
// directory. Existing directories are never repaired or permission-widened.
func InitializePrivateDirectory(directory string) (*PrivateDirectory, error) {
	return privateDirectory(directory, true)
}

func privateDirectory(directory string, initialize bool) (*PrivateDirectory, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	store, _, err := platform(directory)
	if err != nil {
		return nil, err
	}
	s := store.(*windowsStorage)
	if !s.sameEffectiveUser() {
		return nil, ErrDenied
	}
	parents, err := s.parents()
	if err != nil {
		return nil, err
	}
	h, err := s.relative(parents[len(parents)-1], s.components[len(s.components)-1], true, initialize)
	if err != nil {
		closeHandles(parents)
		return nil, err
	}
	handles := append(parents, h)
	if err := s.validate(h, true, true); err != nil {
		closeHandles(handles)
		return nil, err
	}
	return &PrivateDirectory{handles: handles, store: s, directory: directory}, nil
}

func (s *windowsStorage) sameEffectiveUser() bool {
	user, err := windows.GetCurrentThreadEffectiveToken().GetTokenUser()
	return err == nil && user.User.Sid.Equals(s.sid)
}

func (d *PrivateDirectory) file(name string, create bool, bound int64) (*os.File, error) {
	if d.closed || len(name) == 0 || strings.ContainsAny(name, `\/:`) || bound < 1 || bound > 512<<10 {
		return nil, ErrDenied
	}
	if _, _, err := windowsPath(d.directory + `\` + name); err != nil {
		return nil, ErrDenied
	}
	if !d.store.sameEffectiveUser() {
		return nil, ErrDenied
	}
	dir := d.handles[len(d.handles)-1]
	if err := d.store.validate(dir, true, true); err != nil {
		return nil, err
	}
	// Trusted marker/config reads can overlap between a request and health
	// watcher. Allow other readers while still excluding writers and deletion.
	// The key-vault path and all exclusive creation retain zero sharing.
	share := uint32(windows.FILE_SHARE_READ)
	if create {
		share = 0
	}
	h, err := d.store.relativeWithFileShare(dir, name, false, create, share)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(h), "private-runtime-file")
	if file == nil {
		windows.CloseHandle(h)
		return nil, ErrUnavailable
	}
	if err := d.store.validateBounded(h, false, true, bound); err != nil {
		file.Close()
		return nil, err
	}
	return file, nil
}

// ReadFile validates owner, protected DACL, single link, non-reparse type and
// size on the opened native handle. Existing aliases cannot bypass isolation.
func (d *PrivateDirectory) ReadFile(name string, maxBytes int64) ([]byte, error) {
	if d == nil {
		return nil, ErrClosed
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	f, err := d.file(name, false, maxBytes)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil || len(data) == 0 || int64(len(data)) > maxBytes {
		clear(data)
		return nil, ErrDenied
	}
	if err := d.store.validateBounded(windows.Handle(f.Fd()), false, true, maxBytes); err != nil {
		clear(data)
		return nil, err
	}
	return data, nil
}

// WriteFile exclusively creates and syncs a new private file. Existing or
// partial files remain untouched; there is no overwrite or permission repair.
func (d *PrivateDirectory) WriteFile(name string, data []byte) error {
	if d == nil {
		return ErrClosed
	}
	if len(data) == 0 || len(data) > 512<<10 {
		return ErrDenied
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	f, err := d.file(name, true, int64(len(data)))
	if err != nil {
		return err
	}
	defer f.Close()
	n, err := f.Write(data)
	if err != nil || n != len(data) || f.Sync() != nil {
		return ErrUnavailable
	}
	if err := d.store.validateBounded(windows.Handle(f.Fd()), false, true, int64(len(data))); err != nil {
		return err
	}
	return f.Close()
}
