// Package statefile supplies the explicit private authority-file profile used
// by the composed runtime. It neither initializes a database nor repairs one.
package statefile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
)

var ErrUnavailable = errors.New("private authority storage unavailable")

// Options preserves the old isolated labs' constructor contract. All composed
// runtime entrypoints require this profile; it is not a runtime config option.
// The legacy default does not establish native Windows file privacy.
type Options struct {
	RequirePrivateCustody bool
}

func Required(options ...Options) (bool, error) {
	if len(options) > 1 {
		return false, ErrUnavailable
	}
	return len(options) == 1 && options[0].RequirePrivateCustody, nil
}

// Custody retains the private parent and validates the borrowed DB descriptor.
// bbolt owns and closes that descriptor; Close releases only parent custody and
// must run after bbolt on both failed opens and normal shutdown.
type Custody struct {
	mu     sync.Mutex
	parent io.Closer
	check  func() error
	failed bool
	closed bool
}

func (c *Custody) Check() error {
	if c == nil {
		return ErrUnavailable
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || c.failed || c.check == nil || c.parent == nil || c.check() != nil {
		c.failed = true
		return ErrUnavailable
	}
	return nil
}

func (c *Custody) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		if c.parent == nil {
			return ErrUnavailable
		}
		return c.parent.Close()
	}
	return nil
}

func validOpen(filename string, initialize bool, directory, existing os.FileInfo, maxBytes int64) bool {
	if !filepath.IsAbs(filename) || filepath.Clean(filename) != filename || directory == nil ||
		!directory.IsDir() || directory.Mode()&os.ModeSymlink != 0 || maxBytes < 4096 || initialize != (existing == nil) {
		return false
	}
	switch filepath.Base(filename) {
	case "pairing.db", "operations.db", "permissions.db":
		return true
	default:
		return false
	}
}

func sameOpenedFile(file *os.File, existing os.FileInfo, maxBytes int64) bool {
	info, err := file.Stat()
	return err == nil && info.Mode().IsRegular() && info.Size() <= maxBytes &&
		(existing == nil || (info.Size() >= 4096 && info.Size() >= existing.Size() && os.SameFile(info, existing)))
}
