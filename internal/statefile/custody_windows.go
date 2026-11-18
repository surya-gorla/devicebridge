//go:build windows

package statefile

import (
	"os"
	"path/filepath"

	"github.com/surya-gorla/devicebridge/internal/keycustody"
)

// Open uses the existing vault's handle-relative native creation and exact
// owner DACL checks. Ordinary os.OpenFile is never used for the private leaf.
func Open(filename string, initialize bool, directory, existing os.FileInfo, maxBytes int64) (*os.File, *Custody, error) {
	if !validOpen(filename, initialize, directory, existing, maxBytes) {
		return nil, nil, ErrUnavailable
	}
	guard, err := keycustody.OpenPrivateDirectory(filepath.Dir(filename))
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	complete := false
	defer func() {
		if !complete {
			guard.Close()
		}
	}()
	// The native guard has already pinned every non-reparse component. Capture
	// directory identity under that custody before opening the database leaf.
	root, err := os.OpenRoot(filepath.Dir(filename))
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	dir, statErr := root.Stat(".")
	root.Close()
	if statErr != nil || !os.SameFile(dir, directory) {
		return nil, nil, ErrUnavailable
	}
	file, err := guard.OpenDatabaseFile(filepath.Base(filename), initialize, maxBytes)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	custody := &Custody{parent: guard, check: func() error { return guard.CheckDatabaseFile(file, maxBytes) }}
	if !sameOpenedFile(file, existing, maxBytes) || custody.Check() != nil {
		file.Close()
		return nil, nil, ErrUnavailable
	}
	complete = true
	return file, custody, nil
}
