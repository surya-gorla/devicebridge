//go:build windows

package ownerclient

import (
	"os"
	"path/filepath"

	"github.com/surya-gorla/devicebridge/internal/keycustody"
)

// CheckProtectedOutput rejects an existing leaf or unavailable private parent
// before a network mutation. It does not reserve the filename; WriteProtectedFile
// still exclusively creates through native handles and refuses a later race.
func CheckProtectedOutput(filename string) error {
	if !protectedFilename(filename) {
		return ErrProtectedFile
	}
	directory, err := keycustody.OpenPrivateDirectory(filepath.Dir(filename))
	if err != nil {
		return ErrProtectedFile
	}
	defer directory.Close()
	if _, err := os.Lstat(filename); !os.IsNotExist(err) {
		return ErrProtectedFile
	}
	return nil
}

// ReadProtectedFile opens existing state through the key custody package's
// current-user-only, non-reparse, single-link native handle checks.
func ReadProtectedFile(filename string, maxBytes int64) ([]byte, error) {
	if !protectedFilename(filename) || maxBytes < 1 || maxBytes > MaxProtectedFileBytes {
		return nil, ErrProtectedFile
	}
	directory, err := keycustody.OpenPrivateDirectory(filepath.Dir(filename))
	if err != nil {
		return nil, ErrProtectedFile
	}
	defer directory.Close()
	data, err := directory.ReadFile(filepath.Base(filename), maxBytes)
	if err != nil {
		return nil, ErrProtectedFile
	}
	return data, nil
}

// WriteProtectedFile is exclusive. A failed/partial output is never replaced
// and is not a reason to repeat an enrollment or file operation automatically.
func WriteProtectedFile(filename string, data []byte) error {
	if !protectedFilename(filename) || len(data) == 0 || len(data) > MaxProtectedFileBytes {
		return ErrProtectedFile
	}
	directory, err := keycustody.OpenPrivateDirectory(filepath.Dir(filename))
	if err != nil {
		return ErrProtectedFile
	}
	defer directory.Close()
	if directory.WriteFile(filepath.Base(filename), data) != nil {
		return ErrProtectedFile
	}
	return nil
}
