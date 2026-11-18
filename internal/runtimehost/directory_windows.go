//go:build windows

package runtimehost

import (
	"github.com/surya-gorla/devicebridge/internal/keycustody"
	"io"
	"path/filepath"
)

func privateDirectory(directory string, initialize bool) (io.Closer, error) {
	if initialize {
		return keycustody.InitializePrivateDirectory(directory)
	}
	return keycustody.OpenPrivateDirectory(directory)
}

func syncDirectory(string) error { return nil } // Database and marker files are individually synced.

func readPrivateFile(filename string, max int64) ([]byte, error) {
	guard, err := keycustody.OpenPrivateDirectory(filepath.Dir(filename))
	if err != nil {
		return nil, ErrConfig
	}
	defer guard.Close()
	data, err := guard.ReadFile(filepath.Base(filename), max)
	if err != nil {
		return nil, ErrConfig
	}
	return data, nil
}

func writePrivateFile(filename string, data []byte) error {
	guard, err := keycustody.OpenPrivateDirectory(filepath.Dir(filename))
	if err != nil {
		return ErrConfig
	}
	defer guard.Close()
	if err := guard.WriteFile(filepath.Base(filename), data); err != nil {
		return ErrConfig
	}
	return nil
}
