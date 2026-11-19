//go:build !windows

package ownerclient

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestProtectedOperatorFilesHaveNoPortableRuntimeFallback(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "private-result.json")
	if err := CheckProtectedOutput(filename); !errors.Is(err, ErrProtectedFile) {
		t.Fatal("portable protected preflight enabled")
	}
	if err := WriteProtectedFile(filename, []byte(`{"fixture":true}`)); !errors.Is(err, ErrProtectedFile) {
		t.Fatal("portable protected writer enabled")
	}
	if _, err := os.Stat(filename); !os.IsNotExist(err) {
		t.Fatal("unsupported writer created output")
	}
	if err := os.WriteFile(filename, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := ReadProtectedFile(filename, 64); !errors.Is(err, ErrProtectedFile) || data != nil {
		t.Fatal("mode-bit file accepted as Windows protected input")
	}
}
