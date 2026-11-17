//go:build !windows

package keycustody

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestProtectedRuntimeUnavailableOffWindows(t *testing.T) {
	parent := t.TempDir()
	if _, err := Initialize(filepath.Join(parent, "new-vault"), deviceBinding()); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unsupported runtime accepted: %v", err)
	}
	if _, err := Open(filepath.Join(parent, "missing"), deviceBinding(), make([]byte, 32)); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("unsupported runtime accepted: %v", err)
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 0 {
		t.Fatal("unsupported runtime wrote storage")
	}
}
