//go:build !windows

package statefile_test

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func privateTestDirectory(t *testing.T) string {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "private-state")
	if os.Mkdir(directory, 0700) != nil {
		t.Fatal("private fixture directory creation failed")
	}
	return directory
}

func changeTestProtection(t *testing.T, filename string, broad bool) {
	t.Helper()
	mode := os.FileMode(0600)
	if broad {
		mode = 0644
	}
	if os.Chmod(filename, mode) != nil {
		t.Fatal("fixture protection control failed")
	}
}

func testProtection(t *testing.T, filename string) string {
	t.Helper()
	info, err := os.Stat(filename)
	if err != nil {
		t.Fatal("fixture protection unavailable")
	}
	return fmt.Sprint(info.Mode().Perm())
}
