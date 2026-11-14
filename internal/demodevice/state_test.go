package demodevice

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestPrivateStateDirectoryOnlyUnderOSTemporaryFolder(t *testing.T) {
	dir, err := CreateStateDir()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	resolved, err := ValidateStateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if resolved == "" {
		t.Fatal("empty resolved state path")
	}
	if !filepath.IsAbs(resolved) {
		t.Fatal("state path is not absolute")
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0700 {
		t.Fatalf("state directory must be private, got %o", fi.Mode().Perm())
	}
	for _, bad := range []string{"", ".", t.TempDir(), os.TempDir()} {
		if _, err := ValidateStateDir(bad); err == nil {
			t.Errorf("accepted non-state directory %q", bad)
		}
	}
}

func TestMissingOrAlteredStateMarkerFailsClosed(t *testing.T) {
	dir, err := CreateStateDir()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	marker := filepath.Join(dir, StateMarkerFile)
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateStateDir(dir); err == nil {
		t.Fatal("missing marker accepted")
	}
	if err := os.WriteFile(marker, []byte("not-a-state-marker"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateStateDir(dir); err == nil {
		t.Fatal("changed marker accepted")
	}
}

func TestStateMarkerCannotSymlinkToUnrelatedFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows symlink privileges may vary")
	}
	dir, err := CreateStateDir()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	external := filepath.Join(t.TempDir(), "marker")
	if err := os.WriteFile(external, []byte(StateMarkerText), 0600); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, StateMarkerFile)
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, marker); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateStateDir(dir); err == nil {
		t.Fatal("state directory accepted a symlinked outside marker")
	}
}

func TestStateDirectoryPublicPermissionsAreDenied(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows access control uses a different model")
	}
	dir, err := CreateStateDir()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateStateDir(dir); err == nil {
		t.Fatal("world-readable state directory accepted")
	}
}
