package agent

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestExplicitWorkspaceAndLimits(t *testing.T) {
	if _, err := OpenFiles("", DefaultMaxReadBytes, DefaultMaxEntries); err == nil {
		t.Fatal("empty workspace accepted")
	}
	if _, err := OpenFiles(t.TempDir(), 1<<30, 100); err == nil {
		t.Fatal("unbounded file size accepted")
	}
	if _, err := OpenFiles(t.TempDir(), 100, 2000); err == nil {
		t.Fatal("unbounded directory listing accepted")
	}
}

func TestReadAndTraverseProtection(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hello"), 0600); err != nil {
		t.Fatal(err)
	}
	f, err := OpenFiles(root, 100, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, err := f.ReadFile("hello.txt")
	if err != nil || string(data) != "hello" {
		t.Fatalf("read=%s err=%v", data, err)
	}
	for _, path := range []string{"../outside", "/etc/passwd", ".", "", "../../etc/passwd"} {
		if _, err := f.ReadFile(path); !errors.Is(err, ErrUnsafePath) {
			t.Errorf("%q not denied: %v", path, err)
		}
	}
}

func TestSymlinkCannotEscapeWorkspace(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink permission requirements on Windows")
	}
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret"), []byte("private"), 0600); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	f, err := OpenFiles(root, 100, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if data, err := f.ReadFile("link"); err == nil {
		t.Fatalf("symlink escape returned %q", data)
	}
}

func TestLimitsAndNonRegular(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "large.txt"), []byte(strings.Repeat("x", 101)), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	f, err := OpenFiles(root, 100, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.ReadFile("large.txt"); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("expected size rejection, got %v", err)
	}
	if _, err := f.ReadFile("sub"); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("expected nonregular denial, got %v", err)
	}
	entries, err := f.ListDir(".")
	if err != nil || len(entries) != 2 {
		t.Fatalf("list got %v, err %v", entries, err)
	}
	if _, err := f.ListDir("large.txt"); err == nil {
		t.Fatal("file accepted as directory")
	}
}

func TestDirectoryEntryLimit(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"a", "b", "c"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	f, err := OpenFiles(root, 100, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.ListDir("."); !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("expected limit, got %v", err)
	}
}
