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

func TestUnsafePathsHaveSameContractForReadAndList(t *testing.T) {
	f, err := OpenFiles(t.TempDir(), 100, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	paths := []string{"", "bad\x00name", "/", "/inside.txt", "/inside", "//inside", "../outside", "sub/../../outside"}
	if runtime.GOOS == "windows" {
		paths = append(paths, `\`, `\inside.txt`, `\inside`, `..\outside`, `sub\..\..\outside`,
			`C:inside.txt`, `C:\inside.txt`, `C:/inside.txt`, `\\server\share\inside.txt`, `\\?\C:\inside.txt`)
	}
	operations := []struct {
		name string
		run  func(string) error
	}{
		{"read", func(name string) error { _, err := f.ReadFile(name); return err }},
		{"list", func(name string) error { _, err := f.ListDir(name); return err }},
	}
	for _, state := range []string{"open", "closed"} {
		if state == "closed" {
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
		}
		t.Run(state, func(t *testing.T) {
			for _, operation := range operations {
				for _, name := range paths {
					if err := operation.run(name); !errors.Is(err, ErrUnsafePath) {
						t.Errorf("%s(%q): want ErrUnsafePath before filesystem access, got %v", operation.name, name, err)
					}
				}
			}
		})
	}
}

func TestRelativePathsKeepFilesystemErrorsDistinct(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "hello.txt"), []byte("hello"), 0600); err != nil {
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
	for _, name := range []string{"hello.txt", "./hello.txt", filepath.FromSlash("sub/../hello.txt")} {
		if data, err := f.ReadFile(name); err != nil || string(data) != "hello" {
			t.Fatalf("relative read %q: data=%q err=%v", name, data, err)
		}
	}
	if entries, err := f.ListDir("."); err != nil || len(entries) != 2 {
		t.Fatalf("relative root listing: entries=%v err=%v", entries, err)
	}
	if runtime.GOOS != "windows" {
		// Backslash is a literal filename byte on Unix, not a rooted path.
		if err := os.WriteFile(filepath.Join(root, `\literal`), []byte("literal"), 0600); err != nil {
			t.Fatal(err)
		}
		if data, err := f.ReadFile(`\literal`); err != nil || string(data) != "literal" {
			t.Fatalf("literal-backslash read: data=%q err=%v", data, err)
		}
	}
	for _, operation := range []func(string) error{
		func(name string) error { _, err := f.ReadFile(name); return err },
		func(name string) error { _, err := f.ListDir(name); return err },
	} {
		if err := operation("missing"); !errors.Is(err, os.ErrNotExist) || errors.Is(err, ErrUnsafePath) {
			t.Fatalf("missing relative entry lost its filesystem error: %v", err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []func() error{
		func() error { _, err := f.ReadFile("hello.txt"); return err },
		func() error { _, err := f.ListDir("sub"); return err },
	} {
		if err := operation(); !errors.Is(err, os.ErrClosed) || errors.Is(err, ErrUnsafePath) {
			t.Fatalf("closed workspace lost its filesystem error: %v", err)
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
