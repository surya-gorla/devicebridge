// Package agent provides explicitly scoped, read-only local filesystem operations.
package agent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

var (
	ErrUnsafePath     = errors.New("invalid workspace-relative path")
	ErrNotRegular     = errors.New("not a regular file")
	ErrTooLarge       = errors.New("file exceeds configured read limit")
	ErrTooManyEntries = errors.New("directory entry limit exceeded")
)

const DefaultMaxReadBytes int64 = 64 << 10
const DefaultMaxEntries = 100

type Files struct {
	root       *os.Root
	maxBytes   int64
	maxEntries int
}

// OpenFiles requires an explicit existing directory path; it never defaults to
// the current directory, home directory, or full filesystem.
func OpenFiles(directory string, maxBytes int64, maxEntries int) (*Files, error) {
	if directory == "" {
		return nil, errors.New("workspace directory is required")
	}
	if maxBytes <= 0 || maxBytes > 1<<20 {
		return nil, errors.New("maxBytes must be between 1 and 1048576")
	}
	if maxEntries <= 0 || maxEntries > 1000 {
		return nil, errors.New("maxEntries must be between 1 and 1000")
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, fmt.Errorf("open workspace: %w", err)
	}
	return &Files{root: root, maxBytes: maxBytes, maxEntries: maxEntries}, nil
}

func (f *Files) Close() error { return f.root.Close() }

func safeRelativePath(name string, allowDot bool) (string, error) {
	// On Windows, IsAbs is false for paths rooted in the current drive, such
	// as /file or \file. Reject native leading separators before os.Root access.
	if name == "" || strings.ContainsRune(name, 0) || os.IsPathSeparator(name[0]) ||
		filepath.IsAbs(name) || filepath.VolumeName(name) != "" {
		return "", ErrUnsafePath
	}
	clean := filepath.Clean(name)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || (!allowDot && clean == ".") {
		return "", ErrUnsafePath
	}
	return clean, nil
}

// ReadFile refuses non-regular files and caps reads even when a file grows
// during the operation. os.Root keeps path traversal inside the chosen root.
func (f *Files) ReadFile(name string) ([]byte, error) {
	path, err := safeRelativePath(name, false)
	if err != nil {
		return nil, err
	}
	file, err := openEntry(f.root, path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, ErrNotRegular
	}
	if info.Size() > f.maxBytes {
		return nil, ErrTooLarge
	}
	content, err := io.ReadAll(io.LimitReader(file, f.maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(content)) > f.maxBytes {
		return nil, ErrTooLarge
	}
	return content, nil
}

type Entry struct {
	Name      string `json:"name"`
	IsDir     bool   `json:"is_dir"`
	IsSymlink bool   `json:"is_symlink"`
}

// ListDir lists at most the configured number of entries, without following
// individual entry symlinks or recursively enumerating any directories.
func (f *Files) ListDir(name string) ([]Entry, error) {
	path, err := safeRelativePath(name, true)
	if err != nil {
		return nil, err
	}
	d, err := openEntry(f.root, path)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	info, err := d.Stat()
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, errors.New("path is not a directory")
	}
	entries, err := d.ReadDir(f.maxEntries + 1)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(entries) > f.maxEntries {
		return nil, ErrTooManyEntries
	}
	result := make([]Entry, 0, len(entries))
	for _, e := range entries {
		result = append(result, Entry{Name: e.Name(), IsDir: e.IsDir(), IsSymlink: e.Type()&os.ModeSymlink != 0})
	}
	return result, nil
}
