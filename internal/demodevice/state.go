package demodevice

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	StateMarkerFile   = ".devicebridge-demo-state-only"
	StateMarkerText   = "DeviceBridge synthetic durable permission state v1\n"
	StateDatabaseFile = "permissions.db"
)

// CreateStateDir allocates a private directory under the OS temp folder for
// durable demo grants. Only the explicit -init-state action then creates the
// pinned database; ordinary device startup MUST use OpenExisting.
func CreateStateDir() (string, error) {
	dir, err := os.MkdirTemp(os.TempDir(), "devicebridge-demo-state-")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(dir, StateMarkerFile), []byte(StateMarkerText), 0600); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

func ValidateStateDir(directory string) (string, error) {
	if !filepath.IsAbs(directory) {
		return "", errors.New("absolute synthetic state directory required")
	}
	dir, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return "", err
	}
	temp, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(temp, dir)
	if err != nil {
		return "", err
	}
	if rel == "." || strings.Contains(rel, string(filepath.Separator)) ||
		!strings.HasPrefix(rel, "devicebridge-demo-state-") {
		return "", errors.New("synthetic state must be direct child of OS temp folder")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return "", errors.New("synthetic state directory invalid")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		return "", errors.New("synthetic state directory permissions too broad")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return "", err
	}
	defer root.Close()
	marker, err := root.Lstat(StateMarkerFile)
	if err != nil || !marker.Mode().IsRegular() || marker.Size() > 128 {
		return "", errors.New("synthetic state marker invalid")
	}
	f, err := root.Open(StateMarkerFile)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 129))
	if err != nil || string(data) != StateMarkerText {
		return "", errors.New("synthetic state marker mismatch")
	}
	return dir, nil
}
