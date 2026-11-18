//go:build !windows

package statefile

import (
	"os"
	"path/filepath"
	"syscall"
)

func privateNode(info os.FileInfo, directory bool) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(stat.Uid) == os.Geteuid() && info.Mode().Perm()&0077 == 0 &&
		((directory && info.IsDir()) || (!directory && info.Mode().IsRegular() && stat.Nlink == 1))
}

// Open exclusively creates only for explicit provisioning. Existing state is
// opened without O_CREATE, and the actual descriptors are checked before bbolt
// can initialize, lock or map the file. No permission changes are made.
func Open(filename string, initialize bool, directory, existing os.FileInfo, maxBytes int64) (*os.File, *Custody, error) {
	if !validOpen(filename, initialize, directory, existing, maxBytes) || !privateNode(directory, true) {
		return nil, nil, ErrUnavailable
	}
	root, err := os.OpenRoot(filepath.Dir(filename))
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	complete := false
	defer func() {
		if !complete {
			root.Close()
		}
	}()
	dir, err := root.Stat(".")
	if err != nil || !privateNode(dir, true) || !os.SameFile(dir, directory) {
		return nil, nil, ErrUnavailable
	}
	flags := os.O_RDWR
	if initialize {
		flags |= os.O_CREATE | os.O_EXCL
	}
	file, err := root.OpenFile(filepath.Base(filename), flags, 0600)
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	custody := &Custody{parent: root, check: func() error {
		parent, err := root.Stat(".")
		if err != nil || !privateNode(parent, true) || !os.SameFile(parent, directory) {
			return ErrUnavailable
		}
		info, err := file.Stat()
		if err != nil || !privateNode(info, false) || info.Size() > maxBytes {
			return ErrUnavailable
		}
		return nil
	}}
	if !sameOpenedFile(file, existing, maxBytes) || custody.Check() != nil {
		file.Close()
		return nil, nil, ErrUnavailable
	}
	complete = true
	return file, custody, nil
}
