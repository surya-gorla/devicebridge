//go:build !windows

package runtimehost

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
)

func privateDirectory(directory string, initialize bool) (io.Closer, error) {
	if initialize {
		if err := os.Mkdir(directory, 0700); err != nil {
			return nil, ErrState
		}
	}
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0077 != 0 {
		return nil, ErrState
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || int(stat.Uid) != os.Geteuid() {
		return nil, ErrState
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, ErrState
	}
	after, err := root.Stat(".")
	if err != nil || !os.SameFile(info, after) {
		root.Close()
		return nil, ErrState
	}
	return root, nil
}

func syncDirectory(directory string) error {
	f, err := os.Open(directory)
	if err != nil {
		return ErrState
	}
	defer f.Close()
	if f.Sync() != nil {
		return ErrState
	}
	return nil
}

func privateLeaf(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 && stat.Nlink == 1 && int(stat.Uid) == os.Geteuid()
}

func readPrivateFile(filename string, max int64) ([]byte, error) {
	guard, err := privateDirectory(filepath.Dir(filename), false)
	if err != nil {
		return nil, ErrConfig
	}
	defer guard.Close()
	root := guard.(*os.Root)
	before, err := root.Lstat(filepath.Base(filename))
	if err != nil || !privateLeaf(before) || before.Size() < 1 || before.Size() > max {
		return nil, ErrConfig
	}
	f, err := root.Open(filepath.Base(filename))
	if err != nil {
		return nil, ErrConfig
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !privateLeaf(after) || !os.SameFile(before, after) {
		return nil, ErrConfig
	}
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || len(data) == 0 || int64(len(data)) > max {
		return nil, ErrConfig
	}
	after, err = f.Stat()
	if err != nil || !privateLeaf(after) {
		clear(data)
		return nil, ErrConfig
	}
	return data, nil
}

func writePrivateFile(filename string, data []byte) error {
	if len(data) == 0 || len(data) > 512<<10 {
		return ErrConfig
	}
	guard, err := privateDirectory(filepath.Dir(filename), false)
	if err != nil {
		return ErrConfig
	}
	defer guard.Close()
	root := guard.(*os.Root)
	f, err := root.OpenFile(filepath.Base(filename), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return ErrConfig
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !privateLeaf(info) {
		return ErrConfig
	}
	n, err := f.Write(data)
	if err != nil || n != len(data) || f.Sync() != nil {
		return ErrConfig
	}
	if f.Close() != nil {
		return ErrConfig
	}
	return syncDirectory(filepath.Dir(filename))
}
