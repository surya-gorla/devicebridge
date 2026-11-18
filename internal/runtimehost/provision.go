package runtimehost

import (
	"path/filepath"
	"strings"
)

// ImportPrivateFile explicitly copies one operator-selected regular input into
// a NEW private profile file. No existing file, credential or ACL is modified.
// Config/TLS interpretation happens separately; a copy grants no authority.
func ImportPrivateFile(source, directory, name string) error {
	if !canonicalPath(source) || !canonicalPath(directory) || name == "" || name == "." || name == ".." ||
		len(name) > 128 || strings.ContainsAny(name, "\\/:\x00\r\n\t") || strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") {
		return ErrConfig
	}
	data, err := readRegular(source, 64<<10)
	if err != nil {
		return ErrConfig
	}
	defer clear(data)
	return writePrivateFile(filepath.Join(directory, name), data)
}
