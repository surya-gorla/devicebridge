package ownerclient

import (
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

const MaxProtectedFileBytes = 512 << 10

func protectedFilename(filename string) bool {
	if len(filename) < 2 || len(filename) > 4096 || !filepath.IsAbs(filename) ||
		filepath.Clean(filename) != filename || filepath.Base(filename) == "." ||
		filepath.Dir(filename) == filename || !utf8.ValidString(filename) || strings.HasSuffix(filename, string(filepath.Separator)) {
		return false
	}
	for _, r := range filename {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}
