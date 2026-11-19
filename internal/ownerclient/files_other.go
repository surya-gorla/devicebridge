//go:build !windows

package ownerclient

// Protected operator-file I/O has no plaintext or mode-bit runtime fallback.
// Portable protocol tests use explicitly returned API values/test dependencies.
func ReadProtectedFile(string, int64) ([]byte, error) { return nil, ErrProtectedFile }
func WriteProtectedFile(string, []byte) error         { return ErrProtectedFile }
func CheckProtectedOutput(string) error               { return ErrProtectedFile }
