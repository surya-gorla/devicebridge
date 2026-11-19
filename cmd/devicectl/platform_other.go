//go:build !windows

package main

import (
	"os"

	"github.com/surya-gorla/devicebridge/internal/keycustody"
)

func consoleAvailable(*os.File, *os.File) bool { return false }
func writeApprovalFile(string, string) (string, error) {
	return "", keycustody.ErrUnsupported
}
