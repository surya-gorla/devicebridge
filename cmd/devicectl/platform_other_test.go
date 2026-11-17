//go:build !windows

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNonWindowsCommandCannotInitializeOrWriteApproval(t *testing.T) {
	parent := t.TempDir()
	var output bytes.Buffer
	app := newApplication(strings.NewReader(""), &output, &output)
	err := app.run([]string{"init", "--vault", filepath.Join(parent, "vault"), "--tenant", "tenant", "--owner", "owner",
		"--local-id", "profile", "--purpose", "owner"})
	if err == nil || !strings.Contains(err.Error(), "require Windows") || output.Len() != 0 {
		t.Fatalf("non-Windows runtime accepted protected initialization: %v", err)
	}
	if _, err := writeApprovalFile(parent, "fixture"); err == nil {
		t.Fatal("non-Windows runtime wrote a purported protected approval")
	}
	entries, err := os.ReadDir(parent)
	if err != nil || len(entries) != 0 {
		t.Fatal("unsupported runtime changed local state")
	}
}
