//go:build windows

package ownerclient

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/surya-gorla/devicebridge/internal/keycustody"
)

// Native fixture only: no existing profile, key or authorization store is used.
func TestProtectedOwnerFilesRejectOverwriteAndHardlinkAliases(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "private")
	guard, err := keycustody.InitializePrivateDirectory(directory)
	if err != nil {
		t.Fatal(err)
	}
	guard.Close()
	filename := filepath.Join(directory, "fixture-result.json")
	fixture := []byte(`{"fixture":"disposable owner output"}`)
	if err := CheckProtectedOutput(filename); err != nil {
		t.Fatal("new private output preflight failed")
	}
	if err := WriteProtectedFile(filename, fixture); err != nil {
		t.Fatal(err)
	}
	data, err := ReadProtectedFile(filename, 256)
	if err != nil || !bytes.Equal(data, fixture) {
		t.Fatal("native private round trip failed")
	}
	if err := WriteProtectedFile(filename, []byte("replacement")); err == nil {
		t.Fatal("existing protected output overwritten")
	}
	if err := CheckProtectedOutput(filename); err == nil {
		t.Fatal("existing output passed preflight")
	}
	if data, err := ReadProtectedFile(filename, 256); err != nil || !bytes.Equal(data, fixture) {
		t.Fatal("rejected overwrite changed output")
	}
	alias := filepath.Join(directory, "alias.json")
	if err := os.Link(filename, alias); err != nil {
		t.Fatal("native hardlink fixture unavailable")
	}
	for _, name := range []string{filename, alias} {
		if _, err := ReadProtectedFile(name, 256); err == nil {
			t.Fatal("hardlink input accepted")
		}
	}
	if err := WriteProtectedFile(alias, fixture); err == nil {
		t.Fatal("hardlink output accepted")
	}
}
