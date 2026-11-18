//go:build windows

package keycustody

import (
	"bytes"
	"errors"
	"golang.org/x/sys/windows"
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsPrivateRuntimeDirectoryLifecycle(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "runtime-state")
	if _, err := OpenPrivateDirectory(dir); err == nil {
		t.Fatal("missing directory opened")
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("ordinary open created state")
	}
	guard, err := InitializePrivateDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	if _, err := InitializePrivateDirectory(dir); !errors.Is(err, ErrExists) {
		t.Fatalf("existing state reset: %v", err)
	}
	if err := os.Rename(dir, dir+"-moved"); err == nil {
		t.Fatal("live state directory replaced")
	}
	if err := os.Rename(parent, parent+"-moved"); err == nil {
		t.Fatal("live parent renamed")
	}
	if err := os.WriteFile(filepath.Join(dir, "state-fixture"), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	guard.Close()
	guard.Close()
	reopened, err := OpenPrivateDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	reopened.Close()
	if err := os.Rename(dir, dir+"-moved"); err != nil {
		t.Fatalf("closed directory remained locked: %v", err)
	}
	if _, err := OpenPrivateDirectory(dir); err == nil {
		t.Fatal("deleted original directory opened")
	}
	if _, err := OpenPrivateDirectory(parent); err == nil {
		t.Fatal("ordinary inherited ACL accepted as private state")
	}
}

func TestWindowsPrivateRuntimeFileRejectsAliasesAndBroadACL(t *testing.T) {
	parent := t.TempDir()
	dir := filepath.Join(parent, "private-files")
	guard, err := InitializePrivateDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer guard.Close()
	data := []byte("bounded private configuration fixture")
	if err := guard.WriteFile("config.json", data); err != nil {
		t.Fatal(err)
	}
	if got, err := guard.ReadFile("config.json", 64); err != nil || !bytes.Equal(got, data) {
		t.Fatal("private round trip failed")
	}
	if err := guard.WriteFile("config.json", []byte("replace")); !errors.Is(err, ErrExists) {
		t.Fatal("existing private file overwritten")
	}
	if _, err := guard.ReadFile("config.json", 2); err == nil {
		t.Fatal("oversized private file accepted")
	}
	for _, name := range []string{"../config.json", `..\config.json`, "config.json:stream", "CON", "config.json.", ""} {
		if _, err := guard.ReadFile(name, 64); err == nil {
			t.Fatal("unsafe private name accepted")
		}
	}
	alias := filepath.Join(parent, "alias.json")
	if err := os.Link(filepath.Join(dir, "config.json"), alias); err != nil {
		t.Fatal("could not create hard-link control")
	}
	if _, err := guard.ReadFile("config.json", 64); err == nil {
		t.Fatal("hard-linked private file accepted")
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + user.User.Sid.String() + "D:P(A;;FA;;;" + user.User.Sid.String() + ")(A;;FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(filepath.Join(dir, "config.json"), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := guard.ReadFile("config.json", 64); err == nil {
		t.Fatal("broad private file ACL accepted")
	}
	guard.Close()
	if _, err := guard.ReadFile("config.json", 64); err == nil {
		t.Fatal("closed private directory used")
	}
}

func TestWindowsPrivateRuntimeReadsOverlapWithoutAllowingWrites(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "private-readers")
	first, err := InitializePrivateDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if err := first.WriteFile("marker.json", []byte("fixture")); err != nil {
		t.Fatal(err)
	}
	second, err := OpenPrivateDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	held, err := first.file("marker.json", false, 128)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	if got, err := second.ReadFile("marker.json", 128); err != nil || string(got) != "fixture" {
		t.Fatal("overlapping authorized reader failed")
	}
	writer, err := os.OpenFile(filepath.Join(dir, "marker.json"), os.O_WRONLY, 0)
	if err == nil {
		writer.Close()
		t.Fatal("writer opened while a trusted read was held")
	}
}
