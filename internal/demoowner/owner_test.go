package demoowner

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/opauth"
)

func TestOwnerSignsOnlyMatchingSyntheticDeviceAndWorkspace(t *testing.T) {
	fixture, err := demodevice.CreateFixture()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fixture)
	ownerDir, err := CreateOwner()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(ownerDir)
	if strings.HasPrefix(ownerDir, fixture) {
		t.Fatal("owner keys saved inside allowed device fixture")
	}
	for _, name := range []string{PrivateFile, PublicFile} {
		fi, err := os.Stat(filepath.Join(ownerDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !fi.Mode().IsRegular() {
			t.Fatalf("key file %s not regular", name)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm() != 0600 {
			t.Fatalf("owner key file %s has unsafe permissions %o", name, fi.Mode().Perm())
		}
	}
	public, err := ReadOwnerPublic(ownerDir)
	if err != nil || len(public) != ed25519.PublicKeySize {
		t.Fatalf("bad owner public key %v", err)
	}
	identity, err := demodevice.DemoIdentity(fixture)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := opauth.NewVerifier(public, identity, nil)
	if err != nil {
		t.Fatal(err)
	}
	grantPath, err := IssueToFile(ownerDir, fixture, "read", "hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	grant, err := ReadGrantFile(grantPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyAndConsume(grant, "read", "hello.txt"); err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyAndConsume(grant, "read", "hello.txt"); !errors.Is(err, opauth.ErrReplay) {
		t.Fatalf("replay accepted: %v", err)
	}
}

func TestOwnerRefusesNonDemoDirectoriesAndKeyConfusion(t *testing.T) {
	fixture, err := demodevice.CreateFixture()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(fixture)
	ownerDir, err := CreateOwner()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(ownerDir)
	if _, err := ReadGrantFile(filepath.Join(ownerDir, PrivateFile)); err == nil {
		t.Fatal("client could read owner private key as an approval grant")
	}
	if _, err := ReadGrantFile(filepath.Join(ownerDir, PublicFile)); err == nil {
		t.Fatal("client could read owner public key as approval grant")
	}
	if _, err := IssueGrant(ownerDir, t.TempDir(), "read", "hello.txt"); err == nil {
		t.Fatal("owner signed unmarked arbitrary directory")
	}
	if _, err := IssueGrant(ownerDir, fixture, "shell", "hello.txt"); err == nil {
		t.Fatal("owner issued an unsafe shell grant")
	}
	if _, err := ReadOwnerPublic(t.TempDir()); err == nil {
		t.Fatal("accepted key outside designated owner directory")
	}
	p := filepath.Join(ownerDir, PublicFile)
	if err := os.WriteFile(p, []byte(hex.EncodeToString(make([]byte, 5))+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadOwnerPublic(ownerDir); err == nil {
		t.Fatal("accepted short owner public key")
	}
}

func TestApprovalFileSymlinkCannotLeakOwnerPrivateKey(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows symlink privileges vary")
	}
	ownerDir, err := CreateOwner()
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(ownerDir)
	alias := filepath.Join(ownerDir, ApprovalsDir, "grant-leak.jwt")
	if err := os.Symlink(filepath.Join("..", PrivateFile), alias); err != nil {
		t.Fatal(err)
	}
	if data, err := ReadGrantFile(alias); err == nil {
		t.Fatalf("owner private key could be read through approval file alias (%d bytes)", len(data))
	}
}
