//go:build windows

package keycustody

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

func nativeVault(t *testing.T) (string, *Handle, ed25519.PublicKey) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "vault")
	h, err := Initialize(dir, deviceBinding())
	if err != nil {
		t.Fatalf("native initialization: %v", err)
	}
	t.Cleanup(func() { h.Close() })
	return dir, h, h.Public().(ed25519.PublicKey)
}

func TestWindowsDPAPIRoundTripAndSeparateRoles(t *testing.T) {
	dir, h, public := nativeVault(t)
	verifySign(t, h)
	raw, err := os.ReadFile(filepath.Join(dir, fileName))
	if err != nil {
		t.Fatal(err)
	}
	key, err := h.load()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, key[:ed25519.SeedSize]) || bytes.Contains(raw, innerMagic) {
		t.Fatal("plaintext key material persisted")
	}
	clear(key)
	h.Close()
	reopened, err := Open(dir, deviceBinding(), public)
	if err != nil {
		t.Fatalf("native reopen: %v", err)
	}
	defer reopened.Close()
	verifySign(t, reopened)
	ownerBinding := deviceBinding()
	ownerBinding.Purpose = OwnerSigning
	if _, err := Open(dir, ownerBinding, public); err == nil {
		t.Fatal("device key opened as owner signing key")
	}
	owner, err := Initialize(filepath.Join(filepath.Dir(dir), "owner"), ownerBinding)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if bytes.Equal(public, owner.Public().(ed25519.PublicKey)) {
		t.Fatal("owner and device keys not distinct")
	}
	verifySign(t, owner)
	if _, err := Initialize(dir, deviceBinding()); !errors.Is(err, ErrExists) {
		t.Fatalf("native vault overwritten: %v", err)
	}
}

func TestWindowsMissingCorruptAndWrongPinDeny(t *testing.T) {
	dir, h, public := nativeVault(t)
	wrong := bytes.Clone(public)
	wrong[0] ^= 1
	if _, err := Open(dir, deviceBinding(), wrong); !errors.Is(err, ErrDenied) {
		t.Fatalf("wrong public pin accepted: %v", err)
	}
	file := filepath.Join(dir, fileName)
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Sign(nil, []byte("fixture"), crypto.Hash(0)); err == nil {
		t.Fatal("corrupt file allowed signing")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Sign(nil, nil, crypto.Hash(0)); err == nil {
		t.Fatal("missing file allowed signing")
	}
	if _, err := Open(dir, deviceBinding(), public); err == nil {
		t.Fatal("missing file opened")
	}
	if _, err := Initialize(dir, deviceBinding()); !errors.Is(err, ErrExists) {
		t.Fatal("missing file silently reinitialized")
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("missing file recreated")
	}
}

func TestWindowsDPAPIContextAndEffectiveIdentityCheck(t *testing.T) {
	_, h, _ := nativeVault(t)
	protected, err := h.protector.protect([]byte("fixture-only-secret"), h.context[:])
	if err != nil {
		t.Fatal(err)
	}
	other := h.context
	other[0] ^= 1
	if _, err := h.protector.unprotect(protected, other[:]); err == nil {
		t.Fatal("wrong optional entropy accepted")
	}
	if _, err := (userProtection{sid: "S-1-0-0"}).unprotect(protected, h.context[:]); err == nil {
		t.Fatal("wrong Windows identity accepted")
	}
	if _, err := (userProtection{sid: "S-1-0-0"}).protect([]byte("fixture"), h.context[:]); err == nil {
		t.Fatal("protection under mismatched identity accepted")
	}
}

func TestWindowsBroadFileOrDirectoryACLDenied(t *testing.T) {
	for _, target := range []string{"file", "directory"} {
		t.Run(target, func(t *testing.T) {
			dir, h, public := nativeVault(t)
			store, _, err := platform(dir)
			if err != nil {
				t.Fatal(err)
			}
			path := dir
			if target == "file" {
				path = filepath.Join(dir, fileName)
			}
			setTestDACL(t, path, "D:P(A;;FA;;;"+store.(*windowsStorage).sid.String()+")(A;;FR;;;WD)")
			if _, err := Open(dir, deviceBinding(), public); !errors.Is(err, ErrDenied) {
				t.Fatalf("broad ACL opened: %v", err)
			}
			if _, err := h.Sign(nil, nil, crypto.Hash(0)); !errors.Is(err, ErrDenied) {
				t.Fatalf("existing signer ignored broad ACL: %v", err)
			}
		})
	}
}

func setTestDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func TestWindowsHardlinkAndExclusiveRead(t *testing.T) {
	dir, h, public := nativeVault(t)
	file := filepath.Join(dir, fileName)
	alias := filepath.Join(filepath.Dir(dir), "alias.dpapi")
	if err := os.Link(file, alias); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, deviceBinding(), public); !errors.Is(err, ErrDenied) {
		t.Fatalf("hardlinked key accepted: %v", err)
	}
	if err := os.Remove(alias); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(file)
	if err != nil {
		t.Fatal(err)
	}
	locked, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(locked)
	if _, err := h.Sign(nil, nil, crypto.Hash(0)); err == nil {
		t.Fatal("locked storage accepted")
	}
}

func TestWindowsRejectsJunctionAtVaultAndAncestor(t *testing.T) {
	base := t.TempDir()
	realParent := filepath.Join(base, "real")
	if err := os.Mkdir(realParent, 0o700); err != nil {
		t.Fatal(err)
	}
	realVault := filepath.Join(realParent, "vault")
	h, err := Initialize(realVault, deviceBinding())
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	public := h.Public().(ed25519.PublicKey)
	parentJunction := filepath.Join(base, "linked-parent")
	makeTestJunction(t, parentJunction, realParent)
	if _, err := Open(filepath.Join(parentJunction, "vault"), deviceBinding(), public); err == nil {
		t.Fatal("ancestor junction followed")
	}
	if _, err := Initialize(filepath.Join(parentJunction, "new-vault"), deviceBinding()); err == nil {
		t.Fatal("initialization followed ancestor junction")
	}
	if _, err := os.Stat(filepath.Join(realParent, "new-vault")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("initialization wrote through junction")
	}
	finalJunction := filepath.Join(base, "linked-vault")
	makeTestJunction(t, finalJunction, realVault)
	if _, err := Open(finalJunction, deviceBinding(), public); err == nil {
		t.Fatal("vault junction followed")
	}
	verifySign(t, h)
}

// A directory junction needs no symlink privilege and stays inside t.TempDir.
func makeTestJunction(t *testing.T, junction, target string) {
	t.Helper()
	if err := os.Mkdir(junction, 0o700); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(junction)
	if err != nil {
		t.Fatal(err)
	}
	h, err := windows.CreateFile(name, windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	substitute := utf16.Encode([]rune(`\??\` + target))
	printName := utf16.Encode([]rune(target))
	buffer := make([]byte, 16+2*(len(substitute)+len(printName)+2))
	binary.LittleEndian.PutUint32(buffer[:4], windows.IO_REPARSE_TAG_MOUNT_POINT)
	binary.LittleEndian.PutUint16(buffer[4:6], uint16(len(buffer)-8))
	binary.LittleEndian.PutUint16(buffer[10:12], uint16(2*len(substitute)))
	binary.LittleEndian.PutUint16(buffer[12:14], uint16(2*(len(substitute)+1)))
	binary.LittleEndian.PutUint16(buffer[14:16], uint16(2*len(printName)))
	for i, c := range substitute {
		binary.LittleEndian.PutUint16(buffer[16+2*i:], c)
	}
	for i, c := range printName {
		binary.LittleEndian.PutUint16(buffer[16+2*(len(substitute)+1+i):], c)
	}
	var returned uint32
	if err := windows.DeviceIoControl(h, windows.FSCTL_SET_REPARSE_POINT, &buffer[0], uint32(len(buffer)), nil, 0, &returned, nil); err != nil {
		t.Fatalf("fixture junction unavailable (not passed): %v", err)
	}
}

func TestWindowsPathPolicy(t *testing.T) {
	for _, path := range []string{
		`relative`, `C:relative`, `\\server\share\vault`, `\\?\C:\vault`, `C:\`,
		`C:\dir\..\vault`, `C:\dir\.\vault`, `C:\dir\vault:stream`, `C:\dir\vault.`,
		`C:\dir\vault `, `C:\dir\\vault`, `C:\dir/vault`, `C:\NUL`, `C:\con.txt`,
		`C:\COM1`, `C:\lpt²`, "C:\\dir\\bad\x00name", `C:\` + strings.Repeat("x", 241),
	} {
		if _, _, err := windowsPath(path); !errors.Is(err, ErrDenied) {
			t.Errorf("invalid path accepted")
		}
	}
	if _, _, err := windowsPath(`C:\fixture\vault`); err != nil {
		t.Fatal(err)
	}
}
