//go:build windows

package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/surya-gorla/devicebridge/internal/opauth"
	"golang.org/x/sys/windows"
)

func nativeCommandVault(t *testing.T, purpose string) (string, identityOutput) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "vault")
	var output, review bytes.Buffer
	app := newApplication(strings.NewReader(""), &output, &review)
	if err := app.run([]string{"init", "--vault", dir, "--tenant", "tenant", "--owner", "owner",
		"--local-id", "owner-profile", "--purpose", purpose}); err != nil {
		t.Fatalf("native protected CLI initialization: %v", err)
	}
	var record identityOutput
	if err := json.Unmarshal(output.Bytes(), &record); err != nil {
		t.Fatal(err)
	}
	return dir, record
}

func TestWindowsCLIInitPublicDoctorAndRoleSeparation(t *testing.T) {
	for _, purpose := range []string{"owner", "device"} {
		t.Run(purpose, func(t *testing.T) {
			dir, record := nativeCommandVault(t, purpose)
			var output, review bytes.Buffer
			app := newApplication(strings.NewReader(""), &output, &review)
			args := []string{"public", "--vault", dir, "--tenant", "tenant", "--owner", "owner",
				"--local-id", "owner-profile", "--purpose", purpose, "--public-key", record.PublicKey}
			if err := app.run(args); err != nil {
				t.Fatal(err)
			}
			output.Reset()
			args[0] = "doctor"
			if err := app.run(args); err != nil || !strings.Contains(output.String(), `"local_signature_check":"passed"`) {
				t.Fatalf("native doctor: %v", err)
			}
			other := "device"
			if purpose == "device" {
				other = "owner"
			}
			output.Reset()
			if err := app.run(changeFlag(args, "purpose", other)); err == nil || output.Len() != 0 {
				t.Fatal("protected key reopened under the other purpose")
			}
		})
	}
}

func TestWindowsCLIConfirmedGrantUsesProtectedOwnerKey(t *testing.T) {
	dir, record := nativeCommandVault(t, "owner")
	f := newCommandFixture(t) // Only supplies a disposable fixture and fixed clock.
	f.app = newApplication(strings.NewReader("APPROVE\n"), &f.out, &f.review)
	f.app.interactive = true // Explicit test input; no runtime console bypass flag.
	f.app.now = func() time.Time { return f.now }
	args := changeFlag(f.args("approve"), "vault", dir)
	args = changeFlag(args, "public-key", record.PublicKey)
	if err := f.app.run(args); err != nil {
		t.Fatal(err)
	}
	var result struct {
		ApprovalFile string `json:"approval_file"`
	}
	if err := json.Unmarshal(f.out.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.ApprovalFile != filepath.Base(result.ApprovalFile) || !strings.HasPrefix(result.ApprovalFile, "grant-") {
		t.Fatal("approval output is not a confined relative filename")
	}
	raw, err := os.ReadFile(filepath.Join(dir, result.ApprovalFile))
	if err != nil {
		t.Fatal(err)
	}
	grant := strings.TrimSuffix(string(raw), "\n")
	public, err := hex.DecodeString(record.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := opauth.NewVerifier(ed25519.PublicKey(public), f.identity, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyAndConsume(grant, "read", "hello.txt"); err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyAndConsume(grant, "read", "hello.txt"); !errors.Is(err, opauth.ErrReplay) {
		t.Fatal("native approval could be reused")
	}
	if strings.Contains(f.out.String(), grant) || strings.Contains(f.review.String(), grant) {
		t.Fatal("native command printed the approval credential")
	}
	deviceDir, device := nativeCommandVault(t, "device")
	f.out.Reset()
	args = changeFlag(changeFlag(args, "vault", deviceDir), "public-key", device.PublicKey)
	if err := f.app.run(append(args, "--acknowledge", acknowledgement)); err == nil || f.out.Len() != 0 {
		t.Fatal("device-purpose vault issued an owner grant")
	}
}

func TestWindowsApprovalOutputIsPrivateAndExclusive(t *testing.T) {
	dir, _ := nativeCommandVault(t, "owner")
	name := "grant-" + strings.Repeat("a", 32) + ".jwt"
	if err := createApprovalFile(dir, name, "fixture-only-output"); err != nil {
		t.Fatal(err)
	}
	if err := createApprovalFile(dir, name, "replacement"); err == nil {
		t.Fatal("existing approval overwritten")
	}
	file, err := os.Open(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		file.Close()
		t.Fatal(err)
	}
	if !privateGrantObject(windows.Handle(file.Fd()), user.User.Sid, false) {
		file.Close()
		t.Fatal("approval file is not current-user-only")
	}
	file.Close()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil || string(data) != "fixture-only-output\n" {
		t.Fatal("failed exclusive output changed an existing grant")
	}
	// Broaden only this test-owned vault's DACL. Output must refuse it rather
	// than creating a credential under an unvalidated private-directory claim.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + user.User.Sid.String() + ")(A;;FR;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	other := "grant-" + strings.Repeat("b", 32) + ".jwt"
	if err := createApprovalFile(dir, other, "fixture-only-output"); err == nil {
		t.Fatal("unsafe output directory accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, other)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("rejected output created a file")
	}
}

func TestWindowsApprovalOutputRejectsJunctions(t *testing.T) {
	for _, ancestor := range []bool{false, true} {
		dir, _ := nativeCommandVault(t, "owner")
		junction := filepath.Join(filepath.Dir(dir), "junction")
		target, outputDir := dir, junction
		if ancestor {
			target = filepath.Dir(dir)
			outputDir = filepath.Join(junction, filepath.Base(dir))
		}
		makeOutputJunction(t, junction, target)
		name := "grant-" + strings.Repeat("c", 32) + ".jwt"
		if err := createApprovalFile(outputDir, name, "fixture-only-output"); err == nil {
			t.Fatal("approval followed a vault or ancestor junction")
		}
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("rejected junction output wrote into its target")
		}
	}
}

func makeOutputJunction(t *testing.T, junction, target string) {
	t.Helper()
	if err := os.Mkdir(junction, 0700); err != nil {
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
		t.Fatalf("native junction fixture unavailable (not passed): %v", err)
	}
}
