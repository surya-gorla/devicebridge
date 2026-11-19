//go:build windows

package statefile_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/surya-gorla/devicebridge/internal/keycustody"
	"github.com/surya-gorla/devicebridge/internal/statefile"
	"golang.org/x/sys/windows"
)

// Prepared native controls; cross-compilation is not execution evidence.
func privateTestDirectory(t *testing.T) string {
	t.Helper()
	directory := filepath.Join(t.TempDir(), "private-state")
	guard, err := keycustody.InitializePrivateDirectory(directory)
	if err != nil {
		t.Fatal(err)
	}
	guard.Close()
	return directory
}

func changeTestProtection(t *testing.T, filename string, broad bool) {
	t.Helper()
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sddl := "D:P(A;;FA;;;" + user.User.Sid.String() + ")"
	if broad {
		sddl += "(A;;FR;;;WD)"
	}
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := descriptor.DACL()
	if err != nil || windows.SetNamedSecurityInfo(filename, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil) != nil {
		t.Fatal("native fixture DACL change failed")
	}
}

func testProtection(t *testing.T, filename string) string {
	t.Helper()
	descriptor, err := windows.GetNamedSecurityInfo(filename, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal("native fixture DACL unavailable")
	}
	return descriptor.String()
}

func TestWindowsPrivateAuthorityHandleExcludesWritersAndReplacement(t *testing.T) {
	directory := privateTestDirectory(t)
	filename := filepath.Join(directory, "operations.db")
	file, custody, err := statefile.Open(filename, true, fixturePathInfo(t, directory), nil, 16<<20)
	if err != nil {
		t.Fatal(err)
	}
	defer custody.Close()
	defer file.Close()
	if custody.Check() != nil {
		t.Fatal("native creation did not establish exact protection before first data write")
	}
	if writer, err := os.OpenFile(filename, os.O_WRONLY, 0); err == nil {
		writer.Close()
		t.Fatal("untracked native writer opened a live authority file")
	}
	if os.Rename(filename, filename+"-moved") == nil || os.Remove(filename) == nil {
		t.Fatal("live native authority file was replaced or deleted")
	}
	if os.Rename(directory, directory+"-moved") == nil {
		t.Fatal("live native authority parent was replaced")
	}
	if file.Close() != nil || custody.Close() != nil || os.Rename(directory, directory+"-closed") != nil {
		t.Fatal("closed native authority custody retained handles")
	}
}
