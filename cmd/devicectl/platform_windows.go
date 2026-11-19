//go:build windows

package main

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

func consoleAvailable(in, review *os.File) bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(in.Fd()), &mode) == nil &&
		windows.GetConsoleMode(windows.Handle(review.Fd()), &mode) == nil
}

func writeApprovalFile(vault, grant string) (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", errOutput
	}
	name := "grant-" + hex.EncodeToString(random[:]) + ".jwt"
	if err := createApprovalFile(vault, name, grant); err != nil {
		return "", err
	}
	return name, nil
}

// Create a new current-user-only file relative to the already-open private
// vault. No inherited mode-bit assumption, path-based overwrite or plaintext
// private-key serialization is used. Failed writes leave an inspectable private
// partial file; they do not delete a path that might have been replaced.
func createApprovalFile(vault, name, grant string) error {
	if len(name) != len("grant-")+32+len(".jwt") || !strings.HasPrefix(name, "grant-") || !strings.HasSuffix(name, ".jwt") ||
		len(grant) == 0 || len(grant) > 4096 || strings.ContainsAny(grant, "\x00\r\n") {
		return errOutput
	}
	if _, err := hex.DecodeString(name[6 : len(name)-4]); err != nil {
		return errOutput
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return errOutput
	}
	sid := user.User.Sid
	parents, err := openGrantDirectories(vault)
	if err != nil {
		return errOutput
	}
	defer closeGrantDirectories(parents)
	parent := parents[len(parents)-1]
	if !privateGrantObject(parent, sid, true) {
		return errOutput
	}
	descriptor, err := windows.SecurityDescriptorFromString("O:" + sid.String() + "D:P(A;;FA;;;" + sid.String() + ")")
	if err != nil {
		return errOutput
	}
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return errOutput
	}
	attributes := windows.OBJECT_ATTRIBUTES{RootDirectory: parent, ObjectName: objectName,
		Attributes: windows.OBJ_CASE_INSENSITIVE, SecurityDescriptor: descriptor}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	var handle windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&handle, windows.FILE_GENERIC_READ|windows.FILE_GENERIC_WRITE,
		&attributes, &status, nil, 0, 0, windows.FILE_CREATE,
		windows.FILE_NON_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT|windows.FILE_WRITE_THROUGH, 0, 0)
	if err != nil {
		return errOutput
	}
	file := os.NewFile(uintptr(handle), "private-operation-approval")
	if file == nil {
		windows.CloseHandle(handle)
		return errOutput
	}
	defer file.Close()
	if !privateGrantObject(handle, sid, false) {
		return errOutput
	}
	data := []byte(grant + "\n")
	defer clear(data)
	if n, err := file.Write(data); err != nil || n != len(data) {
		return errOutput
	}
	if err := file.Sync(); err != nil {
		return errOutput
	}
	if err := file.Close(); err != nil {
		return errOutput
	}
	return nil
}

// Match the key-vault boundary for credential output: resolve every directory
// component through an already-open handle, reject reparse points, and retain
// handles without delete sharing until the new grant file is flushed. A path
// replaced after signing must not redirect output through a junction.
func openGrantDirectories(directory string) ([]windows.Handle, error) {
	if len(directory) < 4 || len(directory) > 240 || directory[1:3] != `:\` ||
		!((directory[0] >= 'A' && directory[0] <= 'Z') || (directory[0] >= 'a' && directory[0] <= 'z')) {
		return nil, errOutput
	}
	drive := directory[:3]
	parts := strings.Split(directory[3:], `\`)
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") ||
			strings.ContainsAny(part, "/:\x00\r\n<>\"|?*") {
			return nil, errOutput
		}
		for _, c := range part {
			if c < 32 {
				return nil, errOutput
			}
		}
		base := strings.ToUpper(strings.SplitN(part, ".", 2)[0])
		runes := []rune(base)
		if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" || base == "CONIN$" || base == "CONOUT$" ||
			(len(runes) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && strings.ContainsRune("123456789¹²³", runes[3])) {
			return nil, errOutput
		}
	}
	name, err := windows.UTF16PtrFromString(drive)
	if err != nil || windows.GetDriveType(name) != windows.DRIVE_FIXED {
		return nil, errOutput
	}
	h, err := windows.CreateFile(name, windows.FILE_GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, errOutput
	}
	handles := []windows.Handle{h}
	failed := true
	defer func() {
		if failed {
			closeGrantDirectories(handles)
		}
	}()
	var resolved [512]uint16
	n, err := windows.GetFinalPathNameByHandle(h, &resolved[0], uint32(len(resolved)), 0)
	if err != nil || n == 0 || n >= uint32(len(resolved)) ||
		!strings.EqualFold(windows.UTF16ToString(resolved[:n]), `\\?\`+drive) {
		return nil, errOutput
	}
	var flags uint32
	if err := windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, &flags, nil, 0); err != nil || flags&windows.FILE_PERSISTENT_ACLS == 0 {
		return nil, errOutput
	}
	if !plainGrantDirectory(h) {
		return nil, errOutput
	}
	for _, part := range parts {
		component, err := windows.NewNTUnicodeString(part)
		if err != nil {
			return nil, errOutput
		}
		attributes := windows.OBJECT_ATTRIBUTES{RootDirectory: h, ObjectName: component, Attributes: windows.OBJ_CASE_INSENSITIVE}
		attributes.Length = uint32(unsafe.Sizeof(attributes))
		var next windows.Handle
		var status windows.IO_STATUS_BLOCK
		err = windows.NtCreateFile(&next, windows.FILE_GENERIC_READ, &attributes, &status, nil, 0,
			windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, windows.FILE_OPEN,
			windows.FILE_DIRECTORY_FILE|windows.FILE_OPEN_REPARSE_POINT|windows.FILE_SYNCHRONOUS_IO_NONALERT, 0, 0)
		if err != nil {
			return nil, errOutput
		}
		handles = append(handles, next)
		if !plainGrantDirectory(next) {
			return nil, errOutput
		}
		h = next
	}
	failed = false
	return handles, nil
}

func plainGrantDirectory(handle windows.Handle) bool {
	typ, err := windows.GetFileType(handle)
	if err != nil || typ != windows.FILE_TYPE_DISK {
		return false
	}
	var info windows.ByHandleFileInformation
	return windows.GetFileInformationByHandle(handle, &info) == nil &&
		info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 && info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0
}

func closeGrantDirectories(handles []windows.Handle) {
	for i := len(handles) - 1; i >= 0; i-- {
		windows.CloseHandle(handles[i])
	}
}

func privateGrantObject(handle windows.Handle, sid *windows.SID, directory bool) bool {
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil ||
		info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory ||
		(!directory && info.NumberOfLinks != 1) {
		return false
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(sid) {
		return false
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 1 {
		return false
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if windows.GetAce(dacl, 0, &ace) != nil || ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
		ace.Header.AceFlags != 0 || uint32(ace.Mask) != 0x001f01ff ||
		int(ace.Header.AceSize) != int(unsafe.Offsetof(ace.SidStart))+sid.Len() {
		return false
	}
	actual := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	return actual.IsValid() && actual.Equals(sid)
}
