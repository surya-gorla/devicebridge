//go:build windows

package keycustody

import (
	"errors"
	"io"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const fileAllAccess = 0x001f01ff

type windowsStorage struct {
	drive      string
	components []string
	sid        *windows.SID
	descriptor *windows.SECURITY_DESCRIPTOR
}

func platform(directory string) (storage, protector, error) {
	drive, parts, err := windowsPath(directory)
	if err != nil {
		return nil, nil, err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	sid, err := user.User.Sid.Copy()
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	sd, err := windows.SecurityDescriptorFromString("O:" + sid.String() + "D:P(A;;FA;;;" + sid.String() + ")")
	if err != nil {
		return nil, nil, ErrUnavailable
	}
	return &windowsStorage{drive: drive, components: parts, sid: sid, descriptor: sd}, userProtection{sid.String()}, nil
}

func windowsPath(directory string) (string, []string, error) {
	if len(directory) < 4 || len(directory) > 240 || directory[1:3] != `:\` ||
		!((directory[0] >= 'A' && directory[0] <= 'Z') || (directory[0] >= 'a' && directory[0] <= 'z')) {
		return "", nil, ErrDenied
	}
	parts := strings.Split(directory[3:], `\`)
	for _, part := range parts {
		if part == "" || part == "." || part == ".." || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") ||
			strings.ContainsAny(part, "/:\x00\r\n<>\"|?*") {
			return "", nil, ErrDenied
		}
		for _, c := range part {
			if c < 32 {
				return "", nil, ErrDenied
			}
		}
		base := strings.ToUpper(strings.SplitN(part, ".", 2)[0])
		runes := []rune(base)
		if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" || base == "CONIN$" || base == "CONOUT$" ||
			(len(runes) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) &&
				strings.ContainsRune("123456789¹²³", runes[3])) {
			return "", nil, ErrDenied
		}
	}
	return directory[:3], parts, nil
}

func (s *windowsStorage) create(envelope []byte) error {
	if len(envelope) == 0 || len(envelope) > maxEnvelope {
		return ErrDenied
	}
	parents, err := s.parents()
	if err != nil {
		return err
	}
	defer closeHandles(parents)
	dir, err := s.relative(parents[len(parents)-1], s.components[len(s.components)-1], true, true)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(dir)
	if err := s.validate(dir, true, true); err != nil {
		return err
	}
	h, err := s.relative(dir, fileName, false, true)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(h), "protected-key")
	if file == nil {
		windows.CloseHandle(h)
		return ErrUnavailable
	}
	defer file.Close()
	if err := s.validate(h, false, true); err != nil {
		return err
	}
	if n, err := file.Write(envelope); err != nil || n != len(envelope) {
		return ErrUnavailable
	}
	if err := file.Sync(); err != nil {
		return ErrUnavailable
	}
	if err := file.Close(); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (s *windowsStorage) read() ([]byte, error) {
	parents, err := s.parents()
	if err != nil {
		return nil, err
	}
	defer closeHandles(parents)
	dir, err := s.relative(parents[len(parents)-1], s.components[len(s.components)-1], true, false)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(dir)
	if err := s.validate(dir, true, true); err != nil {
		return nil, err
	}
	h, err := s.relative(dir, fileName, false, false)
	if err != nil {
		return nil, err
	}
	file := os.NewFile(uintptr(h), "protected-key")
	if file == nil {
		windows.CloseHandle(h)
		return nil, ErrUnavailable
	}
	defer file.Close()
	if err := s.validate(h, false, true); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, maxEnvelope+1))
	if err != nil {
		return nil, ErrUnavailable
	}
	if len(data) == 0 || len(data) > maxEnvelope {
		return nil, ErrDenied
	}
	return data, nil
}

// Traverse one component at a time relative to already-open directory handles.
// FILE_OPEN_REPARSE_POINT applies to each component; no path pre-check is used
// as the authority for a later path-based open.
func (s *windowsStorage) parents() ([]windows.Handle, error) {
	drive, err := windows.UTF16PtrFromString(s.drive)
	if err != nil || windows.GetDriveType(drive) != windows.DRIVE_FIXED {
		return nil, ErrDenied
	}
	h, err := windows.CreateFile(drive, windows.FILE_GENERIC_READ,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, nil, windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return nil, ErrUnavailable
	}
	handles := []windows.Handle{h}
	failed := true
	defer func() {
		if failed {
			closeHandles(handles)
		}
	}()
	if err := s.validate(h, true, false); err != nil {
		return nil, err
	}
	var resolved [512]uint16
	n, err := windows.GetFinalPathNameByHandle(h, &resolved[0], uint32(len(resolved)), 0)
	if err != nil || n == 0 || n >= uint32(len(resolved)) ||
		!strings.EqualFold(windows.UTF16ToString(resolved[:n]), `\\?\`+s.drive) {
		return nil, ErrDenied
	}
	var flags uint32
	if err := windows.GetVolumeInformationByHandle(h, nil, 0, nil, nil, &flags, nil, 0); err != nil || flags&windows.FILE_PERSISTENT_ACLS == 0 {
		return nil, ErrDenied
	}
	for _, component := range s.components[:len(s.components)-1] {
		h, err = s.relative(h, component, true, false)
		if err != nil {
			return nil, err
		}
		handles = append(handles, h)
		if err := s.validate(h, true, false); err != nil {
			return nil, err
		}
	}
	failed = false
	return handles, nil
}

func (s *windowsStorage) relative(parent windows.Handle, name string, directory, create bool) (windows.Handle, error) {
	return s.relativeWithFileShare(parent, name, directory, create, 0)
}

func (s *windowsStorage) relativeWithFileShare(parent windows.Handle, name string, directory, create bool, fileShare uint32) (windows.Handle, error) {
	return s.relativeWithAccess(parent, name, directory, create, fileShare, false)
}

// The database adapter needs read/write access on an existing leaf. Ordinary
// key and marker reads keep their original read-only request and size caps.
func (s *windowsStorage) relativeWithAccess(parent windows.Handle, name string, directory, create bool, fileShare uint32, writable bool) (windows.Handle, error) {
	objectName, err := windows.NewNTUnicodeString(name)
	if err != nil || name == "" || strings.ContainsAny(name, `\/:`) {
		return 0, ErrDenied
	}
	oa := windows.OBJECT_ATTRIBUTES{RootDirectory: parent, ObjectName: objectName, Attributes: windows.OBJ_CASE_INSENSITIVE}
	oa.Length = uint32(unsafe.Sizeof(oa))
	disposition := uint32(windows.FILE_OPEN)
	access := uint32(windows.FILE_GENERIC_READ)
	options := uint32(windows.FILE_SYNCHRONOUS_IO_NONALERT | windows.FILE_OPEN_REPARSE_POINT)
	share := uint32(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE)
	if directory {
		options |= windows.FILE_DIRECTORY_FILE
	} else {
		options |= windows.FILE_NON_DIRECTORY_FILE
		share = fileShare
	}
	if create {
		disposition = windows.FILE_CREATE
		oa.SecurityDescriptor = s.descriptor
		if !directory {
			options |= windows.FILE_WRITE_THROUGH
		}
	}
	if create || writable {
		access |= windows.FILE_GENERIC_WRITE
	}
	var h windows.Handle
	var status windows.IO_STATUS_BLOCK
	err = windows.NtCreateFile(&h, access, &oa, &status, nil, 0, share, disposition, options, 0, 0)
	if errors.Is(err, windows.STATUS_OBJECT_NAME_COLLISION) {
		return 0, ErrExists
	}
	if err != nil {
		return 0, ErrUnavailable
	}
	return h, nil
}

func (s *windowsStorage) validate(h windows.Handle, directory, private bool) error {
	return s.validateBounded(h, directory, private, maxEnvelope)
}

// The key-vault path always uses maxEnvelope. Marker/config and database
// adapters supply their own upper bounds without widening key-envelope or
// marker/config acceptance.
func (s *windowsStorage) validateBounded(h windows.Handle, directory, private bool, maxBytes int64) error {
	typ, err := windows.GetFileType(h)
	if err != nil || typ != windows.FILE_TYPE_DISK {
		return ErrDenied
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil || info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		return ErrDenied
	}
	fileSize := uint64(info.FileSizeHigh)<<32 | uint64(info.FileSizeLow)
	if !directory && (info.NumberOfLinks != 1 || maxBytes < 0 || fileSize > uint64(maxBytes)) {
		return ErrDenied
	}
	if !private {
		return nil
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return ErrDenied
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(s.sid) {
		return ErrDenied
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return ErrDenied
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 1 {
		return ErrDenied
	}
	var ace *windows.ACCESS_ALLOWED_ACE
	if windows.GetAce(dacl, 0, &ace) != nil || ace == nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
		ace.Header.AceFlags != 0 || uint32(ace.Mask) != fileAllAccess ||
		int(ace.Header.AceSize) != int(unsafe.Offsetof(ace.SidStart))+s.sid.Len() {
		return ErrDenied
	}
	aclSID := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
	if !aclSID.IsValid() || !aclSID.Equals(s.sid) {
		return ErrDenied
	}
	return nil
}

func closeHandles(handles []windows.Handle) {
	for i := len(handles) - 1; i >= 0; i-- {
		windows.CloseHandle(handles[i])
	}
}
