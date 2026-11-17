//go:build windows

package keycustody

import (
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

type userProtection struct{ sid string }

func (p userProtection) protect(plain, context []byte) ([]byte, error) {
	return p.transform(plain, context, false)
}

func (p userProtection) unprotect(sealed, context []byte) ([]byte, error) {
	return p.transform(sealed, context, true)
}

func (p userProtection) transform(input, context []byte, decrypt bool) ([]byte, error) {
	if len(input) == 0 || len(input) > maxEnvelope || len(context) != 32 {
		return nil, ErrDenied
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	user, err := windows.GetCurrentThreadEffectiveToken().GetTokenUser()
	if err != nil || user.User.Sid.String() != p.sid {
		return nil, ErrDenied
	}
	in := windows.DataBlob{Size: uint32(len(input)), Data: &input[0]}
	entropy := windows.DataBlob{Size: uint32(len(context)), Data: &context[0]}
	var out windows.DataBlob
	if decrypt {
		err = windows.CryptUnprotectData(&in, nil, &entropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	} else {
		err = windows.CryptProtectData(&in, nil, &entropy, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	}
	runtime.KeepAlive(input)
	runtime.KeepAlive(context)
	if out.Data != nil {
		defer func() {
			if decrypt && out.Size <= maxEnvelope {
				clear(unsafe.Slice(out.Data, int(out.Size)))
			}
			windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
		}()
	}
	if err != nil || out.Data == nil || out.Size == 0 || out.Size > maxEnvelope {
		return nil, ErrDenied
	}
	output := unsafe.Slice(out.Data, int(out.Size))
	result := append([]byte(nil), output...)
	return result, nil
}
