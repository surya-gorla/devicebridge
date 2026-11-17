//go:build !windows

package keycustody

func platform(string) (storage, protector, error) {
	return nil, nil, ErrUnsupported
}
