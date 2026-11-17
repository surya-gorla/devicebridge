// Package keycustody stores separate signing identities using current-user
// Windows protection. It does not authenticate accounts or grant permissions.
package keycustody

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"regexp"
	"sync"
)

type Purpose string

const (
	DeviceIdentity Purpose = "device-identity"
	OwnerSigning   Purpose = "owner-operation-signing"
	maxEnvelope            = 64 * 1024
	maxMessage             = 1024 * 1024
	plainSize              = 8 + sha256.Size + ed25519.SeedSize + ed25519.PublicKeySize
	fileName               = "identity.dpapi"
)

var (
	ErrUnsupported = errors.New("protected key custody requires Windows")
	ErrDenied      = errors.New("protected key validation failed")
	ErrUnavailable = errors.New("protected key storage unavailable")
	ErrExists      = errors.New("key vault already exists; initialization refused")
	ErrClosed      = errors.New("protected key handle closed")
	idPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	outerMagic     = []byte("DBKEY001")
	innerMagic     = []byte("DBKPLN01")
)

// LocalID is a stable local enrollment/profile identifier chosen before server
// enrollment. It is deliberately not the subsequently assigned device ID.
// Callers must obtain Tenant and Owner from their trusted configuration.
type Binding struct {
	Tenant, Owner, LocalID string
	Purpose                Purpose
}

func (b Binding) digest() ([sha256.Size]byte, error) {
	if !idPattern.MatchString(b.Tenant) || !idPattern.MatchString(b.Owner) ||
		!idPattern.MatchString(b.LocalID) || (b.Purpose != DeviceIdentity && b.Purpose != OwnerSigning) {
		return [sha256.Size]byte{}, ErrDenied
	}
	return sha256.Sum256([]byte("devicebridge-key-custody-v1\x00" + string(b.Purpose) +
		"\x00" + b.Tenant + "\x00" + b.Owner + "\x00" + b.LocalID)), nil
}

type protector interface {
	protect(plain, context []byte) ([]byte, error)
	unprotect(sealed, context []byte) ([]byte, error)
}

type storage interface {
	create(envelope []byte) error
	read() ([]byte, error)
}

// Handle implements crypto.Signer without exporting private key material. Sign
// reloads and validates storage each time; deletion or corruption cannot silently
// fall back to a previously decrypted in-memory key.
type Handle struct {
	mu        sync.Mutex
	store     storage
	protector protector
	context   [sha256.Size]byte
	public    ed25519.PublicKey
	closed    bool
}

var _ crypto.Signer = (*Handle)(nil)

// Initialize creates a new vault directory in an existing parent directory.
// Existing or partially initialized directories are never repaired or reused.
// Keep the returned public key in trusted enrollment/configuration for Open.
func Initialize(directory string, binding Binding) (*Handle, error) {
	store, protection, err := platform(directory)
	if err != nil {
		return nil, err
	}
	return initialize(store, protection, binding)
}

// Open requires a previously recorded public key; it never creates storage.
func Open(directory string, binding Binding, expected ed25519.PublicKey) (*Handle, error) {
	store, protection, err := platform(directory)
	if err != nil {
		return nil, err
	}
	return open(store, protection, binding, expected)
}

func initialize(store storage, protection protector, binding Binding) (*Handle, error) {
	context, err := binding.digest()
	if err != nil {
		return nil, err
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer clear(private)
	plain := make([]byte, plainSize)
	defer clear(plain)
	copy(plain, innerMagic)
	copy(plain[8:], context[:])
	copy(plain[8+sha256.Size:], private[:ed25519.SeedSize])
	copy(plain[8+sha256.Size+ed25519.SeedSize:], public)
	sealed, err := protection.protect(plain, context[:])
	if err != nil {
		return nil, ErrUnavailable
	}
	defer clear(sealed)
	if len(sealed) == 0 || len(sealed) > maxEnvelope-12 {
		return nil, ErrDenied
	}
	envelope := make([]byte, 12+len(sealed))
	copy(envelope, outerMagic)
	binary.BigEndian.PutUint32(envelope[8:12], uint32(len(sealed)))
	copy(envelope[12:], sealed)
	if err := store.create(envelope); err != nil {
		return nil, err
	}
	// Verify the durable read path before returning a usable signing handle.
	return open(store, protection, binding, public)
}

func open(store storage, protection protector, binding Binding, expected ed25519.PublicKey) (*Handle, error) {
	context, err := binding.digest()
	if err != nil || len(expected) != ed25519.PublicKeySize {
		return nil, ErrDenied
	}
	h := &Handle{store: store, protector: protection, context: context,
		public: append(ed25519.PublicKey(nil), expected...)}
	key, err := h.load()
	if err != nil {
		return nil, err
	}
	clear(key)
	return h, nil
}

func (h *Handle) load() (ed25519.PrivateKey, error) {
	envelope, err := h.store.read()
	if err != nil {
		return nil, err
	}
	if len(envelope) < 13 || len(envelope) > maxEnvelope ||
		!bytes.Equal(envelope[:8], outerMagic) ||
		binary.BigEndian.Uint32(envelope[8:12]) != uint32(len(envelope)-12) {
		return nil, ErrDenied
	}
	plain, err := h.protector.unprotect(envelope[12:], h.context[:])
	if err != nil {
		return nil, ErrDenied
	}
	defer clear(plain)
	if len(plain) != plainSize || !bytes.Equal(plain[:8], innerMagic) ||
		!bytes.Equal(plain[8:8+sha256.Size], h.context[:]) {
		return nil, ErrDenied
	}
	key := ed25519.NewKeyFromSeed(plain[8+sha256.Size : 8+sha256.Size+ed25519.SeedSize])
	public := key[ed25519.SeedSize:]
	if !bytes.Equal(public, plain[8+sha256.Size+ed25519.SeedSize:]) ||
		!bytes.Equal(public, h.public) {
		clear(key)
		return nil, ErrDenied
	}
	return key, nil
}

func (h *Handle) Public() crypto.PublicKey {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	return append(ed25519.PublicKey(nil), h.public...)
}

func (h *Handle) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil, ErrClosed
	}
	if opts == nil || len(message) > maxMessage {
		return nil, ErrDenied
	}
	if options, ok := opts.(*ed25519.Options); ok && (options == nil || options.Context != "") {
		return nil, ErrDenied
	}
	if opts.HashFunc() != crypto.Hash(0) {
		return nil, ErrDenied
	}
	key, err := h.load()
	if err != nil {
		return nil, err
	}
	defer clear(key)
	return ed25519.Sign(key, message), nil
}

func (h *Handle) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	return nil
}
