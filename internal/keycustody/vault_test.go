package keycustody

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"sync"
	"testing"
)

// These explicit test doubles exercise envelope/lifecycle contracts. They do
// not stand in for Windows DPAPI, ACL or filesystem test evidence.
type memoryStorage struct {
	mu      sync.Mutex
	exists  bool
	raw     []byte
	readErr error
}

func (s *memoryStorage) create(raw []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.exists {
		return ErrExists
	}
	s.exists = true
	s.raw = bytes.Clone(raw)
	return nil
}

func (s *memoryStorage) read() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readErr != nil {
		return nil, s.readErr
	}
	if !s.exists || s.raw == nil {
		return nil, ErrUnavailable
	}
	return bytes.Clone(s.raw), nil
}

type mockProtection struct {
	cipher cipher.AEAD
	fail   bool
	alter  func([]byte) []byte
}

func newMockProtection(t testing.TB) *mockProtection {
	t.Helper()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	block, err := aes.NewCipher(key)
	clear(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return &mockProtection{cipher: aead}
}

func (p *mockProtection) protect(plain, context []byte) ([]byte, error) {
	if p.fail {
		return nil, ErrUnavailable
	}
	nonce := make([]byte, p.cipher.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return p.cipher.Seal(nonce, nonce, plain, context), nil
}

func (p *mockProtection) unprotect(sealed, context []byte) ([]byte, error) {
	n := p.cipher.NonceSize()
	if p.fail || len(sealed) < n {
		return nil, ErrDenied
	}
	plain, err := p.cipher.Open(nil, sealed[:n], sealed[n:], context)
	if err == nil && p.alter != nil {
		plain = p.alter(plain)
	}
	return plain, err
}

func deviceBinding() Binding {
	return Binding{Tenant: "tenant", Owner: "owner", LocalID: "pre-enrollment-1", Purpose: DeviceIdentity}
}

func testVault(t testing.TB) (*Handle, *memoryStorage, *mockProtection) {
	t.Helper()
	store, protection := &memoryStorage{}, newMockProtection(t)
	h, err := initialize(store, protection, deviceBinding())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h, store, protection
}

func verifySign(t *testing.T, h *Handle) {
	t.Helper()
	message := []byte("bounded fixture challenge")
	sig, err := h.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil || !ed25519.Verify(h.Public().(ed25519.PublicKey), message, sig) {
		t.Fatalf("signature invalid: %v", err)
	}
}

func TestVaultRoundTripAndDistinctRoles(t *testing.T) {
	h, store, protection := testVault(t)
	verifySign(t, h)
	public := h.Public().(ed25519.PublicKey)
	reopened, err := open(store, protection, deviceBinding(), public)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	verifySign(t, reopened)
	public[0] ^= 1
	verifySign(t, reopened)
	ownerBinding := deviceBinding()
	ownerBinding.Purpose = OwnerSigning
	owner, err := initialize(&memoryStorage{}, protection, ownerBinding)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if bytes.Equal(h.Public().(ed25519.PublicKey), owner.Public().(ed25519.PublicKey)) {
		t.Fatal("owner and device identities are equal")
	}
	verifySign(t, owner)
}

func TestBindingAndExpectedPublicKeyRequired(t *testing.T) {
	h, store, protection := testVault(t)
	public := h.Public().(ed25519.PublicKey)
	for _, field := range []string{"tenant", "owner", "local", "purpose", "invalid"} {
		t.Run(field, func(t *testing.T) {
			binding := deviceBinding()
			switch field {
			case "tenant":
				binding.Tenant = "other"
			case "owner":
				binding.Owner = "other"
			case "local":
				binding.LocalID = "other"
			case "purpose":
				binding.Purpose = OwnerSigning
			case "invalid":
				binding.Owner = "owner\x00other"
			}
			if _, err := open(store, protection, binding, public); !errors.Is(err, ErrDenied) {
				t.Fatalf("mismatch accepted: %v", err)
			}
		})
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	for _, pin := range []ed25519.PublicKey{nil, public[:31], append(bytes.Clone(public), 0), other} {
		if _, err := open(store, protection, deviceBinding(), pin); !errors.Is(err, ErrDenied) {
			t.Fatalf("bad public pin accepted: %v", err)
		}
	}
	verifySign(t, h)
}

func TestCorruptEnvelopeDeniedAtOpenAndSign(t *testing.T) {
	mutations := map[string]func([]byte) []byte{
		"empty":      func([]byte) []byte { return []byte{} },
		"short":      func(b []byte) []byte { return b[:10] },
		"header":     func(b []byte) []byte { b[0] ^= 1; return b },
		"length":     func(b []byte) []byte { binary.BigEndian.PutUint32(b[8:12], 1); return b },
		"trailing":   func(b []byte) []byte { return append(b, 0) },
		"too-large":  func([]byte) []byte { return make([]byte, maxEnvelope+1) },
		"ciphertext": func(b []byte) []byte { b[len(b)-1] ^= 1; return b },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			h, store, protection := testVault(t)
			store.raw = mutate(store.raw)
			if _, err := open(store, protection, deviceBinding(), h.Public().(ed25519.PublicKey)); err == nil {
				t.Fatal("corrupt vault opened")
			}
			if sig, err := h.Sign(nil, []byte("fixture"), crypto.Hash(0)); err == nil || sig != nil {
				t.Fatal("corrupt storage retained signing authority")
			}
		})
	}
}

func TestCorruptUnprotectedPlaintextDenied(t *testing.T) {
	for name, offset := range map[string]int{"header": 0, "binding": 8, "seed": 8 + 32, "public": plainSize - 1, "truncated": -1} {
		t.Run(name, func(t *testing.T) {
			h, store, protection := testVault(t)
			protection.alter = func(plain []byte) []byte {
				if offset < 0 {
					return plain[:len(plain)-1]
				}
				plain[offset] ^= 1
				return plain
			}
			if _, err := open(store, protection, deviceBinding(), h.Public().(ed25519.PublicKey)); !errors.Is(err, ErrDenied) {
				t.Fatalf("corrupt plaintext accepted: %v", err)
			}
		})
	}
}

func TestMissingAndUnavailableStorageNeverRecreated(t *testing.T) {
	h, store, protection := testVault(t)
	store.raw = nil
	if _, err := h.Sign(nil, nil, crypto.Hash(0)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing file accepted: %v", err)
	}
	if _, err := initialize(store, protection, deviceBinding()); !errors.Is(err, ErrExists) {
		t.Fatalf("partial vault reinitialized: %v", err)
	}
	if store.raw != nil {
		t.Fatal("missing file recreated")
	}
	store.readErr = ErrUnavailable
	if _, err := open(store, protection, deviceBinding(), h.Public().(ed25519.PublicKey)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("unavailable store accepted: %v", err)
	}
}

func TestInitializationFailuresDoNotReturnSigner(t *testing.T) {
	store, protection := &memoryStorage{}, newMockProtection(t)
	protection.fail = true
	if h, err := initialize(store, protection, deviceBinding()); err == nil || h != nil || store.exists {
		t.Fatal("protection failure created a usable vault")
	}
	protection.fail = false
	store.readErr = ErrUnavailable
	if h, err := initialize(store, protection, deviceBinding()); err == nil || h != nil || !store.exists {
		t.Fatal("failed readback did not leave denied partial state")
	}
	original := bytes.Clone(store.raw)
	if _, err := initialize(store, protection, deviceBinding()); !errors.Is(err, ErrExists) {
		t.Fatal("repeat initialization accepted")
	}
	if !bytes.Equal(original, store.raw) {
		t.Fatal("existing identity overwritten")
	}
}

func TestSignerOptionsAndClose(t *testing.T) {
	h, _, _ := testVault(t)
	for _, opts := range []crypto.SignerOpts{nil, crypto.SHA256, (*ed25519.Options)(nil), &ed25519.Options{Context: "other"}} {
		if _, err := h.Sign(nil, nil, opts); !errors.Is(err, ErrDenied) {
			t.Fatalf("unsupported options accepted: %v", err)
		}
	}
	if _, err := h.Sign(nil, make([]byte, maxMessage+1), crypto.Hash(0)); !errors.Is(err, ErrDenied) {
		t.Fatal("oversize message accepted")
	}
	verifySign(t, h)
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Sign(nil, nil, crypto.Hash(0)); !errors.Is(err, ErrClosed) || h.Public() != nil {
		t.Fatal("closed handle remains usable")
	}
	if err := h.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentSignAndClose(t *testing.T) {
	h, _, _ := testVault(t)
	public := h.Public().(ed25519.PublicKey)
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			message := []byte("concurrent fixture")
			sig, err := h.Sign(nil, message, crypto.Hash(0))
			if err != nil && !errors.Is(err, ErrClosed) {
				t.Errorf("unexpected error: %v", err)
			}
			if err == nil && !ed25519.Verify(public, message, sig) {
				t.Error("invalid concurrent signature")
			}
		})
	}
	wg.Go(func() { h.Close() })
	wg.Wait()
}

func FuzzEnvelope(f *testing.F) {
	h, store, protection := testVault(f)
	public := h.Public().(ed25519.PublicKey)
	f.Add(bytes.Clone(store.raw))
	f.Add([]byte("DBKEY001"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		candidate := &memoryStorage{exists: true, raw: raw}
		handle, err := open(candidate, protection, deviceBinding(), public)
		if err == nil {
			defer handle.Close()
			verifySign(t, handle)
		}
	})
}
