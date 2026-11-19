package opauth

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"io"
	"testing"
	"time"
)

type protectedGrantKey struct {
	key   ed25519.PrivateKey
	deny  bool
	calls int
}

func (k *protectedGrantKey) Public() crypto.PublicKey { return k.key.Public() }
func (k *protectedGrantKey) Sign(random io.Reader, message []byte, options crypto.SignerOpts) ([]byte, error) {
	k.calls++
	if k.deny {
		return nil, errors.New("protected key unavailable")
	}
	return k.key.Sign(random, message, options)
}

func TestProtectedOwnerSignerRetainsExactOneUseBoundary(t *testing.T) {
	_, verifier, private := setup(t)
	key := &protectedGrantKey{key: private}
	signer, err := NewSignerWithKey(key, oneDevice)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := signer.Issue("read", "approved.txt", fixedNow, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if key.calls != 1 {
		t.Fatal("owner handle was not used")
	}
	if err := verifier.VerifyAndConsume(raw, "read", "other.txt"); !errors.Is(err, ErrDenied) {
		t.Fatal("protected grant authorized a changed path")
	}
	if err := verifier.VerifyAndConsume(raw, "read", "approved.txt"); err != nil {
		t.Fatal(err)
	}
	if err := verifier.VerifyAndConsume(raw, "read", "approved.txt"); !errors.Is(err, ErrReplay) {
		t.Fatal("protected grant was reusable")
	}
	key.deny = true
	if raw, err := signer.Issue("read", "approved.txt", fixedNow, time.Second); err == nil || raw != "" {
		t.Fatal("failed protected key returned an operation permission")
	}
	if _, err := NewSignerWithKey(nil, oneDevice); err == nil {
		t.Fatal("nil owner key accepted")
	}
	if _, err := NewSignerWithKey(key, Identity{}); err == nil {
		t.Fatal("unbound owner key accepted")
	}
}
