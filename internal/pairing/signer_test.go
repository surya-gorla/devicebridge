package pairing

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"io"
	"testing"
)

type protectedProofKey struct {
	key   ed25519.PrivateKey
	deny  bool
	bad   bool
	calls int
}

func (k *protectedProofKey) Public() crypto.PublicKey { return k.key.Public() }
func (k *protectedProofKey) Sign(random io.Reader, message []byte, options crypto.SignerOpts) ([]byte, error) {
	k.calls++
	if k.deny {
		return nil, errors.New("protected key unavailable")
	}
	if k.bad {
		return make([]byte, ed25519.SignatureSize), nil
	}
	return k.key.Sign(random, message, options)
}

func TestProtectedKeyEnrollmentAndConnectionNeverExportPrivateMaterial(t *testing.T) {
	c, _, _ := setup(t)
	start, private := startApproved(t, c, testOwner)
	key := &protectedProofKey{key: private}
	proof, err := EnrollmentProofWithKey(key, start.DeviceSecret, start.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	device, err := c.Finish(start.DeviceSecret, proof)
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := c.StartConnectionChallenge(device.ID)
	if err != nil {
		t.Fatal(err)
	}
	proof, err = ConnectionProofWithKey(key, device.ID, challenge)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifyConnectionProof(device.ID, challenge, proof); err != nil {
		t.Fatal(err)
	}
	if key.calls != 2 {
		t.Fatal("signing handle was not used for both distinct proofs")
	}
	key.deny = true
	if result, err := ConnectionProofWithKey(key, device.ID, challenge); err == nil || result != nil {
		t.Fatal("failed protected storage fell back to earlier signing authority")
	}
	key.deny, key.bad = false, true
	if result, err := EnrollmentProofWithKey(key, start.DeviceSecret, start.Challenge); err == nil || result != nil {
		t.Fatal("malformed protected signature was accepted")
	}
	if _, err := EnrollmentProofWithKey(nil, start.DeviceSecret, start.Challenge); err == nil {
		t.Fatal("nil key accepted")
	}
}
