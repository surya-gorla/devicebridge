package pairing

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func TestPairingRequestCapAndExpiredSessionPruning(t *testing.T) {
	c, clock, _ := setup(t)
	var keys []ed25519.PublicKey
	for i := 0; i < MaxPending; i++ {
		pub, _ := deviceKey(t)
		keys = append(keys, pub)
		if _, err := c.Begin(pub, fmt.Sprintf("Test Device %d", i)); err != nil {
			t.Fatalf("pending session %d failed: %v", i, err)
		}
	}
	pub, _ := deviceKey(t)
	if _, err := c.Begin(pub, "Overflow Device"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("excess pending session accepted: %v", err)
	}
	*clock = (*clock).Add(PairingTTL + time.Second)
	if _, err := c.Begin(pub, "Replacement Device"); err != nil {
		t.Fatalf("expired pending sessions were not cleaned: %v", err)
	}
	_, pending, err := c.ReadyState()
	if err != nil || pending != 1 {
		t.Fatalf("expired sessions were not removed: %d err=%v", pending, err)
	}
}
func TestRateLimitExpiresAndNewSessionCanBeApproved(t *testing.T) {
	c, clock, _ := setup(t)
	for i := 0; i < MaxAttemptsPerOwner+2; i++ {
		_, err := c.inspect(testOwner, "AAAA-AAAA-AAAA")
		if i < MaxAttemptsPerOwner && !errors.Is(err, ErrDenied) {
			t.Fatalf("wrong code attempt %d did not fail: %v", i, err)
		}
		if i >= MaxAttemptsPerOwner && !errors.Is(err, ErrRateLimited) {
			t.Fatalf("rate limit bypassed at attempt %d: %v", i, err)
		}
	}
	*clock = (*clock).Add(RateWindow + time.Second)
	pub, private := deviceKey(t)
	req, err := c.Begin(pub, "Fresh Device")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.inspect(testOwner, req.UserCode); err != nil {
		t.Fatalf("rate limit did not reset: %v", err)
	}
	if err := c.approve(testOwner, req.UserCode, req.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if device := finish(t, c, req, private); device.ID == "" {
		t.Fatal("missing device ID")
	}
}

func TestDatabaseDoesNotRetainRawPairingSecretsOrUserCode(t *testing.T) {
	c, _, file := setup(t)
	pub, _ := deviceKey(t)
	req, err := c.Begin(pub, "Sensitive Laptop")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{req.DeviceSecret, req.UserCode} {
		if bytes.Contains(raw, []byte(value)) {
			t.Fatalf("unencrypted pairing secret/code was stored in DB")
		}
	}
}

func TestOwnerCannotPair32PlusComputersWithoutSpecificCleanup(t *testing.T) {
	c, clock, _ := setup(t)
	for i := 0; i < MaxDevicesPerOwner; i++ {
		pub, private := deviceKey(t)
		req, err := c.Begin(pub, fmt.Sprintf("Laptop %d", i))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.approve(testOwner, req.UserCode, req.Fingerprint); err != nil {
			t.Fatalf("owner approval failed device %d: %v", i, err)
		}
		if _, err := c.Finish(req.DeviceSecret, mustProof(t, private, req)); err != nil {
			t.Fatalf("device %d not enrolled: %v", i, err)
		}
		// Reset rate limiter and allow a new 5-minute approval session.
		*clock = (*clock).Add(RateWindow + time.Second)
	}
	pub, private := deviceKey(t)
	req, err := c.Begin(pub, "Too Many")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.approve(testOwner, req.UserCode, req.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Finish(req.DeviceSecret, mustProof(t, private, req)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("owner exceeded active device cap: %v", err)
	}
}
func mustProof(t *testing.T, private ed25519.PrivateKey, req StartResult) []byte {
	t.Helper()
	proof, err := EnrollmentProof(private, req.DeviceSecret, req.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	return proof
}

func TestRevocationSurvivesAbruptOwnerServiceExit(t *testing.T) {
	const flag = "DEVICEBRIDGE_PAIRING_CRASH_CHILD"
	if os.Getenv(flag) == "yes" {
		file := os.Getenv("DEVICEBRIDGE_PAIRING_CRASH_DB")
		id := os.Getenv("DEVICEBRIDGE_PAIRING_CRASH_DEVICE")
		c, err := OpenCoordinator(file, func() time.Time { return testNow })
		if err != nil {
			os.Exit(88)
		}
		if err := c.revoke(testOwner, id); err != nil {
			os.Exit(89)
		}
		// Crash without calling db.Close() after bbolt committed revocation.
		os.Exit(42)
	}
	c, _, file := setup(t)
	req, private := startApproved(t, c, testOwner)
	device := finish(t, c, req, private)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestRevocationSurvivesAbruptOwnerServiceExit$")
	cmd.Env = append(os.Environ(), flag+"=yes", "DEVICEBRIDGE_PAIRING_CRASH_DB="+file, "DEVICEBRIDGE_PAIRING_CRASH_DEVICE="+device.ID)
	output, err := cmd.CombinedOutput()
	var status *exec.ExitError
	if !errors.As(err, &status) || status.ExitCode() != 42 {
		t.Fatalf("abrupt exit child unexpected error=%v output=%s", err, output)
	}
	reopened, err := OpenCoordinator(file, func() time.Time { return testNow })
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if _, err := reopened.deviceForOwner(testOwner, device.ID); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revocation lost after child process exit: %v", err)
	}
}
func TestRevocationImmediatelyInvalidatesOutstandingHandshake(t *testing.T) {
	c, _, _ := setup(t)
	req, private := startApproved(t, c, testOwner)
	device := finish(t, c, req, private)
	challenge, err := c.StartConnectionChallenge(device.ID)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := ConnectionProof(private, device.ID, challenge)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.revoke(testOwner, device.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifyConnectionProof(device.ID, challenge, proof); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked computer's outstanding challenge was accepted: %v", err)
	}
}

func TestMalformedAndDuplicateConnectionChallengesDenied(t *testing.T) {
	c, _, _ := setup(t)
	req, private := startApproved(t, c, testOwner)
	device := finish(t, c, req, private)
	challenge, err := c.StartConnectionChallenge(device.ID)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := ConnectionProof(private, device.ID, challenge)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", strings.Repeat("0", 64), strings.Repeat("x", 64)} {
		if _, err := c.VerifyConnectionProof(device.ID, bad, proof); !errors.Is(err, ErrDenied) {
			t.Errorf("wrong challenge accepted %q: %v", bad, err)
		}
	}
	if _, err := c.VerifyConnectionProof(device.ID, challenge, proof); err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifyConnectionProof(device.ID, challenge, proof); !errors.Is(err, ErrDenied) {
		t.Fatalf("signed challenge reused: %v", err)
	}
}
func TestPairingDatabaseMetadataCannotBeSilentlyReset(t *testing.T) {
	c, _, file := setup(t)
	if err := c.db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket(metaBucket).Delete([]byte("version"))
	}); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCoordinator(file, nil); !errors.Is(err, ErrStorage) {
		t.Fatalf("schema metadata missing but DB opened: %v", err)
	}
}

func TestOutstandingConnectionChallengeCannotBeReplaced(t *testing.T) {
	c, _, _ := setup(t)
	req, private := startApproved(t, c, testOwner)
	device := finish(t, c, req, private)
	challenge, err := c.StartConnectionChallenge(device.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.StartConnectionChallenge(device.ID); !errors.Is(err, ErrConflict) {
		t.Fatalf("concurrent proof challenge overwritten: %v", err)
	}
	proof, err := ConnectionProof(private, device.ID, challenge)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifyConnectionProof(device.ID, challenge, proof); err != nil {
		t.Fatal(err)
	}
	if _, err := c.StartConnectionChallenge(device.ID); err != nil {
		t.Fatalf("fresh challenge after successful proof denied: %v", err)
	}
}
