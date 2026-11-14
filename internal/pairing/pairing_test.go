package pairing

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var testNow = time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
var testOwner = Owner{Tenant: "alpha-tenant", User: "the-owner"}

func setup(t *testing.T) (*Coordinator, *time.Time, string) {
	t.Helper()
	now := testNow
	parent, err := os.MkdirTemp(t.TempDir(), "private-pairing-")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(parent, "pairing.db")
	c, err := InitializeCoordinator(file, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c, &now, file
}
func deviceKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, private
}
func startApproved(t *testing.T, c *Coordinator, owner Owner) (StartResult, ed25519.PrivateKey) {
	t.Helper()
	pub, private := deviceKey(t)
	req, err := c.Begin(pub, "Test Windows Laptop")
	if err != nil {
		t.Fatal(err)
	}
	preview, err := c.inspect(owner, req.UserCode)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Name != "Test Windows Laptop" || preview.Fingerprint != req.Fingerprint {
		t.Fatalf("incorrect owner preview %#v", preview)
	}
	if err := c.approve(owner, req.UserCode, req.Fingerprint); err != nil {
		t.Fatal(err)
	}
	return req, private
}
func finish(t *testing.T, c *Coordinator, req StartResult, private ed25519.PrivateKey) Device {
	t.Helper()
	sig, err := EnrollmentProof(private, req.DeviceSecret, req.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	device, err := c.Finish(req.DeviceSecret, sig)
	if err != nil {
		t.Fatal(err)
	}
	return device
}

func TestOwnerAttendedPairingAndDeviceConnectionLifecycle(t *testing.T) {
	c, _, file := setup(t)
	pub, private := deviceKey(t)
	req, err := c.Begin(pub, "Test Windows Laptop")
	if err != nil {
		t.Fatal(err)
	}
	if len(req.UserCode) != 14 || len(req.DeviceSecret) != 64 ||
		len(req.Fingerprint) != 16 || len(req.Challenge) != 64 {
		t.Fatalf("unsafe pairing token lengths: %+v", req)
	}
	if req.ExpiresAt.Sub(testNow) != PairingTTL {
		t.Fatal("incorrect expiry")
	}
	if req.UserCode == req.DeviceSecret || req.UserCode == req.Challenge {
		t.Fatal("public display code reused as privileged secret")
	}
	// A device CANNOT enroll simply because it can see its own pairing code.
	sig, err := EnrollmentProof(private, req.DeviceSecret, req.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Finish(req.DeviceSecret, sig); !errors.Is(err, ErrPending) {
		t.Fatalf("enrollment before owner consent was permitted: %v", err)
	}
	preview, err := c.inspect(testOwner, req.UserCode)
	if err != nil || preview.Name != "Test Windows Laptop" || preview.Fingerprint != req.Fingerprint {
		t.Fatalf("owner preview mismatch: %+v err=%v", preview, err)
	}
	if err := c.approve(testOwner, req.UserCode, "AAAAAAAAAAAAAAAA"); !errors.Is(err, ErrDenied) {
		t.Fatalf("wrong device fingerprint approved: %v", err)
	}
	if err := c.approve(testOwner, req.UserCode, req.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if err := c.approve(testOwner, req.UserCode, req.Fingerprint); !errors.Is(err, ErrConflict) {
		t.Fatalf("same pairing code was approved twice: %v", err)
	}
	otherPub, otherPrivate := deviceKey(t)
	_ = otherPub
	forged, err := EnrollmentProof(otherPrivate, req.DeviceSecret, req.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Finish(req.DeviceSecret, forged); !errors.Is(err, ErrDenied) {
		t.Fatalf("other private key completed pairing: %v", err)
	}
	device, err := c.Finish(req.DeviceSecret, sig)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(device.ID, "dev_") || device.Owner != testOwner ||
		device.Fingerprint != req.Fingerprint || device.Revoked {
		t.Fatalf("invalid registered device: %+v", device)
	}
	if _, err := c.Finish(req.DeviceSecret, sig); !errors.Is(err, ErrDenied) {
		t.Fatalf("replayed finished enrollment: %v", err)
	}
	if _, err := c.inspect(testOwner, req.UserCode); !errors.Is(err, ErrDenied) {
		t.Fatalf("used code still active: %v", err)
	}
	if _, err := c.Begin(pub, "Already Enrolled"); !errors.Is(err, ErrConflict) {
		t.Fatalf("device key reused for new enrollment: %v", err)
	}
	if got, err := c.deviceForOwner(testOwner, device.ID); err != nil || got.ID != device.ID {
		t.Fatalf("owner cannot find own computer: %+v %v", got, err)
	}
	challenge, err := c.StartConnectionChallenge(device.ID)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := ConnectionProof(private, device.ID, challenge)
	if err != nil {
		t.Fatal(err)
	}
	attached, err := c.VerifyConnectionProof(device.ID, challenge, proof)
	if err != nil || attached.ID != device.ID {
		t.Fatalf("device authentication failed: %+v err=%v", attached, err)
	}
	if _, err := c.VerifyConnectionProof(device.ID, challenge, proof); !errors.Is(err, ErrDenied) {
		t.Fatalf("connection proof was replayed: %v", err)
	}
	if err := c.revoke(testOwner, device.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.deviceForOwner(testOwner, device.ID); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked device still authorized: %v", err)
	}
	if _, err := c.StartConnectionChallenge(device.ID); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked device could reconnect: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenCoordinator(file, func() time.Time { return testNow })
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	list, err := reopened.listDevices(testOwner)
	if err != nil || len(list) != 1 || !list[0].Revoked {
		t.Fatalf("revocation not durable after restart: %+v err=%v", list, err)
	}
}

func TestCrossTenantOwnerDeviceIsolationOneThousandCombinations(t *testing.T) {
	c, _, _ := setup(t)
	req, private := startApproved(t, c, testOwner)
	device := finish(t, c, req, private)
	other := Owner{Tenant: "another", User: "attacker"}
	if err := c.revoke(other, device.ID); !errors.Is(err, ErrDenied) {
		t.Fatalf("other tenant revoked victim's computer: %v", err)
	}
	for i := 0; i < 1000; i++ {
		owner := Owner{Tenant: fmt.Sprintf("tenant-%04d", i), User: fmt.Sprintf("user-%04d", i)}
		if i%2 == 0 {
			owner.Tenant = testOwner.Tenant
		}
		if i%2 == 1 {
			owner.User = testOwner.User
		}
		if _, err := c.deviceForOwner(owner, device.ID); !errors.Is(err, ErrDenied) {
			t.Fatalf("cross-tenant/owner access accepted iteration=%d owner=%+v error=%v", i, owner, err)
		}
		if err := c.revoke(owner, device.ID); !errors.Is(err, ErrDenied) {
			t.Fatalf("cross-account revocation accepted iteration=%d: %v", i, err)
		}
	}
	if got, err := c.deviceForOwner(testOwner, device.ID); err != nil || got.ID != device.ID {
		t.Fatalf("owner lost device after invalid attempts: %#v err=%v", got, err)
	}
}

func TestUnapprovedExpiredAndMalformedDevicePairing(t *testing.T) {
	c, clock, _ := setup(t)
	pub, private := deviceKey(t)
	for _, name := range []string{"", " ", " leading", "trailing ", "\n", "hello\nterminal", "bad\x00zero", strings.Repeat("X", 65)} {
		if _, err := c.Begin(pub, name); !errors.Is(err, ErrDenied) {
			t.Errorf("unsafe device display name accepted: %q %v", name, err)
		}
	}
	if _, err := c.Begin(nil, "Good"); !errors.Is(err, ErrDenied) {
		t.Fatal("missing Ed25519 key accepted")
	}
	req, err := c.Begin(pub, "Secure Laptop")
	if err != nil {
		t.Fatal(err)
	}
	*clock = testNow.Add(PairingTTL)
	if _, err := c.inspect(testOwner, req.UserCode); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired pairing code accepted: %v", err)
	}
	if err := c.approve(testOwner, req.UserCode, req.Fingerprint); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired pairing approved: %v", err)
	}
	sig, err := EnrollmentProof(private, req.DeviceSecret, req.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Finish(req.DeviceSecret, sig); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired session finished: %v", err)
	}
	if _, err := c.Finish(strings.Repeat("0", 64), sig); !errors.Is(err, ErrDenied) {
		t.Fatalf("unknown device session accepted: %v", err)
	}
	_ = c
}

func TestRateLimitDeniedCodeGuessingAndOwnerFingerprintRequired(t *testing.T) {
	c, _, _ := setup(t)
	pub, _ := deviceKey(t)
	req, err := c.Begin(pub, "Requested Device")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < MaxAttemptsPerOwner; i++ {
		code := "AAAA-AAAA-AAAA"
		if code == req.UserCode {
			code = "BBBB-BBBB-BBBB"
		}
		if _, err := c.inspect(testOwner, code); !errors.Is(err, ErrDenied) {
			t.Fatalf("unknown code guess %d: %v", i, err)
		}
	}
	if err := c.approve(testOwner, req.UserCode, req.Fingerprint); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("rate-limited owner code guessing bypassed: %v", err)
	}
	// A different legitimate principal is not globally rate-limited.
	other := Owner{Tenant: "alpha-tenant", User: "other-owner"}
	if _, err := c.inspect(other, req.UserCode); err != nil {
		t.Fatalf("other owner was globally locked out: %v", err)
	}
	if err := c.approve(other, req.UserCode, req.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if err := c.approve(testOwner, req.UserCode, req.Fingerprint); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("rate limit dropped after another owner approved: %v", err)
	}
}
func TestDeviceProofAndChallengeExpiryAndRepeatedForgeries(t *testing.T) {
	c, clock, _ := setup(t)
	req, private := startApproved(t, c, testOwner)
	device := finish(t, c, req, private)
	value, err := c.StartConnectionChallenge(device.ID)
	if err != nil {
		t.Fatal(err)
	}
	_, wrongPrivate := deviceKey(t)
	bad, err := ConnectionProof(wrongPrivate, device.ID, value)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if _, err := c.VerifyConnectionProof(device.ID, value, bad); !errors.Is(err, ErrDenied) {
			t.Fatalf("wrong private key authenticated on attempt %d: %v", i, err)
		}
	}
	good, err := ConnectionProof(private, device.ID, value)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifyConnectionProof(device.ID, value, good); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired attempt budget permitted proof: %v", err)
	}
	value, err = c.StartConnectionChallenge(device.ID)
	if err != nil {
		t.Fatal(err)
	}
	good, err = ConnectionProof(private, device.ID, value)
	if err != nil {
		t.Fatal(err)
	}
	*clock = testNow.Add(ChallengeTTL)
	if _, err := c.VerifyConnectionProof(device.ID, value, good); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired handshake challenge accepted: %v", err)
	}
}
func TestNoImplicitDatabaseCreationOnRestartAndCorruption(t *testing.T) {
	c, _, file := setup(t)
	if _, err := InitializeCoordinator(file, nil); !errors.Is(err, ErrConflict) {
		t.Fatalf("existing DB was silently overwritten: %v", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCoordinator(file, nil); !errors.Is(err, ErrStorage) {
		t.Fatalf("missing DB recreated: %v", err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("missing file appeared unexpectedly")
	}
	if err := os.WriteFile(file, []byte("not-a-bbolt-database"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenCoordinator(file, nil); err == nil {
		t.Fatal("corrupt enrollment DB accepted")
	}
}
func TestPairingConcurrentFinalizeAndRevocationAtomicity(t *testing.T) {
	c, _, _ := setup(t)
	req, private := startApproved(t, c, testOwner)
	sig, err := EnrollmentProof(private, req.DeviceSecret, req.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	var won atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Finish(req.DeviceSecret, sig); err == nil {
				won.Add(1)
			}
		}()
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("concurrent duplicate enrollment accepted %d times", won.Load())
	}
	list, err := c.listDevices(testOwner)
	if err != nil || len(list) != 1 {
		t.Fatalf("expected one durable device, got %+v err=%v", list, err)
	}
	if err := c.revoke(testOwner, list[0].ID); err != nil {
		t.Fatal(err)
	}
	if err := c.revoke(testOwner, list[0].ID); !errors.Is(err, ErrRevoked) {
		t.Fatalf("duplicate revocation accepted: %v", err)
	}
}
func TestInvalidOwnerCannotApproveOrEnumerate(t *testing.T) {
	c, _, _ := setup(t)
	pub, _ := deviceKey(t)
	req, err := c.Begin(pub, "Test Device")
	if err != nil {
		t.Fatal(err)
	}
	for _, owner := range []Owner{{}, {"", testOwner.User}, {"Uppercase", testOwner.User}, {testOwner.Tenant, "space user"}} {
		if _, err := c.inspect(owner, req.UserCode); !errors.Is(err, ErrDenied) {
			t.Errorf("invalid owner inspected: %+v %v", owner, err)
		}
		if err := c.approve(owner, req.UserCode, req.Fingerprint); !errors.Is(err, ErrDenied) {
			t.Errorf("invalid owner approved: %+v %v", owner, err)
		}
		if _, err := c.listDevices(owner); !errors.Is(err, ErrDenied) {
			t.Errorf("invalid owner enumerated: %+v %v", owner, err)
		}
	}
}
func TestDatabaseLockAndSymlinkAndOverlyOpenPermissions(t *testing.T) {
	c, _, file := setup(t)
	if _, err := OpenCoordinator(file, nil); err == nil {
		t.Fatal("second DB owner unexpectedly opened")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(file, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenCoordinator(file, nil); err == nil {
			t.Fatal("world-readable enrollment database accepted")
		}
		if err := os.Chmod(file, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(t.TempDir(), "target")
		if err := os.WriteFile(outside, []byte("outside"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, file); err != nil {
			t.Fatal(err)
		}
		if _, err := OpenCoordinator(file, nil); err == nil {
			t.Fatal("enrollment DB symlink accepted")
		}
	}
}
