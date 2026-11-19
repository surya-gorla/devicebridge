package pairing

import (
	"errors"
	"testing"
)

func TestAccountBoundEnrollmentCannotBeClaimedOrFinishedByAnotherOwner(t *testing.T) {
	c, _, _ := setup(t)
	manager := verifiedForTest(t, "devices:manage")
	other := manager
	other.owner = Owner{Tenant: "other-tenant", User: "other-owner"}
	public, private := deviceKey(t)
	start, err := c.BeginForAccount(manager, public, "Account-bound disposable device")
	if err != nil {
		t.Fatal(err)
	}
	for _, wrong := range []VerifiedOwner{{}, verifiedForTest(t, "devices:list"), other} {
		if _, err := c.Inspect(wrong, start.UserCode); !errors.Is(err, ErrDenied) {
			t.Fatalf("foreign preview: %v", err)
		}
		if err := c.Approve(wrong, start.UserCode, start.Fingerprint); !errors.Is(err, ErrDenied) {
			t.Fatalf("foreign approval: %v", err)
		}
	}
	if _, err := c.Inspect(manager, start.UserCode); err != nil {
		t.Fatal(err)
	}
	proof, err := EnrollmentProof(private, start.DeviceSecret, start.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.FinishForAccount(manager, start.DeviceSecret, proof); !errors.Is(err, ErrPending) {
		t.Fatal("proof bypassed consent")
	}
	if err := c.Approve(manager, start.UserCode, start.Fingerprint); err != nil {
		t.Fatal(err)
	}
	if _, err := c.FinishForAccount(other, start.DeviceSecret, proof); !errors.Is(err, ErrDenied) {
		t.Fatal("foreign account finished enrollment")
	}
	bad := append([]byte(nil), proof...)
	bad[0] ^= 1
	if _, err := c.FinishForAccount(manager, start.DeviceSecret, bad); !errors.Is(err, ErrDenied) {
		t.Fatal("consent bypassed key possession")
	}
	device, err := c.FinishForAccount(manager, start.DeviceSecret, proof)
	if err != nil || device.Owner != manager.Owner() {
		t.Fatalf("legitimate enrollment failed: %v", err)
	}
	if _, err := c.FinishForAccount(manager, start.DeviceSecret, proof); err == nil {
		t.Fatal("enrollment replay accepted")
	}
	if recovered, err := c.EnrollmentForAccountKey(manager, public); err != nil || recovered.ID != device.ID {
		t.Fatalf("lost response reconciliation: %v", err)
	}
	if _, err := c.EnrollmentForAccountKey(other, public); !errors.Is(err, ErrDenied) {
		t.Fatal("foreign account reconciled device")
	}
	wrong, _ := deviceKey(t)
	if _, err := c.EnrollmentForAccountKey(manager, wrong); !errors.Is(err, ErrDenied) {
		t.Fatal("wrong key reconciled device")
	}
	if err := c.Revoke(manager, device.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.EnrollmentForAccountKey(manager, public); !errors.Is(err, ErrRevoked) {
		t.Fatal("revoked enrollment recovered as active")
	}
}

func TestAccountEnrollmentRequiresFreshManagementIdentity(t *testing.T) {
	c, now, _ := setup(t)
	public, private := deviceKey(t)
	for _, wrong := range []VerifiedOwner{{}, verifiedForTest(t, "devices:list"), verifiedForTest(t, "files:read")} {
		if _, err := c.BeginForAccount(wrong, public, "Device"); !errors.Is(err, ErrDenied) {
			t.Fatal("non-manager began account enrollment")
		}
	}
	manager := verifiedForTest(t, "devices:manage")
	start, err := c.BeginForAccount(manager, public, "Device")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Approve(manager, start.UserCode, start.Fingerprint); err != nil {
		t.Fatal(err)
	}
	proof, _ := EnrollmentProof(private, start.DeviceSecret, start.Challenge)
	*now = manager.expiresAt
	if _, err := c.FinishForAccount(manager, start.DeviceSecret, proof); !errors.Is(err, ErrDenied) {
		t.Fatal("expired principal finished")
	}
	if _, err := c.BeginForAccount(manager, public, "Device"); !errors.Is(err, ErrDenied) {
		t.Fatal("expired principal began")
	}
}

func TestAccountEnrollmentBeginsShareBoundedOwnerAttemptBudget(t *testing.T) {
	c, _, _ := setup(t)
	manager := verifiedForTest(t, "devices:manage")
	for i := 0; i < MaxAttemptsPerOwner; i++ {
		public, _ := deviceKey(t)
		if _, err := c.BeginForAccount(manager, public, "Device"); err != nil {
			t.Fatalf("bounded enrollment %d failed: %v", i, err)
		}
	}
	public, _ := deviceKey(t)
	if _, err := c.BeginForAccount(manager, public, "Excess device"); !errors.Is(err, ErrRateLimited) {
		t.Fatal("account filled unbounded pending enrollments")
	}
}
