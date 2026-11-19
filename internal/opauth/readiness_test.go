package opauth

import (
	"errors"
	"testing"
)

func TestDurableReadinessDoesNotConsumeAndChecksLiveRevocation(t *testing.T) {
	_, _, store, verifier, _ := newDiskHarness(t)
	if err := verifier.CheckDurableState(); err != nil {
		t.Fatal(err)
	}
	if n, revoked, err := store.State(); err != nil || revoked || n != 0 {
		t.Fatalf("readiness changed permission state: %d %v %v", n, revoked, err)
	}
	if err := store.Revoke(); err != nil {
		t.Fatal(err)
	}
	if err := verifier.CheckDurableState(); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoked backing state remained ready: %v", err)
	}
}

func TestDurableReadinessRejectsUnavailableOrMemoryOnlyState(t *testing.T) {
	_, _, store, verifier, _ := newDiskHarness(t)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	for _, unavailable := range []*Verifier{nil, {}, verifier} {
		if err := unavailable.CheckDurableState(); !errors.Is(err, ErrStateFailed) {
			t.Fatalf("unavailable backing state remained ready: %v", err)
		}
	}
}
