//go:build windows

package pairedlink

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/surya-gorla/devicebridge/internal/keycustody"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

// This is an actual Windows-only integration test, not a portable DPAPI mock.
// Cross-compilation does not establish execution. It creates only temporary
// current-user vaults and a marked disposable loopback file fixture.
func TestWindowsProtectedHandlesEnrollAndAuthorizeTLSFixture(t *testing.T) {
	f, cfg := newTLSFixture(t, nil)
	account := f.owner.Owner()
	binding := keycustody.Binding{Tenant: account.Tenant, Owner: account.User,
		LocalID: "native-tls-fixture", Purpose: keycustody.DeviceIdentity}
	deviceDirectory := filepath.Join(t.TempDir(), "device-vault")
	deviceKey, err := keycustody.Initialize(deviceDirectory, binding)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = deviceKey.Close() })
	public := deviceKey.Public().(ed25519.PublicKey)
	start, err := f.coordinator.Begin(public, "Protected disposable TLS fixture")
	if err != nil {
		t.Fatal(err)
	}
	preview, err := f.coordinator.Inspect(f.owner, start.UserCode)
	if err != nil || preview.Fingerprint != start.Fingerprint {
		t.Fatal("protected enrollment preview did not match")
	}
	if err := f.coordinator.Approve(f.owner, start.UserCode, preview.Fingerprint); err != nil {
		t.Fatal(err)
	}
	proof, err := pairing.EnrollmentProofWithKey(deviceKey, start.DeviceSecret, start.Challenge)
	if err != nil {
		t.Fatal(err)
	}
	f.device, err = f.coordinator.Finish(start.DeviceSecret, proof)
	if err != nil {
		t.Fatal(err)
	}
	// The WSS proof must reopen protected storage using the enrolled public
	// pin, not reuse an exported or decrypted private key from enrollment.
	if err := deviceKey.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := keycustody.Open(deviceDirectory, binding, public)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	ownerBinding := binding
	ownerBinding.Purpose = keycustody.OwnerSigning
	ownerKey, err := keycustody.Initialize(filepath.Join(t.TempDir(), "owner-vault"), ownerBinding)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ownerKey.Close() })
	if bytes.Equal(public, ownerKey.Public().(ed25519.PublicKey)) {
		t.Fatal("owner and device signing identities were not distinct")
	}
	workspace := startTLSWorkspace(t, f, cfg, reopened, ownerKey)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	grant, err := workspace.signer.Issue("read", "hello.txt", time.Now(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if content, err := workspace.backend.ReadFile(ctx, "hello.txt", grant); err != nil || len(content) != 46 {
		t.Fatalf("protected-handle TLS fixture read failed: %v", err)
	}
	if _, err := workspace.backend.ReadFile(ctx, "hello.txt", grant); !errors.Is(err, ErrDeviceRejected) {
		t.Fatal("native protected owner permission was reusable")
	}
	if used, revoked, err := workspace.store.State(); err != nil || revoked || used != 1 {
		t.Fatal("native owner permission consumption was not exactly one")
	}
	if err := ownerKey.Close(); err != nil {
		t.Fatal(err)
	}
	if grant, err := workspace.signer.Issue("read", "hello.txt", time.Now(), time.Minute); err == nil || grant != "" {
		t.Fatal("closed protected owner handle retained signing authority")
	}
	if err := f.coordinator.Revoke(f.owner, f.device.ID); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, func() bool { return f.server.ConnectedCount() == 0 })
}
