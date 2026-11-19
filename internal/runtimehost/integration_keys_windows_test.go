//go:build windows

package runtimehost

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/surya-gorla/devicebridge/internal/keycustody"
	"github.com/surya-gorla/devicebridge/internal/ownerclient"
)

// The common HTTPS/MCP/WSS journey uses real current-user Windows protection
// here. Cross-compiling this file is not a native execution claim. All vaults,
// profiles, enrollment and file operations are disposable local test fixtures.
func newIntegrationKeys(t *testing.T, tenant, owner string) integrationKeys {
	t.Helper()
	base := t.TempDir()
	localID := "runtime-integration"
	binding := keycustody.Binding{Tenant: tenant, Owner: owner, LocalID: localID, Purpose: keycustody.DeviceIdentity}
	directory := filepath.Join(base, "device-key")
	device, err := keycustody.Initialize(directory, binding)
	if err != nil {
		t.Fatal("native protected device identity could not be initialized")
	}
	t.Cleanup(func() { _ = device.Close() })
	binding.Purpose = keycustody.OwnerSigning
	permissionKey, err := keycustody.Initialize(filepath.Join(base, "owner-key"), binding)
	if err != nil {
		t.Fatal("native protected owner identity could not be initialized")
	}
	t.Cleanup(func() { _ = permissionKey.Close() })
	return integrationKeys{device: device, owner: permissionKey, deviceDirectory: directory, localID: localID}
}

func prepareIntegrationDevice(t *testing.T, h *runtimeIntegration) {
	t.Helper()
	cfg := DeviceConfig{Schema: 1, Profile: "private-disposable-device", ResourceID: h.cfg.ResourceID(), RootsFile: h.cfg.TLS.RootsFile,
		EnrollmentFile: filepath.Join(h.profile, "enrollment.json"), Tenant: h.enrolled.Tenant, Owner: h.enrolled.Owner,
		DeviceID: h.enrolled.DeviceID, LocalKeyID: h.keys.localID, DeviceKeyDirectory: h.keys.deviceDirectory,
		DevicePublicKey: h.enrolled.PublicKey, OwnerPublicKey: hex.EncodeToString(h.keys.owner.Public().(ed25519.PublicKey)),
		WorkspaceID: h.identity.Workspace, WorkspaceDirectory: h.fixture, PermissionDirectory: filepath.Join(t.TempDir(), "permissions")}
	if err := InitializeDeviceState(cfg); err != nil {
		t.Fatal("native explicit device-state provisioning failed")
	}
	if InitializeDeviceState(cfg) == nil {
		t.Fatal("native device-state provisioning reset existing history")
	}
	// Enrollment's handle is no longer available. RunDevice must open the
	// protected identity itself using the pinned account/local-ID/public key.
	if err := h.keys.device.(*keycustody.Handle).Close(); err != nil {
		t.Fatal(err)
	}
	h.deviceConfig = cfg
	h.permissionFile = filepath.Join(cfg.PermissionDirectory, "permissions.db")
	h.runDevice = func(ctx context.Context) error { return RunDevice(ctx, cfg) }
}

func integrationFaultKey(t *testing.T, h *runtimeIntegration) crypto.Signer {
	t.Helper()
	key, err := h.deviceConfig.deviceKey()
	if err != nil {
		t.Fatal("protected fixture peer identity could not reopen")
	}
	t.Cleanup(func() { _ = key.Close() })
	return key
}

func integrationOwnerFile(t *testing.T, filename string, data []byte) {
	t.Helper()
	if err := ownerclient.WriteProtectedFile(filename, data); err != nil {
		t.Fatal("native protected owner delivery failed")
	}
	got, err := ownerclient.ReadProtectedFile(filename, ownerclient.MaxProtectedFileBytes)
	if err != nil || !bytes.Equal(got, data) {
		t.Fatal("native protected owner input did not preserve its exact bytes")
	}
	if err := ownerclient.WriteProtectedFile(filename, data); !errors.Is(err, ownerclient.ErrProtectedFile) {
		t.Fatal("native protected owner delivery overwrote existing state")
	}
}

func TestWindowsRuntimeProtectedDeviceMarkerLossStopsExecutor(t *testing.T) {
	h := newRuntimeIntegration(t)
	h.startDevice(t)
	marker := filepath.Join(h.deviceConfig.PermissionDirectory, "device.json")
	if err := os.Remove(marker); err != nil {
		t.Fatal("temporary device marker could not be removed")
	}
	select {
	case <-h.running.done:
	case <-time.After(3 * time.Second):
		t.Fatal("protected runtime device retained readiness after state loss")
	}
	if !errors.Is(h.running.err, ErrDevice) {
		t.Fatal("native device did not return its terminal state failure")
	}
	h.stopDevice(t)
	if h.consumed(t) != 0 {
		t.Fatal("native device marker loss consumed approval")
	}
	if err := RunDevice(context.Background(), h.deviceConfig); !errors.Is(err, ErrDevice) {
		t.Fatal("ordinary native device startup repaired missing state")
	}
	if _, err := os.Stat(marker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("native startup recreated the missing state marker")
	}
	if err := h.keys.owner.(*keycustody.Handle).Close(); err != nil {
		t.Fatal(err)
	}
	if grant, err := h.signer.Issue("read", "hello.txt", time.Now(), time.Minute); err == nil || grant != "" {
		t.Fatal("closed protected owner handle still signed an operation")
	}
}
