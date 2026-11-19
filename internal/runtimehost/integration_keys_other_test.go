//go:build !windows

package runtimehost

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"testing"

	"github.com/surya-gorla/devicebridge/internal/opauth"
	"github.com/surya-gorla/devicebridge/internal/pairedlink"
	"github.com/surya-gorla/devicebridge/internal/statefile"
)

// Portable control uses disposable in-memory signing keys. It exercises the
// runtime service and real TLS/proof/grant protocol, not Windows key custody or
// the protected RunDevice entrypoint; the Windows companion uses both.
func newIntegrationKeys(t *testing.T, _, _ string) integrationKeys {
	t.Helper()
	_, device, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("fixture device key unavailable")
	}
	_, owner, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal("fixture owner key unavailable")
	}
	t.Cleanup(func() { clear(device); clear(owner) })
	return integrationKeys{device: device, owner: owner}
}

func prepareIntegrationDevice(t *testing.T, h *runtimeIntegration) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "permissions")
	if err := InitializeConfigDirectory(dir); err != nil {
		t.Fatal(err)
	}
	h.permissionFile = filepath.Join(dir, "permissions.db")
	public := h.keys.owner.Public().(ed25519.PublicKey)
	store, err := opauth.OpenBoltReplayStore(h.permissionFile, public, h.identity, statefile.Options{RequirePrivateCustody: true})
	if err != nil {
		t.Fatal("portable permission fixture could not be initialized")
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	roots, err := loadRoots(h.cfg.TLS.RootsFile)
	if err != nil {
		t.Fatal(err)
	}
	h.runDevice = func(ctx context.Context) error {
		store, err := opauth.OpenExistingBoltReplayStore(h.permissionFile, public, h.identity, statefile.Options{RequirePrivateCustody: true})
		if err != nil {
			return err
		}
		defer store.Close()
		verifier, err := opauth.NewDurableVerifier(public, h.identity, nil, store)
		if err != nil {
			return err
		}
		return pairedlink.RunSyntheticDeviceTLSWithKey(ctx,
			pairedlink.TLSClientConfig{Endpoint: h.cfg.DeviceEndpoint(), RootCAs: roots},
			h.enrolled.DeviceID, h.fixture, h.enrolled.Tenant, h.enrolled.Owner, h.keys.device, verifier)
	}
}

func integrationFaultKey(_ *testing.T, h *runtimeIntegration) crypto.Signer {
	return h.keys.device
}

// Portable fixture input setup only. The ownerclient protected file APIs stay
// unsupported here; this is not a runtime fallback for production owner files.
func integrationOwnerFile(t *testing.T, filename string, data []byte) {
	t.Helper()
	if writePrivateFile(filename, data) != nil {
		t.Fatal("portable private test fixture could not be written")
	}
}
