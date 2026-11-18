//go:build linux

package runtimehost

import (
	"os"
	"path/filepath"
	"testing"
)

// This portable regression exercises each real runtime database through the
// configured HTTPS/MCP/WSS path. It does not establish Windows ACL behavior.
func TestRuntimeAuthorityHardlinksDenyOperationsAndRemainFailed(t *testing.T) {
	for _, database := range []string{"pairing.db", "operations.db", "permissions.db"} {
		t.Run(database, func(t *testing.T) {
			h, client := newOwnerClientRuntime(t)
			h.startDevice(t)
			filename := filepath.Join(h.cfg.StateDirectory, database)
			if database == "permissions.db" {
				filename = h.permissionFile
			}
			alias := filepath.Join(t.TempDir(), "authority-alias")
			if err := os.Link(filename, alias); err != nil {
				t.Fatal("hard-link mutation control could not be established")
			}
			if _, err := ownerSubmit(t, client, h.ownerToken, ownerRequest(t, h)); err == nil {
				t.Fatal("runtime completed an operation with aliased authority storage")
			}
			if err := os.Remove(alias); err != nil {
				t.Fatal("hard-link mutation control could not be removed")
			}
			if _, err := ownerSubmit(t, client, h.ownerToken, ownerRequest(t, h)); err == nil {
				t.Fatal("restored metadata revived a failed authority store")
			}
			h.stopDevice(t)
			if h.consumed(t) != 0 {
				t.Fatal("authority storage failure consumed an owner grant")
			}
		})
	}
}
