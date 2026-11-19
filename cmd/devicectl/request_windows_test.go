//go:build windows

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/surya-gorla/devicebridge/internal/opauth"
	"github.com/surya-gorla/devicebridge/internal/ownerclient"
)

// Actual Windows protected request I/O and owner-key signing; service config is
// a test-only fixed seam and no network client or real account is accessed.
func TestWindowsRetainedRequestApprovalAndFileProtection(t *testing.T) {
	dir, record := nativeCommandVault(t, "owner")
	f := newCommandFixture(t)
	public, _ := hex.DecodeString(record.PublicKey)
	request, err := ownerclient.NewOperationRequest("https://127.0.0.1:8443/mcp", f.identity, ed25519.PublicKey(public), "read", "hello.txt")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := request.Encode()
	if err != nil {
		t.Fatal(err)
	}
	filename := filepath.Join(dir, "retained-request.json")
	if err := ownerclient.WriteProtectedFile(filename, encoded); err != nil {
		t.Fatal("native protected request write failed")
	}
	if err := ownerclient.WriteProtectedFile(filename, encoded); err == nil {
		t.Fatal("native request overwritten")
	}
	data, err := ownerclient.ReadProtectedFile(filename, ownerclient.MaxOperationRequestBytes)
	if err != nil || !bytes.Equal(data, encoded) {
		t.Fatal("native retained request changed")
	}
	f.app = newApplication(strings.NewReader("APPROVE\n"), &f.out, &f.review)
	f.app.interactive = true
	f.app.now = func() time.Time { return f.now }
	f.app.network.load = func(string) (string, *x509.CertPool, error) { return request.ResourceID, x509.NewCertPool(), nil }
	f.app.network.newClient = func(ownerclient.Config) (ownerService, error) {
		t.Fatal("local approval created network client")
		return nil, ownerclient.ErrConfig
	}
	args := []string{"approve-request", "--config", filepath.Join(dir, "fixture-config.json"), "--request-file", filename,
		"--vault", dir, "--local-id", "owner-profile", "--root", f.root}
	if err := f.app.run(args); err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		ApprovalFile string `json:"approval_file"`
	}
	if json.Unmarshal(f.out.Bytes(), &receipt) != nil || receipt.ApprovalFile == "" {
		t.Fatal("native approval receipt missing")
	}
	grantBytes, err := ownerclient.ReadProtectedFile(filepath.Join(dir, receipt.ApprovalFile), 4096)
	if err != nil {
		t.Fatal("native protected grant read failed")
	}
	grant := strings.TrimSuffix(string(grantBytes), "\n")
	verifier, err := opauth.NewVerifier(ed25519.PublicKey(public), request.Identity(), func() time.Time { return f.now })
	if err != nil || verifier.VerifyAndConsume(grant, request.Operation, request.Path) != nil {
		t.Fatal("native request approval did not verify")
	}
	if !errors.Is(verifier.VerifyAndConsume(grant, request.Operation, request.Path), opauth.ErrReplay) {
		t.Fatal("native request grant replay accepted")
	}
	if strings.Contains(f.out.String()+f.review.String(), grant) {
		t.Fatal("native approval exposed grant in diagnostics")
	}
	alias := filepath.Join(dir, "alias.json")
	if err := os.Link(filename, alias); err != nil {
		t.Fatal("native hardlink negative fixture unavailable")
	}
	f.out.Reset()
	if err := f.app.run(args); err == nil || f.out.Len() != 0 {
		t.Fatal("native hardlinked request accepted")
	}
}
