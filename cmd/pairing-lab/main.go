// Command pairing-lab validates local-only DeviceBridge device enrollment.
// It uses a disposable bbolt file, ephemeral Ed25519 device credentials and
// an explicit FAKE authenticated account provider. NO network, customer
// accounts, personal files, public endpoints, OAuth server or OS keychain.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/surya-gorla/devicebridge/internal/pairing"
)

type localTestAccount struct {
	expected [32]byte
	owner    pairing.Owner
}

func (a localTestAccount) VerifyAccessToken(_ context.Context, token string) (pairing.AccessClaims, error) {
	value := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(value[:], a.expected[:]) != 1 {
		return pairing.AccessClaims{}, pairing.ErrDenied
	}
	return pairing.AccessClaims{
		Owner: a.owner, Issuer: "https://synthetic-idp.invalid",
		Audience:  "devicebridge:pairing-lab",
		ExpiresAt: time.Now().Add(2 * time.Minute),
		Scopes:    []string{"devices:list", "devices:manage"},
	}, nil
}
func run() error {
	if len(os.Args) != 1 {
		return errors.New("pairing-lab accepts no user-supplied file paths or inputs")
	}
	dir, err := os.MkdirTemp(os.TempDir(), "devicebridge-pairing-lab-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "pairing.db")
	coordinator, err := pairing.InitializeCoordinator(file, nil)
	if err != nil {
		return err
	}
	defer func() { _ = coordinator.Close() }()

	pub, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	request, err := coordinator.Begin(pub, "Synthetic Test Laptop")
	if err != nil {
		return err
	}
	fmt.Println("1/7 DEVICE_PAIRING_REQUEST_CREATED")

	var tokenBytes [32]byte
	if _, err := rand.Read(tokenBytes[:]); err != nil {
		return err
	}
	token := hex.EncodeToString(tokenBytes[:])
	provider := localTestAccount{
		expected: sha256.Sum256([]byte(token)),
		owner:    pairing.Owner{Tenant: "demo-tenant", User: "demo-owner"},
	}
	principal, err := pairing.AuthorizeOwner(context.Background(), token, provider,
		pairing.TokenRequirements{Issuer: "https://synthetic-idp.invalid", Audience: "devicebridge:pairing-lab"}, time.Now())
	if err != nil {
		return err
	}
	preview, err := coordinator.Inspect(principal, request.UserCode)
	if err != nil {
		return err
	}
	if preview.Name != "Synthetic Test Laptop" || preview.Fingerprint != request.Fingerprint {
		return errors.New("mismatched device identity presented to owner")
	}
	fmt.Println("2/7 VERIFIED_ACCOUNT_SEES_DEVICE_NAME_AND_FINGERPRINT")
	if err := coordinator.Approve(principal, request.UserCode, request.Fingerprint); err != nil {
		return err
	}
	fmt.Println("3/7 VERIFIED_OWNER_APPROVAL_RECORDED")

	signature, err := pairing.EnrollmentProof(private, request.DeviceSecret, request.Challenge)
	if err != nil {
		return err
	}
	device, err := coordinator.Finish(request.DeviceSecret, signature)
	if err != nil {
		return err
	}
	fmt.Println("4/7 DEVICE_PRIVATE_KEY_PROOF_ENROLLED")
	challenge, err := coordinator.StartConnectionChallenge(device.ID)
	if err != nil {
		return err
	}
	proof, err := pairing.ConnectionProof(private, device.ID, challenge)
	if err != nil {
		return err
	}
	if _, err := coordinator.VerifyConnectionProof(device.ID, challenge, proof); err != nil {
		return err
	}
	if _, err := coordinator.VerifyConnectionProof(device.ID, challenge, proof); !errors.Is(err, pairing.ErrDenied) {
		return errors.New("device connection proof could be replayed")
	}
	fmt.Println("5/7 DEVICE_AUTHENTICATED_AND_REPLAY_DENIED")
	if err := coordinator.Revoke(principal, device.ID); err != nil {
		return err
	}
	fmt.Println("6/7 OWNER_REVOKED_INDIVIDUAL_DEVICE")

	if err := coordinator.Close(); err != nil {
		return err
	}
	coordinator, err = pairing.OpenCoordinator(file, nil)
	if err != nil {
		return err
	}
	if _, err := coordinator.DeviceForOwner(principal, device.ID); !errors.Is(err, pairing.ErrRevoked) {
		return errors.New("owner revocation did not persist after server restart")
	}
	fmt.Println("7/7 RESTART_PRESERVED_DEVICE_REVOCATION")
	fmt.Println("DEVICEBRIDGE_SYNTHETIC_PAIRING_LAB_PASS")
	return nil
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "synthetic pairing lab failed:", err)
		os.Exit(1)
	}
}
