package main

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/surya-gorla/devicebridge/internal/keycustody"
	"github.com/surya-gorla/devicebridge/internal/opauth"
	"github.com/surya-gorla/devicebridge/internal/operationlog"
	"github.com/surya-gorla/devicebridge/internal/ownerclient"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

type fakeOwnerService struct {
	account                                                                                                ownerclient.Account
	review                                                                                                 ownerclient.EnrollmentReview
	receipt                                                                                                ownerclient.DeviceReceipt
	accountCalls, begins, inspections, approvals, finishes, reconciles, submissions, statuses, revocations int
	consent                                                                                                ownerclient.EnrollmentConsent
	request                                                                                                ownerclient.SubmitRequest
	result                                                                                                 ownerclient.Result
	submitErr                                                                                              error
	revocationDevice, revocationAcknowledgement                                                            string
}

func (f *fakeOwnerService) Close() error { return nil }
func (f *fakeOwnerService) Account(context.Context, string) (ownerclient.Account, error) {
	f.accountCalls++
	return f.account, nil
}
func (f *fakeOwnerService) Begin(context.Context, string, ownerclient.Account, ed25519.PublicKey, string) (*ownerclient.Enrollment, error) {
	f.begins++
	return &ownerclient.Enrollment{}, nil
}
func (f *fakeOwnerService) Inspect(context.Context, string, *ownerclient.Enrollment) (ownerclient.EnrollmentReview, error) {
	f.inspections++
	return f.review, nil
}
func (f *fakeOwnerService) Approve(_ context.Context, _ string, _ *ownerclient.Enrollment, consent ownerclient.EnrollmentConsent) error {
	f.approvals++
	f.consent = consent
	return nil
}
func (f *fakeOwnerService) Finish(_ context.Context, _ string, _ *ownerclient.Enrollment, key crypto.Signer) (ownerclient.DeviceReceipt, error) {
	f.finishes++
	if _, err := pairing.EnrollmentProofWithKey(key, strings.Repeat("a", 64), strings.Repeat("b", 64)); err != nil {
		return ownerclient.DeviceReceipt{}, err
	}
	return f.receipt, nil
}
func (f *fakeOwnerService) Reconcile(context.Context, string, ownerclient.Account, ed25519.PublicKey) (ownerclient.DeviceReceipt, error) {
	f.reconciles++
	return f.receipt, nil
}
func (f *fakeOwnerService) Submit(_ context.Context, _ string, request ownerclient.SubmitRequest) (ownerclient.Result, error) {
	f.submissions++
	f.request = request
	return f.result, f.submitErr
}
func (f *fakeOwnerService) Status(_ context.Context, _ string, _ string, id string) (operationlog.Status, error) {
	f.statuses++
	return operationlog.Status{ID: id, State: operationlog.Unknown}, nil
}
func (f *fakeOwnerService) RevokeDevice(_ context.Context, _ string, account ownerclient.Account, device, ack string) error {
	f.revocations++
	f.revocationDevice, f.revocationAcknowledgement = device, ack
	if account != f.account {
		return ownerclient.ErrDenied
	}
	return nil
}

type networkFixture struct {
	f                                    *commandFixture
	service                              *fakeOwnerService
	loaded, read, written                int
	output                               []byte
	grant, config, resultFile, grantFile string
}

func newNetworkFixture(t *testing.T) *networkFixture {
	t.Helper()
	f := newCommandFixture(t)
	digest := sha256.Sum256(f.vault.public)
	fingerprint := strings.ToUpper(hex.EncodeToString(digest[:8]))
	service := &fakeOwnerService{account: ownerclient.Account{Tenant: f.identity.Tenant, Owner: f.identity.Owner}}
	service.review = ownerclient.EnrollmentReview{Name: "Disposable device", Code: "ABCD-EFGH-IJKL", Fingerprint: fingerprint, ExpiresAt: time.Now().Add(time.Minute), Account: service.account}
	service.receipt = ownerclient.DeviceReceipt{DeviceID: f.identity.Device, Tenant: f.identity.Tenant, Owner: f.identity.Owner, Name: service.review.Name, Fingerprint: fingerprint, PublicKey: hex.EncodeToString(f.vault.public)}
	content := "PRIVATE-RESULT-CONTENT"
	size := len(content)
	now := time.Now().UTC()
	status := operationlog.Status{ID: strings.Repeat("a", 32), State: operationlog.Completed, CreatedAt: now, UpdatedAt: now, OutcomeSHA256: strings.Repeat("b", 64), OutcomeBytes: 100}
	service.result = ownerclient.Result{Operation: &status, Content: &content, Bytes: &size}
	n := &networkFixture{f: f, service: service, config: filepath.Join(t.TempDir(), "runtime.json"), resultFile: filepath.Join(f.vault.directory, "receipt.json"), grantFile: filepath.Join(f.vault.directory, "existing-grant.jwt")}
	signer, err := opauth.NewSigner(f.vault.private, f.identity)
	if err != nil {
		t.Fatal(err)
	}
	n.grant, err = signer.Issue("read", "hello.txt", time.Now().UTC().Truncate(time.Second), 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	f.app.network = &networkDependencies{
		checkOutput: func(string) error { return nil },
		load: func(filename string) (string, *x509.CertPool, error) {
			n.loaded++
			if filename != n.config {
				t.Error("different config selected")
			}
			return "https://127.0.0.1:12345/mcp", x509.NewCertPool(), nil
		},
		newClient: func(ownerclient.Config) (ownerService, error) { return service, nil },
		lookupEnv: func(name string) (string, bool) {
			return "PRIVATE-ACCESS-TOKEN-000000000000000000", name == "DEVICEBRIDGE_TEST_TOKEN"
		},
		read: func(filename string, _ int64) ([]byte, error) {
			n.read++
			if filename != n.grantFile {
				t.Error("different grant selected")
			}
			return []byte(n.grant + "\n"), nil
		},
		write: func(filename string, data []byte) error {
			n.written++
			if filename != n.resultFile {
				t.Error("different output selected")
			}
			n.output = append([]byte(nil), data...)
			return nil
		},
	}
	return n
}

func (n *networkFixture) args(command string) []string {
	args := []string{command, "--config", n.config, "--token-env", "DEVICEBRIDGE_TEST_TOKEN"}
	switch command {
	case "enroll", "reconcile":
		args = append(args, "--tenant", n.f.identity.Tenant, "--owner", n.f.identity.Owner, "--vault", n.f.vault.directory,
			"--local-id", n.f.vault.binding.LocalID, "--public-key", hex.EncodeToString(n.f.vault.public), "--result-file", n.resultFile)
		if command == "enroll" {
			args = append(args, "--name", n.service.review.Name)
		}
	case "submit":
		args = append(args, "--tenant", n.f.identity.Tenant, "--owner", n.f.identity.Owner, "--device", n.f.identity.Device, "--workspace", n.f.identity.Workspace,
			"--owner-public-key", hex.EncodeToString(n.f.vault.public), "--operation", "read", "--path", "hello.txt", "--grant-file", n.grantFile,
			"--operation-id", strings.Repeat("a", 32), "--result-file", n.resultFile)
	case "status":
		args = append(args, "--device", n.f.identity.Device, "--operation-id", strings.Repeat("a", 32))
	case "revoke":
		args = append(args, "--tenant", n.f.identity.Tenant, "--owner", n.f.identity.Owner, "--device", n.f.identity.Device)
	}
	return args
}

func TestEnrollmentCLIRequiresInteractiveExactReviewBeforeApproval(t *testing.T) {
	n := newNetworkFixture(t)
	n.f.vault.binding.Purpose = keycustody.DeviceIdentity
	if err := n.f.app.run(n.args("enroll")); !errors.Is(err, ownerclient.ErrConsent) || n.loaded != 0 || n.f.vault.opens != 0 {
		t.Fatal("noninteractive enrollment did work")
	}
	n.f.app.interactive = true
	n.f.app.in = strings.NewReader("ENROLL WRONG\n")
	if err := n.f.app.run(n.args("enroll")); !errors.Is(err, ownerclient.ErrConsent) || n.service.approvals != 0 || n.service.finishes != 0 || n.f.vault.signs != 0 || n.written != 0 {
		t.Fatal("inexact consent approved or signed")
	}
}

func TestEnrollmentCLIUsesExistingDeviceIdentityAndProtectedReceipt(t *testing.T) {
	n := newNetworkFixture(t)
	n.f.vault.binding.Purpose = keycustody.DeviceIdentity
	n.f.app.interactive = true
	n.f.app.in = strings.NewReader("ENROLL " + n.service.review.Code + " " + n.service.review.Fingerprint + "\n")
	if err := n.f.app.run(n.args("enroll")); err != nil {
		t.Fatal(err)
	}
	if n.service.approvals != 1 || n.service.finishes != 1 || n.f.vault.signs != 1 || n.f.vault.initializations != 0 || n.f.vault.opens != 1 || n.written != 1 {
		t.Fatal("enrollment did not use one existing device proof")
	}
	if n.service.consent.Code != n.service.review.Code || n.service.consent.Fingerprint != n.service.review.Fingerprint || n.service.consent.Acknowledgement != ownerclient.EnrollmentAcknowledgement {
		t.Fatal("review lost correlation")
	}
	var receipt ownerclient.DeviceReceipt
	if json.Unmarshal(n.output, &receipt) != nil || receipt != n.service.receipt {
		t.Fatal("receipt object was changed")
	}
	if !strings.Contains(n.f.review.String(), n.service.review.Code) || !strings.Contains(n.f.review.String(), n.service.review.Fingerprint) {
		t.Fatal("exact review not displayed")
	}
	for _, secret := range []string{"PRIVATE-ACCESS-TOKEN", n.config, n.resultFile, n.f.vault.directory} {
		if strings.Contains(n.f.out.String()+n.f.review.String(), secret) {
			t.Fatal("diagnostic exposed token or local path")
		}
	}
}

func TestEnrollmentAndReconciliationNeverUseOwnerPurposeOrReinitialize(t *testing.T) {
	n := newNetworkFixture(t)
	n.f.app.interactive = true
	if err := n.f.app.run(n.args("reconcile")); err == nil || n.service.reconciles != 0 || n.f.vault.initializations != 0 {
		t.Fatal("owner-purpose key accepted for device reconciliation")
	}
	n.f.vault.binding.Purpose = keycustody.DeviceIdentity
	if err := n.f.app.run(n.args("reconcile")); err != nil || n.service.reconciles != 1 || n.service.begins != 0 || n.f.vault.signs != 0 || n.f.vault.initializations != 0 {
		t.Fatal("reconciliation created enrollment or signed")
	}
	n.f.vault.exists = false
	if err := n.f.app.run(n.args("enroll")); err == nil || n.service.begins != 0 || n.f.vault.initializations != 0 {
		t.Fatal("missing device vault recreated")
	}
}

func TestSubmitCLIUsesExistingGrantAndOnlyProtectedContentOutput(t *testing.T) {
	n := newNetworkFixture(t)
	if err := n.f.app.run(n.args("submit")); err != nil {
		t.Fatal(err)
	}
	if n.read != 1 || n.written != 1 || n.service.submissions != 1 || n.f.vault.opens != 0 || n.f.vault.signs != 0 || n.f.vault.initializations != 0 {
		t.Fatal("submit used a signer, recreated state, or retried")
	}
	request := n.service.request
	if request.OperationID != strings.Repeat("a", 32) || request.Approval != n.grant || request.Identity != n.f.identity || request.Operation != "read" || request.Path != "hello.txt" {
		t.Fatal("submit changed retained request")
	}
	if !strings.Contains(string(n.output), "PRIVATE-RESULT-CONTENT") {
		t.Fatal("protected result omitted requested content")
	}
	for _, secret := range []string{"PRIVATE-RESULT-CONTENT", "PRIVATE-ACCESS-TOKEN", n.grant, n.grantFile, n.resultFile, "hello.txt"} {
		if strings.Contains(n.f.out.String()+n.f.review.String(), secret) {
			t.Fatal("submission exposed sensitive data in diagnostics")
		}
	}
}

func TestNetworkFlagsCannotInjectTokensKeysEndpointsOrAutomaticConsent(t *testing.T) {
	for name, value := range map[string]string{"operation-id": "", "token-env": "SECRET_TOKEN", "result-file": "relative.json", "path": "../escape", "owner-public-key": "bad", "device": "other", "operation": "shell"} {
		t.Run(name, func(t *testing.T) {
			n := newNetworkFixture(t)
			args := changeFlag(n.args("submit"), name, value)
			if err := n.f.app.run(args); !errors.Is(err, errArguments) || n.loaded != 0 || n.read != 0 || n.service.submissions != 0 {
				t.Fatal("invalid flags reached network")
			}
		})
	}
	for _, extra := range [][]string{{"--token", "PRIVATE-TOKEN"}, {"--endpoint", "https://elsewhere.invalid/mcp"}, {"--operation-id", strings.Repeat("b", 32)}, {"--acknowledge", "enroll-this-exact-device"}} {
		n := newNetworkFixture(t)
		if err := n.f.app.run(append(n.args("submit"), extra...)); !errors.Is(err, errArguments) || n.loaded != 0 {
			t.Fatal("unreviewed flag accepted")
		}
	}
	n := newNetworkFixture(t)
	if err := n.f.app.run(changeFlag(n.args("submit"), "result-file", n.grantFile)); !errors.Is(err, errArguments) || n.read != 0 {
		t.Fatal("grant selected as output")
	}
}

func TestUncertainOperationAndOutputFailureDoNotRetryOrEcho(t *testing.T) {
	n := newNetworkFixture(t)
	n.service.submitErr = ownerclient.ErrUncertain
	if err := n.f.app.run(n.args("submit")); !errors.Is(err, ownerclient.ErrUncertain) || n.service.submissions != 1 || n.written != 0 || n.f.out.Len() != 0 {
		t.Fatal("uncertain result retried or emitted success")
	}
	n = newNetworkFixture(t)
	n.f.app.network.write = func(string, []byte) error { return errors.New("PRIVATE-PATH output failure") }
	err := n.f.app.run(n.args("submit"))
	if err == nil || strings.Contains(err.Error(), "PRIVATE-PATH") || n.service.submissions != 1 || n.f.out.Len() != 0 || n.f.vault.signs != 0 {
		t.Fatal("output failure leaked, retried or signed")
	}
}

func TestUnavailableProtectedOutputStopsBeforeNetworkMutation(t *testing.T) {
	for _, command := range []string{"enroll", "reconcile", "submit"} {
		n := newNetworkFixture(t)
		n.f.app.interactive = true
		n.f.app.network.checkOutput = func(string) error { return ownerclient.ErrProtectedFile }
		if err := n.f.app.run(n.args(command)); !errors.Is(err, ownerclient.ErrProtectedFile) || n.loaded != 0 || n.read != 0 || n.f.vault.opens != 0 || n.service.begins != 0 || n.service.submissions != 0 || n.service.reconciles != 0 {
			t.Fatal("unavailable output did not stop mutation")
		}
	}
}

func TestRevokeCLIRequiresExactVerifiedAccountAndInteractiveDeviceConfirmation(t *testing.T) {
	n := newNetworkFixture(t)
	if err := n.f.app.run(n.args("revoke")); !errors.Is(err, ownerclient.ErrConsent) || n.loaded != 0 || n.service.revocations != 0 {
		t.Fatal("noninteractive revocation ran")
	}
	n.f.app.interactive = true
	if err := n.f.app.run(changeFlag(n.args("revoke"), "owner", "wrong-owner")); !errors.Is(err, ownerclient.ErrDenied) || n.service.revocations != 0 {
		t.Fatal("wrong account reached revocation")
	}
	n.f.app.in = strings.NewReader("REVOKE wrong\n")
	if err := n.f.app.run(n.args("revoke")); !errors.Is(err, ownerclient.ErrConsent) || n.service.revocations != 0 {
		t.Fatal("inexact revocation confirmation accepted")
	}
	n.f.app.in = strings.NewReader("REVOKE " + n.f.identity.Device + " " + n.f.identity.Tenant + "/" + n.f.identity.Owner + "\n")
	if err := n.f.app.run(n.args("revoke")); err != nil || n.service.revocations != 1 || n.service.revocationDevice != n.f.identity.Device || n.service.revocationAcknowledgement != ownerclient.RevocationAcknowledgement {
		t.Fatal("exact revocation failed")
	}
	if n.f.vault.opens != 0 || n.f.vault.signs != 0 || n.f.vault.initializations != 0 {
		t.Fatal("revocation touched keys")
	}
}
