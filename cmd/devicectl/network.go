package main

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/surya-gorla/devicebridge/internal/keycustody"
	"github.com/surya-gorla/devicebridge/internal/opauth"
	"github.com/surya-gorla/devicebridge/internal/opcontract"
	"github.com/surya-gorla/devicebridge/internal/operationlog"
	"github.com/surya-gorla/devicebridge/internal/ownerclient"
	"github.com/surya-gorla/devicebridge/internal/runtimehost"
)

var tokenEnvironmentPattern = regexp.MustCompile(`^DEVICEBRIDGE_[A-Z0-9_]{1,48}$`)
var retainedIDPattern = regexp.MustCompile(`^[a-f0-9]{32}$`)
var enrolledIDPattern = regexp.MustCompile(`^dev_[a-f0-9]{32}$`)

type ownerService interface {
	Close() error
	Account(context.Context, string) (ownerclient.Account, error)
	Begin(context.Context, string, ownerclient.Account, ed25519.PublicKey, string) (*ownerclient.Enrollment, error)
	Inspect(context.Context, string, *ownerclient.Enrollment) (ownerclient.EnrollmentReview, error)
	Approve(context.Context, string, *ownerclient.Enrollment, ownerclient.EnrollmentConsent) error
	Finish(context.Context, string, *ownerclient.Enrollment, crypto.Signer) (ownerclient.DeviceReceipt, error)
	Reconcile(context.Context, string, ownerclient.Account, ed25519.PublicKey) (ownerclient.DeviceReceipt, error)
	RevokeDevice(context.Context, string, ownerclient.Account, string, string) error
	Submit(context.Context, string, ownerclient.SubmitRequest) (ownerclient.Result, error)
	Status(context.Context, string, string, string) (operationlog.Status, error)
}

type networkDependencies struct {
	load        func(string) (string, *x509.CertPool, error)
	newClient   func(ownerclient.Config) (ownerService, error)
	lookupEnv   func(string) (string, bool)
	read        func(string, int64) ([]byte, error)
	write       func(string, []byte) error
	checkOutput func(string) error
}

func newNetworkDependencies() *networkDependencies {
	return &networkDependencies{
		load:      runtimehost.LoadClientConfiguration,
		newClient: func(cfg ownerclient.Config) (ownerService, error) { return ownerclient.New(cfg) },
		lookupEnv: os.LookupEnv, read: ownerclient.ReadProtectedFile, write: ownerclient.WriteProtectedFile,
		checkOutput: ownerclient.CheckProtectedOutput,
	}
}

type networkOptions struct {
	config, tokenEnvironment                                               string
	vault, tenant, owner, localID, publicKey, name                         string
	device, workspace, operation, path, operationID, grantFile, resultFile string
}

func networkCommand(command string) bool {
	return command == "account" || command == "enroll" || command == "reconcile" || command == "submit" || command == "status" || command == "revoke"
}

func absoluteOperatorPath(value string) bool {
	return len(value) <= 4096 && filepath.IsAbs(value) && filepath.Clean(value) == value &&
		filepath.Dir(value) != value && displaySafe(value)
}

func networkPin(value string) (ed25519.PublicKey, bool) {
	public, err := hex.DecodeString(value)
	return ed25519.PublicKey(public), err == nil && len(value) == 64 && len(public) == ed25519.PublicKeySize
}

func parseNetworkOptions(command string, args []string) (networkOptions, error) {
	var o networkOptions
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.config, "config", "", "existing private trusted runtime configuration")
	fs.StringVar(&o.tokenEnvironment, "token-env", "", "name of an existing DEVICEBRIDGE_* environment variable")
	if command == "enroll" || command == "reconcile" || command == "submit" || command == "revoke" {
		fs.StringVar(&o.tenant, "tenant", "", "exact verified tenant")
		fs.StringVar(&o.owner, "owner", "", "exact verified owner")
	}
	if command == "enroll" || command == "reconcile" || command == "submit" {
		fs.StringVar(&o.resultFile, "result-file", "", "new file in an existing protected private directory")
	}
	if command == "enroll" || command == "reconcile" {
		fs.StringVar(&o.vault, "vault", "", "existing protected device identity vault")
		fs.StringVar(&o.localID, "local-id", "", "stable local device identity binding")
		fs.StringVar(&o.publicKey, "public-key", "", "recorded complete device public key pin")
	}
	if command == "enroll" {
		fs.StringVar(&o.name, "name", "", "reviewed device display name")
	}
	if command == "submit" || command == "status" {
		fs.StringVar(&o.device, "device", "", "exact enrolled device")
		fs.StringVar(&o.operationID, "operation-id", "", "already retained 32-character lowercase hex operation ID")
	}
	if command == "revoke" {
		fs.StringVar(&o.device, "device", "", "exact enrolled device to revoke")
	}
	if command == "submit" {
		fs.StringVar(&o.workspace, "workspace", "", "exact configured workspace")
		fs.StringVar(&o.publicKey, "owner-public-key", "", "recorded complete owner signing public key pin")
		fs.StringVar(&o.operation, "operation", "", "read or list")
		fs.StringVar(&o.path, "path", "", "exact already-approved relative path")
		fs.StringVar(&o.grantFile, "grant-file", "", "existing protected one-use grant file")
	}
	seen := map[string]bool{}
	for i := 0; i < len(args); i++ {
		name := strings.TrimPrefix(strings.TrimPrefix(args[i], "-"), "-")
		if name == args[i] || name == "" {
			return o, errArguments
		}
		name, _, inline := strings.Cut(name, "=")
		if fs.Lookup(name) == nil || seen[name] {
			return o, errArguments
		}
		seen[name] = true
		if !inline {
			i++
			if i >= len(args) {
				return o, errArguments
			}
		}
	}
	if fs.Parse(args) != nil || fs.NArg() != 0 || !absoluteOperatorPath(o.config) || !tokenEnvironmentPattern.MatchString(o.tokenEnvironment) {
		return o, errArguments
	}
	if command == "enroll" || command == "reconcile" {
		if !(opauth.Identity{Tenant: o.tenant, Owner: o.owner, Device: o.localID, Workspace: "key-profile"}).Valid() ||
			!absoluteOperatorPath(o.vault) || len(o.vault) > 240 {
			return o, errArguments
		}
	}
	if command == "enroll" && (!displaySafe(o.name) || len(o.name) > 64 || strings.TrimSpace(o.name) != o.name) {
		return o, errArguments
	}
	if command == "enroll" || command == "reconcile" || command == "submit" {
		if _, ok := networkPin(o.publicKey); !ok || !absoluteOperatorPath(o.resultFile) {
			return o, errArguments
		}
	}
	if command == "submit" || command == "status" {
		if !enrolledIDPattern.MatchString(o.device) || !retainedIDPattern.MatchString(o.operationID) {
			return o, errArguments
		}
	}
	if command == "submit" && (!(opauth.Identity{Tenant: o.tenant, Owner: o.owner, Device: o.device, Workspace: o.workspace}).Valid() ||
		!validApprovalPath(o.operation, o.path) || !absoluteOperatorPath(o.grantFile) || o.grantFile == o.resultFile) {
		return o, errArguments
	}
	if command == "revoke" && (!enrolledIDPattern.MatchString(o.device) || !(opauth.Identity{Tenant: o.tenant, Owner: o.owner, Device: o.device, Workspace: "owner-management"}).Valid()) {
		return o, errArguments
	}
	return o, nil
}

func (a *application) runNetwork(command string, args []string) error {
	o, err := parseNetworkOptions(command, args)
	if err != nil {
		return err
	}
	if (command == "enroll" || command == "revoke") && !a.interactive {
		return ownerclient.ErrConsent
	}
	deps := a.network
	if deps == nil {
		return ownerclient.ErrConfig
	}
	if o.resultFile != "" && (deps.checkOutput == nil || deps.checkOutput(o.resultFile) != nil) {
		return ownerclient.ErrProtectedFile
	}
	resource, roots, err := deps.load(o.config)
	if err != nil {
		return ownerclient.ErrConfig
	}
	token, ok := deps.lookupEnv(o.tokenEnvironment)
	if !ok || token == "" {
		return errors.New("access token unavailable in the named DEVICEBRIDGE environment variable")
	}
	client, err := deps.newClient(ownerclient.Config{ResourceID: resource, Roots: roots})
	if err != nil || client == nil {
		return ownerclient.ErrConfig
	}
	defer client.Close()
	ctx := context.Background()
	switch command {
	case "account":
		account, err := client.Account(ctx, token)
		if err != nil {
			return err
		}
		return a.emit(account)
	case "status":
		status, err := client.Status(ctx, token, o.device, o.operationID)
		if err != nil {
			return err
		}
		return a.emit(status)
	case "submit":
		return a.submitExisting(ctx, client, token, o)
	case "revoke":
		return a.revokeExisting(ctx, client, token, o)
	default:
		return a.enrollExisting(ctx, client, token, command, o)
	}
}

func (a *application) revokeExisting(ctx context.Context, client ownerService, token string, o networkOptions) error {
	account, err := client.Account(ctx, token)
	if err != nil {
		return err
	}
	if account != (ownerclient.Account{Tenant: o.tenant, Owner: o.owner}) {
		return ownerclient.ErrDenied
	}
	phrase := "REVOKE " + o.device + " " + account.Tenant + "/" + account.Owner
	if _, err := fmt.Fprintf(a.review, "Review device revocation:\n  Tenant: %q\n  Owner: %q\n  Device: %q\n"+
		"This stops access for this enrolled device. No key or enrollment will be recreated.\n"+
		"Type %q and press Enter to revoke it: ", account.Tenant, account.Owner, o.device, phrase); err != nil {
		return ownerclient.ErrConsent
	}
	line, err := bufio.NewReader(io.LimitReader(a.in, 256)).ReadString('\n')
	if err != nil || strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r") != phrase {
		return ownerclient.ErrConsent
	}
	if err := client.RevokeDevice(ctx, token, account, o.device, ownerclient.RevocationAcknowledgement); err != nil {
		return err
	}
	return a.emit(struct {
		DeviceID string `json:"device_id"`
		Revoked  bool   `json:"revoked"`
	}{o.device, true})
}

func (a *application) enrollExisting(ctx context.Context, client ownerService, token, command string, o networkOptions) error {
	public, _ := networkPin(o.publicKey)
	binding := keycustody.Binding{Tenant: o.tenant, Owner: o.owner, LocalID: o.localID, Purpose: keycustody.DeviceIdentity}
	handle, err := a.open(o.vault, binding, public)
	if err != nil || handle == nil {
		return keyError(err)
	}
	defer handle.Close()
	actual, ok := handle.Public().(ed25519.PublicKey)
	if !ok || hex.EncodeToString(actual) != hex.EncodeToString(public) {
		return keyError(keycustody.ErrDenied)
	}
	account := ownerclient.Account{Tenant: o.tenant, Owner: o.owner}
	var receipt ownerclient.DeviceReceipt
	if command == "reconcile" {
		receipt, err = client.Reconcile(ctx, token, account, public)
	} else {
		pending, err := client.Begin(ctx, token, account, public, o.name)
		if err != nil {
			return err
		}
		review, err := client.Inspect(ctx, token, pending)
		if err != nil {
			return err
		}
		phrase := "ENROLL " + review.Code + " " + review.Fingerprint
		_, err = fmt.Fprintf(a.review, "Review this existing device identity for enrollment:\n"+
			"  Tenant: %q\n  Owner: %q\n  Device name: %q\n  Device public key: %s\n"+
			"  Device code: %s\n  Key fingerprint: %s\n  Expires: %s\n"+
			"Compare the exact code and fingerprint. This does not approve any file operation.\n"+
			"Type %q and press Enter to enroll this key: ", review.Account.Tenant, review.Account.Owner,
			review.Name, hex.EncodeToString(public), review.Code, review.Fingerprint, review.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z"), phrase)
		if err != nil {
			return ownerclient.ErrConsent
		}
		line, err := bufio.NewReader(io.LimitReader(a.in, 128)).ReadString('\n')
		if err != nil || strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r") != phrase {
			return ownerclient.ErrConsent
		}
		if err := client.Approve(ctx, token, pending, ownerclient.EnrollmentConsent{Code: review.Code,
			Fingerprint: review.Fingerprint, Acknowledgement: ownerclient.EnrollmentAcknowledgement}); err != nil {
			return err
		}
		receipt, err = client.Finish(ctx, token, pending, handle)
	}
	if err != nil {
		return err
	}
	if err := a.saveNetworkResult(o.resultFile, receipt); err != nil {
		return errors.New("enrollment receipt was not saved; inspect partial output and reconcile the existing key into a new protected file")
	}
	return a.emit(struct {
		DeviceID     string `json:"device_id"`
		ReceiptSaved bool   `json:"receipt_saved"`
	}{receipt.DeviceID, true})
}

func (a *application) submitExisting(ctx context.Context, client ownerService, token string, o networkOptions) error {
	data, err := a.network.read(o.grantFile, opcontract.MaxApprovalBytes+1)
	if err != nil {
		return ownerclient.ErrProtectedFile
	}
	defer clear(data)
	grant := strings.TrimSuffix(string(data), "\n")
	if len(grant) == 0 || len(grant) > opcontract.MaxApprovalBytes || strings.ContainsAny(grant, "\x00\r\n") {
		return ownerclient.ErrInput
	}
	public, _ := networkPin(o.publicKey)
	result, err := client.Submit(ctx, token, ownerclient.SubmitRequest{OperationID: o.operationID,
		Identity:       opauth.Identity{Tenant: o.tenant, Owner: o.owner, Device: o.device, Workspace: o.workspace},
		OwnerPublicKey: public, Operation: o.operation, Path: o.path, Approval: grant})
	if err != nil {
		return err
	}
	if err := a.saveNetworkResult(o.resultFile, result); err != nil {
		return errors.New("operation result was not saved; inspect partial output and query status using the retained operation ID without automatic reexecution")
	}
	return a.emit(struct {
		Operation   *operationlog.Status `json:"operation"`
		Duplicate   bool                 `json:"duplicate"`
		ResultSaved bool                 `json:"result_saved"`
	}{result.Operation, result.Duplicate, true})
}

func (a *application) saveNetworkResult(filename string, value any) error {
	data, err := json.Marshal(value)
	if err != nil || len(data)+1 > ownerclient.MaxProtectedFileBytes {
		return ownerclient.ErrProtectedFile
	}
	defer clear(data)
	data = append(data, '\n')
	if a.network.write(filename, data) != nil {
		return ownerclient.ErrProtectedFile
	}
	return nil
}

const networkUsage = `
Private owner-local network commands (fixed endpoint and roots from --config):
  account   --config FILE --token-env DEVICEBRIDGE_ACCESS_TOKEN
  enroll    --config FILE --token-env DEVICEBRIDGE_ACCESS_TOKEN
            --vault DIR --tenant ID --owner ID --local-id ID --public-key HEX
            --name NAME --result-file NEW_PRIVATE_FILE
  reconcile --config FILE --token-env DEVICEBRIDGE_ACCESS_TOKEN
            --vault DIR --tenant ID --owner ID --local-id ID --public-key HEX
            --result-file NEW_PRIVATE_FILE
  submit    --config FILE --token-env DEVICEBRIDGE_ACCESS_TOKEN
            --tenant ID --owner ID --device ID --workspace ID --owner-public-key HEX
            --operation read|list --path RELATIVE --grant-file EXISTING_PRIVATE_FILE
            --operation-id RETAINED_32_HEX --result-file NEW_PRIVATE_FILE
  status    --config FILE --token-env DEVICEBRIDGE_ACCESS_TOKEN
            --device ID --operation-id RETAINED_32_HEX
  revoke    --config FILE --token-env DEVICEBRIDGE_ACCESS_TOKEN
            --tenant ID --owner ID --device ID

The token must already exist in the explicitly named environment variable; no token flag,
login flow, account creation or automatic refresh is provided. enroll opens a device-purpose
key and requires interactive exact code/fingerprint confirmation. It never initializes a key.
After an uncertain finish, reconcile the same key; never initialize/rekey to recover.
Enrollment receipts and operation results go only to the new protected result file. Existing
or partial files are not overwritten. submit reads one existing protected approval and never
opens a signing key, signs, retries automatically or generates an operation ID. Retain the ID
and exact request before sending. Use status after uncertainty; expired grants are not reissued.
revoke checks the current account and requires interactive exact account/device confirmation;
it performs no reenrollment, key replacement or automatic retry.
These commands retain the private loopback and guarded disposable-workspace runtime boundary.
`
