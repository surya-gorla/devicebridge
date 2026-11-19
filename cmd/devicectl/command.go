package main

import (
	"bufio"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/surya-gorla/devicebridge/internal/agent"
	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/keycustody"
	"github.com/surya-gorla/devicebridge/internal/opauth"
)

const (
	acknowledgement = "approve-this-exact-one-use-operation"
	maxRelativePath = 512 // Current opauth protocol cap; Issue remains authoritative.
)

var (
	errArguments = errors.New("missing, invalid or repeated arguments; run devicectl help")
	errConsent   = errors.New("approval cancelled; an interactive console or the operator-supplied --acknowledge phrase is required")
	errFixture   = errors.New("fixture/workspace mapping rejected; use an existing guarded disposable fixture and its exact workspace ID")
	errOutput    = errors.New("approval output unavailable; inspect the owner vault for a partial grant file before issuing again")
)

type signingHandle interface {
	crypto.Signer
	Close() error
}

// Dependencies are injected only by package tests. There is no runtime mock,
// unprotected-key import, fallback, or automatic initialization.
type application struct {
	in          io.Reader
	out, review io.Writer
	interactive bool
	now         func() time.Time
	initialize  func(string, keycustody.Binding) (signingHandle, error)
	open        func(string, keycustody.Binding, ed25519.PublicKey) (signingHandle, error)
	fixture     func(string, opauth.Identity) (string, error)
	writeGrant  func(string, string) (string, error)
	network     *networkDependencies
}

func newApplication(in io.Reader, out, review io.Writer) *application {
	return &application{
		in: in, out: out, review: review, now: time.Now,
		initialize: func(dir string, b keycustody.Binding) (signingHandle, error) { return keycustody.Initialize(dir, b) },
		open: func(dir string, b keycustody.Binding, pin ed25519.PublicKey) (signingHandle, error) {
			return keycustody.Open(dir, b, pin)
		},
		fixture: checkedFixture, writeGrant: writeApprovalFile, network: newNetworkDependencies(),
	}
}

type options struct {
	vault, tenant, owner, localID, purpose, publicKey string
	device, workspace, root, operation, relativePath  string
	acknowledge                                       string
	ttl                                               time.Duration
}

func parseOptions(command string, args []string) (options, error) {
	var o options
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard) // flag errors can echo arbitrary paths or arguments.
	fs.StringVar(&o.vault, "vault", "", "absolute protected key-vault directory")
	fs.StringVar(&o.tenant, "tenant", "", "exact trusted tenant ID")
	fs.StringVar(&o.owner, "owner", "", "exact trusted owner ID")
	fs.StringVar(&o.localID, "local-id", "", "stable local key profile ID")
	if command != "approve" {
		fs.StringVar(&o.purpose, "purpose", "", "owner or device")
	} else {
		o.purpose = "owner"
	}
	if command != "init" {
		fs.StringVar(&o.publicKey, "public-key", "", "trusted 32-byte Ed25519 public key in hex")
	}
	if command == "approve" || command == "doctor" {
		fs.StringVar(&o.device, "device", "", "exact enrolled device ID")
		fs.StringVar(&o.workspace, "workspace", "", "exact configured workspace ID")
		fs.StringVar(&o.root, "root", "", "existing guarded disposable fixture directory")
	}
	if command == "approve" {
		fs.StringVar(&o.operation, "operation", "", "read or list")
		fs.StringVar(&o.relativePath, "path", "", "exact slash-separated workspace-relative path")
		fs.DurationVar(&o.ttl, "ttl", 30*time.Second, "whole seconds, between 1s and 60s")
		fs.StringVar(&o.acknowledge, "acknowledge", "", "explicit operator acknowledgement phrase")
	}
	// All supported flags take values. Refuse repeated flags rather than letting
	// a later identity/path value silently replace an earlier one.
	seen := make(map[string]bool)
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
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return o, errArguments
	}
	// Reuse the exact opauth identifier grammar without asserting that these
	// locally supplied strings are authenticated account/enrollment claims.
	id := opauth.Identity{Tenant: o.tenant, Owner: o.owner, Device: o.localID, Workspace: "key-profile"}
	if !id.Valid() || !filepath.IsAbs(o.vault) || !displaySafe(o.vault) || len(o.vault) > 240 ||
		(o.purpose != "owner" && o.purpose != "device") {
		return o, errArguments
	}
	if command != "init" {
		if len(o.publicKey) != 2*ed25519.PublicKeySize {
			return o, errArguments
		}
		pin, err := hex.DecodeString(o.publicKey)
		if err != nil || len(pin) != ed25519.PublicKeySize {
			return o, errArguments
		}
	}
	if command == "approve" {
		if !o.identity().Valid() || !filepath.IsAbs(o.root) || !displaySafe(o.root) || len(o.root) > 4096 ||
			!validApprovalPath(o.operation, o.relativePath) || o.ttl < time.Second ||
			o.ttl > opauth.MaxGrantAge || o.ttl%time.Second != 0 ||
			(o.acknowledge != "" && o.acknowledge != acknowledgement) {
			return o, errArguments
		}
	}
	if command == "doctor" && (o.root != "" || o.device != "" || o.workspace != "") {
		if !o.identity().Valid() || !filepath.IsAbs(o.root) || !displaySafe(o.root) || len(o.root) > 4096 {
			return o, errArguments
		}
	}
	return o, nil
}

func (o options) binding() keycustody.Binding {
	purpose := keycustody.OwnerSigning
	if o.purpose == "device" {
		purpose = keycustody.DeviceIdentity
	}
	return keycustody.Binding{Tenant: o.tenant, Owner: o.owner, LocalID: o.localID, Purpose: purpose}
}

func (o options) identity() opauth.Identity {
	return opauth.Identity{Tenant: o.tenant, Owner: o.owner, Device: o.device, Workspace: o.workspace}
}

func displaySafe(value string) bool {
	if value == "" || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func validApprovalPath(operation, name string) bool {
	return (operation == "read" || operation == "list") && displaySafe(name) && len(name) <= maxRelativePath &&
		!strings.ContainsAny(name, "\\:") && !path.IsAbs(name) && path.Clean(name) == name &&
		name != ".." && !strings.HasPrefix(name, "../") && (operation != "read" || name != ".")
}

func checkedFixture(directory string, expected opauth.Identity) (string, error) {
	root, err := demodevice.ValidateFixture(directory)
	if err != nil {
		return "", errFixture
	}
	actual, err := demodevice.DemoIdentityForDevice(root, expected.Tenant, expected.Owner, expected.Device)
	if err != nil || actual != expected {
		return "", errFixture
	}
	return root, nil
}

func (a *application) run(args []string) error {
	if len(args) == 0 || (len(args) == 1 && (args[0] == "help" || args[0] == "--help")) ||
		(len(args) == 2 && args[1] == "--help") {
		_, err := io.WriteString(a.out, usage+requestUsage)
		return err
	}
	command := args[0]
	if requestCommand(command) {
		return a.runRequest(command, args[1:])
	}
	if networkCommand(command) {
		return a.runNetwork(command, args[1:])
	}
	if command != "init" && command != "public" && command != "approve" && command != "doctor" {
		return errArguments
	}
	o, err := parseOptions(command, args[1:])
	if err != nil {
		return err
	}
	var h signingHandle
	if command == "init" {
		h, err = a.initialize(o.vault, o.binding())
	} else {
		pin, _ := hex.DecodeString(o.publicKey)
		h, err = a.open(o.vault, o.binding(), ed25519.PublicKey(pin))
	}
	if err != nil {
		return keyError(err)
	}
	if h == nil {
		return keyError(keycustody.ErrDenied)
	}
	defer h.Close()
	public, ok := h.Public().(ed25519.PublicKey)
	if !ok || len(public) != ed25519.PublicKeySize {
		return keyError(keycustody.ErrDenied)
	}
	switch command {
	case "init", "public":
		return a.emit(publicIdentity(o, public))
	case "doctor":
		return a.doctor(o, h, public)
	default:
		return a.approve(o, h, public)
	}
}

type identityOutput struct {
	Purpose           string `json:"purpose"`
	Tenant            string `json:"tenant"`
	Owner             string `json:"owner"`
	LocalID           string `json:"local_id"`
	PublicKey         string `json:"public_key"`
	Fingerprint       string `json:"public_key_sha256"`
	AccountChecked    bool   `json:"account_checked"`
	EnrollmentChecked bool   `json:"enrollment_checked"`
}

func publicIdentity(o options, public ed25519.PublicKey) identityOutput {
	digest := sha256.Sum256(public)
	return identityOutput{Purpose: o.purpose, Tenant: o.tenant, Owner: o.owner, LocalID: o.localID,
		PublicKey: hex.EncodeToString(public), Fingerprint: hex.EncodeToString(digest[:])}
}

func (a *application) approve(o options, h signingHandle, public ed25519.PublicKey) error {
	root, err := a.fixture(o.root, o.identity())
	if err != nil {
		return errFixture
	}
	signer, err := opauth.NewSignerWithKey(h, o.identity())
	if err != nil {
		return keyError(err)
	}
	// This is the local, deliberate operator review, not a background log.
	_, err = fmt.Fprintf(a.review, "Review one operation for the guarded disposable fixture:\n"+
		"  Tenant: %q\n  Owner: %q\n  Device: %q\n  Workspace: %q\n  Checked root: %q\n"+
		"  Operation: %q\n  Exact relative path: %q\n  Owner key SHA-256: %s\n"+
		"  Uses: 1; validity: %s after confirmation\n  Runner limits: read %d bytes; list %d entries, non-recursive\n"+
		"The signed workspace ID binds the runner's root mapping. These output limits are enforced by the runner.\n"+
		"Account authentication, enrollment, device connection and revocation have not been checked here.\n",
		o.tenant, o.owner, o.device, o.workspace, root, o.operation, o.relativePath,
		publicIdentity(o, public).Fingerprint, o.ttl, agent.DefaultMaxReadBytes, agent.DefaultMaxEntries)
	if err != nil {
		return errors.New("operator review could not be displayed; nothing was signed")
	}
	if o.acknowledge == "" {
		if !a.interactive {
			return errConsent
		}
		if _, err := io.WriteString(a.review, "Type APPROVE and press Enter to issue this one-use grant: "); err != nil {
			return errConsent
		}
		line, err := bufio.NewReader(io.LimitReader(a.in, 64)).ReadString('\n')
		if err != nil || strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r") != "APPROVE" {
			return errConsent
		}
	}
	current, err := a.fixture(o.root, o.identity())
	if err != nil || current != root {
		return errors.New("fixture mapping changed during approval; nothing was signed")
	}
	now := a.now().UTC().Truncate(time.Second)
	if now.Unix() < 0 {
		return errors.New("local clock is invalid; nothing was signed")
	}
	grant, err := signer.Issue(o.operation, o.relativePath, now, o.ttl)
	if err != nil {
		return keyError(err)
	}
	name, err := a.writeGrant(o.vault, grant)
	if err != nil {
		return errOutput
	}
	return a.emit(struct {
		ApprovalFile string    `json:"approval_file"`
		ExpiresAt    time.Time `json:"expires_at_utc"`
		OneUse       bool      `json:"one_use"`
		Purpose      string    `json:"grant_purpose"`
	}{name, now.Add(o.ttl), true, opauth.Purpose})
}

func (a *application) doctor(o options, h signingHandle, public ed25519.PublicKey) error {
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return errors.New("local random source unavailable; doctor did not complete")
	}
	message := append([]byte("devicebridge:local-key-doctor:v1:"), nonce[:]...)
	signature, err := h.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil || !ed25519.Verify(public, message, signature) {
		return errors.New("local protected signing check failed; check the original Windows account, vault permissions and key pin without reinitializing")
	}
	fixture := "not_requested"
	if o.root != "" {
		if _, err := a.fixture(o.root, o.identity()); err != nil {
			return errFixture
		}
		fixture = "passed"
	}
	return a.emit(struct {
		Key             identityOutput `json:"key"`
		ProtectedKey    string         `json:"protected_key_open"`
		LocalSignature  string         `json:"local_signature_check"`
		FixtureMapping  string         `json:"fixture_mapping"`
		Connection      string         `json:"device_connection"`
		PermissionStore string         `json:"device_permission_store"`
		LocalClock      time.Time      `json:"local_clock_utc"`
		ClockAgreement  string         `json:"device_clock_agreement"`
	}{publicIdentity(o, public), "passed", "passed", fixture, "not_checked", "not_checked", a.now().UTC(), "not_checked"})
}

func (a *application) emit(value any) error {
	if err := json.NewEncoder(a.out).Encode(value); err != nil {
		return errors.New("result could not be written; inspect existing local state before repeating a mutating command")
	}
	return nil
}

func keyError(err error) error {
	switch {
	case errors.Is(err, keycustody.ErrUnsupported):
		return errors.New("protected keys require Windows; use the same Windows account that initialized the vault")
	case errors.Is(err, keycustody.ErrExists):
		return errors.New("vault already exists or is incomplete; use public or doctor with the recorded pin, never reinitialize it automatically")
	case errors.Is(err, keycustody.ErrUnavailable):
		return errors.New("protected key storage unavailable; check the existing vault, local drive, Windows account and competing process; no state was recreated")
	default:
		return errors.New("protected key rejected; check purpose, identity, trusted public pin and Windows permissions without replacing the vault")
	}
}

const usage = `devicectl: local Windows-protected signing keys and explicit fixture approvals

Commands:
  init     --vault DIR --tenant ID --owner ID --local-id ID --purpose owner|device
  public   --vault DIR --tenant ID --owner ID --local-id ID --purpose owner|device --public-key HEX
  doctor   --vault DIR --tenant ID --owner ID --local-id ID --purpose owner|device --public-key HEX
           [--device ID --workspace ID --root DIR]
  approve  --vault DIR --tenant ID --owner ID --local-id ID --public-key HEX
           --device ID --workspace ID --root DIR --operation read|list --path RELATIVE
           [--ttl 30s] [--acknowledge approve-this-exact-one-use-operation]

init creates a new vault under an existing parent; other commands open existing state only.
Record the public key separately in trusted configuration. local-id is chosen before enrollment.
approve always opens an owner-purpose key and checks the existing disposable fixture's workspace ID.
It shows the exact request, then requires the interactive APPROVE confirmation or the explicit
operator-supplied acknowledgement phrase. Never have an agent supply that phrase automatically.
A successful approval writes a new owner-only grant file inside the vault. stdout contains its
relative filename and expiry, never the JWT or a private key. Transfer that one grant through the
approved client's request field; keep the owner vault away from network broker processes.
doctor signs a local random diagnostic challenge, never an operation grant. These four local key
commands do not contact a service or check remote enrollment/revocation. No command logs in.
The current grant protocol and executor retain their guarded fixture scope and existing limits.
` + networkUsage
