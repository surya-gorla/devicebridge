package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/keycustody"
	"github.com/surya-gorla/devicebridge/internal/opauth"
)

// The portable command tests explicitly substitute only OS custody/output.
// Real opauth signatures and the existing guarded fixture mapper are exercised.
// This test-only provider cannot be selected by a CLI argument or environment.
type testVault struct {
	directory                     string
	binding                       keycustody.Binding
	public                        ed25519.PublicKey
	private                       ed25519.PrivateKey
	exists                        bool
	initializations, opens, signs int
	closes                        int
	signErr                       error
}

type testHandle struct {
	vault  *testVault
	closed bool
}

func (h *testHandle) Public() crypto.PublicKey {
	if h.closed {
		return nil
	}
	return ed25519.PublicKey(bytes.Clone(h.vault.public))
}
func (h *testHandle) Sign(_ io.Reader, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	h.vault.signs++
	if h.closed || opts == nil || opts.HashFunc() != crypto.Hash(0) {
		return nil, keycustody.ErrDenied
	}
	if h.vault.signErr != nil {
		return nil, h.vault.signErr
	}
	return ed25519.Sign(h.vault.private, message), nil
}
func (h *testHandle) Close() error {
	if !h.closed {
		h.vault.closes++
	}
	h.closed = true
	return nil
}

func (v *testVault) initialize(directory string, binding keycustody.Binding) (signingHandle, error) {
	v.initializations++
	if v.exists {
		return nil, keycustody.ErrExists
	}
	v.directory, v.binding, v.exists = directory, binding, true
	return &testHandle{vault: v}, nil
}
func (v *testVault) open(directory string, binding keycustody.Binding, public ed25519.PublicKey) (signingHandle, error) {
	v.opens++
	if !v.exists {
		return nil, keycustody.ErrUnavailable
	}
	if directory != v.directory || binding != v.binding || !bytes.Equal(public, v.public) {
		return nil, keycustody.ErrDenied
	}
	return &testHandle{vault: v}, nil
}

type commandFixture struct {
	app         *application
	vault       *testVault
	out, review bytes.Buffer
	grant       string
	outputs     int
	root        string
	identity    opauth.Identity
	now         time.Time
}

func newCommandFixture(t *testing.T) *commandFixture {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root, err := demodevice.CreateFixture()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(root) })
	id, err := demodevice.DemoIdentityForDevice(root, "tenant", "owner", "dev_"+strings.Repeat("a", 32))
	if err != nil {
		t.Fatal(err)
	}
	f := &commandFixture{root: root, identity: id, now: time.Date(2026, 11, 18, 1, 0, 0, 0, time.UTC)}
	f.vault = &testVault{directory: filepath.Join(t.TempDir(), "vault"), exists: true,
		binding: keycustody.Binding{Tenant: id.Tenant, Owner: id.Owner, LocalID: "owner-profile", Purpose: keycustody.OwnerSigning},
		public:  pub, private: priv}
	t.Cleanup(func() { clear(priv) })
	f.app = newApplication(strings.NewReader(""), &f.out, &f.review)
	f.app.initialize, f.app.open = f.vault.initialize, f.vault.open
	f.app.now = func() time.Time { return f.now }
	f.app.writeGrant = func(_ string, grant string) (string, error) {
		f.grant, f.outputs = grant, f.outputs+1
		return "grant-" + strings.Repeat("0", 32) + ".jwt", nil
	}
	return f
}

func (f *commandFixture) args(command string) []string {
	args := []string{command, "--vault", f.vault.directory, "--tenant", f.identity.Tenant,
		"--owner", f.identity.Owner, "--local-id", f.vault.binding.LocalID}
	if command != "init" {
		args = append(args, "--public-key", hex.EncodeToString(f.vault.public))
	}
	if command != "approve" {
		return append(args, "--purpose", "owner")
	}
	return append(args, "--device", f.identity.Device, "--workspace", f.identity.Workspace,
		"--root", f.root, "--operation", "read", "--path", "hello.txt", "--ttl", "30s")
}

func changeFlag(args []string, name, value string) []string {
	result := append([]string(nil), args...)
	for i := 1; i < len(result)-1; i++ {
		if result[i] == "--"+name {
			result[i+1] = value
			return result
		}
	}
	return append(result, "--"+name, value)
}

func TestInitializationPublicAndDoctorStayLocal(t *testing.T) {
	f := newCommandFixture(t)
	f.vault.exists = false
	if err := f.app.run(f.args("init")); err != nil {
		t.Fatal(err)
	}
	var identity identityOutput
	if err := json.Unmarshal(f.out.Bytes(), &identity); err != nil {
		t.Fatal(err)
	}
	if identity.PublicKey != hex.EncodeToString(f.vault.public) || identity.Purpose != "owner" ||
		identity.AccountChecked || identity.EnrollmentChecked || f.vault.initializations != 1 || f.vault.signs != 0 {
		t.Fatal("initialization claimed external authority or used the wrong key")
	}
	f.out.Reset()
	if err := f.app.run(f.args("public")); err != nil || f.vault.signs != 0 {
		t.Fatalf("public inspection signed data: %v", err)
	}
	f.out.Reset()
	if err := f.app.run(f.args("doctor")); err != nil {
		t.Fatal(err)
	}
	if f.vault.signs != 1 || f.outputs != 0 || !strings.Contains(f.out.String(), `"device_connection":"not_checked"`) ||
		!strings.Contains(f.out.String(), `"device_permission_store":"not_checked"`) ||
		!strings.Contains(f.out.String(), `"local_signature_check":"passed"`) {
		t.Fatal("doctor issued an approval or implied remote readiness")
	}
	if f.vault.closes != 3 || strings.Contains(f.out.String(), hex.EncodeToString(f.vault.private)) {
		t.Fatal("private key exposure or handle leak")
	}
}

func TestApprovalRequiresExplicitHumanDecision(t *testing.T) {
	for _, tc := range []struct {
		name        string
		input       string
		interactive bool
	}{
		{"piped-approve", "APPROVE\n", false},
		{"closed-input", "", true},
		{"denied", "NO\n", true},
		{"lowercase", "approve\n", true},
		{"extra-space", "APPROVE \n", true},
		{"oversize", strings.Repeat("A", 200) + "\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCommandFixture(t)
			f.app.in, f.app.interactive = strings.NewReader(tc.input), tc.interactive
			if err := f.app.run(f.args("approve")); !errors.Is(err, errConsent) {
				t.Fatalf("missing exact consent accepted: %v", err)
			}
			if f.vault.signs != 0 || f.outputs != 0 || f.grant != "" || f.out.Len() != 0 {
				t.Fatal("unconfirmed request signed or produced an output")
			}
		})
	}
}

func TestApprovalSignsExactScopeAndNeverPrintsJWT(t *testing.T) {
	for _, explicitFlag := range []bool{false, true} {
		f := newCommandFixture(t)
		f.app.in, f.app.interactive = strings.NewReader("APPROVE\r\n"), true
		args := f.args("approve")
		if explicitFlag {
			f.app.interactive = false
			args = append(args, "--acknowledge", acknowledgement)
		}
		if err := f.app.run(args); err != nil {
			t.Fatal(err)
		}
		if f.vault.signs != 1 || f.outputs != 1 || f.vault.closes != 1 {
			t.Fatal("approval did not issue exactly one signature/output")
		}
		claims := new(opauth.Claims)
		token, err := jwt.ParseWithClaims(f.grant, claims, func(*jwt.Token) (any, error) { return f.vault.public, nil },
			jwt.WithValidMethods([]string{"EdDSA"}), jwt.WithTimeFunc(func() time.Time { return f.now }))
		if err != nil || !token.Valid || claims.Tenant != f.identity.Tenant || claims.Owner != f.identity.Owner ||
			claims.Device != f.identity.Device || claims.Workspace != f.identity.Workspace ||
			claims.Operation != "read" || claims.Path != "hello.txt" || !claims.ExpiresAt.Time.Equal(f.now.Add(30*time.Second)) {
			t.Fatalf("signed scope differs from reviewed scope: %v", err)
		}
		verifier, err := opauth.NewVerifier(f.vault.public, f.identity, func() time.Time { return f.now })
		if err != nil {
			t.Fatal(err)
		}
		if err := verifier.VerifyAndConsume(f.grant, "read", "other.txt"); !errors.Is(err, opauth.ErrDenied) {
			t.Fatalf("grant accepted for another path: %v", err)
		}
		if err := verifier.VerifyAndConsume(f.grant, "read", "hello.txt"); err != nil {
			t.Fatal(err)
		}
		if err := verifier.VerifyAndConsume(f.grant, "read", "hello.txt"); !errors.Is(err, opauth.ErrReplay) {
			t.Fatalf("grant reused: %v", err)
		}
		for _, required := range []string{f.identity.Tenant, f.identity.Owner, f.identity.Device, f.identity.Workspace,
			fmt.Sprintf("%q", f.root), `"hello.txt"`, "65536", "100", "Uses: 1", "30s"} {
			if !strings.Contains(f.review.String(), required) {
				t.Fatalf("operator review omitted a required scope/limit field: %q", required)
			}
		}
		if strings.Contains(f.out.String(), f.grant) || strings.Contains(f.review.String(), f.grant) ||
			strings.Contains(f.out.String()+f.review.String(), hex.EncodeToString(f.vault.private)) ||
			strings.Contains(f.out.String(), f.root) || strings.Contains(f.out.String(), f.vault.directory) {
			t.Fatal("grant, private key or personal path appeared in result output")
		}
	}
}

func TestApprovalRejectsInvalidScopeLimitsAndFlags(t *testing.T) {
	for _, tc := range []struct{ field, value string }{
		{"tenant", ""}, {"owner", "OTHER"}, {"device", ""}, {"workspace", "wrong-workspace"},
		{"root", "relative"}, {"root", ""}, {"operation", "write"}, {"operation", "shell"},
		{"path", ""}, {"path", "../outside"}, {"path", "/absolute"}, {"path", `folder\file`},
		{"path", "file:stream"}, {"path", "a/../file"}, {"path", "."}, {"path", "a\nfile"},
		{"path", "a\u202efile"}, {"path", strings.Repeat("x", 513)},
		{"ttl", "0s"}, {"ttl", "999ms"}, {"ttl", "61s"}, {"ttl", "60.001s"},
		{"public-key", ""}, {"public-key", "xx"}, {"public-key", strings.Repeat("0", 66)},
		{"acknowledge", "yes"}, {"purpose", "device"}, {"import-key", "plaintext"},
	} {
		t.Run(tc.field+"/"+fmt.Sprint(len(tc.value)), func(t *testing.T) {
			f := newCommandFixture(t)
			args := changeFlag(f.args("approve"), tc.field, tc.value)
			if tc.field != "acknowledge" {
				args = append(args, "--acknowledge", acknowledgement)
			}
			if err := f.app.run(args); err == nil {
				t.Fatal("invalid approval request accepted")
			}
			if f.vault.signs != 0 || f.outputs != 0 || f.vault.initializations != 0 {
				t.Fatal("invalid request signed, wrote output or initialized keys")
			}
		})
	}
	f := newCommandFixture(t)
	args := append(f.args("approve"), "--path", "other.txt", "--acknowledge", acknowledgement)
	if err := f.app.run(args); !errors.Is(err, errArguments) || f.vault.signs != 0 {
		t.Fatalf("duplicate exact-path argument accepted: %v", err)
	}
}

func TestListApprovalAndValidityStartAfterConfirmation(t *testing.T) {
	for _, ttl := range []time.Duration{time.Second, opauth.MaxGrantAge} {
		f := newCommandFixture(t)
		initial := f.now
		input := strings.NewReader("APPROVE\n")
		f.app.in = readerFunc(func(data []byte) (int, error) {
			f.now = initial.Add(2 * time.Minute) // Operator takes time to read.
			return input.Read(data)
		})
		f.app.interactive = true
		args := changeFlag(changeFlag(changeFlag(f.args("approve"), "operation", "list"), "path", "."), "ttl", ttl.String())
		if err := f.app.run(args); err != nil {
			t.Fatal(err)
		}
		claims := new(opauth.Claims)
		_, err := jwt.ParseWithClaims(f.grant, claims, func(*jwt.Token) (any, error) { return f.vault.public, nil },
			jwt.WithValidMethods([]string{"EdDSA"}), jwt.WithTimeFunc(func() time.Time { return f.now }))
		if err != nil || claims.Operation != "list" || claims.Path != "." ||
			!claims.IssuedAt.Time.Equal(f.now) || !claims.ExpiresAt.Time.Equal(f.now.Add(ttl)) {
			t.Fatalf("list approval scope/validity did not match post-confirmation limits: %v", err)
		}
	}
}

type readerFunc func([]byte) (int, error)

func (read readerFunc) Read(data []byte) (int, error) { return read(data) }

func TestDeviceKeyWrongPinAndMissingVaultNeverBecomeOwnerApproval(t *testing.T) {
	for _, cause := range []string{"device-key", "wrong-pin", "missing-vault", "wrong-owner", "wrong-local-id"} {
		t.Run(cause, func(t *testing.T) {
			f := newCommandFixture(t)
			args := append(f.args("approve"), "--acknowledge", acknowledgement)
			switch cause {
			case "device-key":
				f.vault.binding.Purpose = keycustody.DeviceIdentity
			case "wrong-pin":
				args = changeFlag(args, "public-key", strings.Repeat("0", 64))
			case "missing-vault":
				f.vault.exists = false
			case "wrong-owner":
				args = changeFlag(args, "owner", "another-owner")
			case "wrong-local-id":
				args = changeFlag(args, "local-id", "another-profile")
			}
			if err := f.app.run(args); err == nil || f.vault.signs != 0 || f.outputs != 0 || f.vault.initializations != 0 {
				t.Fatalf("owner approval crossed key boundary: %v", err)
			}
		})
	}
}

func TestFixtureMappingRecheckedAfterConsent(t *testing.T) {
	f := newCommandFixture(t)
	checks := 0
	f.app.fixture = func(root string, id opauth.Identity) (string, error) {
		checks++
		if checks == 2 {
			return "", errFixture
		}
		return checkedFixture(root, id)
	}
	if err := f.app.run(append(f.args("approve"), "--acknowledge", acknowledgement)); err == nil {
		t.Fatal("changed workspace was approved")
	}
	if checks != 2 || f.vault.signs != 0 || f.outputs != 0 {
		t.Fatal("scope changed during confirmation without denying before signing")
	}
}

func TestApprovalFailuresDoNotEchoSecretsOrRetry(t *testing.T) {
	for _, stage := range []string{"review", "sign", "output"} {
		t.Run(stage, func(t *testing.T) {
			f := newCommandFixture(t)
			secret := "private-error-payload-that-must-not-be-echoed"
			switch stage {
			case "review":
				f.app.review = failureWriter{}
			case "sign":
				f.vault.signErr = errors.New(secret)
			case "output":
				f.app.writeGrant = func(_ string, grant string) (string, error) {
					f.outputs++
					return "", errors.New(secret + grant)
				}
			}
			err := f.app.run(append(f.args("approve"), "--acknowledge", acknowledgement))
			if err == nil || strings.Contains(err.Error(), secret) || f.out.Len() != 0 || f.vault.signs > 1 || f.outputs > 1 {
				t.Fatalf("failure leaked data, claimed success or retried: %v", err)
			}
			if stage == "review" && f.vault.signs != 0 {
				t.Fatal("signed without displaying the review")
			}
		})
	}
}

type failureWriter struct{}

func (failureWriter) Write([]byte) (int, error) { return 0, errors.New("private-output-error") }

func TestDoctorValidatesRequestedFixtureWithoutApproval(t *testing.T) {
	f := newCommandFixture(t)
	args := append(f.args("doctor"), "--root", f.root, "--device", f.identity.Device, "--workspace", f.identity.Workspace)
	if err := f.app.run(args); err != nil || f.outputs != 0 || !strings.Contains(f.out.String(), `"fixture_mapping":"passed"`) {
		t.Fatalf("doctor fixture check failed or approved an operation: %v", err)
	}
	f.out.Reset()
	if err := f.app.run(changeFlag(args, "workspace", "other")); !errors.Is(err, errFixture) || f.out.Len() != 0 {
		t.Fatalf("doctor accepted wrong root/workspace mapping: %v", err)
	}
}
