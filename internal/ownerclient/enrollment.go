package ownerclient

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/surya-gorla/devicebridge/internal/pairing"
)

const EnrollmentAcknowledgement = "enroll-this-exact-device"
const RevocationAcknowledgement = "revoke-this-exact-device"

var codePattern = regexp.MustCompile(`^[A-Z2-7]{4}-[A-Z2-7]{4}-[A-Z2-7]{4}$`)

type Account struct {
	Tenant string `json:"tenant"`
	Owner  string `json:"owner"`
}

func (a Account) valid() bool { return (pairing.Owner{Tenant: a.Tenant, User: a.Owner}).Valid() }

func (c *Client) Account(ctx context.Context, token string) (Account, error) {
	var account Account
	if err := c.post(ctx, token, "/owner/account", struct{}{}, &account); err != nil {
		return Account{}, err
	}
	if !account.valid() {
		return Account{}, ErrUnavailable
	}
	return account, nil
}

func (c *Client) checkAccount(ctx context.Context, token string, expected Account) error {
	if !expected.valid() {
		return ErrInput
	}
	actual, err := c.Account(ctx, token)
	if err != nil {
		return err
	}
	if actual != expected {
		return ErrDenied
	}
	return nil
}

type EnrollmentReview struct {
	Name        string    `json:"name"`
	Code        string    `json:"code"`
	Fingerprint string    `json:"fingerprint"`
	ExpiresAt   time.Time `json:"expires_at"`
	Account     Account   `json:"account"`
}

// Enrollment retains the device secret only in this local process. It cannot
// be manufactured by callers or moved between client configurations. Loss of
// this process is never permission to create or replace a device key.
type Enrollment struct {
	mu                                                      sync.Mutex
	client                                                  *Client
	account                                                 Account
	public                                                  ed25519.PublicKey
	name                                                    string
	start                                                   pairing.StartResult
	inspected, attemptedApproval, approved, attemptedFinish bool
}

func validName(name string) bool {
	if len(name) == 0 || len(name) > 64 || !utf8.ValidString(name) || strings.TrimSpace(name) != name {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func fingerprint(public ed25519.PublicKey) string {
	sum := sha256.Sum256(public)
	return strings.ToUpper(hex.EncodeToString(sum[:8]))
}

func fixedHex(value string, size int) bool {
	decoded, err := hex.DecodeString(value)
	return err == nil && len(value) == size*2 && len(decoded) == size && hex.EncodeToString(decoded) == value
}

func (c *Client) Begin(ctx context.Context, token string, expected Account, public ed25519.PublicKey, name string) (*Enrollment, error) {
	if len(public) != ed25519.PublicKeySize || !validName(name) {
		return nil, ErrInput
	}
	if err := c.checkAccount(ctx, token, expected); err != nil {
		return nil, err
	}
	var start pairing.StartResult
	err := c.post(ctx, token, "/owner/enrollment/begin", struct {
		PublicKey string `json:"public_key"`
		Name      string `json:"name"`
	}{hex.EncodeToString(public), name}, &start)
	if err != nil {
		return nil, ErrEnrollmentUncertain
	}
	// The coordinator persists enrollment expiry as Unix seconds; Begin's
	// response may still contain the source clock's fractional second. Use
	// that exact durable boundary for comparison with Inspect and local expiry.
	start.ExpiresAt = start.ExpiresAt.UTC().Truncate(time.Second)
	now := c.now()
	if !fixedHex(start.DeviceSecret, 32) || !fixedHex(start.Challenge, 32) || !codePattern.MatchString(start.UserCode) ||
		start.Fingerprint != fingerprint(public) || !now.Before(start.ExpiresAt) || start.ExpiresAt.After(now.Add(pairing.PairingTTL)) {
		return nil, ErrEnrollmentUncertain
	}
	return &Enrollment{client: c, account: expected, public: bytes.Clone(public), name: name, start: start}, nil
}

func (c *Client) Inspect(ctx context.Context, token string, e *Enrollment) (EnrollmentReview, error) {
	if c == nil || e == nil {
		return EnrollmentReview{}, ErrInput
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.client != c || e.attemptedApproval || !c.now().Before(e.start.ExpiresAt) {
		return EnrollmentReview{}, ErrDenied
	}
	var preview struct {
		Name        string    `json:"name"`
		Fingerprint string    `json:"fingerprint"`
		ExpiresAt   time.Time `json:"expires_at"`
	}
	if err := c.post(ctx, token, "/owner/enrollment/inspect", struct {
		Code string `json:"code"`
	}{e.start.UserCode}, &preview); err != nil {
		return EnrollmentReview{}, err
	}
	if preview.Name != e.name || preview.Fingerprint != fingerprint(e.public) || !preview.ExpiresAt.Equal(e.start.ExpiresAt) {
		return EnrollmentReview{}, ErrDenied
	}
	e.inspected = true
	return EnrollmentReview{Name: preview.Name, Code: e.start.UserCode, Fingerprint: preview.Fingerprint,
		ExpiresAt: preview.ExpiresAt, Account: e.account}, nil
}

type EnrollmentConsent struct {
	Code            string
	Fingerprint     string
	Acknowledgement string
}

// Approve requires the caller to deliver an explicit local review. This API
// checks exact correlation; it cannot prove that a human supplied the values.
func (c *Client) Approve(ctx context.Context, token string, e *Enrollment, consent EnrollmentConsent) error {
	if c == nil || e == nil {
		return ErrInput
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.client != c || !e.inspected || e.attemptedApproval || !c.now().Before(e.start.ExpiresAt) ||
		consent.Code != e.start.UserCode || consent.Fingerprint != fingerprint(e.public) || consent.Acknowledgement != EnrollmentAcknowledgement {
		return ErrConsent
	}
	e.attemptedApproval = true
	var output struct {
		Approved bool `json:"approved"`
	}
	err := c.post(ctx, token, "/owner/enrollment/approve", struct {
		Code            string `json:"code"`
		Fingerprint     string `json:"fingerprint"`
		Acknowledgement string `json:"acknowledgement"`
	}{consent.Code, consent.Fingerprint, consent.Acknowledgement}, &output)
	if err != nil || !output.Approved {
		return ErrEnrollmentUncertain
	}
	e.approved = true
	return nil
}

// DeviceReceipt is exactly the runtime's finish/reconcile response. Preserve
// this object in an exclusive protected file for the trusted device profile.
type DeviceReceipt struct {
	DeviceID    string `json:"device_id"`
	Tenant      string `json:"tenant"`
	Owner       string `json:"owner"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	PublicKey   string `json:"public_key"`
}

func (d DeviceReceipt) matches(account Account, public ed25519.PublicKey) bool {
	return deviceIDPattern.MatchString(d.DeviceID) && d.Tenant == account.Tenant && d.Owner == account.Owner &&
		validName(d.Name) && d.PublicKey == hex.EncodeToString(public) && d.Fingerprint == fingerprint(public)
}

func (c *Client) Finish(ctx context.Context, token string, e *Enrollment, key crypto.Signer) (DeviceReceipt, error) {
	if c == nil || e == nil || key == nil {
		return DeviceReceipt{}, ErrInput
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	public, ok := key.Public().(ed25519.PublicKey)
	if e.client != c || !e.approved || e.attemptedFinish || !ok || !bytes.Equal(public, e.public) || !c.now().Before(e.start.ExpiresAt) {
		return DeviceReceipt{}, ErrDenied
	}
	e.attemptedFinish = true
	proof, err := pairing.EnrollmentProofWithKey(key, e.start.DeviceSecret, e.start.Challenge)
	if err != nil {
		return DeviceReceipt{}, ErrDenied
	}
	var result DeviceReceipt
	err = c.post(ctx, token, "/owner/enrollment/finish", struct {
		DeviceSecret string `json:"device_secret"`
		Signature    string `json:"signature"`
	}{e.start.DeviceSecret, hex.EncodeToString(proof)}, &result)
	if err != nil || !result.matches(e.account, e.public) || result.Name != e.name {
		return DeviceReceipt{}, ErrEnrollmentUncertain
	}
	e.start.DeviceSecret, e.start.Challenge = "", ""
	return result, nil
}

// Reconcile performs no signing, initialization, or implicit retry of Finish.
// The service must return an active device owned by this freshly checked account
// and matching the complete locally pinned public key.
func (c *Client) Reconcile(ctx context.Context, token string, account Account, public ed25519.PublicKey) (DeviceReceipt, error) {
	if len(public) != ed25519.PublicKeySize {
		return DeviceReceipt{}, ErrInput
	}
	if err := c.checkAccount(ctx, token, account); err != nil {
		return DeviceReceipt{}, err
	}
	var result DeviceReceipt
	if err := c.post(ctx, token, "/owner/enrollment/reconcile", struct {
		PublicKey string `json:"public_key"`
	}{hex.EncodeToString(public)}, &result); err != nil {
		return DeviceReceipt{}, err
	}
	if !result.matches(account, public) {
		return DeviceReceipt{}, ErrDenied
	}
	return result, nil
}

// RevokeDevice is an explicit owner-management action. It rechecks the account
// immediately before the request and has no reenrollment, key, or retry path.
func (c *Client) RevokeDevice(ctx context.Context, token string, account Account, deviceID, acknowledgement string) error {
	if !deviceIDPattern.MatchString(deviceID) || acknowledgement != RevocationAcknowledgement {
		return ErrConsent
	}
	if err := c.checkAccount(ctx, token, account); err != nil {
		return err
	}
	var result struct {
		Revoked bool `json:"revoked"`
	}
	err := c.post(ctx, token, "/owner/devices/revoke", struct {
		DeviceID        string `json:"device_id"`
		Acknowledgement string `json:"acknowledgement"`
	}{deviceID, acknowledgement}, &result)
	if err != nil || !result.Revoked {
		return ErrRevocationUncertain
	}
	return nil
}
