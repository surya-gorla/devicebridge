// Package opcontract provides a bounded, canonical request fingerprint for
// durable DeviceBridge operation IDs and credit reservations.
//
// A fingerprint is NOT a signature, authentication, a grant verification, or
// permission to access a computer. Inputs must come from independently verified
// owner/device/workspace context and an approved, signed operation grant.
package opcontract

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"path"
	"regexp"
	"strings"
	"unicode/utf8"
)

var ErrInvalid = errors.New("invalid canonical operation request")

const (
	MaxPathBytes     = 512
	MaxApprovalBytes = 4096
	fingerprintV1    = "devicebridge:operation-fingerprint:v1"
)

var (
	idPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	devicePattern = regexp.MustCompile(`^dev_[a-f0-9]{32}$`)
	jwtPart       = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
)

// Request describes ONE already authenticated account/device/workspace and
// ONE separately owner-authorized read-only operation. The approval is hashed
// rather than placed in a stored fingerprint or logged. The caller must still
// verify its signature, expiry, one-use status and bound operation on device.
// ID, request timestamps and retry numbers are deliberately excluded: they
// are transport/ledger keys, not part of the operation's identity.
type Request struct {
	Tenant    string
	Owner     string
	Device    string
	Workspace string
	Operation string // "read" or "list", consistent with opauth and demorpc
	Path      string // canonical slash-separated workspace-relative path
	Approval  string // signed owner JWT, NOT an OAuth access token
}

func validPath(op, name string) bool {
	if len(name) == 0 || len(name) > MaxPathBytes || !utf8.ValidString(name) ||
		path.IsAbs(name) || path.Clean(name) != name ||
		name == ".." || strings.HasPrefix(name, "../") ||
		(op == "read" && name == ".") {
		return false
	}
	for _, r := range name {
		if r == '\\' || r == ':' || r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validApproval(raw string) bool {
	if len(raw) < 32 || len(raw) > MaxApprovalBytes {
		return false
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if !jwtPart.MatchString(part) {
			return false
		}
	}
	return true
}

// ValidateIntent checks the bounded operation's syntax without an approval.
// It does not authenticate the account, device, workspace or owner consent.
func (r Request) ValidateIntent() error {
	if !idPattern.MatchString(r.Tenant) || !idPattern.MatchString(r.Owner) ||
		!devicePattern.MatchString(r.Device) || !idPattern.MatchString(r.Workspace) ||
		(r.Operation != "read" && r.Operation != "list") ||
		!validPath(r.Operation, r.Path) {
		return ErrInvalid
	}
	return nil
}

func (r Request) Validate() error {
	if r.ValidateIntent() != nil || !validApproval(r.Approval) {
		return ErrInvalid
	}
	return nil
}

// writePart prevents ambiguity between adjacent fields. The domain is also
// length-prefixed to ensure a future version cannot silently collide with v1.
func writePart(h hash.Hash, s string) {
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(s)))
	_, _ = h.Write(length[:])
	_, _ = h.Write([]byte(s))
}

// Fingerprint returns exactly 64 lowercase hex characters of SHA-256.
// Never publish, store or log the raw Approval token; it is replaced by its
// SHA-256 digest inside this already domain-separated fingerprint.
func (r Request) Fingerprint() (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	approvalHash := sha256.Sum256([]byte(r.Approval))
	h := sha256.New()
	for _, field := range []string{
		fingerprintV1, r.Tenant, r.Owner, r.Device, r.Workspace,
		r.Operation, r.Path, hex.EncodeToString(approvalHash[:]),
	} {
		writePart(h, field)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
