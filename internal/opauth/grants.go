// Package opauth provides signed, one-use operation grants for a SYNTHETIC
// DeviceBridge test device. Cryptography and JWT handling use maintained Go
// libraries, not a custom signature scheme.
//
// The signer must run in a separately trusted owner-approval component.
// This package is NOT OAuth, device enrollment, consent UI, encrypted key
// storage, persistent replay protection, or production remote access.
package opauth

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	Purpose       = "devicebridge-synthetic-operation-v1"
	IssuerName    = "devicebridge-owner-approval-demo-v1"
	MaxGrantAge   = 60 * time.Second
	maxTokenBytes = 4096
	maxReplayIDs  = 4096
	maxPathBytes  = 512
)

var (
	ErrDenied      = errors.New("operation not authorized")
	ErrReplay      = errors.New("operation grant already used")
	ErrRevoked     = errors.New("owner approval revoked")
	ErrFull        = errors.New("replay cache full; operation refused")
	idPattern      = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,63}$")
	grantIDPattern = regexp.MustCompile("^[0-9a-f]{32}$")
)

// Identity identifies one exact tenant, owner, device and approved workspace.
// Production must obtain this from verified enrollment, not broker-supplied data.
type Identity struct {
	Tenant, Owner, Device, Workspace string
}

func (i Identity) Valid() bool {
	return idPattern.MatchString(i.Tenant) &&
		idPattern.MatchString(i.Owner) &&
		idPattern.MatchString(i.Device) &&
		idPattern.MatchString(i.Workspace)
}

func validAction(operation, filePath string) bool {
	if operation != "read" && operation != "list" {
		return false
	}
	if filePath == "" || len(filePath) > maxPathBytes ||
		strings.ContainsAny(filePath, "\\\x00\r\n:") ||
		path.IsAbs(filePath) || path.Clean(filePath) != filePath ||
		filePath == ".." || strings.HasPrefix(filePath, "../") {
		return false
	}
	return operation != "read" || filePath != "."
}

// Claims bind every grant to an exact operation, path and trust boundary.
type Claims struct {
	jwt.RegisteredClaims
	Purpose   string `json:"purpose"`
	Tenant    string `json:"tenant"`
	Owner     string `json:"owner"`
	Device    string `json:"device"`
	Workspace string `json:"workspace"`
	Operation string `json:"operation"`
	Path      string `json:"path"`
}

func audience(device string) string { return "devicebridge:synthetic-device:" + device }
func subject(i Identity) string     { return "tenant/" + i.Tenant + "/owner/" + i.Owner }

// Signer holds an owner signing handle, and MUST NOT live inside the broker.
// Only a separately owner-approved process should call Issue.
type Signer struct {
	key      crypto.Signer
	identity Identity
}

func NewSigner(private ed25519.PrivateKey, identity Identity) (*Signer, error) {
	if !identity.Valid() || len(private) != ed25519.PrivateKeySize {
		return nil, errors.New("valid owner identity and Ed25519 private key required")
	}
	return &Signer{key: append(ed25519.PrivateKey(nil), private...), identity: identity}, nil
}

// NewSignerWithKey keeps protected owner keys behind a signing handle.
// The handle belongs to the owner-approval process, never the network broker.
func NewSignerWithKey(key crypto.Signer, identity Identity) (*Signer, error) {
	if key == nil || !identity.Valid() {
		return nil, ErrDenied
	}
	public, ok := key.Public().(ed25519.PublicKey)
	if !ok || len(public) != ed25519.PublicKeySize {
		return nil, ErrDenied
	}
	return &Signer{key: key, identity: identity}, nil
}

func (s *Signer) Issue(op, filePath string, now time.Time, ttl time.Duration) (string, error) {
	if s == nil || s.key == nil || !validAction(op, filePath) || ttl < time.Second || ttl > MaxGrantAge || ttl%time.Second != 0 {
		return "", ErrDenied
	}
	now = now.UTC().Truncate(time.Second)
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	claim := Claims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer: IssuerName, Subject: subject(s.identity),
			Audience:  jwt.ClaimStrings{audience(s.identity.Device)},
			ExpiresAt: jwt.NewNumericDate(now.Add(ttl)),
			IssuedAt:  jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now),
			ID: hex.EncodeToString(nonce[:]),
		},
		Purpose: Purpose, Tenant: s.identity.Tenant, Owner: s.identity.Owner,
		Device: s.identity.Device, Workspace: s.identity.Workspace,
		Operation: op, Path: filePath,
	}
	token := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claim)
	token.Header["typ"] = "devicebridge-operation+jwt"
	signed, err := token.SignedString(s.key)
	if err != nil {
		return "", err
	}
	if len(signed) > maxTokenBytes {
		return "", ErrDenied
	}
	return signed, nil
}

// Verifier is pinned to a previously enrolled owner public key. It denies
// invalid, expired, revoked and repeated grants BEFORE file access.
// Its replay cache and revocation flag are only in memory: a restart resets
// both, making this unsuitable for production without durable state.
type Verifier struct {
	ownerKey ed25519.PublicKey
	identity Identity
	now      func() time.Time
	mu       sync.Mutex
	revoked  bool
	used     map[string]time.Time
	durable  *BoltReplayStore
}

func NewVerifier(ownerPublicKey ed25519.PublicKey, identity Identity, clock func() time.Time) (*Verifier, error) {
	if len(ownerPublicKey) != ed25519.PublicKeySize || !identity.Valid() {
		return nil, errors.New("valid enrolled owner public key and device identity required")
	}
	if clock == nil {
		clock = time.Now
	}
	return &Verifier{
		ownerKey: append(ed25519.PublicKey(nil), ownerPublicKey...),
		identity: identity, now: clock, used: make(map[string]time.Time),
	}, nil
}

// NewDurableVerifier refuses a mismatched permission database. Unlike the
// memory-only test constructor, this verifier commits used grants to disk
// before permitting a device operation.
func NewDurableVerifier(ownerPublicKey ed25519.PublicKey, identity Identity, clock func() time.Time, store *BoltReplayStore) (*Verifier, error) {
	if store == nil || !store.Matches(ownerPublicKey, identity) {
		return nil, ErrStateMismatch
	}
	verifier, err := NewVerifier(ownerPublicKey, identity, clock)
	if err != nil {
		return nil, err
	}
	if _, _, err := store.State(); err != nil {
		return nil, ErrStateFailed
	}
	verifier.durable = store
	return verifier, nil
}

// MatchesDurableIdentity ensures a connected synthetic device's per-operation
// verifier is pinned to the same tenant/owner/device/workspace as its
// enrollment. A generic signed grant cannot silently change the device.
func (v *Verifier) MatchesDurableIdentity(identity Identity) bool {
	return v != nil && v.durable != nil && v.identity == identity &&
		v.durable.Matches(v.ownerKey, identity)
}

// HasDurableState tells device code whether the verifier reserves permissions
// synchronously on disk. A memory-only verifier is valid ONLY in isolated
// unit tests and must never authorize an outbound-connected device.
func (v *Verifier) HasDurableState() bool {
	return v != nil && v.durable != nil
}

// CheckDurableState is a live readiness check, not permission to execute.
// It neither consumes a grant nor creates, repairs or reveals replay state.
func (v *Verifier) CheckDurableState() error {
	if v == nil || v.durable == nil {
		return ErrStateFailed
	}
	_, revoked, err := v.durable.State()
	if err != nil {
		return ErrStateFailed
	}
	if revoked {
		return ErrRevoked
	}
	return nil
}

// Revoke permanently commits revocation if this verifier has a durable
// backing database. Callers must check errors and fail closed.
func (v *Verifier) Revoke() error {
	if v.durable != nil {
		return v.durable.Revoke()
	}
	v.mu.Lock()
	v.revoked = true
	v.mu.Unlock()
	return nil
}

// VerifyAndConsume atomically reserves a signed one-use grant. Even an
// unsuccessful file action consumes it, preventing a duplicate execution.
// A successful verification does not substitute for independent OS path checks.
func (v *Verifier) VerifyAndConsume(encoded, operation, filePath string) error {
	if len(encoded) == 0 || len(encoded) > maxTokenBytes || !validAction(operation, filePath) {
		return ErrDenied
	}
	if v.durable == nil {
		v.mu.Lock()
		revoked := v.revoked
		v.mu.Unlock()
		if revoked {
			return ErrRevoked
		}
	}

	now := v.now().UTC()
	claims := new(Claims)
	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{jwt.SigningMethodEdDSA.Alg()}),
		jwt.WithIssuer(IssuerName),
		jwt.WithAudience(audience(v.identity.Device)),
		jwt.WithExpirationRequired(),
		jwt.WithNotBeforeRequired(),
		jwt.WithIssuedAt(),
		jwt.WithTimeFunc(func() time.Time { return now }),
		jwt.WithStrictDecoding(),
	)
	token, err := parser.ParseWithClaims(encoded, claims, func(t *jwt.Token) (any, error) {
		if t.Header["typ"] != "devicebridge-operation+jwt" {
			return nil, ErrDenied
		}
		return v.ownerKey, nil
	})
	if err != nil || token == nil || !token.Valid {
		return ErrDenied
	}
	if claims.Purpose != Purpose || claims.Tenant != v.identity.Tenant ||
		claims.Owner != v.identity.Owner || claims.Device != v.identity.Device ||
		claims.Workspace != v.identity.Workspace || claims.Subject != subject(v.identity) ||
		len(claims.Audience) != 1 || claims.Audience[0] != audience(v.identity.Device) ||
		claims.Operation != operation || claims.Path != filePath ||
		!grantIDPattern.MatchString(claims.ID) ||
		claims.ExpiresAt == nil || claims.IssuedAt == nil || claims.NotBefore == nil {
		return ErrDenied
	}
	issued, nbf, expiry := claims.IssuedAt.Time, claims.NotBefore.Time, claims.ExpiresAt.Time
	if !nbf.Equal(issued) || !expiry.After(issued) ||
		expiry.Sub(issued) > MaxGrantAge || now.Before(issued) || !now.Before(expiry) {
		return ErrDenied
	}
	if v.durable != nil {
		// bbolt performs the replay/revocation check and durable reservation
		// within one transaction before any file operation is attempted.
		return v.durable.Consume(claims.ID, expiry, now)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.revoked {
		return ErrRevoked
	}
	for id, exp := range v.used {
		if !now.Before(exp) {
			delete(v.used, id)
		}
	}
	if _, exists := v.used[claims.ID]; exists {
		return ErrReplay
	}
	if len(v.used) >= maxReplayIDs {
		return ErrFull
	}
	v.used[claims.ID] = expiry
	return nil
}

func (v *Verifier) Inspect() (int, bool) {
	if v.durable != nil {
		n, revoked, err := v.durable.State()
		if err != nil {
			return 0, true
		}
		return n, revoked
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.used), v.revoked
}
