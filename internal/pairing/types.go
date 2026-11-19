// Package pairing implements a durable, provider-independent pairing state
// machine for LOCAL SYNTHETIC tests. It is NOT a production authentication
// server. An externally verified, authenticated human owner must separately
// authorize the presented user code and physical device fingerprint.
//
// No bearer-only claim can complete pairing: the device must prove it
// possesses the Ed25519 private key matching the pending public key.
package pairing

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

var (
	ErrDenied      = errors.New("device pairing denied")
	ErrPending     = errors.New("owner approval pending")
	ErrExpired     = errors.New("device pairing expired")
	ErrRateLimited = errors.New("too many device pairing attempts")
	ErrConflict    = errors.New("device key or pairing session already used")
	ErrRevoked     = errors.New("device enrollment revoked")
	ErrStorage     = errors.New("device pairing state unavailable")
)

const (
	PairingTTL          = 5 * time.Minute
	ChallengeTTL        = 30 * time.Second
	RateWindow          = 5 * time.Minute
	MaxAttemptsPerOwner = 10
	MaxPending          = 128
	MaxDevicesPerOwner  = 32
)

type Owner struct {
	Tenant string `json:"tenant"`
	User   string `json:"user"`
}

// Production MUST construct Owner exclusively from a verified IdP access token
// on a trusted server route, never from an HTTP request body or device input.
func (o Owner) Valid() bool { return validID(o.Tenant) && validID(o.User) }
func validID(id string) bool {
	if len(id) < 1 || len(id) > 64 {
		return false
	}
	for i, r := range id {
		if i == 0 {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
				return false
			}
			continue
		}
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
func validName(name string) bool {
	if name == "" || len(name) > 64 || !utf8.ValidString(name) ||
		strings.TrimSpace(name) != name {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

type StartResult struct {
	DeviceSecret string    `json:"device_secret"` // never displayed to owner
	UserCode     string    `json:"user_code"`     // displayed on device
	Fingerprint  string    `json:"fingerprint"`   // displayed on both surfaces
	Challenge    string    `json:"challenge"`     // server-generated proof nonce
	ExpiresAt    time.Time `json:"expires_at"`
}
type Device struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Owner       Owner     `json:"owner"`
	Fingerprint string    `json:"fingerprint"`
	PublicKey   []byte    `json:"public_key"`
	EnrolledAt  time.Time `json:"enrolled_at"`
	Revoked     bool      `json:"revoked"`
}

func fingerprint(pub ed25519.PublicKey) string {
	hash := sha256.Sum256(pub)
	return strings.ToUpper(hex.EncodeToString(hash[:8]))
}
func randomSecret() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
func randomCode() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	value := base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b[:])
	// 12 Crockford-ish base32 characters = 60 bits. Never derive from time.
	v := value[:12]
	return v[:4] + "-" + v[4:8] + "-" + v[8:], nil
}
func hashString(s string) []byte {
	digest := sha256.Sum256([]byte(s))
	return digest[:]
}

const (
	enrollmentDomain = "devicebridge:synthetic-enrollment-proof:v1:"
	connectionDomain = "devicebridge:synthetic-connection-proof:v1:"
)

// EnrollmentProof makes the device prove possession of the private key.
// A public user code, stolen device secret or the broker alone cannot sign.
func EnrollmentProof(private ed25519.PrivateKey, deviceSecret, challenge string) ([]byte, error) {
	if len(private) != ed25519.PrivateKeySize {
		return nil, ErrDenied
	}
	return EnrollmentProofWithKey(private, deviceSecret, challenge)
}

func EnrollmentProofWithKey(key crypto.Signer, deviceSecret, challenge string) ([]byte, error) {
	if len(deviceSecret) != 64 || len(challenge) != 64 {
		return nil, ErrDenied
	}
	return signProof(key, hashString(enrollmentDomain+deviceSecret+":"+challenge))
}
func ConnectionProof(private ed25519.PrivateKey, deviceID, challenge string) ([]byte, error) {
	if len(private) != ed25519.PrivateKeySize {
		return nil, ErrDenied
	}
	return ConnectionProofWithKey(private, deviceID, challenge)
}

func ConnectionProofWithKey(key crypto.Signer, deviceID, challenge string) ([]byte, error) {
	if !validDeviceID(deviceID) || len(challenge) != 64 {
		return nil, ErrDenied
	}
	return signProof(key, hashString(connectionDomain+deviceID+":"+challenge))
}

func signProof(key crypto.Signer, message []byte) ([]byte, error) {
	if key == nil {
		return nil, ErrDenied
	}
	public, ok := key.Public().(ed25519.PublicKey)
	if !ok || len(public) != ed25519.PublicKeySize {
		return nil, ErrDenied
	}
	signature, err := key.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil || len(signature) != ed25519.SignatureSize || !ed25519.Verify(public, message, signature) {
		return nil, ErrDenied
	}
	return signature, nil
}
func validDeviceID(id string) bool {
	return len(id) == 36 && strings.HasPrefix(id, "dev_") && validHex(id[4:])
}
func validHex(value string) bool {
	if _, err := hex.DecodeString(value); err != nil {
		return false
	}
	return len(value) > 0
}
