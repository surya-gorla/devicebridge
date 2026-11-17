package pairing

import (
	"context"
	"strings"
	"time"
)

// TokenVerifier is the ONLY source of authenticated account identity for
// external callers. An adapter must authenticate the IdP's assertion (signed
// JWT or authenticated HTTPS introspection), issuer, audience, token lifetime
// and account status before returning claims.
// Never derive VerifiedOwner from a device payload or user-supplied tenant.
type TokenVerifier interface {
	VerifyAccessToken(context.Context, string) (AccessClaims, error)
}
type AccessClaims struct {
	Owner     Owner
	Issuer    string
	Audience  string
	ExpiresAt time.Time
	NotBefore time.Time
	Scopes    []string
	TokenID   string
	ClientID  string
}
type TokenRequirements struct {
	Issuer   string
	Audience string
}

// VerifiedOwner's fields are deliberately unexported. It may only be
// constructed by AuthorizeOwner after a trusted external token verifier
// returns claims. No network handler should accept Owner directly.
type VerifiedOwner struct {
	owner     Owner
	canList   bool
	canRead   bool
	canManage bool
	valid     bool
	expiresAt time.Time
	notBefore time.Time
}

// permitted rechecks the account's verified lifetime at each management
// action. An earlier valid login must not grant permanent device access.
func (p VerifiedOwner) permitted(scope string, now time.Time) bool {
	if !p.valid || !now.Before(p.expiresAt) ||
		(!p.notBefore.IsZero() && now.Before(p.notBefore)) {
		return false
	}
	switch scope {
	case "devices:list":
		return p.canList
	case "files:read":
		return p.canRead
	case "devices:manage":
		return p.canManage
	default:
		return false
	}
}

// HasScope rechecks the signed principal's lifetime, not merely its original login.
// The opaque principal cannot be forged from a request body or tool arguments.
func (p VerifiedOwner) HasScope(scope string, now time.Time) bool {
	return p.permitted(scope, now)
}

// RestrictScopes can only remove authority from an already verified principal.
func (p VerifiedOwner) RestrictScopes(scopes ...string) VerifiedOwner {
	var list, read, manage bool
	for _, scope := range scopes {
		switch scope {
		case "devices:list":
			list = true
		case "files:read":
			read = true
		case "devices:manage":
			manage = true
		}
	}
	p.canList = p.canList && list
	p.canRead = p.canRead && read
	p.canManage = p.canManage && manage
	if !p.canList && !p.canRead && !p.canManage {
		return VerifiedOwner{}
	}
	return p
}

func (p VerifiedOwner) Owner() Owner {
	if !p.valid {
		return Owner{}
	}
	return p.owner
}
func AuthorizeOwner(ctx context.Context, token string, verifier TokenVerifier, requirements TokenRequirements, now time.Time) (VerifiedOwner, error) {
	var result VerifiedOwner
	if verifier == nil || len(token) < 8 || len(token) > 8192 ||
		strings.TrimSpace(token) != token ||
		strings.ContainsAny(token, "\r\n\x00") ||
		requirements.Issuer == "" || requirements.Audience == "" {
		return result, ErrDenied
	}
	claims, err := verifier.VerifyAccessToken(ctx, token)
	if err != nil {
		return result, ErrDenied
	}
	if !claims.Owner.Valid() || claims.Issuer != requirements.Issuer ||
		claims.Audience != requirements.Audience ||
		claims.ExpiresAt.IsZero() || !now.Before(claims.ExpiresAt) ||
		(!claims.NotBefore.IsZero() && now.Before(claims.NotBefore)) {
		return result, ErrDenied
	}
	result.owner = claims.Owner
	result.valid = true
	result.expiresAt = claims.ExpiresAt
	result.notBefore = claims.NotBefore
	for _, scope := range claims.Scopes {
		switch scope {
		case "devices:list":
			result.canList = true
		case "files:read":
			result.canRead = true
		case "devices:manage":
			result.canManage = true
		}
	}
	if !result.canList && !result.canManage && !result.canRead {
		return VerifiedOwner{}, ErrDenied
	}
	return result, nil
}
func (c *Coordinator) Inspect(principal VerifiedOwner, code string) (Preview, error) {
	if !principal.permitted("devices:manage", c.now()) {
		return Preview{}, ErrDenied
	}
	return c.inspect(principal.owner, code)
}
func (c *Coordinator) Approve(principal VerifiedOwner, code, fingerprint string) error {
	if !principal.permitted("devices:manage", c.now()) {
		return ErrDenied
	}
	return c.approve(principal.owner, code, fingerprint)
}
func (c *Coordinator) Revoke(principal VerifiedOwner, deviceID string) error {
	if !principal.permitted("devices:manage", c.now()) {
		return ErrDenied
	}
	return c.revoke(principal.owner, deviceID)
}
func (c *Coordinator) ListDevices(principal VerifiedOwner) ([]Device, error) {
	if !principal.permitted("devices:list", c.now()) {
		return nil, ErrDenied
	}
	return c.listDevices(principal.owner)
}
func (c *Coordinator) DeviceForOwner(principal VerifiedOwner, deviceID string) (Device, error) {
	if !principal.permitted("devices:list", c.now()) {
		return Device{}, ErrDenied
	}
	return c.deviceForOwner(principal.owner, deviceID)
}

// DeviceForWorkspaceRead enforces a separate files:read scope, not the
// devices:list or devices:manage permissions. A caller with files:read can
// access only its own registered device, without gaining device enumeration.
// The device also independently requires a signed, one-use path-specific
// owner grant before any file operation.
func (c *Coordinator) DeviceForWorkspaceRead(principal VerifiedOwner, deviceID string) (Device, error) {
	if !principal.permitted("files:read", c.now()) {
		return Device{}, ErrDenied
	}
	return c.deviceForOwner(principal.owner, deviceID)
}

// Caller identity is intentionally gated behind an external token verifier.
// Choosing and configuring an IdP remains a separate launch gate.
