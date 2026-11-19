package ownerclient

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"unicode"

	"github.com/surya-gorla/devicebridge/internal/opauth"
	"github.com/surya-gorla/devicebridge/internal/opcontract"
)

const OperationRequestVersion = 1
const MaxOperationRequestBytes = 4096

// OperationRequest retains intent before approval or dispatch. It contains no
// token, grant, private key or result. It is not a signature or authority: the
// existing owner grant binds the operation scope, not this file or OperationID.
// Callers must not edit or replace the retained ID to recover an uncertain call.
type OperationRequest struct {
	Version        int    `json:"version"`
	OperationID    string `json:"operation_id"`
	ResourceID     string `json:"resource_id"`
	Tenant         string `json:"tenant"`
	Owner          string `json:"owner"`
	Device         string `json:"device"`
	Workspace      string `json:"workspace"`
	OwnerPublicKey string `json:"owner_public_key"`
	Operation      string `json:"operation"`
	Path           string `json:"path"`
}

// NewOperationRequest creates a random 128-bit recovery ID only at preparation.
// The caller must obtain account/device identity from verified enrollment, then
// retain the encoded request using exclusive protected output before approval.
func NewOperationRequest(resource string, identity opauth.Identity, public ed25519.PublicKey, operation, path string) (OperationRequest, error) {
	r := OperationRequest{Version: OperationRequestVersion, ResourceID: resource,
		Tenant: identity.Tenant, Owner: identity.Owner, Device: identity.Device, Workspace: identity.Workspace,
		OwnerPublicKey: hex.EncodeToString(public), Operation: operation, Path: path}
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return OperationRequest{}, ErrInput
	}
	r.OperationID = hex.EncodeToString(id[:])
	if r.Validate() != nil {
		return OperationRequest{}, ErrInput
	}
	return r, nil
}

func (r OperationRequest) Identity() opauth.Identity {
	return opauth.Identity{Tenant: r.Tenant, Owner: r.Owner, Device: r.Device, Workspace: r.Workspace}
}

func (r OperationRequest) Validate() error {
	if r.Version != OperationRequestVersion || !operationIDPattern.MatchString(r.OperationID) ||
		!fixedHex(r.OwnerPublicKey, ed25519.PublicKeySize) {
		return ErrInput
	}
	if _, err := parseResource(r.ResourceID); err != nil {
		return ErrInput
	}
	intent := opcontract.Request{Tenant: r.Tenant, Owner: r.Owner, Device: r.Device,
		Workspace: r.Workspace, Operation: r.Operation, Path: r.Path}
	if intent.ValidateIntent() != nil {
		return ErrInput
	}
	// Match the local review's display-safe policy, including bidi controls.
	for _, ch := range r.Path {
		if unicode.IsControl(ch) || unicode.Is(unicode.Cf, ch) {
			return ErrInput
		}
	}
	return nil
}

func (r OperationRequest) Encode() ([]byte, error) {
	if r.Validate() != nil {
		return nil, ErrInput
	}
	data, err := json.Marshal(r)
	if err != nil || len(data)+1 > MaxOperationRequestBytes {
		return nil, ErrInput
	}
	return append(data, '\n'), nil
}

// ParseOperationRequest rejects oversized, ambiguous and noncanonical schemas.
// It never accepts credentials in extra fields or fills a missing recovery ID.
func ParseOperationRequest(data []byte) (OperationRequest, error) {
	var r OperationRequest
	if strictJSON(data, &r, MaxOperationRequestBytes) != nil || r.Validate() != nil {
		return OperationRequest{}, ErrInput
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || len(fields) != 10 {
		return OperationRequest{}, ErrInput
	}
	for _, key := range []string{"version", "operation_id", "resource_id", "tenant", "owner", "device", "workspace", "owner_public_key", "operation", "path"} {
		if _, ok := fields[key]; !ok {
			return OperationRequest{}, ErrInput
		}
	}
	return r, nil
}

// Submission adds only a separately obtained existing grant. Signature, expiry,
// account, enrollment, durable replay and revocation checks remain in their
// existing client/service/device paths. A matching file is never permission.
func (r OperationRequest) Submission(resource, grant string) (SubmitRequest, error) {
	if r.Validate() != nil || resource != r.ResourceID {
		return SubmitRequest{}, ErrInput
	}
	public, _ := hex.DecodeString(r.OwnerPublicKey)
	return SubmitRequest{OperationID: r.OperationID, Identity: r.Identity(), OwnerPublicKey: ed25519.PublicKey(public),
		Operation: r.Operation, Path: r.Path, Approval: grant}, nil
}

// ParseDeviceReceipt accepts only the existing protected enrollment receipt.
// A receipt is historical evidence; preparation still reconciles it with the
// live authenticated service before using its account and device identity.
func ParseDeviceReceipt(data []byte) (DeviceReceipt, error) {
	var receipt DeviceReceipt
	if strictJSON(data, &receipt, maxManagementBytes) != nil || !fixedHex(receipt.PublicKey, ed25519.PublicKeySize) {
		return DeviceReceipt{}, ErrInput
	}
	public, _ := hex.DecodeString(receipt.PublicKey)
	account := Account{Tenant: receipt.Tenant, Owner: receipt.Owner}
	if !account.valid() || !receipt.matches(account, ed25519.PublicKey(public)) {
		return DeviceReceipt{}, ErrInput
	}
	return receipt, nil
}
