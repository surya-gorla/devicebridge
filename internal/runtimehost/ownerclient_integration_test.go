package runtimehost

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/surya-gorla/devicebridge/internal/operationlog"
	"github.com/surya-gorla/devicebridge/internal/ownerclient"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

func runtimeOwnerClient(t *testing.T, h *runtimeIntegration) *ownerclient.Client {
	t.Helper()
	roots, err := loadRoots(h.cfg.TLS.RootsFile)
	if err != nil {
		t.Fatal(err)
	}
	client, err := ownerclient.New(ownerclient.Config{ResourceID: h.cfg.ResourceID(), Roots: roots})
	if err != nil {
		t.Fatal("owner-local client rejected its explicit private runtime")
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// The caller supplies this programmatic review for a disposable account. The
// values exercise exact correlation and acknowledgement, not human attendance.
func newOwnerClientRuntime(t *testing.T) (*runtimeIntegration, *ownerclient.Client) {
	t.Helper()
	var client *ownerclient.Client
	h := newRuntimeIntegration(t, func(t *testing.T, h *runtimeIntegration, tenant, owner string) {
		client = runtimeOwnerClient(t, h)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		account, err := client.Account(ctx, h.ownerToken)
		if err != nil || account.Tenant != tenant || account.Owner != owner {
			t.Fatal("owner client did not preserve the verified account")
		}
		public := h.keys.device.Public().(ed25519.PublicKey)
		beginAt := time.Now()
		enrollment, err := client.Begin(ctx, h.ownerToken, account, public, "Owner-client runtime fixture")
		if err != nil {
			t.Fatal("owner client could not begin account-bound enrollment")
		}
		before := h.provider.calls.Load()
		if err := client.Approve(ctx, h.ownerToken, enrollment, ownerclient.EnrollmentConsent{}); !errors.Is(err, ownerclient.ErrConsent) || h.provider.calls.Load() != before {
			t.Fatal("owner client skipped the required local review")
		}
		review, err := client.Inspect(ctx, h.ownerToken, enrollment)
		if err != nil || review.Account != account || review.ExpiresAt.Nanosecond() != 0 ||
			!time.Now().Before(review.ExpiresAt) || review.ExpiresAt.After(time.Now().Add(pairing.PairingTTL)) ||
			review.ExpiresAt.Before(beginAt) {
			t.Fatal("owner review lost the exact bounded coordinator expiry")
		}
		// Compare the actual service's persisted expiry; no client/server test
		// clock hook or tolerance is added. The shared client unit test also
		// denies approval exactly at this boundary before any network request.
		var stored struct {
			ExpiresAt time.Time `json:"expires_at"`
		}
		if h.post(t, "/owner/enrollment/inspect", h.ownerToken, map[string]string{"code": review.Code}, &stored) != http.StatusOK || !review.ExpiresAt.Equal(stored.ExpiresAt) {
			t.Fatal("owner review expiry differs from durable enrollment expiry")
		}
		consent := ownerclient.EnrollmentConsent{Code: review.Code, Fingerprint: review.Fingerprint, Acknowledgement: ownerclient.EnrollmentAcknowledgement}
		wrong := consent
		wrong.Code += "X"
		before = h.provider.calls.Load()
		if err := client.Approve(ctx, h.ownerToken, enrollment, wrong); !errors.Is(err, ownerclient.ErrConsent) || h.provider.calls.Load() != before {
			t.Fatal("mismatched owner review reached enrollment approval")
		}
		if err := client.Approve(ctx, h.ownerToken, enrollment, consent); err != nil {
			t.Fatal("explicit owner-client fixture approval failed")
		}
		receipt, err := client.Finish(ctx, h.ownerToken, enrollment, h.keys.device)
		if err != nil {
			t.Fatal("owner client could not complete same-key enrollment")
		}
		reconciled, err := client.Reconcile(ctx, h.ownerToken, account, public)
		if err != nil || reconciled != receipt {
			t.Fatal("owner client could not reconcile the exact existing device key")
		}
		h.enrolled = enrollmentRecord{DeviceID: receipt.DeviceID, Tenant: receipt.Tenant, Owner: receipt.Owner,
			Name: receipt.Name, Fingerprint: receipt.Fingerprint, PublicKey: receipt.PublicKey}
		data, err := json.Marshal(receipt)
		if err != nil {
			t.Fatal("owner receipt could not be encoded")
		}
		integrationOwnerFile(t, filepath.Join(h.profile, "enrollment.json"), data)
	})
	return h, client
}

func ownerSubmit(t *testing.T, client *ownerclient.Client, token string, request ownerclient.SubmitRequest) (ownerclient.Result, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	return client.Submit(ctx, token, request)
}

func ownerStatus(t *testing.T, client *ownerclient.Client, token, device, operation string) (operationlog.Status, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	return client.Status(ctx, token, device, operation)
}

func ownerRequest(t *testing.T, h *runtimeIntegration) ownerclient.SubmitRequest {
	t.Helper()
	return ownerclient.SubmitRequest{OperationID: integrationID(t), Identity: h.identity,
		OwnerPublicKey: h.keys.owner.Public().(ed25519.PublicKey), Operation: "read", Path: "hello.txt", Approval: h.grant(t, "read", "hello.txt")}
}

func ownerRead(t *testing.T, result ownerclient.Result, err error, operation string) {
	t.Helper()
	if err != nil || result.Duplicate || result.Operation == nil || result.Operation.ID != operation || result.Operation.State != operationlog.Completed ||
		result.Content == nil || *result.Content != "Hello from a synthetic DeviceBridge computer.\n" || result.Bytes == nil || *result.Bytes != 46 {
		t.Fatal("owner client did not receive its committed approved fixture operation")
	}
}

func TestOwnerClientThroughPrivateRuntimeEnrollmentOperationRecoveryAndRevocation(t *testing.T) {
	h, client := newOwnerClientRuntime(t)
	h.startDevice(t)
	request := ownerRequest(t, h)
	changed := request
	changed.Path = "different.txt"
	before := h.provider.calls.Load()
	if _, err := ownerSubmit(t, client, h.ownerToken, changed); !errors.Is(err, ownerclient.ErrDenied) || h.provider.calls.Load() != before {
		t.Fatal("owner client sent a request beyond the existing signed permission")
	}
	result, err := ownerSubmit(t, client, h.ownerToken, request)
	ownerRead(t, result, err, request.OperationID)
	data, _ := json.Marshal(result)
	integrationOwnerFile(t, filepath.Join(h.profile, "result.json"), data)
	duplicate, err := ownerSubmit(t, client, h.ownerToken, request)
	if err != nil || !duplicate.Duplicate || duplicate.Content != nil || duplicate.Bytes != nil || duplicate.Entries != nil ||
		duplicate.Operation == nil || duplicate.Operation.State != operationlog.Completed {
		t.Fatal("owner client duplicate disclosed content or claimed another execution")
	}
	status, err := ownerStatus(t, client, h.ownerToken, h.enrolled.DeviceID, request.OperationID)
	if err != nil || status.State != operationlog.Completed || status.ID != request.OperationID {
		t.Fatal("owner client could not recover durable metadata")
	}
	replay := request
	replay.OperationID = integrationID(t)
	if _, err := ownerSubmit(t, client, h.ownerToken, replay); err == nil {
		t.Fatal("owner client replayed a consumed grant under another operation ID")
	}
	status, err = ownerStatus(t, client, h.ownerToken, h.enrolled.DeviceID, replay.OperationID)
	if err != nil || status.State != operationlog.Failed || status.Reason != operationlog.DeviceRejected {
		t.Fatal("owner client could not distinguish the rejected replay from an unknown outcome")
	}
	// Each call creates its own SDK session. Provider recovery needs an
	// explicit Submit but does not require rebuilding the owner-local Client.
	next := ownerRequest(t, h)
	h.provider.up.Store(false)
	if _, err := ownerSubmit(t, client, h.ownerToken, next); err == nil {
		t.Fatal("owner client retained authorization while provider was unavailable")
	}
	h.provider.up.Store(true)
	result, err = ownerSubmit(t, client, h.ownerToken, next)
	ownerRead(t, result, err, next.OperationID)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	account := ownerclient.Account{Tenant: h.enrolled.Tenant, Owner: h.enrolled.Owner}
	before = h.provider.calls.Load()
	if err := client.RevokeDevice(ctx, h.ownerToken, account, h.enrolled.DeviceID, ""); !errors.Is(err, ownerclient.ErrConsent) || h.provider.calls.Load() != before {
		t.Fatal("owner client revoked a device without explicit acknowledgement")
	}
	if err := client.RevokeDevice(ctx, h.ownerToken, account, h.enrolled.DeviceID, ownerclient.RevocationAcknowledgement); err != nil {
		t.Fatal("owner client could not revoke its authenticated enrolled device")
	}
	integrationWait(t, func() bool { return !h.runtime.relay.IsConnected(h.enrolled.DeviceID) })
	if _, err := ownerStatus(t, client, h.ownerToken, h.enrolled.DeviceID, request.OperationID); err == nil {
		t.Fatal("owner client status bypassed current device revocation")
	}
	h.stopDevice(t)
	if h.consumed(t) != 2 {
		t.Fatal("owner client recovery, denials or revocation altered one-use accounting")
	}
}
