package runtimehost

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/coder/websocket/wsjson"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/operationlog"
	"github.com/surya-gorla/devicebridge/internal/ownerclient"
)

func persistRuntimeRequest(t *testing.T, h *runtimeIntegration) (string, ownerclient.OperationRequest) {
	t.Helper()
	// Synthetic exported project evidence, deliberately placed in this fresh
	// disposable workspace. No real project or personal file is inspected.
	if err := os.WriteFile(filepath.Join(h.fixture, "diagnostic.txt"), []byte(requestDiagnostic), 0600); err != nil {
		t.Fatal("synthetic diagnostic export unavailable")
	}
	request, err := ownerclient.NewOperationRequest(h.cfg.ResourceID(), h.identity,
		h.keys.owner.Public().(ed25519.PublicKey), "read", "diagnostic.txt")
	if err != nil {
		t.Fatal("request preparation failed")
	}
	encoded, err := request.Encode()
	if err != nil {
		t.Fatal("request encoding failed")
	}
	filename := filepath.Join(h.profile, "retained-request.json")
	integrationOwnerFile(t, filename, encoded) // Explicit fixture I/O, native custody on Windows.
	return filename, request
}

const requestDiagnostic = "{\"schema\":1,\"component\":\"fixture-build\",\"exit_code\":1,\"error\":\"missing fixture dependency\"}\n"

func reloadRuntimeRequest(t *testing.T, filename string) ownerclient.OperationRequest {
	t.Helper()
	data, err := os.ReadFile(filename) // Fixture persistence; production CLI uses protected handle I/O.
	if err != nil {
		t.Fatal("retained fixture request unavailable")
	}
	r, err := ownerclient.ParseOperationRequest(data)
	if err != nil {
		t.Fatal("retained fixture request rejected")
	}
	return r
}

func TestRetainedRequestThroughAuthenticatedRuntime(t *testing.T) {
	h, client := newOwnerClientRuntime(t)
	h.startDevice(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	account := ownerclient.Account{Tenant: h.identity.Tenant, Owner: h.identity.Owner}
	before := h.provider.calls.Load()
	// The native executor has already closed enrollment's private-key handle.
	// Reconciliation needs only the complete retained public pin, never a reopen.
	devicePublic, err := hex.DecodeString(h.enrolled.PublicKey)
	if err != nil {
		t.Fatal("retained device public pin invalid")
	}
	receipt, err := client.Reconcile(ctx, h.ownerToken, account, ed25519.PublicKey(devicePublic))
	if err != nil || receipt.DeviceID != h.identity.Device {
		t.Fatal("preparation did not reconcile live owner/device")
	}
	prepareCalls := h.provider.calls.Load() - before
	filename, prepared := persistRuntimeRequest(t, h)
	request := reloadRuntimeRequest(t, filename)
	if request != prepared {
		t.Fatal("persisted intent lost its recovery identity")
	}
	withoutGrant, err := request.Submission(h.cfg.ResourceID(), "")
	if err != nil {
		t.Fatal(err)
	}
	before = h.provider.calls.Load()
	if _, err := ownerSubmit(t, client, h.ownerToken, withoutGrant); err == nil || h.provider.calls.Load() != before {
		t.Fatal("request file alone granted authority")
	}
	// Approval occurs only AFTER the request is retained. It is separate from
	// the file, which never contains the grant or claims to sign the ledger ID.
	grant := h.grant(t, request.Operation, request.Path)
	submission, err := request.Submission(h.cfg.ResourceID(), grant)
	if err != nil {
		t.Fatal(err)
	}
	changed := submission
	changed.Path = "different.txt"
	if _, err := ownerSubmit(t, client, h.ownerToken, changed); err == nil || h.provider.calls.Load() != before {
		t.Fatal("retained intent bypassed signed scope")
	}
	before = h.provider.calls.Load()
	if got, err := client.Account(ctx, h.ownerToken); err != nil || got != account {
		t.Fatal("submit account changed")
	}
	result, err := ownerSubmit(t, client, h.ownerToken, submission)
	if err != nil || result.Duplicate || result.Operation == nil || result.Operation.ID != prepared.OperationID ||
		result.Operation.State != operationlog.Completed || result.Content == nil || *result.Content != requestDiagnostic ||
		result.Bytes == nil || *result.Bytes != len(requestDiagnostic) {
		t.Fatal("prepared diagnostic handoff did not return the committed bounded file")
	}
	submitCalls := h.provider.calls.Load() - before
	// Deliberately discard the returned content. Reloading only the request
	// permits authenticated metadata recovery, not replay of protected content.
	request = reloadRuntimeRequest(t, filename)
	before = h.provider.calls.Load()
	if got, err := client.Account(ctx, h.ownerToken); err != nil || got != account {
		t.Fatal("status account changed")
	}
	status, err := ownerStatus(t, client, h.ownerToken, request.Device, request.OperationID)
	if err != nil || status.State != operationlog.Completed {
		t.Fatal("retained request could not recover completed metadata")
	}
	statusCalls := h.provider.calls.Load() - before
	duplicate, err := ownerSubmit(t, client, h.ownerToken, submission)
	if err != nil || !duplicate.Duplicate || duplicate.Content != nil || duplicate.Entries != nil || duplicate.Bytes != nil {
		t.Fatal("same retained request replayed contents or execution")
	}
	if err := client.RevokeDevice(ctx, h.ownerToken, account, request.Device, ownerclient.RevocationAcknowledgement); err != nil {
		t.Fatal(err)
	}
	if _, err := ownerStatus(t, client, h.ownerToken, request.Device, request.OperationID); err == nil {
		t.Fatal("retained request bypassed current revocation")
	}
	h.stopDevice(t)
	if h.consumed(t) != 1 {
		t.Fatal("prepared workflow used more than one device permission")
	}
	// Controlled accounting only; not a billing model, benchmark or real IdP cost.
	if prepareCalls != 2 || submitCalls != 3 || statusCalls != 3 {
		t.Fatal("provider-call accounting changed; reassess workflow cost")
	}
	t.Logf("synthetic_provider_calls prepare=%d submit_with_account_check=%d status_with_account_check=%d", prepareCalls, submitCalls, statusCalls)
}

func TestRetainedRequestDisconnectRecoveryKeepsUnknownWithoutReplay(t *testing.T) {
	h, client := newOwnerClientRuntime(t)
	peer := integrationFaultPeer(t, h) // Authenticated nonexecuting fault peer, not a real device runner.
	filename, prepared := persistRuntimeRequest(t, h)
	submission, err := prepared.Submission(h.cfg.ResourceID(), h.grant(t, prepared.Operation, prepared.Path))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { _, err := client.Submit(ctx, h.ownerToken, submission); done <- err }()
	var dispatched demorpc.Message
	if err := wsjson.Read(ctx, peer, &dispatched); err != nil || dispatched.Type != "request" || dispatched.ID != prepared.OperationID {
		t.Fatal("fault peer did not observe the retained request")
	}
	_ = peer.CloseNow()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("disconnected dispatch reported success")
		}
	case <-ctx.Done():
		t.Fatal("owner call did not finish within bound")
	}
	integrationWait(t, func() bool { return h.runtime.relay.ConnectedCount() == 0 })
	peer = integrationFaultPeer(t, h)
	request := reloadRuntimeRequest(t, filename)
	if request != prepared {
		t.Fatal("interruption changed retained intent")
	}
	status, err := ownerStatus(t, client, h.ownerToken, request.Device, request.OperationID)
	if err != nil || status.State != operationlog.Unknown || status.Reason != operationlog.OutcomeUnverified {
		t.Fatal("interrupted request did not retain unknown outcome")
	}
	duplicate, err := ownerSubmit(t, client, h.ownerToken, submission)
	if err != nil || !duplicate.Duplicate || duplicate.Operation == nil || duplicate.Operation.State != operationlog.Unknown || duplicate.Content != nil {
		t.Fatal("unknown request was replayed or relabeled completed")
	}
	if err := wsjson.Write(ctx, peer, demorpc.Message{Type: "ping", DeviceID: h.enrolled.DeviceID}); err != nil {
		t.Fatal(err)
	}
	var next demorpc.Message
	if err := wsjson.Read(ctx, peer, &next); err != nil || next.Type != "pong" {
		t.Fatal("recovery dispatched another operation")
	}
	if h.consumed(t) != 0 {
		t.Fatal("nonexecuting fault peer consumed a local permission")
	}
}
