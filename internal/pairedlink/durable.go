package pairedlink

import (
	"context"
	"encoding/json"
	"errors"
	"unicode/utf8"

	"github.com/surya-gorla/devicebridge/internal/agent"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/opcontract"
	"github.com/surya-gorla/devicebridge/internal/operationlog"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

// DurableWorkspace adds bounded dispatch/outcome metadata to the existing
// authorized relay. It holds neither an owner signing key nor a result cache.
type DurableWorkspace struct {
	backend *AuthorizedWorkspace
	store   *operationlog.Store
	scope   operationlog.Scope
}

// OperationResult returns content only to the initial, still-authorized call.
// A duplicate operation ID returns metadata even after successful completion.
type OperationResult struct {
	Status    operationlog.Status
	Content   []byte
	Entries   []agent.Entry
	Duplicate bool
}

// DurableWorkspaceForAccount requires workspaceID from trusted deployment
// configuration. It is never a caller-selected MCP argument. The on-device
// verifier independently binds every signed permission to its own workspace.
func (s *Server) DurableWorkspaceForAccount(owner pairing.VerifiedOwner, deviceID, workspaceID string, store *operationlog.Store) (*DurableWorkspace, error) {
	backend, err := s.WorkspaceForAccount(owner, deviceID)
	if err != nil {
		return nil, err
	}
	account := owner.Owner()
	scope := operationlog.Scope{Tenant: account.Tenant, Owner: account.User, Device: deviceID, Workspace: workspaceID}
	if store == nil || scope.Validate() != nil {
		return nil, operationlog.ErrInvalid
	}
	return &DurableWorkspace{backend: backend, store: store, scope: scope}, nil
}

func (b *DurableWorkspace) authorize() error {
	if b == nil || b.backend == nil || b.backend.server == nil || b.backend.server.coordinator == nil {
		return ErrOwnerDenied
	}
	device, err := b.backend.server.coordinator.DeviceForWorkspaceRead(b.backend.principal, b.backend.deviceID)
	if err != nil || device.ID != b.scope.Device || device.Owner.Tenant != b.scope.Tenant || device.Owner.User != b.scope.Owner {
		return ErrOwnerDenied
	}
	return nil
}

// Status retrieves only metadata, with fresh account and enrollment checks.
// It works while the enrolled device is offline and grants no file access.
func (b *DurableWorkspace) Status(ctx context.Context, operationID string) (operationlog.Status, error) {
	if err := b.authorize(); err != nil {
		return operationlog.Status{}, err
	}
	if err := ctx.Err(); err != nil {
		return operationlog.Status{}, err
	}
	status, err := b.store.Status(b.scope, operationID)
	if err != nil {
		return operationlog.Status{}, err
	}
	if err := b.authorize(); err != nil {
		return operationlog.Status{}, err
	}
	if err := ctx.Err(); err != nil {
		return operationlog.Status{}, err
	}
	return status, nil
}

// Execute never resumes a previous operation, regardless of its state. A new
// operation requires a new ID and the normal independent on-device grant.
// Cancellation after the dispatch marker cannot prove that the device stopped.
func (b *DurableWorkspace) Execute(ctx context.Context, operationID, operation, filePath, grant string) (OperationResult, error) {
	if err := b.authorize(); err != nil {
		return OperationResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return OperationResult{}, err
	}
	if operation == demorpc.OperationList && filePath == "" {
		filePath = "."
	}
	request, err := operationlog.NewOperation(operationID, opcontract.Request{
		Tenant: b.scope.Tenant, Owner: b.scope.Owner, Device: b.scope.Device, Workspace: b.scope.Workspace,
		Operation: operation, Path: filePath, Approval: grant,
	})
	if err != nil {
		return OperationResult{}, err
	}
	status, created, err := b.store.Begin(request)
	if err != nil {
		return OperationResult{}, err
	}
	if !created {
		if err := b.authorize(); err != nil {
			return OperationResult{}, err
		}
		if err := ctx.Err(); err != nil {
			return OperationResult{}, err
		}
		return OperationResult{Status: status, Duplicate: true}, nil
	}
	attempt := &operationAttempt{id: operationID, beforeDispatch: func() error {
		_, err := b.store.MarkDispatch(request)
		return err
	}}
	response, callErr := b.backend.operationWithAttempt(ctx, operation, filePath, grant, attempt)
	var outcome []byte
	if callErr == nil {
		outcome, callErr = boundedOutcome(operation, response)
	}
	var recordErr error
	switch {
	case callErr == nil:
		status, recordErr = b.store.Complete(request, outcome)
	case !attempt.dispatched:
		status, recordErr = b.store.FailBeforeDispatch(request, beforeDispatchReason(callErr))
	case errors.Is(callErr, ErrDeviceRejected):
		status, recordErr = b.store.Reject(request)
	default:
		status, recordErr = b.store.MarkUnknown(request)
	}
	if recordErr != nil {
		// A successful device read with a failed durable commit is not a
		// recoverable completed result. Do not return its body or retry it.
		return OperationResult{}, operationlog.ErrUnavailable
	}
	if err := b.authorize(); err != nil {
		return OperationResult{}, err
	}
	result := OperationResult{Status: status}
	if callErr != nil {
		return result, callErr
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if operation == demorpc.OperationRead {
		result.Content = []byte(response.Content)
	} else {
		result.Entries = response.Entries
	}
	return result, nil
}

func beforeDispatchReason(err error) operationlog.Reason {
	switch {
	case errors.Is(err, context.Canceled):
		return operationlog.CancelledBeforeDispatch
	case errors.Is(err, context.DeadlineExceeded):
		return operationlog.DeadlineBeforeDispatch
	case errors.Is(err, ErrOwnerDenied):
		return operationlog.DeniedBeforeDispatch
	default:
		return operationlog.UnavailableBeforeDispatch
	}
}

func boundedOutcome(operation string, response demorpc.Message) ([]byte, error) {
	if (operation == demorpc.OperationRead && (len(response.Entries) != 0 || !utf8.ValidString(response.Content))) ||
		(operation == demorpc.OperationList && response.Content != "") {
		return nil, ErrBadResult
	}
	// This deterministic, bounded encoding is hashed then discarded. It does
	// not include request paths, signed permissions or account identifiers.
	outcome, err := json.Marshal(struct {
		Operation string        `json:"operation"`
		Content   string        `json:"content,omitempty"`
		Entries   []agent.Entry `json:"entries,omitempty"`
	}{Operation: operation, Content: response.Content, Entries: response.Entries})
	if err != nil || len(outcome) > operationlog.MaxResultBytes {
		return nil, ErrBadResult
	}
	return outcome, nil
}
