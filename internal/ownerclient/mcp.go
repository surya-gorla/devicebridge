package ownerclient

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"log/slog"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/agent"
	"github.com/surya-gorla/devicebridge/internal/opauth"
	"github.com/surya-gorla/devicebridge/internal/opcontract"
	"github.com/surya-gorla/devicebridge/internal/operationlog"
)

type SubmitRequest struct {
	OperationID    string
	Identity       opauth.Identity
	OwnerPublicKey ed25519.PublicKey
	Operation      string
	Path           string
	Approval       string
}

// Result is an intentional API return, never a diagnostic/log value. A CLI
// caller must direct it to its explicitly selected protected result file.
type Result struct {
	Content   *string              `json:"content,omitempty"`
	Bytes     *int                 `json:"bytes,omitempty"`
	Entries   *[]agent.Entry       `json:"entries,omitempty"`
	Operation *operationlog.Status `json:"operation"`
	Duplicate bool                 `json:"duplicate,omitempty"`
}

func (c *Client) sdkCall(ctx context.Context, token, tool string, arguments any) (*mcp.CallToolResult, error) {
	if ctx == nil || c == nil {
		return nil, ErrInput
	}
	httpClient, err := c.httpClient(token, c.resource, maxResponseBytes)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "devicebridge-owner-local", Version: "0.1.0"},
		&mcp.ClientOptions{Logger: slog.New(slog.DiscardHandler)})
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: c.resource, HTTPClient: httpClient, MaxRetries: -1,
		DisableStandaloneSSE: true, MaxEventSize: maxResponseBytes,
	}, nil)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer session.Close()
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool, Arguments: arguments})
	// Never echo SDK/server errors: they may contain request arguments, paths or
	// arbitrary server content. No automatic OAuth/reconnect/tool retry is used.
	if err != nil || result == nil || result.IsError || result.NeedsInput() || result.StructuredContent == nil {
		return nil, ErrUncertain
	}
	return result, nil
}

// Submit uses an existing grant only. Local signature/scope/expiry checking
// reuses opauth's verifier in a disposable validation instance; it is NOT the
// device's durable replay/revocation check and grants no independent access.
// The caller retains OperationID and this exact request before invoking Submit.
func (c *Client) Submit(ctx context.Context, token string, request SubmitRequest) (Result, error) {
	if c == nil || c.now == nil || !operationIDPattern.MatchString(request.OperationID) || len(request.OwnerPublicKey) != ed25519.PublicKeySize {
		return Result{}, ErrInput
	}
	canonical := opcontract.Request{Tenant: request.Identity.Tenant, Owner: request.Identity.Owner,
		Device: request.Identity.Device, Workspace: request.Identity.Workspace,
		Operation: request.Operation, Path: request.Path, Approval: request.Approval}
	if _, err := operationlog.NewOperation(request.OperationID, canonical); err != nil {
		return Result{}, ErrInput
	}
	check, err := opauth.NewVerifier(request.OwnerPublicKey, request.Identity, c.now)
	if err != nil || check.VerifyAndConsume(request.Approval, request.Operation, request.Path) != nil {
		return Result{}, ErrDenied
	}
	tool := "read_text_file"
	if request.Operation == "list" {
		tool = "list_directory"
	}
	response, err := c.sdkCall(ctx, token, tool, struct {
		DeviceID    string `json:"device_id"`
		Path        string `json:"path"`
		Approval    string `json:"approval"`
		OperationID string `json:"operation_id"`
	}{request.Identity.Device, request.Path, request.Approval, request.OperationID})
	if err != nil {
		return Result{}, err
	}
	data, err := json.Marshal(response.StructuredContent)
	var result Result
	if err != nil || strictJSON(data, &result, maxResponseBytes) != nil || result.Operation == nil ||
		!validStatus(*result.Operation, request.OperationID) {
		return Result{}, ErrUncertain
	}
	if result.Duplicate {
		if result.Content != nil || result.Bytes != nil || result.Entries != nil {
			return Result{}, ErrUncertain
		}
		return result, nil
	}
	if result.Operation.State != operationlog.Completed {
		return Result{}, ErrUncertain
	}
	if request.Operation == "read" {
		if result.Content == nil || result.Bytes == nil || result.Entries != nil || *result.Bytes != len(*result.Content) ||
			int64(*result.Bytes) > agent.DefaultMaxReadBytes || !utf8.ValidString(*result.Content) {
			return Result{}, ErrUncertain
		}
	} else if result.Content != nil || result.Bytes != nil || result.Entries == nil || len(*result.Entries) > agent.DefaultMaxEntries {
		return Result{}, ErrUncertain
	}
	return result, nil
}

// Status uses a freshly authenticated MCP request and returns only the explicit
// metadata schema. No grant, signing key, device dispatch, or content is used.
func (c *Client) Status(ctx context.Context, token, deviceID, operationID string) (operationlog.Status, error) {
	if !deviceIDPattern.MatchString(deviceID) || !operationIDPattern.MatchString(operationID) {
		return operationlog.Status{}, ErrInput
	}
	response, err := c.sdkCall(ctx, token, "operation_status", struct {
		DeviceID    string `json:"device_id"`
		OperationID string `json:"operation_id"`
	}{deviceID, operationID})
	if err != nil {
		return operationlog.Status{}, err
	}
	data, err := json.Marshal(response.StructuredContent)
	var result operationlog.Status
	if err != nil || strictJSON(data, &result, maxManagementBytes) != nil || !validStatus(result, operationID) {
		return operationlog.Status{}, ErrUnavailable
	}
	return result, nil
}

func validStatus(status operationlog.Status, operationID string) bool {
	if status.ID != operationID || status.CreatedAt.IsZero() || status.UpdatedAt.Before(status.CreatedAt) ||
		status.OutcomeBytes < 0 || status.OutcomeBytes > operationlog.MaxResultBytes {
		return false
	}
	if status.State == operationlog.Completed {
		return status.Reason == "" && fixedHex(status.OutcomeSHA256, 32)
	}
	if status.OutcomeSHA256 != "" || status.OutcomeBytes != 0 {
		return false
	}
	switch status.State {
	case operationlog.Queued, operationlog.Dispatching:
		return status.Reason == ""
	case operationlog.Unknown:
		return status.Reason == operationlog.OutcomeUnverified
	case operationlog.Failed:
		switch status.Reason {
		case operationlog.CancelledBeforeDispatch, operationlog.DeadlineBeforeDispatch,
			operationlog.DeniedBeforeDispatch, operationlog.UnavailableBeforeDispatch,
			operationlog.InterruptedBeforeDispatch, operationlog.DeviceRejected:
			return true
		}
	}
	return false
}
