package pairedlink

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/coder/websocket/wsjson"
	"github.com/surya-gorla/devicebridge/internal/agent"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/mcplocal"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

var (
	ErrOffline        = errors.New("enrolled synthetic device is offline")
	ErrOwnerDenied    = errors.New("authenticated account cannot access this device")
	ErrCapacity       = errors.New("synthetic device operation limit reached")
	ErrBadResult      = errors.New("invalid bounded synthetic device response")
	ErrDeviceRejected = errors.New("on-device permission or workspace check denied the operation")
)

const (
	maxInflightPerDevice = 32
	maxPathBytes         = 512
	maxApprovalBytes     = 4096
	maxDeviceReadBytes   = 512 << 10
	requestDeadline      = 8 * time.Second
)

// AuthorizedWorkspace is the only MCP-visible bridge to an enrolled device.
// The account identity and files:read permission originate with an external
// TokenVerifier, not an MCP tool input. The device independently enforces an additional signed,
// one-use, locally durable file permission for EVERY operation.
type AuthorizedWorkspace struct {
	server    *Server
	principal pairing.VerifiedOwner
	deviceID  string
}

var _ mcplocal.WorkspaceBackend = (*AuthorizedWorkspace)(nil)

// WorkspaceForAccount denies missing/revoked devices, unverified owners and
// device-listing tokens without separately granted files:read scope.
// This constructor is a local-only test seam, never a production OAuth route.
func (s *Server) WorkspaceForAccount(owner pairing.VerifiedOwner, deviceID string) (*AuthorizedWorkspace, error) {
	if s == nil || s.coordinator == nil {
		return nil, ErrOwnerDenied
	}
	if _, err := s.coordinator.DeviceForWorkspaceRead(owner, deviceID); err != nil {
		return nil, ErrOwnerDenied
	}
	return &AuthorizedWorkspace{server: s, principal: owner, deviceID: deviceID}, nil
}

func validRequest(op, filePath, grant string) bool {
	if op != demorpc.OperationRead && op != demorpc.OperationList {
		return false
	}
	if len(filePath) == 0 || len(filePath) > maxPathBytes ||
		strings.ContainsAny(filePath, "\\\x00\r\n:") ||
		path.IsAbs(filePath) || path.Clean(filePath) != filePath ||
		filePath == ".." || strings.HasPrefix(filePath, "../") ||
		op == demorpc.OperationRead && filePath == "." {
		return false
	}
	return len(grant) > 0 && len(grant) <= maxApprovalBytes
}

func newOperationID() (string, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(nonce[:]), nil
}

func (b *AuthorizedWorkspace) operation(ctx context.Context, op, filePath, grant string) (demorpc.Message, error) {
	return b.operationWithAttempt(ctx, op, filePath, grant, nil)
}

// operationAttempt is owned by one Execute call. Its marker must commit before
// the WebSocket write; a marked request is conservatively possibly dispatched.
type operationAttempt struct {
	id             string
	beforeDispatch func() error
	dispatched     bool
}

func (b *AuthorizedWorkspace) operationWithAttempt(ctx context.Context, op, filePath, grant string, attempt *operationAttempt) (demorpc.Message, error) {
	var empty demorpc.Message
	if !validRequest(op, filePath, grant) {
		return empty, ErrOwnerDenied
	}
	// Re-check tenant/owner and device revocation on every operation. A
	// verified account identity is NEVER carte blanche to another device.
	record, err := b.server.coordinator.DeviceForWorkspaceRead(b.principal, b.deviceID)
	if err != nil {
		return empty, ErrOwnerDenied
	}
	if active, err := b.server.coordinator.IsDeviceActive(b.deviceID); err != nil || !active {
		return empty, ErrOffline
	}
	b.server.mu.Lock()
	session := b.server.active[b.deviceID]
	b.server.mu.Unlock()
	if session == nil || session.device.ID != record.ID ||
		session.device.Owner != record.Owner {
		return empty, ErrOffline
	}
	if !b.server.currentExecutor(b.deviceID, session) {
		return empty, ErrOffline
	}
	var requestID string
	if attempt != nil {
		requestID = attempt.id
	} else {
		requestID, err = newOperationID()
		if err != nil {
			return empty, err
		}
	}
	reply := make(chan demorpc.Message, 1)
	session.mu.Lock()
	if len(session.pending) >= maxInflightPerDevice || session.pending[requestID] != nil {
		session.mu.Unlock()
		return empty, ErrCapacity
	}
	select {
	case <-session.done:
		session.mu.Unlock()
		return empty, ErrOffline
	default:
	}
	session.pending[requestID] = reply
	session.mu.Unlock()
	defer func() { session.mu.Lock(); delete(session.pending, requestID); session.mu.Unlock() }()

	// The ID protects against mismatched replies, not against a local
	// signed-grant replay. That second check runs on the physical device.
	workCtx, cancel := context.WithTimeout(ctx, requestDeadline)
	defer cancel()
	// A previously verified principal may EXPIRE while its operation waits
	// for the device's serialized writer. The earlier
	// check is insufficient: re-authorize under writeMu immediately before
	// sending any computer request, not merely when the MCP call begins.
	if err := session.writeMu.Acquire(workCtx, 1); err != nil {
		return empty, err
	}
	if !b.server.currentExecutor(b.deviceID, session) {
		session.writeMu.Release(1)
		return empty, ErrOffline
	}
	current, checkErr := b.server.coordinator.DeviceForWorkspaceRead(b.principal, b.deviceID)
	if checkErr != nil || current.ID != record.ID || current.Owner != record.Owner {
		session.writeMu.Release(1)
		return empty, ErrOwnerDenied
	}
	if active, checkErr := b.server.coordinator.IsDeviceActive(b.deviceID); checkErr != nil || !active {
		session.writeMu.Release(1)
		return empty, ErrOwnerDenied
	}
	if err := workCtx.Err(); err != nil {
		session.writeMu.Release(1)
		return empty, err
	}
	if attempt != nil {
		if err := attempt.beforeDispatch(); err != nil {
			session.writeMu.Release(1)
			return empty, err
		}
		attempt.dispatched = true
		// A durable commit may itself wait for storage. Keep original-token
		// expiry, revocation and cancellation effective after that wait too.
		current, checkErr := b.server.coordinator.DeviceForWorkspaceRead(b.principal, b.deviceID)
		if checkErr != nil || current.ID != record.ID || current.Owner != record.Owner {
			session.writeMu.Release(1)
			return empty, ErrOwnerDenied
		}
		if active, checkErr := b.server.coordinator.IsDeviceActive(b.deviceID); checkErr != nil || !active {
			session.writeMu.Release(1)
			return empty, ErrOwnerDenied
		}
		if err := workCtx.Err(); err != nil {
			session.writeMu.Release(1)
			return empty, err
		}
		if !b.server.currentExecutor(b.deviceID, session) {
			session.writeMu.Release(1)
			return empty, ErrOffline
		}
	}
	err = wsjson.Write(workCtx, session.conn, demorpc.Message{
		Type: "request", DeviceID: b.deviceID, ID: requestID,
		Operation: op, Path: filePath, Approval: grant,
	})
	session.writeMu.Release(1)
	if err != nil {
		// A canceled WebSocket write can close the socket after some or all
		// request bytes reached the peer. Preserve the caller's cause without
		// claiming the operation was not dispatched or making it retryable.
		if contextErr := workCtx.Err(); contextErr != nil {
			return empty, contextErr
		}
		return empty, ErrOffline
	}
	select {
	case <-workCtx.Done():
		return empty, workCtx.Err()
	case <-session.done:
		// Cancellation and transport shutdown can become ready together.
		// Selecting shutdown must not erase an already canceled context.
		if contextErr := workCtx.Err(); contextErr != nil {
			return empty, contextErr
		}
		return empty, ErrOffline
	case result := <-reply:
		if result.Type != "result" || result.ID != requestID ||
			result.DeviceID != b.deviceID || len(result.Error) > 160 ||
			len(result.Content) > int(agent.DefaultMaxReadBytes) ||
			len(result.Entries) > agent.DefaultMaxEntries {
			return empty, ErrBadResult
		}
		if result.Error != "" {
			// Do not expose arbitrary device-provided exception contents.
			return empty, ErrDeviceRejected
		}
		if !b.server.currentExecutor(b.deviceID, session) {
			return empty, ErrOffline
		}
		// Never return a device result after the original verified account
		// principal expires or loses device membership. This cannot undo a
		// previously executed operation; the on-device owner grant remains
		// the independent execution boundary.
		current, checkErr := b.server.coordinator.DeviceForWorkspaceRead(b.principal, b.deviceID)
		if checkErr != nil || current.ID != record.ID || current.Owner != record.Owner {
			return empty, ErrOwnerDenied
		}
		if active, checkErr := b.server.coordinator.IsDeviceActive(b.deviceID); checkErr != nil || !active {
			return empty, ErrOwnerDenied
		}
		return result, nil
	}
}

func (b *AuthorizedWorkspace) ListDir(ctx context.Context, filePath, grant string) ([]agent.Entry, error) {
	if filePath == "" {
		filePath = "."
	}
	result, err := b.operation(ctx, demorpc.OperationList, filePath, grant)
	if err != nil {
		return nil, err
	}
	return result.Entries, nil
}
func (b *AuthorizedWorkspace) ReadFile(ctx context.Context, filePath, grant string) ([]byte, error) {
	result, err := b.operation(ctx, demorpc.OperationRead, filePath, grant)
	if err != nil {
		return nil, err
	}
	if !utf8.ValidString(result.Content) {
		return nil, ErrBadResult
	}
	return []byte(result.Content), nil
}
