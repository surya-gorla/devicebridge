package runtimehost

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/pairedlink"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

// This authenticated fault peer deliberately asserts readiness and withholds
// execution/results. It is NOT RunDevice or proof of local file execution.
// Its sole purpose is to make broker-side dispatched uncertainty deterministic
// without adding production pause hooks or replaying a real file operation.
func integrationFaultPeer(t *testing.T, h *runtimeIntegration) *websocket.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, h.cfg.DeviceEndpoint(), &websocket.DialOptions{
		HTTPClient: h.http, HTTPHeader: http.Header{"X-Device-ID": []string{h.enrolled.DeviceID}}, CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		t.Fatal("fault peer could not establish verified loopback TLS")
	}
	t.Cleanup(func() { _ = conn.CloseNow() })
	conn.SetReadLimit(16 << 10)
	var challenge pairedlink.Message
	if err := wsjson.Read(ctx, conn, &challenge); err != nil || challenge.Type != "challenge" || challenge.DeviceID != h.enrolled.DeviceID {
		t.Fatal("fault peer did not receive its enrolled-key challenge")
	}
	proof, err := pairing.ConnectionProofWithKey(integrationFaultKey(t, h), h.enrolled.DeviceID, challenge.Challenge)
	if err != nil {
		t.Fatal("fault peer enrolled-key proof unavailable")
	}
	if err := wsjson.Write(ctx, conn, pairedlink.Message{Type: "proof", DeviceID: h.enrolled.DeviceID, Signature: base64.RawURLEncoding.EncodeToString(proof)}); err != nil {
		t.Fatal("fault peer enrolled-key proof could not be sent")
	}
	var authenticated pairedlink.Message
	if err := wsjson.Read(ctx, conn, &authenticated); err != nil || authenticated.Type != "ready" || authenticated.DeviceID != h.enrolled.DeviceID {
		t.Fatal("fault peer enrolled-key proof was not accepted")
	}
	if err := wsjson.Write(ctx, conn, demorpc.Message{Type: "executor_ready", DeviceID: h.enrolled.DeviceID}); err != nil {
		t.Fatal("fault peer readiness could not be sent")
	}
	var ready demorpc.Message
	if err := wsjson.Read(ctx, conn, &ready); err != nil || ready.Type != "executor_ready" || ready.DeviceID != h.enrolled.DeviceID {
		t.Fatal("fault peer readiness was not acknowledged")
	}
	integrationWait(t, func() bool { return h.runtime.relay.IsConnected(h.enrolled.DeviceID) })
	return conn
}

func TestPrivateRuntimeDispatchedInterruptionStaysUnknownWithoutReplay(t *testing.T) {
	for _, cause := range []string{"cancel", "deadline", "device-disconnect"} {
		t.Run(cause, func(t *testing.T) {
			h := newRuntimeIntegration(t)
			peer := integrationFaultPeer(t, h)
			client := h.mcpClient(t, h.ownerToken)
			id := integrationID(t)
			args := h.arguments(id, "hello.txt", h.grant(t, "read", "hello.txt"))
			var callCtx context.Context
			var interrupt context.CancelFunc
			if cause == "deadline" {
				callCtx, interrupt = context.WithTimeout(context.Background(), 2*time.Second)
			} else {
				callCtx, interrupt = context.WithCancel(context.Background())
			}
			defer interrupt()
			type callOutcome struct {
				result *mcp.CallToolResult
				err    error
			}
			done := make(chan callOutcome, 1)
			go func() {
				result, err := client.CallTool(callCtx, &mcp.CallToolParams{Name: "read_text_file", Arguments: args})
				done <- callOutcome{result, err}
			}()
			ctx, stop := context.WithTimeout(context.Background(), 4*time.Second)
			defer stop()
			var request demorpc.Message
			if err := wsjson.Read(ctx, peer, &request); err != nil || request.Type != "request" || request.ID != id || request.DeviceID != h.enrolled.DeviceID {
				t.Fatal("fault fixture did not observe the exact dispatched request")
			}
			statusClient := h.mcpClient(t, h.ownerToken)
			statusArgs := map[string]any{"device_id": h.enrolled.DeviceID, "operation_id": id}
			result, err := integrationCall(t, statusClient, "operation_status", statusArgs)
			integrationMetadata(t, integrationResult(t, result, err), id, "dispatching")
			switch cause {
			case "cancel":
				interrupt()
			case "device-disconnect":
				_ = peer.CloseNow()
			}
			select {
			case outcome := <-done:
				integrationDenied(t, outcome.result, outcome.err)
				if cause == "cancel" && !errors.Is(outcome.err, context.Canceled) ||
					cause == "deadline" && !errors.Is(outcome.err, context.DeadlineExceeded) {
					t.Fatal("interrupted SDK call lost its cancellation/deadline cause")
				}
			case <-ctx.Done():
				t.Fatal("dispatched interruption did not finish within its bound")
			}
			// HTTP cancellation and durable finalization can finish on adjacent
			// goroutines; observe committed status through fresh authenticated MCP.
			integrationWait(t, func() bool {
				result, err := integrationCall(t, statusClient, "operation_status", statusArgs)
				metadata := integrationResult(t, result, err)
				if metadata["state"] == "unknown" {
					integrationMetadata(t, metadata, id, "unknown")
					if metadata["reason"] != "outcome_unverified" {
						t.Fatal("unknown dispatch lost its conservative reason")
					}
					return true
				}
				if metadata["state"] != "dispatching" {
					t.Fatal("interrupted dispatch was reported as a known outcome")
				}
				return false
			})
			if cause == "device-disconnect" {
				integrationWait(t, func() bool { return h.runtime.relay.ConnectedCount() == 0 })
				peer = integrationFaultPeer(t, h)
			}
			// A late, untrusted result is not an implicit reconciliation path.
			if err := wsjson.Write(ctx, peer, demorpc.Message{Type: "result", DeviceID: h.enrolled.DeviceID, ID: id, Content: "late unverified fixture result"}); err != nil {
				t.Fatal("late-result fault control failed")
			}
			result, err = integrationCall(t, statusClient, "read_text_file", args)
			duplicate := integrationResult(t, result, err)
			if duplicate["duplicate"] != true || duplicate["content"] != nil || duplicate["bytes"] != nil || duplicate["entries"] != nil {
				t.Fatal("unknown duplicate returned content or claimed new execution")
			}
			integrationMetadata(t, duplicate["operation"].(map[string]any), id, "unknown")
			if err := wsjson.Write(ctx, peer, demorpc.Message{Type: "ping", DeviceID: h.enrolled.DeviceID}); err != nil {
				t.Fatal("fault peer could not test its pending frame queue")
			}
			var pong demorpc.Message
			if err := wsjson.Read(ctx, peer, &pong); err != nil || pong.Type != "pong" || pong.DeviceID != h.enrolled.DeviceID {
				t.Fatal("duplicate/status emitted another device request")
			}
			result, err = integrationCall(t, statusClient, "operation_status", statusArgs)
			integrationMetadata(t, integrationResult(t, result, err), id, "unknown")
			if h.consumed(t) != 0 {
				t.Fatal("nonexecuting fault peer unexpectedly changed permission history")
			}
		})
	}
}
