package pairedlink

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"sync"
	"time"

	"github.com/coder/websocket/wsjson"
	"github.com/surya-gorla/devicebridge/internal/agent"
	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/opauth"
)

const syntheticHeartbeatInterval = 20 * time.Second

// RunSyntheticDevice performs signed, read-only operations through the
// enrolled-device WebSocket. It is strictly restricted to a marked
// disposable fixture in the OS temporary directory.
//
// The physical synthetic device checks BOTH Ed25519 device enrollment and a
// separate, durable one-use owner-signed permission for each file operation.
func RunSyntheticDevice(
	ctx context.Context,
	endpoint, deviceID, fixture, tenant, owner string,
	deviceKey ed25519.PrivateKey, verifier *opauth.Verifier,
) error {
	return RunSyntheticDeviceWithKey(ctx, endpoint, deviceID, fixture, tenant, owner, deviceKey, verifier)
}

// RunSyntheticDeviceWithKey accepts an OS-protected device signing handle.
// It retains the disposable-fixture and loopback boundaries; key custody does
// not itself authorize deployment or access to a person's working files.
func RunSyntheticDeviceWithKey(
	ctx context.Context,
	endpoint, deviceID, fixture, tenant, owner string,
	deviceKey crypto.Signer, verifier *opauth.Verifier,
) error {
	return runSyntheticDeviceWithHeartbeat(ctx, endpoint, deviceID, fixture,
		tenant, owner, deviceKey, verifier, syntheticHeartbeatInterval)
}

// runSyntheticDeviceWithHeartbeat is a local test seam for fast idle-timeout
// regression. JSON ping/pong is a connection liveness signal, NEVER a tool
// operation, owner approval, quota charge or proof of authorization.
func runSyntheticDeviceWithHeartbeat(
	ctx context.Context,
	endpoint, deviceID, fixture, tenant, owner string,
	deviceKey crypto.Signer, verifier *opauth.Verifier, interval time.Duration,
) error {
	return runSyntheticDevice(ctx, deviceID, fixture, tenant, owner, verifier, interval,
		func(ctx context.Context) (*ClientSession, error) {
			return ConnectWithKey(ctx, endpoint, deviceID, deviceKey)
		})
}

// runSyntheticDevice retains one executor and permission path for ws and wss.
// Its connector is selected only by trusted construction, never a wire frame.
func runSyntheticDevice(
	ctx context.Context, deviceID, fixture, tenant, owner string,
	verifier *opauth.Verifier, interval time.Duration,
	connect func(context.Context) (*ClientSession, error),
) error {
	if interval <= 0 || interval > time.Minute {
		return errors.New("synthetic heartbeat interval is invalid")
	}
	identity, err := demodevice.DemoIdentityForDevice(fixture, tenant, owner, deviceID)
	if err != nil {
		return err
	}
	if verifier == nil || !verifier.MatchesDurableIdentity(identity) {
		return errors.New("synthetic device authorization is not bound to enrolled owner and workspace")
	}
	files, err := agent.OpenFiles(fixture, agent.DefaultMaxReadBytes, agent.DefaultMaxEntries)
	if err != nil {
		return err
	}
	defer files.Close()
	session, err := connect(ctx)
	if err != nil {
		return err
	}
	defer session.Close()
	session.conn.SetReadLimit(16 << 10)
	heartbeatCtx, cancelHeartbeat := context.WithCancel(ctx)
	heartbeatDone := make(chan struct{})
	var writeMu sync.Mutex
	go func() {
		defer close(heartbeatDone)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-heartbeatCtx.Done():
				return
			case <-ticker.C:
				pingCtx, cancel := context.WithTimeout(heartbeatCtx, HandshakeTimeout)
				writeMu.Lock()
				err := wsjson.Write(pingCtx, session.conn, demorpc.Message{
					Type: "ping", DeviceID: deviceID,
				})
				writeMu.Unlock()
				cancel()
				if err != nil {
					// A dead connection must not remain in the reader forever.
					// The caller owns reconnection after this synthetic runner.
					session.conn.CloseNow()
					return
				}
			}
		}
	}()
	defer func() {
		cancelHeartbeat()
		<-heartbeatDone
	}()

	for {
		var request demorpc.Message
		if err := wsjson.Read(ctx, session.conn, &request); err != nil {
			return err
		}
		if request.Type == "pong" {
			if request.DeviceID != deviceID || request.ID != "" ||
				request.Operation != "" || request.Path != "" ||
				request.Approval != "" || request.Content != "" ||
				len(request.Entries) != 0 || request.Error != "" {
				session.conn.CloseNow()
				return errors.New("synthetic device received malformed heartbeat acknowledgement")
			}
			continue
		}
		if request.Type != "request" || request.DeviceID != deviceID {
			session.conn.CloseNow()
			return errors.New("synthetic device received unrecognized operation")
		}
		result := demodevice.Execute(files, verifier, request)
		result.DeviceID = deviceID
		writeMu.Lock()
		err := wsjson.Write(ctx, session.conn, result)
		writeMu.Unlock()
		if err != nil {
			return err
		}
	}
}
