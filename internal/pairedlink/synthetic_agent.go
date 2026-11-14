package pairedlink

import (
	"context"
	"crypto/ed25519"
	"errors"

	"github.com/coder/websocket/wsjson"
	"github.com/surya-gorla/devicebridge/internal/agent"
	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/opauth"
)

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
	session, err := Connect(ctx, endpoint, deviceID, deviceKey)
	if err != nil {
		return err
	}
	defer session.Close()
	session.conn.SetReadLimit(16 << 10)
	for {
		var request demorpc.Message
		if err := wsjson.Read(ctx, session.conn, &request); err != nil {
			return err
		}
		if request.Type != "request" || request.DeviceID != deviceID {
			session.conn.CloseNow()
			return errors.New("synthetic device received unrecognized operation")
		}
		result := demodevice.Execute(files, verifier, request)
		result.DeviceID = deviceID
		if err := wsjson.Write(ctx, session.conn, result); err != nil {
			return err
		}
	}
}
