package pairedlink

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"math/rand/v2"
	"time"

	"github.com/coder/websocket/wsjson"
	"github.com/surya-gorla/devicebridge/internal/agent"
	"github.com/surya-gorla/devicebridge/internal/demodevice"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/opauth"
	"golang.org/x/sync/semaphore"
)

const syntheticHeartbeatInterval = 20 * time.Second
const maxSyntheticReconnects = 3

// RunSyntheticDevice performs signed, read-only operations through the
// enrolled-device WebSocket. It is strictly restricted to a marked
// disposable fixture in the OS temporary directory.
//
// The physical synthetic device checks BOTH Ed25519 device enrollment and a
// separate, durable one-use owner-signed permission for each file operation.
// Transient transport loss permits at most three reconnects per invocation;
// no request/result is retained or replayed and each socket proves its key anew.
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
	if ctx == nil || interval <= 0 || interval > time.Minute {
		return errors.New("synthetic heartbeat interval is invalid")
	}
	identity, err := demodevice.DemoIdentityForDevice(fixture, tenant, owner, deviceID)
	if err != nil {
		return err
	}
	if verifier == nil || !verifier.MatchesDurableIdentity(identity) {
		return errors.New("synthetic device authorization is not bound to enrolled owner and workspace")
	}
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := verifier.CheckDurableState(); err != nil {
			return err
		}
		if attempt > 0 {
			// One bounded budget for this invocation; a briefly successful
			// socket cannot reset the counter and create an endless flap loop.
			delay := min(250*time.Millisecond<<uint(attempt-1), time.Second)
			delay = delay/2 + time.Duration(rand.Int64N(int64(delay/2)+1))
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			case <-timer.C:
			}
			if err := verifier.CheckDurableState(); err != nil {
				return err
			}
		}
		current, err := demodevice.DemoIdentityForDevice(fixture, tenant, owner, deviceID)
		if err != nil || current != identity {
			return errors.New("synthetic workspace identity is unavailable")
		}
		err = runSyntheticSession(ctx, deviceID, fixture, verifier, interval, connect)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if stateErr := verifier.CheckDurableState(); stateErr != nil {
			return stateErr
		}
		if !retryableConnectionError(err) {
			return err
		}
		if attempt == maxSyntheticReconnects {
			return ErrOffline
		}
	}
}

func runSyntheticSession(
	ctx context.Context, deviceID, fixture string, verifier *opauth.Verifier, interval time.Duration,
	connect func(context.Context) (*ClientSession, error),
) error {
	files, err := agent.OpenFiles(fixture, agent.DefaultMaxReadBytes, agent.DefaultMaxEntries)
	if err != nil {
		return err
	}
	defer files.Close()
	// The one setup budget covers upgrade, enrolled proof and readiness.
	// It is canceled before the long-lived reader/heartbeat use their own ctx.
	setupCtx, cancelSetup := context.WithTimeout(ctx, HandshakeTimeout)
	session, err := connect(setupCtx)
	if err != nil {
		cancelSetup()
		return err
	}
	defer session.Close()
	if err = verifier.CheckDurableState(); err == nil {
		err = session.announceExecutorReady(setupCtx)
	}
	cancelSetup()
	if err != nil {
		return err
	}
	if err := verifier.CheckDurableState(); err != nil {
		return err
	}
	session.conn.SetReadLimit(16 << 10)
	heartbeatCtx, cancelHeartbeat := context.WithCancel(ctx)
	heartbeatDone := make(chan struct{})
	writeMu := semaphore.NewWeighted(1)
	go func() {
		defer close(heartbeatDone)
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		health := time.NewTicker(RevocationCheckInterval)
		defer health.Stop()
		for {
			select {
			case <-heartbeatCtx.Done():
				return
			case <-health.C:
				if err := verifier.CheckDurableState(); err != nil {
					_ = session.conn.CloseNow()
					return
				}
			case <-ticker.C:
				pingCtx, cancel := context.WithTimeout(heartbeatCtx, HandshakeTimeout)
				err := writeMu.Acquire(pingCtx, 1)
				if err == nil {
					err = wsjson.Write(pingCtx, session.conn, demorpc.Message{Type: "ping", DeviceID: deviceID})
					writeMu.Release(1)
				}
				cancel()
				if err != nil {
					// A dead connection must not remain in the reader forever.
					// The outer loop alone owns the bounded reconnect budget.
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
		if err := verifier.CheckDurableState(); err != nil {
			return err
		}
		if request.Type == "pong" {
			if request.DeviceID != deviceID || !emptyControlFrame(request) {
				session.conn.CloseNow()
				return errDeviceProtocol
			}
			continue
		}
		if request.Type != "request" || request.DeviceID != deviceID {
			session.conn.CloseNow()
			return errDeviceProtocol
		}
		result := demodevice.Execute(files, verifier, request)
		result.DeviceID = deviceID
		writeCtx, cancelWrite := context.WithTimeout(ctx, HandshakeTimeout)
		err := writeMu.Acquire(writeCtx, 1)
		if err == nil {
			if err = verifier.CheckDurableState(); err == nil {
				err = wsjson.Write(writeCtx, session.conn, result)
			}
			writeMu.Release(1)
		}
		cancelWrite()
		if err != nil {
			return err
		}
	}
}
