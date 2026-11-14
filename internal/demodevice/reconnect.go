package demodevice

import (
	"context"
	"errors"
	"time"

	"github.com/surya-gorla/devicebridge/internal/opauth"
)

// RunWithReconnect keeps a synthetic test device connected to the exact same
// loopback broker. It NEVER replays file operations: disconnected calls fail
// at the broker and must be explicitly requested again by the MCP client.
// No device enrollment or production identity is implemented.
func RunWithReconnect(ctx context.Context, endpoint, token, fixture string, verifier *opauth.Verifier) error {
	if verifier == nil || !verifier.HasDurableState() {
		return errors.New("reconnecting device requires persistent permission history")
	}

	if !ValidDemoURL(endpoint) {
		return errors.New("demo reconnect requires a loopback broker endpoint")
	}
	if len(token) < 32 {
		return errors.New("demo reconnect requires a 32+ byte ephemeral token")
	}
	if _, err := ValidateFixture(fixture); err != nil {
		return err
	}
	delay := 250 * time.Millisecond
	for {
		connectedSince := time.Now()
		_ = Run(ctx, endpoint, token, fixture, verifier)
		if time.Since(connectedSince) > 30*time.Second {
			delay = 250 * time.Millisecond
		}
		if ctx.Err() != nil {
			return nil
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
		if delay < 4*time.Second {
			delay *= 2
		}
	}
}
