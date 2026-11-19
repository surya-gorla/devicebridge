package pairedlink

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket/wsjson"
	"github.com/golang-jwt/jwt/v5"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/pairing"
	"github.com/surya-gorla/devicebridge/internal/resourceauth"
)

// This closes a gap in the earlier queue regression: a fake verifier or merely
// checking the returned error cannot prove that no request reached the device.
func TestSignedJWTExpiryWhileQueuedSendsNoDeviceFrame(t *testing.T) {
	var seconds atomic.Int64
	seconds.Store(time.Now().Unix())
	clock := func() time.Time { return time.Unix(seconds.Load(), 0).UTC() }
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://queue-issuer.example.test"
	const audience = "https://127.0.0.1:44550/mcp"
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": issuer, "aud": audience, "sub": "fixture-human-owner", "tenant_id": "queue-tenant",
		"scope": "devices:list devices:manage files:read", "principal_type": "user", "client_id": "queue-client",
		"jti": "queue-access-token", "iat": seconds.Load(), "nbf": seconds.Load(), "exp": seconds.Load() + 5,
	})
	token.Header["kid"], token.Header["typ"] = "queue-key", "at+jwt"
	raw, err := token.SignedString(private)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := resourceauth.NewVerifier(resourceauth.Config{
		Issuer: issuer, Audience: audience, Keys: map[string]*rsa.PublicKey{"queue-key": &private.PublicKey}, Clock: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	owner, err := pairing.AuthorizeOwner(context.Background(), raw, verifier,
		pairing.TokenRequirements{Issuer: issuer, Audience: audience}, clock())
	if err != nil {
		t.Fatal(err)
	}
	f := newFixtureWithClock(t, clock, owner)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	client, err := Connect(ctx, f.url, f.device.ID, f.private)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	announceTestExecutor(t, ctx, f, client)
	backend, err := f.server.WorkspaceForAccount(owner, f.device.ID)
	if err != nil {
		t.Fatal(err)
	}
	f.server.mu.Lock()
	session := f.server.active[f.device.ID]
	f.server.mu.Unlock()
	if session == nil {
		t.Fatal("verified device did not attach")
	}
	if err := session.writeMu.Acquire(ctx, 1); err != nil {
		t.Fatal(err)
	}
	locked := true
	defer func() {
		if locked {
			session.writeMu.Release(1)
		}
	}()
	done := make(chan error, 1)
	go func() {
		// A sentinel permission is deliberate: expiry must deny before a
		// frame reaches the device, without depending on its grant verifier.
		_, err := backend.ReadFile(ctx, "fixture.txt", "never-send-this-permission")
		done <- err
	}()
	waitUntil(t, func() bool {
		session.mu.Lock()
		defer session.mu.Unlock()
		return len(session.pending) == 1
	})
	seconds.Add(6)
	session.writeMu.Release(1)
	locked = false
	select {
	case err := <-done:
		if !errors.Is(err, ErrOwnerDenied) {
			t.Fatalf("expired queued JWT returned %v", err)
		}
	case <-ctx.Done():
		t.Fatal("expired queued operation did not deny promptly")
	}
	readCtx, stopRead := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer stopRead()
	var received demorpc.Message
	if err := wsjson.Read(readCtx, client.conn, &received); err == nil {
		t.Fatal("expired account's queued request reached the device")
	} else if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("device connection failed before no-dispatch could be observed: %v", err)
	}
}
