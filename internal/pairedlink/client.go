package pairedlink

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

type ClientSession struct {
	conn     *websocket.Conn
	deviceID string
	mu       sync.Mutex
}

func (s *ClientSession) Close() error {
	if s == nil || s.conn == nil {
		return nil
	}
	return s.conn.CloseNow()
}
func validSyntheticEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && len(raw) <= 512 && !strings.ContainsAny(raw, "\x00\r\n\t") &&
		u.Scheme == "ws" && literalLoopbackAuthority(u.Host) &&
		u.Path == "/paired/connect" && u.RawPath == "" && u.User == nil &&
		u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.RawFragment == "" &&
		u.Opaque == "" && u.String() == raw
}

func literalLoopbackAuthority(authority string) bool {
	host, port, err := net.SplitHostPort(authority)
	if err != nil {
		return false
	}
	ip, err := netip.ParseAddr(host)
	number, portErr := strconv.Atoi(port)
	return err == nil && ip.IsLoopback() && ip.Zone() == "" && !ip.Is4In6() &&
		ip.String() == host && portErr == nil && number > 0 && number <= 65535 &&
		strconv.Itoa(number) == port && net.JoinHostPort(host, port) == authority
}

// Connect proves ownership of one enrolled private key on the SAME outbound
// WebSocket. It has NO fallback to shared dev tokens or unknown servers.
// Production will need TLS and OS-protected device keys instead of this lab.
func Connect(ctx context.Context, endpoint, deviceID string, private ed25519.PrivateKey) (*ClientSession, error) {
	if ctx == nil || !validSyntheticEndpoint(endpoint) || len(deviceID) != 36 ||
		!strings.HasPrefix(deviceID, "dev_") || len(private) != ed25519.PrivateKeySize {
		return nil, errors.New("synthetic loopback enrolled device parameters required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Keep the entire connection local: no DNS, ambient HTTP/proxy hooks or
	// redirects choosing another server after the initial endpoint check.
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout: HandshakeTimeout, KeepAlive: 30 * time.Second,
		}).DialContext,
		ResponseHeaderTimeout:  HandshakeTimeout,
		MaxResponseHeaderBytes: 16 << 10,
		DisableCompression:     true,
	}
	client := &http.Client{Transport: transport, Timeout: 0,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	// Bound only upgrade/proof setup. The returned socket and later operations
	// do not inherit a total HTTP response timeout or this child context.
	ctx, cancel := context.WithTimeout(ctx, HandshakeTimeout)
	defer cancel()
	headers := http.Header{}
	headers.Set("X-Device-ID", deviceID)
	conn, _, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{
		HTTPClient: client, HTTPHeader: headers, CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return nil, err
	}
	established := false
	defer func() {
		if !established {
			conn.CloseNow()
		}
	}()
	conn.SetReadLimit(4096)
	var challenge Message
	err = wsjson.Read(ctx, conn, &challenge)
	if err != nil {
		return nil, err
	}
	if challenge.Type != "challenge" || challenge.DeviceID != deviceID ||
		len(challenge.Challenge) != 64 {
		return nil, errors.New("invalid same-connection challenge")
	}
	signature, err := pairing.ConnectionProof(private, deviceID, challenge.Challenge)
	if err != nil {
		return nil, err
	}
	err = wsjson.Write(ctx, conn, Message{
		Type: "proof", DeviceID: deviceID,
		Signature: base64.RawURLEncoding.EncodeToString(signature),
	})
	if err != nil {
		return nil, err
	}
	var ready Message
	err = wsjson.Read(ctx, conn, &ready)
	if err != nil {
		return nil, err
	}
	if ready.Type != "ready" || ready.DeviceID != deviceID {
		return nil, errors.New("broker refused enrolled device connection")
	}
	established = true
	return &ClientSession{conn: conn, deviceID: deviceID}, nil
}
func (s *ClientSession) Ping(ctx context.Context) error {
	if s == nil || s.conn == nil {
		return errors.New("not connected")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := wsjson.Write(ctx, s.conn, Message{Type: "ping", DeviceID: s.deviceID}); err != nil {
		return err
	}
	var response Message
	if err := wsjson.Read(ctx, s.conn, &response); err != nil {
		return err
	}
	if response.Type != "pong" || response.DeviceID != s.deviceID {
		return errors.New("invalid broker response")
	}
	return nil
}
