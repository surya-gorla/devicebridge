package pairedlink

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

var errDeviceProtocol = errors.New("invalid enrolled device protocol")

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

// Connect proves ownership of one enrolled private key on the SAME outbound
// WebSocket. It has NO fallback to shared dev tokens or unknown servers.
// This API is the explicit plaintext loopback lab. Use ConnectTLSWithKey for
// the verified TLS fixture path; neither API authorizes public deployment.
// A successful Connect authenticates a socket; only the prepared runner may
// subsequently announce executor readiness and receive file operations.
func Connect(ctx context.Context, endpoint, deviceID string, private ed25519.PrivateKey) (*ClientSession, error) {
	if len(private) != ed25519.PrivateKeySize {
		return nil, errors.New("valid device signing key required")
	}
	return ConnectWithKey(ctx, endpoint, deviceID, private)
}

// ConnectWithKey keeps a protected device private key behind its signing
// handle. The same loopback-only transport boundary applies as Connect.
func ConnectWithKey(ctx context.Context, endpoint, deviceID string, key crypto.Signer) (*ClientSession, error) {
	if !validSyntheticEndpoint(endpoint) {
		return nil, errors.New("synthetic loopback enrolled device parameters required")
	}
	// The legacy fixture is local for the entire connection, not just its
	// initial URL. Numeric loopback avoids DNS; a dedicated transport avoids
	// ambient proxy/client hooks; redirects cannot choose another server.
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
	return connectWithKey(ctx, endpoint, deviceID, key, client)
}

// Both transport modes use this one enrollment proof. Transport encryption
// never substitutes for the enrolled key or one-use operation permissions.
func connectWithKey(ctx context.Context, endpoint, deviceID string, key crypto.Signer, client *http.Client) (*ClientSession, error) {
	if ctx == nil || len(deviceID) != 36 ||
		!strings.HasPrefix(deviceID, "dev_") || key == nil {
		return nil, errors.New("synthetic loopback enrolled device parameters required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	public, ok := key.Public().(ed25519.PublicKey)
	if !ok || len(public) != ed25519.PublicKeySize {
		return nil, errors.New("valid device signing key required")
	}
	headers := http.Header{}
	headers.Set("X-Device-ID", deviceID)
	ctx, cancel := context.WithTimeout(ctx, HandshakeTimeout)
	defer cancel()
	conn, response, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{
		HTTPClient: client, HTTPHeader: headers, CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		if response != nil {
			switch response.StatusCode {
			case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
				return nil, ErrOffline
			default:
				// A refused/malformed HTTP upgrade is not a transport retry,
				// even if its diagnostic body includes an underlying I/O error.
				return nil, errDeviceProtocol
			}
		}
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
		return nil, errDeviceProtocol
	}
	signature, err := pairing.ConnectionProofWithKey(key, deviceID, challenge.Challenge)
	if err != nil {
		return nil, errors.Join(errDeviceProtocol, err)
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
		return nil, errDeviceProtocol
	}
	established = true
	return &ClientSession{conn: conn, deviceID: deviceID}, nil
}

func emptyControlFrame(frame demorpc.Message) bool {
	return frame.ID == "" && frame.Operation == "" && frame.Path == "" &&
		frame.Approval == "" && frame.Content == "" && len(frame.Entries) == 0 && frame.Error == ""
}

func (s *ClientSession) announceExecutorReady(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := wsjson.Write(ctx, s.conn, demorpc.Message{Type: "executor_ready", DeviceID: s.deviceID}); err != nil {
		return err
	}
	var response demorpc.Message
	if err := wsjson.Read(ctx, s.conn, &response); err != nil {
		return err
	}
	if response.Type != "executor_ready" || response.DeviceID != s.deviceID || !emptyControlFrame(response) {
		return errDeviceProtocol
	}
	return nil
}

// Retry only transport failures. Protocol, certificate and local signing
// failures stay terminal even when a wrapped cause also resembles I/O loss.
func retryableConnectionError(err error) bool {
	if err == nil || errors.Is(err, errDeviceProtocol) || errors.Is(err, context.Canceled) {
		return false
	}
	var syntax *json.SyntaxError
	var jsonType *json.UnmarshalTypeError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	var invalid x509.CertificateInvalidError
	var roots x509.SystemRootsError
	if errors.As(err, &syntax) || errors.As(err, &jsonType) || errors.As(err, &unknown) ||
		errors.As(err, &hostname) || errors.As(err, &invalid) || errors.As(err, &roots) {
		return false
	}
	if status := websocket.CloseStatus(err); status != -1 {
		return status == websocket.StatusNormalClosure || status == websocket.StatusGoingAway ||
			status == websocket.StatusInternalError || status == websocket.StatusTryAgainLater
	}
	var network *net.OpError
	if errors.As(err, &network) {
		// crypto/tls also uses net.OpError for fatal local/remote alerts.
		// Those are terminal protocol failures, not TCP recovery signals.
		if network.Net != "tcp" && network.Net != "tcp4" && network.Net != "tcp6" ||
			network.Op != "dial" && network.Op != "read" && network.Op != "write" {
			return false
		}
	}
	return errors.Is(err, ErrOffline) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, context.DeadlineExceeded) || network != nil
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
