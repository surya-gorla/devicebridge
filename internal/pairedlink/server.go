// Package pairedlink is an isolated, loopback-only demonstration of binding
// a registered device's Ed25519 possession proof to the SAME WebSocket.
// Read-only fixture operations are relayed only behind independent account,
// device and one-use owner permission checks.
//
// Enrollment is performed separately by the pairing state machine. Neither
// an AI-client OAuth token nor an old shared device development token is
// accepted as a substitute for device-key proof.
package pairedlink

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/surya-gorla/devicebridge/internal/agent"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/pairing"
	"golang.org/x/sync/semaphore"
)

const (
	MaxPendingConnections   = 16
	MaxActiveSessions       = 32
	HandshakeTimeout        = 5 * time.Second
	RevocationCheckInterval = 200 * time.Millisecond
	defaultIdleTimeout      = 60 * time.Second
)

type Message struct {
	Type      string `json:"type"`
	DeviceID  string `json:"device_id,omitempty"`
	Challenge string `json:"challenge,omitempty"`
	Signature string `json:"signature,omitempty"`
}
type activeSession struct {
	conn    *websocket.Conn
	device  pairing.Device
	ready   chan struct{}
	done    chan struct{}
	mu      sync.Mutex
	pending map[string]chan demorpc.Message
	writeMu *semaphore.Weighted
}

func (s *activeSession) executorReady() bool {
	select {
	case <-s.ready:
	default:
		return false
	}
	select {
	case <-s.done:
		return false
	default:
		return true
	}
}

type Server struct {
	coordinator *pairing.Coordinator
	pending     chan struct{}
	mu          sync.Mutex
	active      map[string]*activeSession
	connections map[*websocket.Conn]struct{}
	closed      bool
	// Set only at construction, before any client connects; internal tests
	// may shorten this to prove heartbeat liveness without a 60-second sleep.
	idleTimeout time.Duration
	// Nonempty only for the explicitly configured TLS fixture constructor.
	// The authority is immutable and never supplied by a device/token.
	tlsAuthority string
}

func NewServer(coordinator *pairing.Coordinator) (*Server, error) {
	if coordinator == nil {
		return nil, errors.New("enrolled device coordinator required")
	}
	return &Server{
		coordinator: coordinator,
		pending:     make(chan struct{}, MaxPendingConnections),
		active:      make(map[string]*activeSession),
		connections: make(map[*websocket.Conn]struct{}),
		idleTimeout: defaultIdleTimeout,
	}, nil
}
func loopbackHost(hostPort string) bool {
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil || port == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(s.connect)
}
func (s *Server) IsConnected(deviceID string) bool {
	s.mu.Lock()
	session := s.active[deviceID]
	ok := !s.closed && session != nil && session.executorReady()
	s.mu.Unlock()
	if !ok {
		return false
	}
	active, err := s.coordinator.IsDeviceActive(deviceID)
	return err == nil && active
}

// ConnectedCount counts authenticated sockets for capacity/diagnostics;
// IsConnected additionally requires an acknowledged, usable local executor.
func (s *Server) ConnectedCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.active)
}

// Close owns upgraded WebSockets, which net/http.Server.Shutdown does not.
// It is idempotent and denies readiness/dispatch before closing every socket,
// including connections still proving their key or preparing their executor.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	connections := make([]*websocket.Conn, 0, len(s.connections))
	for conn := range s.connections {
		connections = append(connections, conn)
	}
	s.mu.Unlock()
	for _, conn := range connections {
		_ = conn.CloseNow()
	}
	return nil
}

func (s *Server) currentExecutor(deviceID string, session *activeSession) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && session != nil && s.active[deviceID] == session && session.executorReady()
}
func (s *Server) disconnect(id string, session *activeSession) {
	s.mu.Lock()
	if s.active[id] == session {
		delete(s.active, id)
	}
	s.mu.Unlock()
}
func (s *Server) connect(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	closed := s.closed
	s.mu.Unlock()
	if closed {
		http.Error(w, "device relay stopped", http.StatusServiceUnavailable)
		return
	}
	// This remains a loopback fixture even when TLS is explicitly enabled.
	if !s.allowedTransport(r) {
		http.Error(w, "loopback-only device lab", http.StatusForbidden)
		return
	}
	if r.URL.Path != "/paired/connect" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		r.URL.RawPath != "" || r.URL.Fragment != "" || r.URL.RawFragment != "" ||
		r.URL.Scheme != "" || r.URL.Host != "" || r.URL.Opaque != "" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := r.Header.Get("X-Device-ID")
	if !strings.HasPrefix(id, "dev_") || len(id) != 36 {
		http.Error(w, "registered device identifier required", http.StatusBadRequest)
		return
	}
	// At most 16 unauthenticated WebSocket handshakes concurrently.
	select {
	case s.pending <- struct{}{}:
	default:
		http.Error(w, "too many pending device handshakes", http.StatusServiceUnavailable)
		return
	}
	pendingHeld := true
	defer func() {
		if pendingHeld {
			<-s.pending
		}
	}()
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.connections[conn] = struct{}{}
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.connections, conn); s.mu.Unlock() }()
	conn.SetReadLimit(4096)
	challenge, err := s.coordinator.StartConnectionChallenge(id)
	if err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "device not enrolled or challenge already active")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), HandshakeTimeout)
	err = wsjson.Write(ctx, conn, Message{Type: "challenge", DeviceID: id, Challenge: challenge})
	if err != nil {
		cancel()
		return
	}
	var proof Message
	err = wsjson.Read(ctx, conn, &proof)
	cancel()
	if err != nil {
		return
	}
	if proof.Type != "proof" || proof.DeviceID != id || len(proof.Signature) > 128 {
		_ = conn.Close(websocket.StatusPolicyViolation, "invalid device proof")
		return
	}
	signature, err := base64.RawURLEncoding.DecodeString(proof.Signature)
	if err != nil || len(signature) != 64 {
		_ = conn.Close(websocket.StatusPolicyViolation, "invalid device signature")
		return
	}
	device, err := s.coordinator.VerifyConnectionProof(id, challenge, signature)
	if err != nil {
		_ = conn.Close(websocket.StatusPolicyViolation, "device authentication denied")
		return
	}
	session := &activeSession{
		conn: conn, device: device, ready: make(chan struct{}),
		done: make(chan struct{}), pending: make(map[string]chan demorpc.Message),
		writeMu: semaphore.NewWeighted(1),
	}
	s.mu.Lock()
	if s.closed || len(s.active) >= MaxActiveSessions || s.active[id] != nil {
		s.mu.Unlock()
		_ = conn.Close(websocket.StatusPolicyViolation, "duplicate or full device connection")
		return
	}
	s.active[id] = session
	s.mu.Unlock()
	defer func() { close(session.done); s.disconnect(id, session) }()
	<-s.pending
	pendingHeld = false
	// Recheck revocation after the proof and after acquiring the active
	// session slot. The periodic watcher remains a backup, and future file
	// dispatch must repeat the authorization check for every operation.
	if active, checkErr := s.coordinator.IsDeviceActive(id); checkErr != nil || !active {
		conn.CloseNow()
		return
	}

	ctx, cancel = context.WithTimeout(r.Context(), HandshakeTimeout)
	err = wsjson.Write(ctx, conn, Message{Type: "ready", DeviceID: id})
	cancel()
	if err != nil {
		return
	}
	conn.SetReadLimit(maxDeviceReadBytes)

	liveCtx, cancelLive := context.WithCancel(r.Context())
	watcherDone := make(chan struct{})
	go func() {
		defer close(watcherDone)
		ticker := time.NewTicker(RevocationCheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-liveCtx.Done():
				return
			case <-ticker.C:
				active, err := s.coordinator.IsDeviceActive(id)
				if err != nil || !active {
					// Disconnect a revoked device even while no frames arrive.
					// First cancel the reader, then tear down TCP promptly.
					// Waiting for the peer's close acknowledgment would keep
					// a revoked device attached for several more seconds.
					cancelLive()
					conn.CloseNow()
					return
				}
			}
		}
	}()
	defer func() { cancelLive(); <-watcherDone }()
	for {
		readCtx, readCancel := context.WithTimeout(liveCtx, s.idleTimeout)
		var request demorpc.Message
		err = wsjson.Read(readCtx, conn, &request)
		readCancel()
		if err != nil {
			return
		}
		if request.DeviceID != id {
			conn.CloseNow()
			return
		}
		active, authErr := s.coordinator.IsDeviceActive(id)
		if authErr != nil || !active {
			conn.CloseNow()
			return
		}
		switch request.Type {
		case "executor_ready":
			if session.executorReady() || !emptyControlFrame(request) {
				_ = conn.Close(websocket.StatusPolicyViolation, "invalid executor readiness")
				return
			}
			if err := session.writeMu.Acquire(liveCtx, 1); err != nil {
				return
			}
			writeCtx, writeCancel := context.WithTimeout(liveCtx, HandshakeTimeout)
			err = wsjson.Write(writeCtx, conn, demorpc.Message{Type: "executor_ready", DeviceID: id})
			writeCancel()
			session.writeMu.Release(1)
			if err != nil {
				return
			}
			close(session.ready)
		case "result":
			if !session.executorReady() || len(request.ID) != 32 ||
				len(request.Content) > int(agent.DefaultMaxReadBytes) ||
				len(request.Error) > 160 ||
				len(request.Entries) > agent.DefaultMaxEntries {
				conn.CloseNow()
				return
			}
			session.mu.Lock()
			ch := session.pending[request.ID]
			if ch != nil {
				select {
				case ch <- request:
				default:
				}
			}
			session.mu.Unlock()
		case "ping":
			if !emptyControlFrame(request) {
				_ = conn.Close(websocket.StatusPolicyViolation, "invalid heartbeat")
				return
			}
			if err := session.writeMu.Acquire(liveCtx, 1); err != nil {
				return
			}
			writeCtx, writeCancel := context.WithTimeout(liveCtx, HandshakeTimeout)
			err = wsjson.Write(writeCtx, conn, demorpc.Message{Type: "pong", DeviceID: id})
			writeCancel()
			session.writeMu.Release(1)
			if err != nil {
				return
			}
		default:
			conn.CloseNow()
			return
		}
	}
}
