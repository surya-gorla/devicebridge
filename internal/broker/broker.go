// Package broker contains a synthetic-device-only WebSocket broker for
// local testing. It NEVER dispatches file, shell, mouse or keyboard operations.
package broker

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

var deviceIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

type frame struct {
	Type string `json:"type"`
	Seq  int64  `json:"seq"`
}

type Server struct {
	tokenHash  [32]byte
	maxDevices int
	mu         sync.Mutex
	sessions   map[string]*websocket.Conn
}

func New(token string, maxDevices int) (*Server, error) {
	if len(token) < 32 {
		return nil, errors.New("broker test token must be at least 32 bytes")
	}
	if maxDevices < 1 || maxDevices > 10000 {
		return nil, errors.New("maxDevices must be 1..10000")
	}
	return &Server{tokenHash: sha256.Sum256([]byte(token)), maxDevices: maxDevices, sessions: make(map[string]*websocket.Conn)}, nil
}

func (s *Server) Connected() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sessions)
}

func isLocalHostPort(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", 405)
			return
		}
		if !isLocalHostPort(r.Host) {
			http.Error(w, "local host required", 403)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{"service": "devicebridge-local-broker", "connected": s.Connected(), "max_devices": s.maxDevices})
	})
	mux.HandleFunc("/devices/connect", s.connect)
	return mux
}

func (s *Server) connect(w http.ResponseWriter, r *http.Request) {
	if !isLocalHostPort(r.Host) {
		http.Error(w, "local host required", http.StatusForbidden)
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
		http.Error(w, "unexpected origin", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	id := r.Header.Get("X-Device-ID")
	if !deviceIDPattern.MatchString(id) {
		http.Error(w, "invalid device ID", http.StatusBadRequest)
		return
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		http.Error(w, "device test authentication required", http.StatusUnauthorized)
		return
	}
	providedHash := sha256.Sum256([]byte(strings.TrimPrefix(auth, "Bearer ")))
	if subtle.ConstantTimeCompare(providedHash[:], s.tokenHash[:]) != 1 {
		http.Error(w, "device test authentication failed", http.StatusUnauthorized)
		return
	}

	// Reserve before WebSocket upgrade to avoid duplicate-ID and capacity races.
	s.mu.Lock()
	if _, duplicate := s.sessions[id]; duplicate {
		s.mu.Unlock()
		http.Error(w, "device already connected", http.StatusConflict)
		return
	}
	if len(s.sessions) >= s.maxDevices {
		s.mu.Unlock()
		http.Error(w, "device capacity reached", http.StatusTooManyRequests)
		return
	}
	s.sessions[id] = nil
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.sessions, id); s.mu.Unlock() }()

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	s.mu.Lock()
	s.sessions[id] = conn
	s.mu.Unlock()
	defer conn.CloseNow()
	conn.SetReadLimit(4096)

	for {
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		var message frame
		err := wsjson.Read(ctx, conn, &message)
		cancel()
		if err != nil {
			return
		}
		if message.Type != "heartbeat" || message.Seq < 0 {
			_ = conn.Close(websocket.StatusPolicyViolation, "heartbeat only")
			return
		}
		replyCtx, replyCancel := context.WithTimeout(r.Context(), 5*time.Second)
		err = wsjson.Write(replyCtx, conn, frame{Type: "ack", Seq: message.Seq})
		replyCancel()
		if err != nil {
			return
		}
	}
}
