// Package demorpc is an isolated, loopback-only proof that an MCP request can
// traverse an outbound WebSocket into a separately scoped synthetic device.
// It is not production device pairing, remote access or account authorization.
package demorpc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/surya-gorla/devicebridge/internal/agent"
)

var (
	ErrOffline  = errors.New("synthetic device is disconnected")
	ErrBusy     = errors.New("synthetic device request limit reached")
	ErrProtocol = errors.New("invalid synthetic device response")
)

const (
	DeviceID        = "demo-device"
	OperationRead   = "read"
	OperationList   = "list"
	maxPending      = 32
	maxPath         = 512
	maxWireResponse = 512 << 10
)

type Message struct {
	DeviceID  string        `json:"device_id,omitempty"`
	Type      string        `json:"type"`
	ID        string        `json:"id"`
	Operation string        `json:"operation,omitempty"`
	Path      string        `json:"path,omitempty"`
	Approval  string        `json:"approval,omitempty"`
	Content   string        `json:"content,omitempty"`
	Entries   []agent.Entry `json:"entries,omitempty"`
	Error     string        `json:"error,omitempty"`
}

type Broker struct {
	expectedHash [32]byte
	mu           sync.Mutex
	reserved     bool
	conn         *websocket.Conn
	closed       chan struct{}
	pending      map[string]chan Message
	writeMu      sync.Mutex
}

func NewBroker(token string) (*Broker, error) {
	if len(token) < 32 {
		return nil, errors.New("ephemeral demo token must be at least 32 bytes")
	}
	return &Broker{expectedHash: sha256.Sum256([]byte(token)), pending: make(map[string]chan Message)}, nil
}

func (b *Broker) Connected() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.conn != nil
}
func isLoopbackHost(hostPort string) bool {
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

func (b *Broker) DeviceHandler() http.Handler {
	return http.HandlerFunc(b.connect)
}

func (b *Broker) connect(w http.ResponseWriter, r *http.Request) {
	if !isLoopbackHost(r.Host) ||
		(r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "http://"+r.Host) {
		http.Error(w, "local host/origin required", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.Header.Get("X-Device-ID") != DeviceID {
		http.Error(w, "only a synthetic demo device is accepted", http.StatusBadRequest)
		return
	}
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") {
		http.Error(w, "synthetic device token required", http.StatusUnauthorized)
		return
	}
	actual := sha256.Sum256([]byte(strings.TrimPrefix(auth, "Bearer ")))
	if subtle.ConstantTimeCompare(actual[:], b.expectedHash[:]) != 1 {
		http.Error(w, "invalid demo device token", http.StatusUnauthorized)
		return
	}
	b.mu.Lock()
	if b.reserved {
		b.mu.Unlock()
		http.Error(w, "demo device already connected", http.StatusConflict)
		return
	}
	b.reserved = true
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		if b.closed != nil {
			close(b.closed)
		}
		b.conn = nil
		b.closed = nil
		b.reserved = false
		b.mu.Unlock()
	}()

	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionDisabled})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	conn.SetReadLimit(maxWireResponse)
	b.mu.Lock()
	b.conn = conn
	b.closed = make(chan struct{})
	b.mu.Unlock()

	for {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
		var result Message
		err := wsjson.Read(ctx, conn, &result)
		cancel()
		if err != nil {
			return
		}
		if result.Type != "result" || len(result.ID) != 32 {
			_ = conn.Close(websocket.StatusPolicyViolation, "response envelope required")
			return
		}
		b.mu.Lock()
		ch := b.pending[result.ID]
		if ch != nil {
			select {
			case ch <- result:
			default:
			}
		}
		b.mu.Unlock()
	}
}

func requestID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(id[:]), nil
}

func (b *Broker) execute(ctx context.Context, op, path, approval string) (Message, error) {
	if op != OperationRead && op != OperationList {
		return Message{}, errors.New("unsupported operation")
	}
	if len(path) == 0 || len(path) > maxPath {
		return Message{}, errors.New("invalid relative path")
	}
	if len(approval) == 0 || len(approval) > 4096 {
		return Message{}, errors.New("owner's one-use approval required")
	}
	id, err := requestID()
	if err != nil {
		return Message{}, err
	}
	out := make(chan Message, 1)

	b.mu.Lock()
	conn, done := b.conn, b.closed
	if conn == nil || done == nil {
		b.mu.Unlock()
		return Message{}, ErrOffline
	}
	if len(b.pending) >= maxPending {
		b.mu.Unlock()
		return Message{}, ErrBusy
	}
	b.pending[id] = out
	b.mu.Unlock()
	defer func() { b.mu.Lock(); delete(b.pending, id); b.mu.Unlock() }()

	b.writeMu.Lock()
	writeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	err = wsjson.Write(writeCtx, conn, Message{Type: "request", ID: id, Operation: op, Path: path, Approval: approval})
	cancel()
	b.writeMu.Unlock()
	if err != nil {
		return Message{}, err
	}
	select {
	case <-ctx.Done():
		return Message{}, ctx.Err()
	case <-done:
		return Message{}, ErrOffline
	case res := <-out:
		if res.Type != "result" || res.ID != id {
			return Message{}, ErrProtocol
		}
		if res.Error != "" {
			// Do not reflect unbounded device output or arbitrary error strings.
			if len(res.Error) > 160 {
				return Message{}, ErrProtocol
			}
			return Message{}, errors.New(res.Error)
		}
		return res, nil
	}
}

func (b *Broker) ListDir(ctx context.Context, path, approval string) ([]agent.Entry, error) {
	if path == "" {
		path = "."
	}
	res, err := b.execute(ctx, OperationList, path, approval)
	if err != nil {
		return nil, err
	}
	if len(res.Entries) > agent.DefaultMaxEntries {
		return nil, ErrProtocol
	}
	return res.Entries, nil
}
func (b *Broker) ReadFile(ctx context.Context, path, approval string) ([]byte, error) {
	res, err := b.execute(ctx, OperationRead, path, approval)
	if err != nil {
		return nil, err
	}
	if len(res.Content) > int(agent.DefaultMaxReadBytes) {
		return nil, ErrProtocol
	}
	return []byte(res.Content), nil
}

// Snapshot exposes only synthetic connectivity state, never a real device
// address, file path, credential or customer identity.
func (b *Broker) Snapshot() []byte {
	status := "offline"
	if b.Connected() {
		status = "connected"
	}
	data, _ := json.Marshal(map[string]string{"device": DeviceID, "state": status})
	return data
}
