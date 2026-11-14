package demorpc

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"net/http"

	"github.com/surya-gorla/devicebridge/internal/mcplocal"
)

// Handler exposes a single local-only demo broker with the official MCP tools
// and an outbound synthetic device WebSocket. No external network or OAuth.
func (b *Broker) Handler(token string) (http.Handler, error) {
	hash := sha256.Sum256([]byte(token))
	if subtle.ConstantTimeCompare(hash[:], b.expectedHash[:]) == 1 {
		return nil, errors.New("MCP and demo-device roles require different development tokens")
	}
	mcpHandler, err := mcplocal.NewHandlerWithBackend(b, token)
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	mux.Handle("/mcp", mcpHandler)
	mux.Handle("/readyz", mcpHandler)
	mux.Handle("/devices/connect", b.DeviceHandler())
	mux.HandleFunc("/demo-status", func(w http.ResponseWriter, r *http.Request) {
		if !isLoopbackHost(r.Host) || r.Header.Get("Origin") != "" && r.Header.Get("Origin") != "http://"+r.Host {
			http.Error(w, "local host/origin required", http.StatusForbidden)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, string(b.Snapshot()))
	})
	return mux, nil
}
