// Package gateway implements a minimal local-only MCP Streamable HTTP foundation.
// This proof of concept exposes no filesystem, shell, or device control capabilities.
package gateway

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

const maxBody = 1 << 20

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}
type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}
type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}
type tool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	InputSchema any    `json:"inputSchema"`
}

func NewHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", 405)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"status":"ok","service":"devicebridge-go"}`)
	})
	mux.HandleFunc("/mcp", handleMCP)
	return mux
}

func handleMCP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		http.Error(w, "application/json required", http.StatusUnsupportedMediaType)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		http.Error(w, "request too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	var q request
	if err := json.Unmarshal(body, &q); err != nil || q.JSONRPC != "2.0" || q.Method == "" {
		writeRPC(w, json.RawMessage("null"), nil, &rpcError{-32600, "invalid JSON-RPC request"})
		return
	}
	if len(q.ID) == 0 {
		// MCP notifications do not receive JSON-RPC responses.
		if strings.HasPrefix(q.Method, "notifications/") {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeRPC(w, json.RawMessage("null"), nil, &rpcError{-32600, "request ID required"})
		return
	}
	switch q.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		if json.Unmarshal(q.Params, &p) != nil || p.ProtocolVersion == "" {
			writeRPC(w, q.ID, nil, &rpcError{-32602, "protocolVersion is required"})
			return
		}
		// Minimal compatibility foundation. Negotiate the requested version for now.
		writeRPC(w, q.ID, map[string]any{
			"protocolVersion": p.ProtocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]string{"name": "devicebridge-go", "version": "0.1.0"},
		}, nil)
	case "ping":
		writeRPC(w, q.ID, map[string]any{}, nil)
	case "tools/list":
		writeRPC(w, q.ID, map[string]any{"tools": []tool{{
			Name:        "devicebridge_status",
			Description: "Return static gateway readiness; never touches a computer.",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
		}}}, nil)
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if json.Unmarshal(q.Params, &p) != nil || p.Name != "devicebridge_status" {
			writeRPC(w, q.ID, nil, &rpcError{-32602, "unknown or malformed tool"})
			return
		}
		if len(p.Arguments) > 0 {
			writeRPC(w, q.ID, nil, &rpcError{-32602, "this tool takes no arguments"})
			return
		}
		writeRPC(w, q.ID, map[string]any{"content": []any{map[string]string{"type": "text", "text": "DeviceBridge gateway ready (local development only; no devices connected)"}}}, nil)
	default:
		writeRPC(w, q.ID, nil, &rpcError{-32601, "method not found"})
	}
}

func writeRPC(w http.ResponseWriter, id json.RawMessage, result any, e *rpcError) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Mcp-Session-Id", "")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Access-Control-Allow-Origin", "")
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(true)
	_ = encoder.Encode(response{JSONRPC: "2.0", ID: id, Result: result, Error: e})
}
