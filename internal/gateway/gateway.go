// Package gateway implements a minimal local-only MCP Streamable HTTP foundation.
// This proof of concept exposes no filesystem, shell, or device control capabilities.
package gateway

import (
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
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
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !isLoopbackHost(r.Host) || !validLocalOrigin(r) {
		http.Error(w, "local origin required", http.StatusForbidden)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "application/json") {
		http.Error(w, "application/json required", http.StatusUnsupportedMediaType)
		return
	}
	if !acceptsMCP(r.Header.Values("Accept")) {
		http.Error(w, "Accept must include application/json and text/event-stream", http.StatusNotAcceptable)
		return
	}
	if version := r.Header.Get("MCP-Protocol-Version"); version != "" && !supportedLegacyVersion(version) {
		http.Error(w, "unsupported MCP protocol version", http.StatusBadRequest)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		http.Error(w, "request too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	var q request
	if err := json.Unmarshal(body, &q); err != nil {
		code, message := -32700, "parse error"
		if json.Valid(body) {
			code, message = -32600, "invalid JSON-RPC request"
		}
		writeRPCStatus(w, http.StatusBadRequest, json.RawMessage("null"), nil, &rpcError{code, message})
		return
	}
	if q.JSONRPC != "2.0" || q.Method == "" || !validID(q.ID) {
		writeRPCStatus(w, http.StatusBadRequest, json.RawMessage("null"), nil, &rpcError{-32600, "invalid JSON-RPC request"})
		return
	}
	if len(q.ID) == 0 {
		if strings.HasPrefix(q.Method, "notifications/") {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeRPCStatus(w, http.StatusBadRequest, json.RawMessage("null"), nil, &rpcError{-32600, "request ID required"})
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
		version := p.ProtocolVersion
		if !supportedLegacyVersion(version) {
			// Server selects a version it actually implements; never mirror an unsupported revision.
			version = "2025-11-25"
		}
		writeRPC(w, q.ID, map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]string{"name": "devicebridge-go", "version": "0.1.1"},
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

// These versions share the older, initialization-based MCP transport era.
// The 2026-07-28 protocol has different request metadata and is NOT implemented here.
func supportedLegacyVersion(v string) bool {
	return v == "2025-03-26" || v == "2025-06-18" || v == "2025-11-25"
}

func validID(id json.RawMessage) bool {
	if len(id) == 0 {
		return true
	}
	if string(id) == "null" {
		return true
	}
	switch id[0] {
	case '"':
		return true
	case '-':
		return true
	default:
		return id[0] >= '0' && id[0] <= '9'
	}
}

func acceptsMCP(headers []string) bool {
	var jsonOK, sseOK bool
	for _, header := range headers {
		for _, part := range strings.Split(header, ",") {
			media := strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
			switch {
			case strings.EqualFold(media, "application/json"):
				jsonOK = true
			case strings.EqualFold(media, "text/event-stream"):
				sseOK = true
			}
		}
	}
	return jsonOK && sseOK
}

func isLoopbackHost(hostPort string) bool {
	u, err := url.Parse("http://" + hostPort)
	if err != nil || u.User != nil {
		return false
	}
	host := u.Hostname()
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validLocalOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return true
	}
	u, err := url.Parse(o)
	if err != nil || u.Scheme != "http" || u.Host != r.Host || u.User != nil ||
		u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return isLoopbackHost(u.Host)
}

func writeRPC(w http.ResponseWriter, id json.RawMessage, result any, e *rpcError) {
	writeRPCStatus(w, http.StatusOK, id, result, e)
}

func writeRPCStatus(w http.ResponseWriter, status int, id json.RawMessage, result any, e *rpcError) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	encoder := json.NewEncoder(w)
	encoder.SetEscapeHTML(true)
	_ = encoder.Encode(response{JSONRPC: "2.0", ID: id, Result: result, Error: e})
}
