// Package mcplocal exposes an explicitly selected local workspace through the
// official MCP Go SDK. This is a loopback-bound, read-only development server.
// No cloud broker, public access, shell or write operations are implemented.
package mcplocal

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/agent"
)

const maxRequestBody = 1 << 20

type ListArgs struct {
	Path     string `json:"path" jsonschema:"Workspace-relative directory, e.g. . or documents"`
	Approval string `json:"approval,omitempty" jsonschema:"One-use owner-signed grant; only required for separately connected devices"`
}

type ListResult struct {
	Entries []agent.Entry `json:"entries"`
}

type ReadArgs struct {
	Path     string `json:"path" jsonschema:"Workspace-relative text file in the approved folder"`
	Approval string `json:"approval,omitempty" jsonschema:"One-use owner-signed grant; only required for separately connected devices"`
}

type ReadResult struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Bytes   int    `json:"bytes"`
}

type StatusResult struct {
	Status string `json:"status"`
	Access string `json:"access"`
}

func isLocalHostPort(hostport string) bool {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil || port == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func validOrigin(r *http.Request) bool {
	raw := r.Header.Get("Origin")
	if raw == "" {
		return true
	}
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "http" && u.Host == r.Host &&
		u.User == nil && u.Path == "" && u.RawQuery == "" && u.Fragment == ""
}

// WorkspaceBackend is the narrow read-only boundary between the MCP transport
// and an independently authorized workspace. Each backend MUST enforce its own
// workspace scope, output limits and caller authorization. Passing a backend
// here does NOT authorize remote file access on its own.
type WorkspaceBackend interface {
	ListDir(context.Context, string, string) ([]agent.Entry, error)
	ReadFile(context.Context, string, string) ([]byte, error)
}

type localWorkspace struct{ files *agent.Files }

func (l localWorkspace) ListDir(_ context.Context, path, approval string) ([]agent.Entry, error) {
	if approval != "" {
		return nil, errors.New("local workspace does not accept remote authorization grants")
	}
	return l.files.ListDir(path)
}
func (l localWorkspace) ReadFile(_ context.Context, path, approval string) ([]byte, error) {
	if approval != "" {
		return nil, errors.New("local workspace does not accept remote authorization grants")
	}
	return l.files.ReadFile(path)
}

// NewHandler retains the explicit local filesystem scope from the initial MVP.
func NewHandler(files *agent.Files, token string) (http.Handler, error) {
	if files == nil {
		return nil, errors.New("an explicitly authorized workspace is required")
	}
	return NewHandlerWithBackend(localWorkspace{files: files}, token)
}

// NewHandlerWithBackend separates protocol handling from actual file access.
// Production implementations must independently authenticate the physical
// device and owner for every operation; the token here is DEV-ONLY.
func NewHandlerWithBackend(backend WorkspaceBackend, token string) (http.Handler, error) {
	if backend == nil {
		return nil, errors.New("a permission-enforcing workspace backend is required")
	}
	if len(token) < 32 {
		return nil, errors.New("development token must be at least 32 bytes")
	}
	expectedTokenHash := sha256.Sum256([]byte(token))
	server := mcp.NewServer(&mcp.Implementation{
		Name:    "devicebridge-local-go",
		Version: "0.2.0",
	}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{},
		Instructions: "Developer-only read-only access to an explicitly selected local folder. No remote computer or shell tools.",
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "devicebridge_status",
		Description: "Report the readiness of this local development gateway.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, StatusResult, error) {
		return nil, StatusResult{Status: "ready", Access: "local-only, read-only"}, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_directory",
		Description: "List up to 100 entries inside the operator-approved workspace.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, input ListArgs) (*mcp.CallToolResult, ListResult, error) {
		path := input.Path
		if path == "" {
			path = "."
		}
		entries, err := backend.ListDir(ctx, path, input.Approval)
		if err != nil {
			return nil, ListResult{}, err
		}
		return nil, ListResult{Entries: entries}, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "read_text_file",
		Description: "Read a UTF-8 file up to 64 KiB from the operator-approved workspace. Never executes commands.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, input ReadArgs) (*mcp.CallToolResult, ReadResult, error) {
		content, err := backend.ReadFile(ctx, input.Path, input.Approval)
		if err != nil {
			return nil, ReadResult{}, err
		}
		if !utf8.Valid(content) {
			return nil, ReadResult{}, errors.New("binary files are not permitted")
		}
		return nil, ReadResult{Path: input.Path, Content: string(content), Bytes: len(content)}, nil
	})

	sdkHandler := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{
			Stateless:                    true,
			JSONResponse:                 true,
			MaxRequestBodyBytes:          maxRequestBody,
			PropagateRequestCancellation: true,
		},
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, `{"status":"ok","service":"devicebridge-local-go"}`)
	})
	mux.Handle("/mcp", sdkHandler)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !isLocalHostPort(r.Host) || !validOrigin(r) {
			http.Error(w, "local host and origin required", http.StatusForbidden)
			return
		}
		if r.URL.Path == "/mcp" {
			auth := r.Header.Get("Authorization")
			if !strings.HasPrefix(auth, "Bearer ") {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "local development token required", http.StatusUnauthorized)
				return
			}
			candidate := sha256.Sum256([]byte(strings.TrimPrefix(auth, "Bearer ")))
			if subtle.ConstantTimeCompare(candidate[:], expectedTokenHash[:]) != 1 {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "invalid development token", http.StatusUnauthorized)
				return
			}
		}
		mux.ServeHTTP(w, r)
	}), nil
}
