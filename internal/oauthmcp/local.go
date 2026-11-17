// Package oauthmcp proves modern MCP request authentication on a loopback-only,
// status-only test surface. No enrolled device, file, shell, cloud or payment
// operation is exposed here. It is not a production OAuth resource server.
package oauthmcp

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/oauthmeta"
	"github.com/surya-gorla/devicebridge/internal/resourceauth"
)

const (
	localStatusScope = "devices:list"
	maxBodyBytes     = 1 << 20
)

type Status struct {
	Status string `json:"status"`
	Access string `json:"access"`
}

func isLoopbackSocket(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func isLoopbackHost(hostport string) bool {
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

// NewLocalHandler combines the already reviewed JWT verifier interface,
// RFC 9728 discovery helper and official modern Go MCP SDK in a narrow
// test-only proof. The caller MUST use an approved local-only HTTP listener.
//
// Every MCP HTTP request must have a valid user-bound access token with
// devices:list scope; the SDK tool rechecks the original principal lifetime.
// No device is enrolled by this handler. It must never be mounted publicly
// or mistaken for user-attended device consent or a production OAuth flow.
// NewLocalHandler attaches the official MCP SDK to the one reviewed
// resourceauth.HTTPGuard. It neither issues tokens nor exposes device tools.
// A caller must mount it only on an actual loopback listener: a reverse proxy
// forwarding remote traffic as loopback would defeat this lab-only boundary.
func NewLocalHandler(guard *resourceauth.HTTPGuard) (http.Handler, error) {
	if guard == nil {
		return nil, errors.New("a configured OAuth resource guard is required")
	}
	server := mcp.NewServer(&mcp.Implementation{
		Name: "devicebridge-oauth-local-lab", Version: "0.1.0",
	}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{},
		Instructions: "Local synthetic authentication lab only. No computer access or file tools.",
	})
	mcp.AddTool(server, &mcp.Tool{
		Name:        "devicebridge_status",
		Description: "Report local synthetic OAuth handshake health; never accesses a device.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, Status, error) {
		owner, ok := resourceauth.PrincipalFromContext(ctx)
		if !ok || !owner.HasScope(localStatusScope, time.Now()) {
			return nil, Status{}, errors.New("account not authorized for device listing")
		}
		return nil, Status{Status: "ready", Access: "synthetic-only, no devices"}, nil
	})

	sdk := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{
			Stateless: true, JSONResponse: true,
			MaxRequestBodyBytes: maxBodyBytes, PropagateRequestCancellation: true,
		},
	)
	protected, err := guard.Protect(localStatusScope, sdk)
	if err != nil {
		return nil, errors.New("required device-listing scope is not configured")
	}
	discovery := guard.Discovery()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r == nil || r.URL == nil ||
			!isLoopbackSocket(r.RemoteAddr) || !isLoopbackHost(r.Host) {
			http.Error(w, "local loopback peer and host required", http.StatusForbidden)
			return
		}
		if r.URL.Path == oauthmeta.WellKnownPath+"/mcp" {
			discovery.ServeHTTP(w, r)
			return
		}
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		// The guard is the sole bearer/Origin/path/audience/scope boundary.
		// The MCP handler receives only the already verified owner context.
		protected.ServeHTTP(w, r)
	}), nil
}
