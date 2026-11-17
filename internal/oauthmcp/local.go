// Package oauthmcp proves modern MCP request authentication on a loopback-only,
// status-only test surface. No enrolled device, file, shell, cloud or payment
// operation is exposed here. It is not a production OAuth resource server.
package oauthmcp

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/oauthmeta"
	"github.com/surya-gorla/devicebridge/internal/pairing"
)

const (
	localStatusScope = "devices:list"
	maxBodyBytes     = 1 << 20
)

type ownerContextKey struct{}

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

func validOrigin(r *http.Request) bool {
	values := r.Header.Values("Origin")
	if len(values) == 0 {
		return true
	}
	// Multiple Origin headers are ambiguous even if one equals the
	// expected loopback origin. Never rely on Header.Get's first value.
	if len(values) != 1 || values[0] == "" {
		return false
	}
	origin, err := url.Parse(values[0])
	return err == nil && origin.Scheme == "http" && origin.Host == r.Host &&
		origin.User == nil && origin.Path == "" && origin.RawQuery == "" &&
		origin.Fragment == ""
}

func bearerToken(r *http.Request) (string, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 || !strings.HasPrefix(values[0], "Bearer ") {
		return "", false
	}
	token := strings.TrimPrefix(values[0], "Bearer ")
	if len(token) < 32 || len(token) > 8192 ||
		strings.TrimSpace(token) != token || strings.ContainsFunc(token, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", false
	}
	return token, true
}

// NewLocalHandler combines the already reviewed JWT verifier interface,
// RFC 9728 discovery helper and official modern Go MCP SDK in a narrow
// test-only proof. The caller MUST use an approved local-only HTTP listener.
//
// Every MCP HTTP request must have a valid user-bound access token with
// devices:list scope; the SDK tool rechecks the original principal lifetime.
// No device is enrolled by this handler. It must never be mounted publicly
// or mistaken for user-attended device consent or a production OAuth flow.
func NewLocalHandler(
	verifier pairing.TokenVerifier,
	requirements pairing.TokenRequirements,
	metadata *oauthmeta.Endpoint,
) (http.Handler, error) {
	if verifier == nil || metadata == nil ||
		requirements.Issuer == "" || requirements.Audience == "" ||
		requirements.Issuer != metadata.AuthorizationServer() ||
		requirements.Audience != metadata.ResourceID() ||
		!metadata.CanChallenge(localStatusScope) {
		return nil, errors.New("verifier, discoverable scope and exact pinned issuer/resource binding required")
	}
	resourceURL, err := url.Parse(metadata.ResourceID())
	if err != nil || resourceURL.Path != "/mcp" {
		return nil, errors.New("synthetic MCP resource must bind to exact /mcp path")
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
		owner, ok := ctx.Value(ownerContextKey{}).(pairing.VerifiedOwner)
		if !ok || !owner.AllowsScope(localStatusScope, time.Now()) {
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

	deny := func(w http.ResponseWriter) {
		// Missing scope configuration is a server error, never a fallback to
		// accepting an unverified bearer or returning protected information.
		if err := metadata.WriteUnauthorized(w, localStatusScope); err != nil {
			http.Error(w, "authentication configuration unavailable", http.StatusInternalServerError)
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// Host alone is spoofable when the listener is public. Require an
		// actual loopback peer as well. A public reverse proxy may convert
		// remote clients into loopback peers, so this is NOT deployment
		// security: never publish this synthetic-only handler.
		if !isLoopbackSocket(r.RemoteAddr) || !isLoopbackHost(r.Host) || !validOrigin(r) {
			http.Error(w, "local loopback peer and origin required", http.StatusForbidden)
			return
		}
		if r.URL == nil {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == oauthmeta.WellKnownPath ||
			strings.HasPrefix(r.URL.Path, oauthmeta.WellKnownPath+"/") {
			metadata.ServeHTTP(w, r)
			return
		}
		if r.URL.Path != "/mcp" {
			http.NotFound(w, r)
			return
		}
		raw, ok := bearerToken(r)
		if !ok {
			deny(w)
			return
		}
		principal, err := pairing.AuthorizeOwner(
			r.Context(), raw, verifier, requirements, time.Now(),
		)
		if err != nil || !principal.AllowsScope(localStatusScope, time.Now()) {
			deny(w)
			return
		}
		sdk.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ownerContextKey{}, principal)))
	}), nil
}
