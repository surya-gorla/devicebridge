package runtimehost

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// This is a local contract regression, not a tunnel implementation or a real
// client/provider acceptance test. The external name is never dialed. It models
// a discovery resource rewritten by a transport and keeps the runtime's exact
// resource, audience, Host and Origin requirements unchanged.
func TestPrivateRuntimeTunnelResourceContract(t *testing.T) {
	h := newRuntimeIntegration(t)
	h.startDevice(t)
	const externalOrigin = "https://tunnel-contract.invalid"
	const externalHost = "tunnel-contract.invalid"
	const metadataPath = "/.well-known/oauth-protected-resource/mcp"
	localOrigin := "https://" + h.cfg.Listen
	metadataURL := localOrigin + metadataPath

	// Every socket connects to the existing local TLS fixture. Host and Origin
	// are request inputs only; no DNS lookup, remote proxy or cloud is involved.
	request := func(t *testing.T, method, route, token, host, origin string, body []byte) (int, http.Header, []byte) {
		t.Helper()
		r, err := http.NewRequest(method, localOrigin+route, bytes.NewReader(body))
		if err != nil {
			t.Fatal("local compatibility request could not be constructed")
		}
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if host != "" {
			r.Host = host
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Accept", "application/json, text/event-stream")
		}
		// Forwarding headers are not authority to change the configured resource.
		r.Header.Set("Forwarded", "host="+externalHost+";proto=https")
		r.Header.Set("X-Forwarded-Host", externalHost)
		r.Header.Set("X-Forwarded-Proto", "https")
		response, err := h.http.Do(r)
		if err != nil {
			t.Fatal("local compatibility HTTPS request failed")
		}
		defer response.Body.Close()
		data, err := io.ReadAll(io.LimitReader(response.Body, (16<<10)+1))
		if err != nil || len(data) > 16<<10 {
			t.Fatal("local compatibility response exceeded its bounded contract")
		}
		return response.StatusCode, response.Header.Clone(), data
	}

	var discovery struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		ScopesSupported      []string `json:"scopes_supported"`
	}
	before := h.provider.calls.Load()
	code, headers, data := request(t, http.MethodGet, metadataPath, "", "", "", nil)
	if code != http.StatusOK || json.Unmarshal(data, &discovery) != nil ||
		discovery.Resource != h.cfg.ResourceID() ||
		!slices.Equal(discovery.AuthorizationServers, []string{h.cfg.Provider.Issuer}) ||
		!slices.Equal(discovery.ScopesSupported, []string{"devices:list"}) ||
		headers.Get("Cache-Control") != "no-store" || h.provider.calls.Load() != before {
		t.Fatal("private discovery changed its pinned resource, issuer or minimal scope")
	}

	// Simulate only the documented discovery transformation. This is not an
	// assertion about an OpenAI endpoint, actual token issuance or SDK behavior.
	rewritten := discovery
	rewritten.Resource = externalOrigin + "/mcp"
	wrongAudience := h.provider.token(t, h.enrolled.Tenant, h.subject, "files:read")
	h.provider.mu.Lock()
	h.provider.tokens[wrongAudience]["aud"] = rewritten.Resource
	h.provider.mu.Unlock()

	operationID := integrationID(t)
	arguments := h.arguments(operationID, "hello.txt", h.grant(t, "read", "hello.txt"))
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": "read_text_file", "arguments": arguments},
	})
	if err != nil {
		t.Fatal("local compatibility operation could not be encoded")
	}
	challenge := `Bearer resource_metadata="` + metadataURL + `", scope="devices:list"`
	for _, test := range []struct {
		name, method, route, token, host, origin string
		status                                   int
		introspections                           int64
		challenge                                string
	}{
		{name: "missing_token_keeps_local_challenge", method: http.MethodPost, route: "/mcp", status: http.StatusUnauthorized, challenge: challenge},
		{name: "rewritten_audience_denied", method: http.MethodPost, route: "/mcp", token: wrongAudience, status: http.StatusUnauthorized, introspections: 1, challenge: challenge},
		{name: "external_host_denied", method: http.MethodPost, route: "/mcp", token: h.ownerToken, host: externalHost, status: http.StatusForbidden},
		{name: "external_origin_denied", method: http.MethodPost, route: "/mcp", token: h.ownerToken, origin: externalOrigin, status: http.StatusForbidden},
		{name: "discovery_external_host_denied", method: http.MethodGet, route: metadataPath, host: externalHost, status: http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := h.provider.calls.Load()
			code, headers, data := request(t, test.method, test.route, test.token, test.host, test.origin, body)
			if code != test.status || h.provider.calls.Load()-before != test.introspections {
				t.Fatalf("private boundary returned HTTP %d with %d introspections; want HTTP %d with %d", code,
					h.provider.calls.Load()-before, test.status, test.introspections)
			}
			if headers.Get("WWW-Authenticate") != test.challenge {
				t.Fatal("denied request changed or leaked an alternate resource challenge")
			}
			if bytes.Contains(data, []byte(arguments["approval"].(string))) ||
				bytes.Contains(data, []byte("Hello from a synthetic DeviceBridge computer.")) ||
				bytes.Contains(data, []byte(h.enrolled.DeviceID)) {
				t.Fatal("denied request disclosed permission, device identity or file contents")
			}
		})
	}

	// Fresh discovery is still local after the simulated rewrite and denials.
	code, _, data = request(t, http.MethodGet, metadataPath, "", "", "", nil)
	if code != http.StatusOK || json.Unmarshal(data, &discovery) != nil || discovery.Resource != h.cfg.ResourceID() {
		t.Fatal("compatibility probes changed the configured protected resource")
	}

	// The original exact-audience token still initializes and lists tools using
	// the pinned official MCP SDK, then executes the SAME retained request once.
	client := h.mcpClient(t, h.ownerToken)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	tools, err := client.ListTools(ctx, &mcp.ListToolsParams{})
	if err != nil || tools == nil {
		t.Fatal("exact private identity could not discover tools through the official SDK")
	}
	found := 0
	for _, tool := range tools.Tools {
		if tool.Name != "read_text_file" && tool.Name != "list_directory" {
			continue
		}
		encoded, err := json.Marshal(tool.InputSchema)
		var schema struct{ Required []string }
		if err != nil || json.Unmarshal(encoded, &schema) != nil ||
			!slices.Contains(schema.Required, "approval") || !slices.Contains(schema.Required, "operation_id") {
			t.Fatal("file tool discovery omitted separate approval or retained operation identity")
		}
		found++
	}
	if found != 2 {
		t.Fatal("bounded read/list tools were not discoverable")
	}
	result, callErr := integrationCall(t, client, "read_text_file", arguments)
	output := integrationResult(t, result, callErr)
	if output["content"] != "Hello from a synthetic DeviceBridge computer.\n" || output["duplicate"] == true {
		t.Fatal("denied compatibility probes consumed or executed the retained operation")
	}
	operation, ok := output["operation"].(map[string]any)
	if !ok {
		t.Fatal("accepted local operation omitted durable outcome metadata")
	}
	integrationMetadata(t, operation, operationID, "completed")
	h.stopDevice(t)
	if h.consumed(t) != 1 {
		t.Fatal("compatibility checks changed one-use grant consumption")
	}
}
