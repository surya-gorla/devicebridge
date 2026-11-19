// Package devicemcp connects the shared access-token guard, official MCP SDK,
// and enrolled-device relay. It is a loopback-only integration surface until
// the separate production identity, consent, device and deployment gates pass.
package devicemcp

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/agent"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/oauthmeta"
	"github.com/surya-gorla/devicebridge/internal/operationlog"
	"github.com/surya-gorla/devicebridge/internal/pairedlink"
	"github.com/surya-gorla/devicebridge/internal/pairing"
	"github.com/surya-gorla/devicebridge/internal/resourceauth"
)

const maxRequestBytes = 16 << 10

var errDenied = errors.New("device operation not authorized or unavailable")
var workspaceIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Config does not accept an owner, bearer token, private key or local file
// root. The guard supplies the verified principal separately on every request;
// the enrolled device supplies its independently confined workspace.
type Config struct {
	Guard       *resourceauth.HTTPGuard
	Coordinator *pairing.Coordinator
	Relay       *pairedlink.Server
	Clock       func() time.Time
	// Optional metadata recovery. WorkspaceID is fixed trusted configuration,
	// never a caller argument. Neither value authorizes a file operation.
	OperationStore *operationlog.Store
	WorkspaceID    string
	// RequireDurableOperations makes an explicit caller operation ID mandatory
	// for every read/list. It requires the opened journal and WorkspaceID above;
	// ordinary optional-recovery callers retain their existing behavior.
	RequireDurableOperations bool
}

type service struct {
	coordinator    *pairing.Coordinator
	relay          *pairedlink.Server
	now            func() time.Time
	operations     *operationlog.Store
	workspaceID    string
	requireDurable bool
}

type deviceSummary struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Revoked bool   `json:"revoked"`
}

type devicesResult struct {
	Devices []deviceSummary `json:"devices"`
}

type fileArgs struct {
	DeviceID    string `json:"device_id"`
	Path        string `json:"path"`
	Approval    string `json:"approval"`
	OperationID string `json:"operation_id,omitempty"`
}

type readResult struct {
	Content   *string              `json:"content,omitempty"`
	Bytes     *int                 `json:"bytes,omitempty"`
	Operation *operationlog.Status `json:"operation,omitempty"`
	Duplicate bool                 `json:"duplicate,omitempty"`
}

type listResult struct {
	Entries   *[]agent.Entry       `json:"entries,omitempty"`
	Operation *operationlog.Status `json:"operation,omitempty"`
	Duplicate bool                 `json:"duplicate,omitempty"`
}

type statusArgs struct {
	DeviceID    string `json:"device_id"`
	OperationID string `json:"operation_id"`
}

func fileSchema(recovery, required bool) map[string]any {
	properties := map[string]any{
		"device_id": map[string]any{"type": "string", "pattern": "^dev_[0-9a-f]{32}$", "description": "Explicitly selected enrolled device ID"},
		"path":      map[string]any{"type": "string", "minLength": 1, "maxLength": 512, "description": "Canonical path relative to the approved device workspace"},
		"approval":  map[string]any{"type": "string", "minLength": 1, "maxLength": 4096, "description": "Separate one-use owner-signed permission for this device, operation and path"},
	}
	if recovery {
		properties["operation_id"] = operationIDSchema()
	}
	requiredFields := []string{"device_id", "path", "approval"}
	if required {
		requiredFields = append(requiredFields, "operation_id")
	}
	return map[string]any{
		"type": "object", "additionalProperties": false,
		"required": requiredFields, "properties": properties,
	}
}

func operationIDSchema() map[string]any {
	return map[string]any{"type": "string", "pattern": "^[0-9a-f]{32}$", "description": "Caller-generated random 128-bit lowercase hex ID. Reuse only for the identical request; duplicates return metadata without reexecution or file content."}
}

func (s *service) principal(ctx context.Context, scope string) (pairing.VerifiedOwner, error) {
	owner, ok := resourceauth.PrincipalFromContext(ctx)
	if !ok || !owner.HasScope(scope, s.now()) || ctx.Err() != nil {
		return pairing.VerifiedOwner{}, errDenied
	}
	return owner, nil
}

func (s *service) listDevices(ctx context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, devicesResult, error) {
	owner, err := s.principal(ctx, "devices:list")
	if err != nil {
		return nil, devicesResult{}, err
	}
	devices, err := s.coordinator.ListDevices(owner)
	if err != nil {
		return nil, devicesResult{}, errDenied
	}
	result := devicesResult{Devices: make([]deviceSummary, 0, len(devices))}
	for _, device := range devices {
		result.Devices = append(result.Devices, deviceSummary{ID: device.ID, Name: device.Name, Revoked: device.Revoked})
	}
	// No owner identifier, enrollment proof or device key is returned. In
	// particular, a connected socket is not advertised as executor readiness.
	if _, err := s.principal(ctx, "devices:list"); err != nil {
		return nil, devicesResult{}, err
	}
	return nil, result, nil
}

func (s *service) workspace(ctx context.Context, id string) (*pairedlink.AuthorizedWorkspace, error) {
	owner, err := s.principal(ctx, "files:read")
	if err != nil {
		return nil, err
	}
	workspace, err := s.relay.WorkspaceForAccount(owner, id)
	if err != nil {
		return nil, errDenied
	}
	return workspace, nil
}

func (s *service) readFile(ctx context.Context, _ *mcp.CallToolRequest, input fileArgs) (*mcp.CallToolResult, readResult, error) {
	if s.requireDurable && input.OperationID == "" {
		return nil, readResult{}, errDenied
	}
	if input.OperationID != "" {
		result, err := s.executeDurable(ctx, demorpc.OperationRead, input)
		if err != nil {
			return nil, readResult{}, err
		}
		out := readResult{Operation: &result.Status, Duplicate: result.Duplicate}
		if !result.Duplicate {
			content, size := string(result.Content), len(result.Content)
			out.Content, out.Bytes = &content, &size
		}
		return nil, out, nil
	}
	workspace, err := s.workspace(ctx, input.DeviceID)
	if err != nil {
		return nil, readResult{}, err
	}
	content, err := workspace.ReadFile(ctx, input.Path, input.Approval)
	if err != nil {
		return nil, readResult{}, errDenied
	}
	if _, err := s.principal(ctx, "files:read"); err != nil {
		return nil, readResult{}, err
	}
	text, size := string(content), len(content)
	return nil, readResult{Content: &text, Bytes: &size}, nil
}

func (s *service) listDirectory(ctx context.Context, _ *mcp.CallToolRequest, input fileArgs) (*mcp.CallToolResult, listResult, error) {
	if s.requireDurable && input.OperationID == "" {
		return nil, listResult{}, errDenied
	}
	if input.OperationID != "" {
		result, err := s.executeDurable(ctx, demorpc.OperationList, input)
		if err != nil {
			return nil, listResult{}, err
		}
		out := listResult{Operation: &result.Status, Duplicate: result.Duplicate}
		if !result.Duplicate {
			if result.Entries == nil {
				result.Entries = []agent.Entry{}
			}
			out.Entries = &result.Entries
		}
		return nil, out, nil
	}
	workspace, err := s.workspace(ctx, input.DeviceID)
	if err != nil {
		return nil, listResult{}, err
	}
	entries, err := workspace.ListDir(ctx, input.Path, input.Approval)
	if err != nil {
		return nil, listResult{}, errDenied
	}
	if _, err := s.principal(ctx, "files:read"); err != nil {
		return nil, listResult{}, err
	}
	if entries == nil {
		entries = []agent.Entry{}
	}
	return nil, listResult{Entries: &entries}, nil
}

func (s *service) durableWorkspace(ctx context.Context, deviceID string) (*pairedlink.DurableWorkspace, error) {
	owner, err := s.principal(ctx, "files:read")
	if err != nil || s.operations == nil {
		return nil, errDenied
	}
	workspace, err := s.relay.DurableWorkspaceForAccount(owner, deviceID, s.workspaceID, s.operations)
	if err != nil {
		return nil, errDenied
	}
	return workspace, nil
}

func (s *service) executeDurable(ctx context.Context, operation string, input fileArgs) (pairedlink.OperationResult, error) {
	workspace, err := s.durableWorkspace(ctx, input.DeviceID)
	if err != nil {
		return pairedlink.OperationResult{}, err
	}
	result, err := workspace.Execute(ctx, input.OperationID, operation, input.Path, input.Approval)
	if err != nil {
		return pairedlink.OperationResult{}, errDenied
	}
	if _, err := s.principal(ctx, "files:read"); err != nil {
		return pairedlink.OperationResult{}, err
	}
	return result, nil
}

func (s *service) operationStatus(ctx context.Context, _ *mcp.CallToolRequest, input statusArgs) (*mcp.CallToolResult, operationlog.Status, error) {
	workspace, err := s.durableWorkspace(ctx, input.DeviceID)
	if err != nil {
		return nil, operationlog.Status{}, err
	}
	status, err := workspace.Status(ctx, input.OperationID)
	if err != nil {
		return nil, operationlog.Status{}, errDenied
	}
	if _, err := s.principal(ctx, "files:read"); err != nil {
		return nil, operationlog.Status{}, err
	}
	return nil, status, nil
}

// NewLocalHandler must be mounted on a real loopback listener, never behind
// public ingress forwarding remote callers as loopback. Identity is request
// context, never server/session state. All file operations reuse pairedlink's
// expiry, membership, revocation, queue and one-use permission boundaries.
func NewLocalHandler(cfg Config) (http.Handler, error) {
	if cfg.Guard == nil || cfg.Coordinator == nil || cfg.Relay == nil {
		return nil, errors.New("configured access-token guard, enrollment coordinator and relay required")
	}
	if (cfg.OperationStore == nil) != (cfg.WorkspaceID == "") ||
		(cfg.OperationStore != nil && !workspaceIDPattern.MatchString(cfg.WorkspaceID)) ||
		(cfg.RequireDurableOperations && cfg.OperationStore == nil) {
		return nil, errors.New("operation recovery requires a durable store and fixed workspace identifier")
	}
	resource, err := url.Parse(cfg.Guard.ResourceID())
	if err != nil || resource.Scheme != "https" || resource.Path != "/mcp" ||
		!loopbackHost(resource.Host) || resource.User != nil || resource.RawPath != "" ||
		resource.RawQuery != "" || resource.ForceQuery || resource.Fragment != "" {
		return nil, errors.New("exact HTTPS loopback /mcp resource required")
	}
	now := cfg.Clock
	if now == nil {
		now = time.Now
	}
	s := &service{coordinator: cfg.Coordinator, relay: cfg.Relay, now: now, operations: cfg.OperationStore,
		workspaceID: cfg.WorkspaceID, requireDurable: cfg.RequireDurableOperations}
	server := mcp.NewServer(&mcp.Implementation{Name: "devicebridge-enrolled-local", Version: "0.1.0"}, &mcp.ServerOptions{
		Capabilities: &mcp.ServerCapabilities{},
		Instructions: "Local enrolled-device integration. Select an owned device. Each file operation needs files:read and a separate one-use owner-signed permission.",
	})
	mcp.AddTool(server, &mcp.Tool{Name: "list_devices", Description: "List this account's enrolled devices; requires devices:list."}, s.listDevices)
	recovery := cfg.OperationStore != nil
	mcp.AddTool(server, &mcp.Tool{Name: "read_text_file", Description: "Read a bounded UTF-8 file from the selected enrolled device's approved workspace.", InputSchema: fileSchema(recovery, cfg.RequireDurableOperations)}, s.readFile)
	mcp.AddTool(server, &mcp.Tool{Name: "list_directory", Description: "List bounded entries in the selected enrolled device's approved workspace.", InputSchema: fileSchema(recovery, cfg.RequireDurableOperations)}, s.listDirectory)
	if recovery {
		mcp.AddTool(server, &mcp.Tool{Name: "operation_status", Description: "Read broker outcome metadata for an owned device; requires files:read. Returns no file content and does not dispatch a device operation.", InputSchema: map[string]any{
			"type": "object", "additionalProperties": false, "required": []string{"device_id", "operation_id"},
			"properties": map[string]any{
				"device_id": map[string]any{"type": "string", "pattern": "^dev_[0-9a-f]{32}$"}, "operation_id": operationIDSchema(),
			},
		}}, s.operationStatus)
	}

	sdk := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{
		Stateless: true, JSONResponse: true, MaxRequestBodyBytes: maxRequestBytes, PropagateRequestCancellation: true,
	})
	protected, err := cfg.Guard.Authenticate(sdk)
	if err != nil {
		return nil, err
	}
	discovery := cfg.Guard.Discovery()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r == nil || r.URL == nil || !loopbackPeer(r.RemoteAddr) || !loopbackHost(r.Host) {
			http.Error(w, "local loopback peer and host required", http.StatusForbidden)
			return
		}
		// Match discovery to the same pinned host and canonical path as MCP;
		// neither an alternate loopback hostname nor encoded path is an alias.
		if r.Host != resource.Host || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case oauthmeta.WellKnownPath + "/mcp":
			discovery.ServeHTTP(w, r)
		case "/mcp":
			protected.ServeHTTP(w, r)
		default:
			http.NotFound(w, r)
		}
	}), nil
}

func loopbackPeer(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	ip := net.ParseIP(host)
	return err == nil && port != "" && ip != nil && ip.IsLoopback()
}

func loopbackHost(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
