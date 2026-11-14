// Package demodevice executes only read-only operations against an isolated
// synthetic fixture. It is deliberately not a general computer agent.
package demodevice

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/surya-gorla/devicebridge/internal/agent"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/opauth"
)

const (
	MarkerFile      = ".devicebridge-demo-only"
	MarkerContent   = "DeviceBridge synthetic fixture v1\n"
	WorkspaceIDFile = ".devicebridge-demo-workspace"
)

func CreateFixture() (string, error) {
	directory, err := os.MkdirTemp(os.TempDir(), "devicebridge-demo-")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(directory, MarkerFile), []byte(MarkerContent), 0600); err != nil {
		return "", err
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return "", err
	}
	workspace := "ws-" + hex.EncodeToString(nonce[:])
	if err := os.WriteFile(filepath.Join(directory, WorkspaceIDFile), []byte(workspace+"\n"), 0600); err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(directory, "hello.txt"), []byte("Hello from a synthetic DeviceBridge computer.\n"), 0600); err != nil {
		return "", err
	}
	return directory, nil
}

// ValidateFixture prevents accidental use on a real Documents directory.
// Both the resolved directory and the marker must belong to an explicit
// disposable test fixture under the OS temporary directory.
func ValidateFixture(directory string) (string, error) {
	if directory == "" || !filepath.IsAbs(directory) {
		return "", errors.New("absolute synthetic fixture path required")
	}
	resolved, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return "", err
	}
	base, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(base, resolved)
	if err != nil {
		return "", err
	}
	first := strings.Split(rel, string(filepath.Separator))[0]
	if rel == "." || first == ".." || !strings.HasPrefix(first, "devicebridge-demo-") {
		return "", errors.New("only a devicebridge-demo-* directory inside the OS temp folder is permitted")
	}
	root, err := os.OpenRoot(resolved)
	if err != nil {
		return "", err
	}
	defer root.Close()
	info, err := root.Lstat(MarkerFile)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128 {
		return "", errors.New("synthetic fixture marker is invalid")
	}
	markerFile, err := root.Open(MarkerFile)
	if err != nil {
		return "", err
	}
	defer markerFile.Close()
	marker, err := io.ReadAll(io.LimitReader(markerFile, 129))
	if err != nil || string(marker) != MarkerContent {
		return "", errors.New("synthetic fixture marker missing or invalid")
	}
	return resolved, nil
}

// DemoIdentity obtains a unique workspace ID from the marked disposable
// fixture. The ID is public, not a credential. Only the owner-approved
// public key and signed exact operation can authorize a file request.
func DemoIdentity(directory string) (opauth.Identity, error) {
	return DemoIdentityForDevice(directory, "demo-tenant", "demo-owner", demorpc.DeviceID)
}

// DemoIdentityForDevice creates a separate permission boundary for an
// actually enrolled synthetic device. The caller supplies the enrollment
// coordinator's authenticated owner and registered device ID, not values
// received from a remote command. The workspace remains synthetic/temp.
func DemoIdentityForDevice(directory, tenant, owner, deviceID string) (opauth.Identity, error) {
	root, err := ValidateFixture(directory)
	if err != nil {
		return opauth.Identity{}, err
	}
	scoped, err := os.OpenRoot(root)
	if err != nil {
		return opauth.Identity{}, err
	}
	defer scoped.Close()
	info, err := scoped.Lstat(WorkspaceIDFile)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128 {
		return opauth.Identity{}, errors.New("invalid synthetic workspace ID file")
	}
	f, err := scoped.Open(WorkspaceIDFile)
	if err != nil {
		return opauth.Identity{}, err
	}
	defer f.Close()
	value, err := io.ReadAll(io.LimitReader(f, 129))
	if err != nil {
		return opauth.Identity{}, err
	}
	identity := opauth.Identity{
		Tenant: tenant, Owner: owner,
		Device:    deviceID,
		Workspace: strings.TrimSuffix(string(value), "\n"),
	}
	if !identity.Valid() || !strings.HasPrefix(identity.Workspace, "ws-") ||
		len(identity.Workspace) != 35 {
		return opauth.Identity{}, errors.New("synthetic workspace identity missing or malformed")
	}
	return identity, nil
}

func ValidDemoURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "ws" || u.Path != "/devices/connect" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil || port == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func Run(ctx context.Context, endpoint, token, fixture string, verifier *opauth.Verifier) error {
	if verifier == nil || !verifier.HasDurableState() {
		return errors.New("synthetic device requires durable owner authorization state")
	}

	if !ValidDemoURL(endpoint) {
		return errors.New("demo device may only connect to a loopback WebSocket broker")
	}
	if len(token) < 32 {
		return errors.New("ephemeral demo token must be at least 32 bytes")
	}
	root, err := ValidateFixture(fixture)
	if err != nil {
		return err
	}
	files, err := agent.OpenFiles(root, agent.DefaultMaxReadBytes, agent.DefaultMaxEntries)
	if err != nil {
		return err
	}
	defer files.Close()

	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+token)
	headers.Set("X-Device-ID", demorpc.DeviceID)
	conn, _, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{
		HTTPHeader:      headers,
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return err
	}
	defer conn.CloseNow()
	conn.SetReadLimit(4096)

	for {
		var req demorpc.Message
		if err := wsjson.Read(ctx, conn, &req); err != nil {
			return err
		}
		resp := Execute(files, verifier, req)
		if err := wsjson.Write(ctx, conn, resp); err != nil {
			return err
		}
	}
}
