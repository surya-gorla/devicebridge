// Package demodevice executes only read-only operations against an isolated
// synthetic fixture. It is deliberately not a general computer agent.
package demodevice

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/surya-gorla/devicebridge/internal/agent"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
)

const (
	MarkerFile    = ".devicebridge-demo-only"
	MarkerContent = "DeviceBridge synthetic fixture v1\n"
)

func CreateFixture() (string, error) {
	directory, err := os.MkdirTemp(os.TempDir(), "devicebridge-demo-")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(filepath.Join(directory, MarkerFile), []byte(MarkerContent), 0600); err != nil {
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
	marker, err := os.ReadFile(filepath.Join(resolved, MarkerFile))
	if err != nil || string(marker) != MarkerContent {
		return "", errors.New("synthetic fixture marker is missing or invalid")
	}
	return resolved, nil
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

func Run(ctx context.Context, endpoint, token, fixture string) error {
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
		resp := demorpc.Message{Type: "result", ID: req.ID}
		if req.Type != "request" || len(req.ID) != 32 || len(req.Path) == 0 || len(req.Path) > 512 {
			resp.Error = "invalid demo operation envelope"
		} else {
			switch req.Operation {
			case demorpc.OperationList:
				entries, err := files.ListDir(req.Path)
				if err != nil {
					resp.Error = "directory access denied"
				} else {
					resp.Entries = entries
				}
			case demorpc.OperationRead:
				data, err := files.ReadFile(req.Path)
				if err != nil || !utf8.Valid(data) {
					resp.Error = "file access denied"
				} else {
					resp.Content = string(data)
				}
			default:
				resp.Error = "operation not permitted"
			}
		}
		if len(resp.Error) > 160 {
			return fmt.Errorf("unbounded synthetic error")
		}
		if err := wsjson.Write(ctx, conn, resp); err != nil {
			return err
		}
	}
}
