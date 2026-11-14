// Command demo-client is a loopback-only official MCP SDK client for
// checking the synthetic broker and synthetic device processes.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/surya-gorla/devicebridge/internal/demoowner"
)

type tokenTransport struct {
	base  http.RoundTripper
	token string
}

func (t tokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	copy := req.Clone(req.Context())
	copy.Header.Set("Authorization", "Bearer "+t.token)
	return t.base.RoundTrip(copy)
}

func validURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Path != "/mcp" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	h, p, err := net.SplitHostPort(u.Host)
	if err != nil || p == "" {
		return false
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func main() {
	endpoint := flag.String("url", "http://127.0.0.1:8092/mcp", "local synthetic MCP URL")
	path := flag.String("path", "hello.txt", "relative path inside synthetic fixture")
	mode := flag.String("mode", "read", "read or list")
	approvalFile := flag.String("approval-file", "", "owner-approved one-use JWT file, required")
	flag.Parse()
	if !validURL(*endpoint) || flag.NArg() != 0 || (*mode != "read" && *mode != "list") {
		fmt.Fprintln(os.Stderr, "demo-client requires loopback /mcp and -mode read|list")
		os.Exit(2)
	}
	if *approvalFile == "" {
		fmt.Fprintln(os.Stderr, "-approval-file containing one-use owner grant is required")
		os.Exit(2)
	}
	approval, err := demoowner.ReadGrantFile(*approvalFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid owner grant file:", err)
		os.Exit(2)
	}
	token := os.Getenv("DEVICEBRIDGE_DEMO_MCP_TOKEN")
	if len(token) < 32 {
		fmt.Fprintln(os.Stderr, "set random DEVICEBRIDGE_DEMO_MCP_TOKEN (32+ bytes)")
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "devicebridge-demo-client", Version: "0.1"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             *endpoint,
		DisableStandaloneSSE: true,
		HTTPClient:           &http.Client{Timeout: 10 * time.Second, Transport: tokenTransport{base: http.DefaultTransport, token: token}},
	}, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, "connection rejected:", err)
		os.Exit(1)
	}
	defer session.Close()
	if session.InitializeResult() == nil || session.InitializeResult().ProtocolVersion != "2026-07-28" {
		fmt.Fprintln(os.Stderr, "modern MCP negotiation failed")
		os.Exit(1)
	}
	name := "read_text_file"
	if *mode == "list" {
		name = "list_directory"
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: map[string]any{"path": *path, "approval": approval}})
	if err != nil {
		fmt.Fprintln(os.Stderr, "MCP request failed:", err)
		os.Exit(1)
	}
	if result.IsError {
		reason := "synthetic device denied the request"
		for _, c := range result.Content {
			if text, ok := c.(*mcp.TextContent); ok && text.Text != "" {
				reason = text.Text
				break
			}
		}
		fmt.Fprintln(os.Stderr, "operation rejected:", reason)
		os.Exit(1)
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]any{
		"protocol_version": session.InitializeResult().ProtocolVersion,
		"operation":        name,
		"result":           result.StructuredContent,
	}); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
