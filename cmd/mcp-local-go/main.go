// Command mcp-local-go starts an official-SDK MCP server bound to loopback.
// It requires an explicitly approved workspace and never connects to a cloud
// broker or executes commands. Intended for synthetic development fixtures.
package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/surya-gorla/devicebridge/internal/agent"
	"github.com/surya-gorla/devicebridge/internal/mcplocal"
)

func loopbackAddress(addr string) bool {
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

func main() {
	root := flag.String("root", "", "explicitly approved existing workspace, required")
	listen := flag.String("listen", "127.0.0.1:8082", "loopback HTTP listen address")
	flag.Parse()
	if *root == "" || !filepath.IsAbs(*root) {
		log.Fatal("refusing to start without an explicit absolute -root workspace")
	}
	if !loopbackAddress(*listen) {
		log.Fatal("unauthenticated MCP development gateway must listen on loopback")
	}
	if flag.NArg() != 0 {
		log.Fatal("unexpected positional arguments")
	}
	files, err := agent.OpenFiles(*root, agent.DefaultMaxReadBytes, agent.DefaultMaxEntries)
	if err != nil {
		log.Fatalf("cannot open approved workspace: %v", err)
	}
	defer files.Close()

	handler, err := mcplocal.NewHandler(files, os.Getenv("DEVICEBRIDGE_LOCAL_TOKEN"))
	if err != nil {
		log.Fatal(err)
	}
	// Explicitly not a public or customer-authenticated HTTP service.
	httpServer := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	log.Printf("local-only, read-only MCP SDK server listening on %s", *listen)
	if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Print(err)
		os.Exit(1)
	}
}
