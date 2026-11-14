// Command demo-bridge is a loopback-only local demonstration of MCP
// requests reaching an outbound synthetic device. NOT for customer computers.
package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/surya-gorla/devicebridge/internal/demorpc"
)

func validListen(addr string) bool {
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
	listen := flag.String("listen", "127.0.0.1:8092", "loopback HTTP/WebSocket listener")
	flag.Parse()
	if flag.NArg() != 0 || !validListen(*listen) {
		log.Fatal("demo-bridge only accepts numeric loopback listener addresses")
	}
	deviceToken := os.Getenv("DEVICEBRIDGE_DEMO_DEVICE_TOKEN")
	mcpToken := os.Getenv("DEVICEBRIDGE_DEMO_MCP_TOKEN")
	broker, err := demorpc.NewBroker(deviceToken)
	if err != nil {
		log.Fatal(err)
	}
	handler, err := broker.Handler(mcpToken)
	if err != nil {
		log.Fatal(err)
	}
	server := &http.Server{
		Addr: *listen, Handler: handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	log.Printf("synthetic-only MCP/device broker on %s; no real computer operations", *listen)
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
