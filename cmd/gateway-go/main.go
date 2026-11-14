package main

import (
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/surya-gorla/devicebridge/internal/gateway"
)

func main() {
	addr := os.Getenv("DEVICEBRIDGE_LISTEN")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !isLoopback(host) {
		log.Fatal("unauthenticated gateway may only bind to loopback")
	}
	s := &http.Server{Addr: addr, Handler: gateway.NewHandler(), ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10}
	log.Printf("DeviceBridge Go gateway listening on %s", addr)
	log.Fatal(s.ListenAndServe())
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
