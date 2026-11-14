package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/surya-gorla/devicebridge/internal/broker"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:8090", "local-only broker listen address")
	maxDevices := flag.Int("max-devices", 1000, "maximum simultaneous synthetic device connections (1..10000)")
	flag.Parse()

	host, _, err := net.SplitHostPort(*listen)
	if err != nil || !(strings.EqualFold(host, "localhost") || net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()) {
		log.Fatal("unauthenticated development broker must bind to loopback")
	}
	token := os.Getenv("DEVICEBRIDGE_BROKER_TOKEN")
	srv, err := broker.New(token, *maxDevices)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("synthetic-device-only broker listening locally at %s; capacity=%d", *listen, *maxDevices)
	server := &http.Server{Addr: *listen, Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second, MaxHeaderBytes: 8 << 10}
	log.Fatal(server.ListenAndServe())
}
