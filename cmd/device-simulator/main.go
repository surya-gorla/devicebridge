// device-simulator is deliberately synthetic. It cannot read files or run commands.
// It generates bounded local WebSocket device sessions for broker resource tests.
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
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

type message struct {
	Type string `json:"type"`
	Seq  int64  `json:"seq"`
}

func localBrokerURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "ws" || u.Path != "/devices/connect" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func main() {
	target := flag.String("url", "ws://127.0.0.1:8090/devices/connect", "loopback test broker only")
	devices := flag.Int("devices", 50, "synthetic device connections (1..2000)")
	seconds := flag.Int("seconds", 10, "hold time (1..120)")
	idle := flag.Bool("idle", false, "connect and stay silent for up to 30 seconds")
	flag.Parse()

	if !localBrokerURL(*target) || *devices < 1 || *devices > 2000 || *seconds < 1 || *seconds > 120 || (*idle && *seconds > 30) {
		fmt.Fprintln(os.Stderr, "unsafe simulator settings: loopback, devices 1..2000, seconds 1..120 (idle max 30)")
		os.Exit(2)
	}
	token := os.Getenv("DEVICEBRIDGE_BROKER_TOKEN")
	if len(token) < 32 {
		fmt.Fprintln(os.Stderr, "development token must be supplied via DEVICEBRIDGE_BROKER_TOKEN")
		os.Exit(2)
	}
	start := time.Now()
	var wg sync.WaitGroup
	var connected, acks, failed atomic.Int64
	for i := 0; i < *devices; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), time.Duration(*seconds+15)*time.Second)
			defer cancel()
			headers := http.Header{}
			headers.Set("Authorization", "Bearer "+token)
			headers.Set("X-Device-ID", fmt.Sprintf("sim-%06d", i))
			conn, _, err := websocket.Dial(ctx, *target, &websocket.DialOptions{HTTPHeader: headers, CompressionMode: websocket.CompressionDisabled})
			if err != nil {
				failed.Add(1)
				return
			}
			defer conn.CloseNow()
			conn.SetReadLimit(4096)
			connected.Add(1)
			deadline := time.Now().Add(time.Duration(*seconds) * time.Second)
			if *idle {
				select {
				case <-ctx.Done():
					failed.Add(1)
				case <-time.After(time.Until(deadline)):
				}
				return
			}
			for seq := int64(0); time.Now().Before(deadline); seq++ {
				step, stop := context.WithTimeout(ctx, 5*time.Second)
				err = wsjson.Write(step, conn, message{Type: "heartbeat", Seq: seq})
				if err == nil {
					var reply message
					err = wsjson.Read(step, conn, &reply)
					if err == nil && (reply.Type != "ack" || reply.Seq != seq) {
						err = fmt.Errorf("unexpected ack")
					}
				}
				stop()
				if err != nil {
					failed.Add(1)
					return
				}
				acks.Add(1)
				time.Sleep(time.Second)
			}
		}(i)
	}
	wg.Wait()
	result := map[string]any{
		"devices_requested": *devices, "connections_established": connected.Load(),
		"heartbeat_acknowledgements": acks.Load(), "failed_devices": failed.Load(),
		"idle_mode": *idle, "elapsed_seconds": time.Since(start).Seconds(),
	}
	_ = json.NewEncoder(os.Stdout).Encode(result)
	if failed.Load() > 0 {
		os.Exit(1)
	}
}
