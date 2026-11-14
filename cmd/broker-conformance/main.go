// Command broker-conformance tests synthetic-device WebSocket behavior on
// exactly one authorized loopback broker. No machine actions or external hosts.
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

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

type frame struct {
	Type string `json:"type"`
	Seq  int64  `json:"seq"`
}

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "ws" || u.Path != "/devices/connect" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	h := u.Hostname()
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func dial(target, id, token, origin string) (*websocket.Conn, int, error) {
	header := http.Header{}
	if id != "" {
		header.Set("X-Device-ID", id)
	}
	if token != "" {
		header.Set("Authorization", "Bearer "+token)
	}
	if origin != "" {
		header.Set("Origin", origin)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, resp, err := websocket.Dial(ctx, target, &websocket.DialOptions{HTTPHeader: header, CompressionMode: websocket.CompressionDisabled})
	if resp == nil {
		return conn, 0, err
	}
	return conn, resp.StatusCode, err
}

func checkStatus(target, id, token, origin string, expected int) error {
	conn, status, err := dial(target, id, token, origin)
	if conn != nil {
		conn.CloseNow()
	}
	if err == nil || status != expected {
		return fmt.Errorf("id=%s expected status=%d, actual=%d err=%v", id, expected, status, err)
	}
	return nil
}

func readyCount(target string) (int, error) {
	u, _ := url.Parse(target)
	u.Scheme = "http"
	u.Path = "/readyz"
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return 0, fmt.Errorf("readyz=%d", resp.StatusCode)
	}
	var state struct {
		Connected int `json:"connected"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&state); err != nil {
		return 0, err
	}
	return state.Connected, nil
}

func test(target, token string) error {
	negative := []struct {
		id, credential, origin string
		want                   int
	}{
		{"dev-one", "", "", 401},
		{"dev-one", token + "wrong", "", 401},
		{"../etc", token, "", 400},
		{"dev-one", token, "http://evil.example", 403},
	}
	for _, tc := range negative {
		if err := checkStatus(target, tc.id, tc.credential, tc.origin, tc.want); err != nil {
			return err
		}
	}

	one, code, err := dial(target, "dev-one", token, "")
	if err != nil || code != 101 {
		return fmt.Errorf("valid dial: %v status %d", err, code)
	}
	defer one.CloseNow()
	// Both ports should be configured with max-devices=1 for this test.
	if err := checkStatus(target, "dev-one", token, "", 409); err != nil {
		return fmt.Errorf("duplicate: %w", err)
	}
	if err := checkStatus(target, "dev-two", token, "", 429); err != nil {
		return fmt.Errorf("capacity: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := wsjson.Write(ctx, one, frame{Type: "heartbeat", Seq: 42}); err != nil {
		return fmt.Errorf("heartbeat: %w", err)
	}
	var reply frame
	if err := wsjson.Read(ctx, one, &reply); err != nil {
		return fmt.Errorf("ack: %w", err)
	}
	if reply.Type != "ack" || reply.Seq != 42 {
		return fmt.Errorf("invalid ack %+v", reply)
	}
	if n, err := readyCount(target); err != nil || n != 1 {
		return fmt.Errorf("expected 1 connected, got %d err=%v", n, err)
	}
	one.CloseNow()
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		n, err := readyCount(target)
		if err == nil && n == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n, err := readyCount(target); err != nil || n != 0 {
		return fmt.Errorf("disconnect leaked %d devices: %v", n, err)
	}
	bad, code, err := dial(target, "dev-other", token, "")
	if err != nil || code != 101 {
		return fmt.Errorf("second dial=%d %v", code, err)
	}
	defer bad.CloseNow()
	if err := wsjson.Write(ctx, bad, frame{Type: "run_shell", Seq: 1}); err != nil {
		return err
	}
	var unexpected frame
	if err := wsjson.Read(ctx, bad, &unexpected); err == nil {
		return fmt.Errorf("forbidden command was acknowledged")
	}
	return nil
}

func main() {
	target := flag.String("url", "ws://127.0.0.1:8090/devices/connect", "local synthetic device broker to test")
	flag.Parse()
	if !isLoopbackURL(*target) {
		fmt.Fprintln(os.Stderr, "broker conformance refuses non-loopback URLs")
		os.Exit(2)
	}
	token := os.Getenv("DEVICEBRIDGE_BROKER_TOKEN")
	if len(token) < 32 {
		fmt.Fprintln(os.Stderr, "set random 32+ byte DEVICEBRIDGE_BROKER_TOKEN")
		os.Exit(2)
	}
	if err := test(*target, token); err != nil {
		fmt.Fprintln(os.Stderr, "BROKER_CONFORMANCE_FAIL", err)
		os.Exit(1)
	}
	fmt.Println("BROKER_CONFORMANCE_PASS", strings.TrimPrefix(*target, "ws://"))
}
