package broker

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

const testToken = "local-test-token-32-bytes-minimum-000000000"

func testServer(t *testing.T, capacity int) (*Server, *httptest.Server) {
	t.Helper()
	s, err := New(testToken, capacity)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return s, ts
}

func dial(t *testing.T, ts *httptest.Server, id, token string, extra http.Header) (*websocket.Conn, int, error) {
	t.Helper()
	h := http.Header{}
	if token != "" {
		h.Set("Authorization", "Bearer "+token)
	}
	if id != "" {
		h.Set("X-Device-ID", id)
	}
	for k, values := range extra {
		for _, v := range values {
			h.Add(k, v)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	url := "ws" + strings.TrimPrefix(ts.URL, "http") + "/devices/connect"
	c, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: h})
	if resp == nil {
		return c, 0, err
	}
	return c, resp.StatusCode, err
}

func TestConfigRejectsWeakTokensAndInvalidCapacity(t *testing.T) {
	for _, tc := range []struct {
		token string
		max   int
	}{
		{"", 10}, {"short", 10}, {testToken, 0}, {testToken, 10001},
	} {
		if _, err := New(tc.token, tc.max); err == nil {
			t.Errorf("accepted weak config max=%d", tc.max)
		}
	}
	if _, err := New(testToken, 1); err != nil {
		t.Fatal(err)
	}
}

func TestAuthenticationAndOriginAreDenied(t *testing.T) {
	_, ts := testServer(t, 2)
	cases := []struct {
		name, id, token string
		headers         http.Header
		code            int
	}{
		{"missing token", "device-1", "", nil, 401},
		{"bad token", "device-1", testToken + "bad", nil, 401},
		{"bad id", "../etc", testToken, nil, 400},
		{"bad origin", "device-1", testToken, http.Header{"Origin": []string{"http://evil.example"}}, 403},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, code, err := dial(t, ts, tc.id, tc.token, tc.headers)
			if c != nil {
				c.CloseNow()
			}
			if err == nil || code != tc.code {
				t.Errorf("expected HTTP %d, got status=%d err=%v", tc.code, code, err)
			}
		})
	}
}

func TestHeartbeatAndCleanup(t *testing.T) {
	s, ts := testServer(t, 2)
	c, code, err := dial(t, ts, "device-1", testToken, nil)
	if err != nil || code != 101 {
		t.Fatalf("dial=%d %v", code, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := wsjson.Write(ctx, c, frame{Type: "heartbeat", Seq: 7}); err != nil {
		t.Fatal(err)
	}
	var response frame
	if err := wsjson.Read(ctx, c, &response); err != nil {
		t.Fatal(err)
	}
	if response.Type != "ack" || response.Seq != 7 {
		t.Fatalf("unexpected ack %+v", response)
	}
	if got := s.Connected(); got != 1 {
		t.Fatalf("got %d sessions", got)
	}
	c.CloseNow()
	deadline := time.Now().Add(time.Second)
	for s.Connected() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s.Connected() != 0 {
		t.Fatalf("session not cleaned up, got %d", s.Connected())
	}
}

func TestCapacityAndDuplicateDeviceID(t *testing.T) {
	s, ts := testServer(t, 1)
	c, code, err := dial(t, ts, "device-1", testToken, nil)
	if err != nil || code != 101 {
		t.Fatalf("first connect %d %v", code, err)
	}
	defer c.CloseNow()
	if s.Connected() != 1 {
		t.Fatalf("expected one session")
	}
	for _, tc := range []struct {
		id   string
		want int
	}{{"device-1", 409}, {"device-2", 429}} {
		other, status, err := dial(t, ts, tc.id, testToken, nil)
		if other != nil {
			other.CloseNow()
		}
		if err == nil || status != tc.want {
			t.Errorf("id=%s status=%d want=%d err=%v", tc.id, status, tc.want, err)
		}
	}
}

func TestOnlyHeartbeatIsAccepted(t *testing.T) {
	_, ts := testServer(t, 1)
	c, code, err := dial(t, ts, "device-1", testToken, nil)
	if err != nil || code != 101 {
		t.Fatalf("connect %d %v", code, err)
	}
	defer c.CloseNow()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := wsjson.Write(ctx, c, frame{Type: "run_shell", Seq: 1}); err != nil {
		t.Fatal(err)
	}
	var msg frame
	if err := wsjson.Read(ctx, c, &msg); err == nil {
		t.Fatalf("unexpected command response %+v", msg)
	}
}

func TestManyDistinctDevices(t *testing.T) {
	s, ts := testServer(t, 30)
	var wg sync.WaitGroup
	errors := make(chan error, 30)
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := fmt.Sprintf("dev-%d", i)
			c, code, err := dial(t, ts, id, testToken, nil)
			if err != nil {
				errors <- fmt.Errorf("%s status=%d: %w", id, code, err)
				return
			}
			defer c.CloseNow()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			if err := wsjson.Write(ctx, c, frame{Type: "heartbeat", Seq: int64(i)}); err != nil {
				errors <- err
				return
			}
			var reply frame
			if err := wsjson.Read(ctx, c, &reply); err != nil {
				errors <- err
				return
			}
			if reply.Type != "ack" || reply.Seq != int64(i) {
				errors <- fmt.Errorf("wrong response %+v", reply)
			}
		}(i)
	}
	wg.Wait()
	close(errors)
	for err := range errors {
		t.Error(err)
	}
	deadline := time.Now().Add(time.Second)
	for s.Connected() != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s.Connected() != 0 {
		t.Errorf("still connected=%d", s.Connected())
	}
}

func TestSpoofedHTTPHostIsDenied(t *testing.T) {
	_, ts := testServer(t, 2)
	req, err := http.NewRequest(http.MethodGet, ts.URL+"/devices/connect", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "evil.example"
	req.Header.Set("X-Device-ID", "device-1")
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected bad Host to return 403, got %d", resp.StatusCode)
	}
}
