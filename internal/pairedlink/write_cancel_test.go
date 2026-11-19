package pairedlink

import (
	"context"
	"errors"
	"net"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket/wsjson"
	"github.com/surya-gorla/devicebridge/internal/demorpc"
	"github.com/surya-gorla/devicebridge/internal/operationlog"
)

// deliveredWriteGate holds one successful socket Write after delivering its
// bytes, until cancellation closes that socket. A peer can observe a frame
// before the sending Write returns. This makes that real ordering deterministic
// without a production hook or a sleep chosen to win a scheduler race.
type deliveredWriteGate struct {
	armed     atomic.Bool
	delivered chan struct{}
	closed    chan struct{}
	closeOnce sync.Once
}

type deliveredWriteListener struct {
	net.Listener
	gate *deliveredWriteGate
}

func (l deliveredWriteListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &deliveredWriteConn{Conn: conn, gate: l.gate}, nil
}

type deliveredWriteConn struct {
	net.Conn
	gate *deliveredWriteGate
}

func (c *deliveredWriteConn) Write(data []byte) (int, error) {
	hold := c.gate.armed.CompareAndSwap(true, false)
	n, err := c.Conn.Write(data)
	if hold && err == nil {
		close(c.gate.delivered)
		<-c.gate.closed
		return n, net.ErrClosed
	}
	return n, err
}

func (c *deliveredWriteConn) Close() error {
	c.gate.closeOnce.Do(func() { close(c.gate.closed) })
	return c.Conn.Close()
}

func TestDurableCancellationDuringDeliveredWritePreservesCauseAndUnknown(t *testing.T) {
	f := newFixture(t)
	f.httpServer.Close() // No client has connected to the original fixture.
	gate := &deliveredWriteGate{delivered: make(chan struct{}), closed: make(chan struct{})}
	server := httptest.NewUnstartedServer(f.server.Handler())
	server.Listener = deliveredWriteListener{Listener: server.Listener, gate: gate}
	server.Start()
	t.Cleanup(server.Close)
	f.url = strings.Replace(server.URL, "http://", "ws://", 1) + "/paired/connect"
	store, _ := durableStore(t)
	backend := durableFor(t, f, "synthetic-workspace", store)
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	client, err := Connect(ctx, f.url, f.device.ID, f.private)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = client.Close() }()
	announceTestExecutor(t, ctx, f, client)
	gate.armed.Store(true) // The next server write is this operation's request.
	grant := strings.Repeat("A", 16) + "." + strings.Repeat("B", 16) + "." + strings.Repeat("C", 16)
	requestCtx, stop := context.WithCancel(ctx)
	defer stop()
	type outcome struct {
		result OperationResult
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		result, err := backend.Execute(requestCtx, durableID(1), "read", "synthetic.txt", grant)
		done <- outcome{result, err}
	}()
	var request demorpc.Message
	if err := wsjson.Read(ctx, client.conn, &request); err != nil || request.Type != "request" || request.ID != durableID(1) {
		t.Fatal("fault peer did not receive the exact retained request")
	}
	select {
	case <-gate.delivered:
	case <-ctx.Done():
		t.Fatal("delivered write did not reach the cancellation gate")
	}
	status, err := backend.Status(ctx, durableID(1))
	if err != nil || status.State != operationlog.Dispatching {
		t.Fatal("delivered request lacked a durable dispatch marker")
	}
	stop()
	select {
	case got := <-done:
		if got.result.Status.State != operationlog.Unknown || len(got.result.Content) != 0 || len(got.result.Entries) != 0 {
			t.Fatal("cancellation during delivered write lost uncertainty or disclosed content")
		}
		if !errors.Is(got.err, context.Canceled) {
			t.Fatalf("cancelled delivered write lost its context cause: %v", got.err)
		}
	case <-ctx.Done():
		t.Fatal("cancellation did not release the delivered write")
	}
	// The write cancellation may close the transport. A fresh authenticated
	// peer can inspect metadata, but the existing ID must never dispatch again.
	waitUntil(t, func() bool { return !f.server.IsConnected(f.device.ID) })
	client, err = Connect(ctx, f.url, f.device.ID, f.private)
	if err != nil {
		t.Fatal(err)
	}
	announceTestExecutor(t, ctx, f, client)
	duplicate, err := backend.Execute(ctx, durableID(1), "read", "synthetic.txt", grant)
	if err != nil || !duplicate.Duplicate || duplicate.Status.State != operationlog.Unknown ||
		len(duplicate.Content) != 0 || len(duplicate.Entries) != 0 {
		t.Fatal("cancelled delivered operation was retried or disclosed an outcome")
	}
	if err := client.Ping(ctx); err != nil {
		t.Fatal("recovery dispatched a request instead of returning a control reply")
	}
	status, err = backend.Status(ctx, durableID(1))
	if err != nil || status.State != operationlog.Unknown || status.Reason != operationlog.OutcomeUnverified {
		t.Fatal("reconnected peer silently reconciled the uncertain operation")
	}
}
