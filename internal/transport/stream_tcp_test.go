package transport

import (
	"context"
	"net"
	"testing"
	"time"
)

func TestTCPStreamRoundTrip(t *testing.T) {
	srv, err := ListenTCPStream("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	type accepted struct {
		conn net.Conn
		err  error
	}
	ch := make(chan accepted, 1)
	go func() {
		c, _, e := srv.Accept(context.Background())
		ch <- accepted{c, e}
	}()

	ctx := context.Background()
	cconn, err := DialTCPStream(ctx, srv.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer cconn.Close()

	a := <-ch
	if a.err != nil {
		t.Fatalf("accept: %v", a.err)
	}
	defer a.conn.Close()

	// A packet survives the plain-TCP stream framing in both directions.
	cl := NewStreamLink(cconn)
	sl := NewStreamLink(a.conn)
	for _, tc := range []struct {
		from, to *StreamLink
		msg      string
	}{
		{cl, sl, "client to node"},
		{sl, cl, "node to client"},
	} {
		if err := tc.from.WritePacket(ctx, []byte(tc.msg)); err != nil {
			t.Fatalf("write %q: %v", tc.msg, err)
		}
		got, err := tc.to.ReadPacket(ctx)
		if err != nil {
			t.Fatalf("read %q: %v", tc.msg, err)
		}
		if string(got) != tc.msg {
			t.Fatalf("got %q, want %q", got, tc.msg)
		}
	}
}

func TestTCPStreamAcceptCancel(t *testing.T) {
	srv, err := ListenTCPStream("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, _, e := srv.Accept(ctx)
		done <- e
	}()
	cancel()
	select {
	case e := <-done:
		if e == nil {
			t.Fatal("Accept must return an error when ctx is cancelled")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept did not unblock on ctx cancel")
	}
}
