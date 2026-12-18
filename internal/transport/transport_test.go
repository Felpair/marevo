package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func loopback(c *UDPConn) string {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), c.LocalAddr().Port()).String()
}

func TestUDPEcho(t *testing.T) {
	ctx := ctxT(t)
	srv, err := ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Server: read from the shared socket, answer through a non-owning link.
	go func() {
		buf := make([]byte, MaxPacketSize)
		for {
			n, from, err := srv.ReadFrom(ctx, buf)
			if err != nil {
				return
			}
			peer, _ := NewDatagramLink(srv, from, DatagramLinkConfig{})
			_ = peer.WritePacket(ctx, append([]byte("echo:"), buf[:n]...))
		}
	}()

	cli, err := DialUDP(loopback(srv), DatagramLinkConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	if p := cli.Props(); p.Reliable || p.Ordered || p.MTU != DefaultDatagramPayload {
		t.Fatalf("unexpected props %+v", p)
	}
	for i := 0; i < 20; i++ {
		msg := []byte(fmt.Sprintf("packet %d", i))
		if err := cli.WritePacket(ctx, msg); err != nil {
			t.Fatal(err)
		}
		got, err := cli.ReadPacket(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if want := append([]byte("echo:"), msg...); !bytes.Equal(got, want) {
			t.Fatalf("got %q want %q", got, want)
		}
	}
}

func TestUDPReadCancel(t *testing.T) {
	c, err := ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(50 * time.Millisecond); cancel() }()
	start := time.Now()
	_, _, err = c.ReadFrom(ctx, make([]byte, 100))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("cancel did not unblock the read")
	}
	// The deadline must be cleared: the next read works normally.
	go func() {
		s, _ := net.Dial("udp", loopback(c))
		s.Write([]byte("x"))
		s.Close()
	}()
	if _, _, err := c.ReadFrom(ctxT(t), make([]byte, 100)); err != nil {
		t.Fatalf("read after cancel: %v", err)
	}
}

func TestUDPClose(t *testing.T) {
	c, _ := ListenUDP("127.0.0.1:0")
	go func() { time.Sleep(50 * time.Millisecond); c.Close() }()
	if _, _, err := c.ReadFrom(context.Background(), make([]byte, 10)); !errors.Is(err, ErrClosed) {
		t.Fatalf("want ErrClosed, got %v", err)
	}
}

func TestDatagramLinkLimits(t *testing.T) {
	c, _ := ListenUDP("127.0.0.1:0")
	defer c.Close()
	l, _ := NewDatagramLink(c, c.LocalAddr(), DatagramLinkConfig{MTU: 1200})
	if err := l.WritePacket(context.Background(), make([]byte, 1201)); !errors.Is(err, ErrPacketTooLarge) {
		t.Fatalf("want ErrPacketTooLarge, got %v", err)
	}
	if _, err := l.ReadPacket(context.Background()); err == nil {
		t.Fatal("non-owning link allowed ReadPacket")
	}
	if _, err := NewDatagramLink(c, c.LocalAddr(), DatagramLinkConfig{MTU: 100}); err == nil {
		t.Fatal("tiny MTU accepted")
	}
}

func TestDatagramLinkFiltersStrangers(t *testing.T) {
	ctx := ctxT(t)
	srv, _ := ListenUDP("127.0.0.1:0")
	defer srv.Close()
	cli, _ := DialUDP(loopback(srv), DatagramLinkConfig{})
	defer cli.Close()
	cliAddr := netip.MustParseAddrPort(fmt.Sprintf("127.0.0.1:%d", cli.conn.LocalAddr().Port()))

	stranger, _ := net.Dial("udp", cliAddr.String())
	stranger.Write([]byte("spoof"))
	stranger.Close()
	time.Sleep(20 * time.Millisecond)
	srv.WriteTo(ctx, []byte("real"), cliAddr)

	got, err := cli.ReadPacket(ctx)
	if err != nil || string(got) != "real" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestStreamLinkRoundTrip(t *testing.T) {
	ctx := ctxT(t)
	a, b := net.Pipe()
	la, lb := NewStreamLink(a), NewStreamLink(b)
	defer la.Close()
	defer lb.Close()

	sizes := []int{1, 2, 100, 1400, MaxPacketSize}
	go func() {
		for _, n := range sizes {
			p := bytes.Repeat([]byte{byte(n)}, n)
			if err := la.WritePacket(ctx, p); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for _, n := range sizes {
		got, err := lb.ReadPacket(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != n || got[0] != byte(n) {
			t.Fatalf("size %d: got len %d", n, len(got))
		}
	}
}

func TestStreamLinkConcurrentWriters(t *testing.T) {
	ctx := ctxT(t)
	a, b := net.Pipe()
	la, lb := NewStreamLink(a), NewStreamLink(b)
	defer la.Close()
	defer lb.Close()

	const writers, each = 8, 50
	var wg sync.WaitGroup
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			p := bytes.Repeat([]byte{byte(w)}, 300+w)
			for i := 0; i < each; i++ {
				_ = la.WritePacket(ctx, p)
			}
		}(w)
	}
	for i := 0; i < writers*each; i++ {
		got, err := lb.ReadPacket(ctx)
		if err != nil {
			t.Fatal(err)
		}
		w := int(got[0])
		if len(got) != 300+w || !bytes.Equal(got, bytes.Repeat([]byte{byte(w)}, 300+w)) {
			t.Fatalf("packet %d interleaved or corrupted", i)
		}
	}
	wg.Wait()
}

func TestStreamLinkTruncated(t *testing.T) {
	ctx := ctxT(t)
	// Header says 10 bytes, only 3 follow.
	r := struct {
		io.Reader
		io.Writer
		io.Closer
	}{bytes.NewReader([]byte{0, 10, 1, 2, 3}), io.Discard, io.NopCloser(nil)}
	l := NewStreamLink(r)
	if _, err := l.ReadPacket(ctx); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("want ErrUnexpectedEOF, got %v", err)
	}
	// Clean end of stream between packets is io.EOF.
	r.Reader = bytes.NewReader(nil)
	if _, err := NewStreamLink(r).ReadPacket(ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("want EOF, got %v", err)
	}
}

func TestStreamLinkRejects(t *testing.T) {
	ctx := ctxT(t)
	a, b := net.Pipe()
	defer b.Close()
	l := NewStreamLink(a)
	if err := l.WritePacket(ctx, nil); !errors.Is(err, ErrEmptyPacket) {
		t.Fatalf("want ErrEmptyPacket, got %v", err)
	}
	if err := l.WritePacket(ctx, make([]byte, MaxPacketSize+1)); !errors.Is(err, ErrPacketTooLarge) {
		t.Fatalf("want ErrPacketTooLarge, got %v", err)
	}
	l.Close()
	if err := l.WritePacket(ctx, []byte{1}); !errors.Is(err, ErrClosed) {
		t.Fatalf("want ErrClosed, got %v", err)
	}
}

func TestStreamLinkContextCancel(t *testing.T) {
	a, b := net.Pipe() // synchronous: Write blocks until the other side reads
	defer b.Close()
	l := NewStreamLink(a)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := l.WritePacket(ctx, []byte("nobody reads")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("write: want DeadlineExceeded, got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("blocked write not aborted")
	}
	// Half a packet may be on the wire: the link must be closed.
	if err := l.WritePacket(context.Background(), []byte{1}); !errors.Is(err, ErrClosed) {
		t.Fatalf("link still open after aborted write: %v", err)
	}

	c, d := net.Pipe()
	defer d.Close()
	r := NewStreamLink(c)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel2()
	if _, err := r.ReadPacket(ctx2); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("read: want DeadlineExceeded, got %v", err)
	}
}

func FuzzStreamLinkRead(f *testing.F) {
	f.Add([]byte{0, 3, 1, 2, 3, 0, 1, 9})
	f.Add([]byte{0, 0})
	f.Add([]byte{0xFF, 0xFF, 1})
	f.Fuzz(func(t *testing.T, in []byte) {
		r := struct {
			io.Reader
			io.Writer
			io.Closer
		}{bytes.NewReader(in), io.Discard, io.NopCloser(nil)}
		l := NewStreamLink(r)
		for i := 0; i < 100; i++ {
			if _, err := l.ReadPacket(context.Background()); err != nil {
				return
			}
		}
	})
}

func TestDatagramLinkHeaderOverhead(t *testing.T) {
	c, err := ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cases := []struct {
		remote string
		want   int
	}{
		{"192.0.2.1:443", UDPHeader + IPv4Header},
		{"[::ffff:192.0.2.1]:443", UDPHeader + IPv4Header}, // v4-mapped is IPv4 on the wire
		{"[2001:db8::1]:443", UDPHeader + IPv6Header},
	}
	for _, tc := range cases {
		l, err := NewDatagramLink(c, netip.MustParseAddrPort(tc.remote), DatagramLinkConfig{})
		if err != nil {
			t.Fatal(err)
		}
		if got := l.Props().HeaderOverhead; got != tc.want {
			t.Errorf("%s: HeaderOverhead = %d, want %d", tc.remote, got, tc.want)
		}
	}
}
