package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"testing"
	"time"
)

// batchingSupported mirrors the build constraint of batch_linux.go.
var batchingSupported = runtime.GOOS == "linux" && (runtime.GOARCH == "amd64" || runtime.GOARCH == "arm64")

var optionSets = []UDPOptions{
	{Batch: 1},
	{Batch: 32},
	{Batch: 32, GSO: true},
	{Batch: 32, GRO: true},
	{Batch: 32, GSO: true, GRO: true},
	{Batch: 4, GSO: true, GRO: true}, // smaller than the batches we send
}

func pair(t *testing.T, opts UDPOptions) (a, b *UDPConn) {
	t.Helper()
	var err error
	if a, err = ListenUDPWith("127.0.0.1:0", opts); err != nil {
		t.Fatal(err)
	}
	if b, err = ListenUDPWith("127.0.0.1:0", opts); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

// payload i of the given size, recognisable on the other side.
func payload(i, size int) []byte {
	p := bytes.Repeat([]byte{byte(i)}, size)
	copy(p, fmt.Sprintf("%05d", i))
	return p
}

// receive collects n datagrams with ReadBatch.
func receive(t *testing.T, c *UDPConn, n int) []Datagram {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var got []Datagram
	for len(got) < n {
		dgs, err := c.ReadBatch(ctx)
		if err != nil {
			t.Fatalf("after %d of %d datagrams: %v", len(got), n, err)
		}
		for _, d := range dgs {
			got = append(got, Datagram{Data: append([]byte(nil), d.Data...), Addr: d.Addr})
		}
	}
	return got
}

func TestBatchRoundTrip(t *testing.T) {
	for _, opts := range optionSets {
		t.Run(opts.String(), func(t *testing.T) {
			a, b := pair(t, opts)
			// Batching exists on 64-bit Linux only; elsewhere every socket
			// falls back to one datagram per call, which is correct too.
			want := opts.Batch
			if !batchingSupported || want < 1 {
				want = 1
			}
			if got := a.Options(); got.Batch != want {
				t.Fatalf("options %v, asked for %v, expected batch=%d here", got, opts, want)
			}
			// A GSO-friendly run (equal sizes, shorter last) followed by
			// mixed sizes, as real traffic looks.
			var dgs []Datagram
			for i := 0; i < 100; i++ {
				dgs = append(dgs, Datagram{Data: payload(i, 1200), Addr: b.LocalAddr()})
			}
			dgs = append(dgs, Datagram{Data: payload(100, 300), Addr: b.LocalAddr()})
			for i, size := range []int{60, 1400, 52, 52, 1400} {
				dgs = append(dgs, Datagram{Data: payload(101+i, size), Addr: b.LocalAddr()})
			}
			if err := a.WriteBatch(context.Background(), dgs); err != nil {
				t.Fatal(err)
			}
			got := receive(t, b, len(dgs))
			for i := range dgs {
				if !bytes.Equal(got[i].Data, dgs[i].Data) {
					t.Fatalf("datagram %d: got %d bytes %q…, want %d bytes %q…",
						i, len(got[i].Data), got[i].Data[:5], len(dgs[i].Data), dgs[i].Data[:5])
				}
				if got[i].Addr.Port() != a.LocalAddr().Port() {
					t.Fatalf("datagram %d from %v", i, got[i].Addr)
				}
			}
			t.Logf("in use: %v, GRO buffers with several datagrams: %d", a.Options(), b.Coalesced())
		})
	}
}

func TestBatchTwoPeers(t *testing.T) {
	opts := DefaultUDPOptions()
	a, b := pair(t, opts)
	c, err := ListenUDPWith("127.0.0.1:0", opts)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	// Alternating destinations break every GSO run.
	var dgs []Datagram
	for i := 0; i < 40; i++ {
		to := b.LocalAddr()
		if i%2 == 1 {
			to = c.LocalAddr()
		}
		dgs = append(dgs, Datagram{Data: payload(i, 800), Addr: to})
	}
	if err := a.WriteBatch(context.Background(), dgs); err != nil {
		t.Fatal(err)
	}
	gb, gc := receive(t, b, 20), receive(t, c, 20)
	for k := 0; k < 20; k++ {
		if !bytes.Equal(gb[k].Data, dgs[2*k].Data) || !bytes.Equal(gc[k].Data, dgs[2*k+1].Data) {
			t.Fatalf("datagram pair %d mixed up", k)
		}
	}
}

func TestReadFromAfterBatching(t *testing.T) {
	// ReadFrom must hand out GRO-coalesced datagrams one by one.
	a, b := pair(t, DefaultUDPOptions())
	var dgs []Datagram
	for i := 0; i < 30; i++ {
		dgs = append(dgs, Datagram{Data: payload(i, 1000), Addr: b.LocalAddr()})
	}
	if err := a.WriteBatch(context.Background(), dgs); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	buf := make([]byte, 2000)
	for i := 0; i < 30; i++ {
		n, _, err := b.ReadFrom(ctx, buf)
		if err != nil || !bytes.Equal(buf[:n], dgs[i].Data) {
			t.Fatalf("ReadFrom %d: n=%d err=%v", i, n, err)
		}
	}
}

func TestLongGSORun(t *testing.T) {
	// More than 64 segments and more than 64 KB: must be split into runs.
	a, b := pair(t, DefaultUDPOptions())
	var dgs []Datagram
	for i := 0; i < 200; i++ {
		dgs = append(dgs, Datagram{Data: payload(i, 1400), Addr: b.LocalAddr()})
	}
	if err := a.WriteBatch(context.Background(), dgs); err != nil {
		t.Fatal(err)
	}
	got := receive(t, b, len(dgs))
	for i := range dgs {
		if !bytes.Equal(got[i].Data, dgs[i].Data) {
			t.Fatalf("datagram %d corrupted", i)
		}
	}
}

func TestWriteBatchRejectsEmpty(t *testing.T) {
	a, b := pair(t, DefaultUDPOptions())
	err := a.WriteBatch(context.Background(), []Datagram{{Data: []byte{1}, Addr: b.LocalAddr()}, {Addr: b.LocalAddr()}})
	if !errors.Is(err, ErrEmptyPacket) {
		t.Fatalf("want ErrEmptyPacket, got %v", err)
	}
}

func TestBatchReadCancel(t *testing.T) {
	a, _ := pair(t, DefaultUDPOptions())
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := a.ReadBatch(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want DeadlineExceeded, got %v", err)
	}
	go func() { time.Sleep(50 * time.Millisecond); a.Close() }()
	if _, err := a.ReadBatch(context.Background()); !errors.Is(err, ErrClosed) {
		t.Fatalf("want ErrClosed, got %v", err)
	}
}

func TestDatagramLinkBatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	srv, err := ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	cli, err := DialUDP(loopback(srv), DatagramLinkConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()

	var ps [][]byte
	for i := 0; i < 50; i++ {
		ps = append(ps, payload(i, 1300))
	}
	if err := cli.WritePackets(ctx, ps); err != nil {
		t.Fatal(err)
	}
	got := receive(t, srv, len(ps))
	from := got[0].Addr

	peer, _ := NewDatagramLink(srv, from, DatagramLinkConfig{})
	if err := peer.WritePackets(ctx, ps); err != nil {
		t.Fatal(err)
	}
	var back [][]byte
	for len(back) < len(ps) {
		r, err := cli.ReadPackets(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range r {
			back = append(back, append([]byte(nil), p...))
		}
	}
	for i := range ps {
		if !bytes.Equal(back[i], ps[i]) {
			t.Fatalf("packet %d corrupted on the way back", i)
		}
	}
	if err := cli.WritePackets(ctx, [][]byte{make([]byte, cli.mtu+1)}); !errors.Is(err, ErrPacketTooLarge) {
		t.Fatalf("want ErrPacketTooLarge, got %v", err)
	}
}

func TestStreamLinkWritePackets(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, b := netPipe()
	la, lb := NewStreamLink(a), NewStreamLink(b)
	defer la.Close()
	defer lb.Close()
	ps := [][]byte{payload(1, 10), payload(2, 2000), payload(3, 1)}
	go func() { _ = la.WritePackets(ctx, ps) }()
	for i := range ps {
		got, err := lb.ReadPackets(ctx)
		if err != nil || len(got) != 1 || !bytes.Equal(got[0], ps[i]) {
			t.Fatalf("packet %d: %v", i, err)
		}
	}
}

var _ = netip.AddrPort{}

func netPipe() (net.Conn, net.Conn) { return net.Pipe() }
