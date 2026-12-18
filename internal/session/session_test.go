package session

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Felpair/marevo/internal/crypto"
	"github.com/Felpair/marevo/internal/frame"
	"github.com/Felpair/marevo/internal/transport"
)

func ctxT(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

type env struct {
	srv       *Server
	conn      *transport.UDPConn
	srvKey    crypto.KeyPair
	cliKey    crypto.KeyPair
	addr      string
	serveDone chan error
}

func newEnv(t *testing.T, mod func(*ServerConfig)) *env {
	t.Helper()
	e := &env{serveDone: make(chan error, 1)}
	e.srvKey, _ = crypto.GenerateKeyPair(nil)
	e.cliKey, _ = crypto.GenerateKeyPair(nil)
	conn, err := transport.ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.conn = conn
	e.addr = conn.LocalAddr().String()
	cfg := ServerConfig{Static: e.srvKey, Authorize: AllowList(PeerKey(e.cliKey.Public))}
	if mod != nil {
		mod(&cfg)
	}
	e.srv, err = NewServer(conn, cfg)
	if err != nil {
		t.Fatal(err)
	}
	go func() { e.serveDone <- e.srv.Serve(context.Background()) }()
	t.Cleanup(func() { e.srv.Close() })
	return e
}

func (e *env) clientCfg() ClientConfig {
	return ClientConfig{
		Static:           e.cliKey,
		ServerStatic:     e.srvKey.Public[:],
		HandshakeTimeout: 2 * time.Second,
		RetryInterval:    100 * time.Millisecond,
	}
}

// recLink wraps a link, records written packets and can drop some.
// recLink records what a client writes to the wire. Packets are masked
// there; drop and packets() see them unmasked (via mask, the node's header
// mask), so tests can select by type as if the wire were plain.
type recLink struct {
	transport.Link
	mask    *headerMask
	mu      sync.Mutex
	written [][]byte
	drop    func(i int, p []byte) bool
	n       int
}

// peek returns an unmasked copy of a wire packet, or nil if it does not
// unmask (packetType(nil) == 0).
func peek(m *headerMask, p []byte) []byte {
	c := append([]byte(nil), p...)
	if m == nil || !m.unmask(c) {
		return nil
	}
	return c
}

func (l *recLink) WritePacket(ctx context.Context, p []byte) error {
	l.mu.Lock()
	i := l.n
	l.n++
	l.written = append(l.written, append([]byte(nil), p...))
	drop := l.drop != nil && l.drop(i, peek(l.mask, p))
	l.mu.Unlock()
	if drop {
		return nil
	}
	return l.Link.WritePacket(ctx, p)
}

func (l *recLink) WritePackets(ctx context.Context, ps [][]byte) error {
	var keep [][]byte
	for _, p := range ps {
		l.mu.Lock()
		i := l.n
		l.n++
		l.written = append(l.written, append([]byte(nil), p...))
		drop := l.drop != nil && l.drop(i, peek(l.mask, p))
		l.mu.Unlock()
		if !drop {
			keep = append(keep, p)
		}
	}
	if len(keep) == 0 {
		return nil
	}
	return l.Link.WritePackets(ctx, keep)
}

func (l *recLink) packets(typ byte) [][]byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out [][]byte
	for _, p := range l.written {
		if packetType(peek(l.mask, p)) == typ {
			out = append(out, p)
		}
	}
	return out
}

func (e *env) dial(t *testing.T, cfg ClientConfig, drop func(int, []byte) bool) (*Session, *recLink) {
	t.Helper()
	l, err := transport.DialUDP(e.addr, transport.DatagramLinkConfig{})
	if err != nil {
		t.Fatal(err)
	}
	rl := &recLink{Link: l, drop: drop, mask: newHeaderMask(e.srvKey.Public[:])}
	s, err := Dial(ctxT(t), rl, cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s, rl
}

func data(id uint32, s string) frame.Frame {
	return frame.Frame{Type: frame.Data, StreamID: id, Payload: []byte(s)}
}

func TestEcho(t *testing.T) {
	e := newEnv(t, nil)
	ctx := ctxT(t)
	cli, _ := e.dial(t, e.clientCfg(), nil)
	srvSess, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if srvSess.Peer() != PeerKey(e.cliKey.Public) {
		t.Fatal("server sees wrong client key")
	}
	go func() {
		for {
			f, err := srvSess.Recv(ctx)
			if err != nil {
				return
			}
			f.Payload = append([]byte("echo:"), f.Payload...)
			_ = srvSess.Send(ctx, f)
		}
	}()
	for i := 0; i < 100; i++ {
		msg := fmt.Sprintf("msg %d", i)
		if err := cli.Send(ctx, data(1, msg)); err != nil {
			t.Fatal(err)
		}
		f, err := cli.Recv(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if string(f.Payload) != "echo:"+msg || f.StreamID != 1 {
			t.Fatalf("got %v %q", &f, f.Payload)
		}
	}
}

func TestSeveralFramesPerPacket(t *testing.T) {
	e := newEnv(t, nil)
	ctx := ctxT(t)
	cli, _ := e.dial(t, e.clientCfg(), nil)
	srvSess, _ := e.srv.Accept(ctx)
	if err := cli.Send(ctx, data(1, "a"), data(2, "b"), data(3, "c")); err != nil {
		t.Fatal(err)
	}
	for _, want := range []uint32{1, 2, 3} {
		f, err := srvSess.Recv(ctx)
		if err != nil || f.StreamID != want {
			t.Fatalf("want stream %d, got %v %v", want, &f, err)
		}
	}
}

func TestUnauthorizedGetsSilence(t *testing.T) {
	e := newEnv(t, nil)
	cfg := e.clientCfg()
	cfg.Static, _ = crypto.GenerateKeyPair(nil) // not on the allow list
	cfg.HandshakeTimeout = 400 * time.Millisecond
	l, _ := transport.DialUDP(e.addr, transport.DatagramLinkConfig{})
	if _, err := Dial(ctxT(t), l, cfg); !errors.Is(err, ErrHandshakeTimeout) {
		t.Fatalf("want ErrHandshakeTimeout, got %v", err)
	}
	if n := e.srv.SessionCount(); n != 0 {
		t.Fatalf("server has %d sessions", n)
	}
}

func TestWrongServerKey(t *testing.T) {
	e := newEnv(t, nil)
	cfg := e.clientCfg()
	other, _ := crypto.GenerateKeyPair(nil)
	cfg.ServerStatic = other.Public[:]
	cfg.HandshakeTimeout = 400 * time.Millisecond
	l, _ := transport.DialUDP(e.addr, transport.DatagramLinkConfig{})
	if _, err := Dial(ctxT(t), l, cfg); !errors.Is(err, ErrHandshakeTimeout) {
		t.Fatalf("want ErrHandshakeTimeout, got %v", err)
	}
}

func TestClockSkewRejected(t *testing.T) {
	e := newEnv(t, nil)
	cfg := e.clientCfg()
	cfg.Now = func() time.Time { return time.Now().Add(-10 * time.Minute) }
	cfg.HandshakeTimeout = 400 * time.Millisecond
	l, _ := transport.DialUDP(e.addr, transport.DatagramLinkConfig{})
	if _, err := Dial(ctxT(t), l, cfg); !errors.Is(err, ErrHandshakeTimeout) {
		t.Fatalf("want ErrHandshakeTimeout, got %v", err)
	}
}

func TestHandshakeRetryOnLoss(t *testing.T) {
	e := newEnv(t, nil)
	// Lose the first two copies of message 1.
	_, rl := e.dial(t, e.clientCfg(), func(i int, p []byte) bool {
		return packetType(p) == typeInit && i < 2
	})
	if n := len(rl.packets(typeInit)); n < 3 {
		t.Fatalf("expected at least 3 handshake attempts, got %d", n)
	}
	if _, err := e.srv.Accept(ctxT(t)); err != nil {
		t.Fatal(err)
	}
}

// rawSend sends bytes to the server from a fresh socket.
func rawSend(t *testing.T, e *env, p []byte) *transport.UDPConn {
	t.Helper()
	c, err := transport.ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.WriteTo(context.Background(), p, netip.MustParseAddrPort(e.addr)); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestInitReplayIgnored(t *testing.T) {
	e := newEnv(t, nil)
	_, rl := e.dial(t, e.clientCfg(), nil)
	first, _ := e.srv.Accept(ctxT(t))

	rawSend(t, e, rl.packets(typeInit)[0])
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if s, err := e.srv.Accept(ctx); err == nil {
		t.Fatalf("replayed message 1 created session %d", s.LocalIndex())
	}
	if first.State() != StateActive {
		t.Fatalf("original session disturbed: %v", first.Err())
	}
}

func TestDataReplayDropped(t *testing.T) {
	e := newEnv(t, nil)
	ctx := ctxT(t)
	cli, rl := e.dial(t, e.clientCfg(), nil)
	srvSess, _ := e.srv.Accept(ctx)
	_ = cli.Send(ctx, data(1, "once"))
	if _, err := srvSess.Recv(ctx); err != nil {
		t.Fatal(err)
	}
	pkts := rl.packets(typeData)
	rawSend(t, e, pkts[len(pkts)-1])

	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	if f, err := srvSess.Recv(short); err == nil {
		t.Fatalf("replayed packet delivered: %q", f.Payload)
	}
}

func TestRoaming(t *testing.T) {
	e := newEnv(t, nil)
	ctx := ctxT(t)
	cli, _ := e.dial(t, e.clientCfg(), nil)
	srvSess, _ := e.srv.Accept(ctx)

	// The client "moves": a fresh authenticated packet arrives from a new socket.
	var pt []byte
	pt, _ = frame.Append(pt, &frame.Frame{Type: frame.Data, StreamID: 1, Payload: []byte("moved")})
	pt = padDataPlaintext(pt, len(pt))
	pkt, err := cli.seal(cli.current.Load(), nil, pt)
	if err != nil {
		t.Fatal(err)
	}
	newSock := rawSend(t, e, pkt)
	if f, err := srvSess.Recv(ctx); err != nil || string(f.Payload) != "moved" {
		t.Fatalf("got %q %v", f.Payload, err)
	}

	// Replies must now go to the new address.
	_ = srvSess.Send(ctx, data(1, "hi"))
	buf := make([]byte, 2000)
	n, _, err := newSock.ReadFrom(ctx, buf)
	if err != nil || packetType(peek(newHeaderMask(e.srvKey.Public[:]), buf[:n])) != typeData {
		t.Fatalf("new address got nothing: %v", err)
	}
}

func TestForgedPacketDoesNotMoveAddress(t *testing.T) {
	e := newEnv(t, nil)
	ctx := ctxT(t)
	cli, _ := e.dial(t, e.clientCfg(), nil)
	srvSess, _ := e.srv.Accept(ctx)
	before := srvSess.link.(*transport.DatagramLink).Remote()

	var pt []byte
	pt, _ = frame.Append(pt, &frame.Frame{Type: frame.Data, StreamID: 1, Payload: []byte("x")})
	pt = padDataPlaintext(pt, len(pt))
	pkt, _ := cli.seal(cli.current.Load(), nil, pt)
	// Break the AEAD, not the mask: flip a ciphertext byte outside the mask
	// sample, so the packet still unmasks and routes and only the tag check
	// can stop it.
	pkt[dataHeaderSize] ^= 1
	invalid := srvSess.Stats().Invalid
	rawSend(t, e, pkt)
	waitFor(t, func() bool { return srvSess.Stats().Invalid > invalid })
	if after := srvSess.link.(*transport.DatagramLink).Remote(); after != before {
		t.Fatalf("forged packet moved peer from %v to %v", before, after)
	}
}

func TestKeepaliveAndDeadPeer(t *testing.T) {
	timers := Timers{Keepalive: 50 * time.Millisecond, ProbeTimeout: 200 * time.Millisecond, DeadTimeout: 300 * time.Millisecond}
	e := newEnv(t, func(c *ServerConfig) { c.Timers = timers })
	cfg := e.clientCfg()
	cfg.Timers = timers
	cli, _ := e.dial(t, cfg, nil)
	srvSess, _ := e.srv.Accept(ctxT(t))

	time.Sleep(500 * time.Millisecond) // idle longer than DeadTimeout
	if cli.State() != StateActive || srvSess.State() != StateActive {
		t.Fatalf("pings did not keep the session alive: %v / %v", cli.Err(), srvSess.Err())
	}
	if cli.RTT() <= 0 {
		t.Fatal("RTT not measured")
	}

	e.srv.Close() // server vanishes without a CLOSE frame reaching the client
	select {
	case <-cli.Done():
		if !errors.Is(cli.Err(), ErrTimeout) && !errors.Is(cli.Err(), ErrPeerClosed) {
			t.Fatalf("unexpected reason %v", cli.Err())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dead peer not detected")
	}
}

// The server restarts (its sessions are gone) while the client keeps
// sending: probing must detect it long before DeadTimeout.
func TestProbingDetectsRestartedPeer(t *testing.T) {
	timers := Timers{
		Keepalive:     10 * time.Second, // idle keepalive would be far too slow
		ProbeAfter:    50 * time.Millisecond,
		ProbeInterval: 50 * time.Millisecond,
		ProbeTimeout:  300 * time.Millisecond,
		DeadTimeout:   time.Minute,
	}
	e := newEnv(t, nil)
	cfg := e.clientCfg()
	cfg.Timers = timers
	cli, _ := e.dial(t, cfg, nil)
	srvSess, _ := e.srv.Accept(ctxT(t))

	// Answered traffic must not trip probing.
	go func() {
		for {
			f, err := srvSess.Recv(context.Background())
			if err != nil {
				return
			}
			_ = srvSess.Send(context.Background(), f)
		}
	}()
	for i := 0; i < 10; i++ {
		_ = cli.Send(ctxT(t), data(1, "x"))
		time.Sleep(50 * time.Millisecond)
	}
	if cli.State() != StateActive {
		t.Fatalf("healthy session closed: %v", cli.Err())
	}

	// The server forgets the session silently, as after a restart.
	srvSess.closeLocal(ErrClosed)
	start := time.Now()
	_ = cli.Send(ctxT(t), data(1, "lost"))
	select {
	case <-cli.Done():
		if !errors.Is(cli.Err(), ErrTimeout) {
			t.Fatalf("unexpected reason %v", cli.Err())
		}
		if d := time.Since(start); d > time.Second {
			t.Fatalf("detected after %v", d)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("silent peer not detected by probing")
	}
}

// One-way traffic keeps the session alive: probe PINGs get PONGs.
func TestOneWayTrafficStaysUp(t *testing.T) {
	timers := Timers{
		Keepalive: time.Second, ProbeAfter: 20 * time.Millisecond,
		ProbeInterval: 20 * time.Millisecond, ProbeTimeout: 200 * time.Millisecond,
	}
	e := newEnv(t, func(c *ServerConfig) { c.Timers = timers })
	cfg := e.clientCfg()
	cfg.Timers = timers
	cli, _ := e.dial(t, cfg, nil)
	srvSess, _ := e.srv.Accept(ctxT(t))
	go func() {
		for {
			if _, err := srvSess.Recv(context.Background()); err != nil {
				return
			}
		}
	}()
	for i := 0; i < 40; i++ { // 800ms of upload with no replies
		_ = cli.Send(ctxT(t), data(1, "upload"))
		time.Sleep(20 * time.Millisecond)
	}
	if cli.State() != StateActive {
		t.Fatalf("one-way traffic killed the session: %v", cli.Err())
	}
}

func TestStats(t *testing.T) {
	e := newEnv(t, nil)
	ctx := ctxT(t)
	cli, rl := e.dial(t, e.clientCfg(), nil)
	srvSess, _ := e.srv.Accept(ctx)
	for i := 0; i < 10; i++ {
		_ = cli.Send(ctx, data(1, "0123456789"))
	}
	_ = cli.SendBatch(ctx, []frame.Frame{data(1, "a"), data(1, "b")})
	for i := 0; i < 12; i++ {
		if _, err := srvSess.Recv(ctx); err != nil {
			t.Fatal(err)
		}
	}
	// One replay and one forgery. The forgery needs a counter not seen
	// yet, or the replay window drops it before decryption (and counts it
	// as a replay, which is right).
	pkts := rl.packets(typeData)
	rawSend(t, e, pkts[0])
	bad := append([]byte(nil), pkts[1]...)
	binary.BigEndian.PutUint64(bad[8:16], 1<<40)
	rawSend(t, e, bad)
	// Unknown client key.
	stranger := e.clientCfg()
	stranger.Static, _ = crypto.GenerateKeyPair(nil)
	stranger.HandshakeTimeout = 150 * time.Millisecond
	sl, _ := transport.DialUDP(e.addr, transport.DatagramLinkConfig{})
	_, _ = Dial(ctx, sl, stranger)

	waitFor(t, func() bool {
		st := srvSess.Stats()
		return st.Replayed >= 1 && st.Invalid >= 1
	})
	c, sv := cli.Stats(), srvSess.Stats()
	if c.TxPackets < 12 || sv.RxPackets < 12 || c.TxBytes == 0 || sv.RxBytes < 12*uint64(DataOverhead) {
		t.Fatalf("client %+v server %+v", c, sv)
	}
	ss := e.srv.Stats()
	if ss.HandshakesOK != 1 || ss.HandshakesUnknownKey == 0 {
		t.Fatalf("server stats %+v", ss)
	}
	if n := len(e.srv.Sessions()); n != 1 {
		t.Fatalf("%d sessions listed", n)
	}
}

func TestPeerClose(t *testing.T) {
	e := newEnv(t, nil)
	cli, _ := e.dial(t, e.clientCfg(), nil)
	srvSess, _ := e.srv.Accept(ctxT(t))
	cli.Close()
	select {
	case <-srvSess.Done():
		if !errors.Is(srvSess.Err(), ErrPeerClosed) {
			t.Fatalf("want ErrPeerClosed, got %v", srvSess.Err())
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server did not see CLOSE")
	}
	if err := cli.Send(context.Background(), data(1, "x")); !errors.Is(err, ErrClosed) {
		t.Fatalf("send after close: %v", err)
	}
	waitFor(t, func() bool { return e.srv.SessionCount() == 0 })
}

func TestReconnectReplacesOld(t *testing.T) {
	e := newEnv(t, nil)
	e.dial(t, e.clientCfg(), nil)
	old, _ := e.srv.Accept(ctxT(t))
	time.Sleep(time.Millisecond) // timestamps must grow
	e.dial(t, e.clientCfg(), nil)
	if _, err := e.srv.Accept(ctxT(t)); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(old.Err(), ErrReplaced) {
		t.Fatalf("old session: %v", old.Err())
	}
	if n := e.srv.SessionCount(); n != 1 {
		t.Fatalf("want 1 session, got %d", n)
	}
}

func TestTooLarge(t *testing.T) {
	e := newEnv(t, nil)
	cli, _ := e.dial(t, e.clientCfg(), nil)
	max := cli.MaxFramesSize() - frame.HeaderSize
	if err := cli.Send(ctxT(t), frame.Frame{Type: frame.Data, StreamID: 1, Payload: make([]byte, max)}); err != nil {
		t.Fatalf("max size rejected: %v", err)
	}
	if err := cli.Send(ctxT(t), frame.Frame{Type: frame.Data, StreamID: 1, Payload: make([]byte, max+1)}); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
}

func TestConcurrentSenders(t *testing.T) {
	e := newEnv(t, nil)
	ctx := ctxT(t)
	cli, _ := e.dial(t, e.clientCfg(), nil)
	srvSess, _ := e.srv.Accept(ctx)

	const senders, each = 8, 50
	var wg sync.WaitGroup
	for g := 0; g < senders; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				_ = cli.Send(ctx, data(uint32(g+1), "p"))
				time.Sleep(100 * time.Microsecond) // stay under socket buffers
			}
		}(g)
	}
	var got atomic.Int64
	go func() {
		for {
			if _, err := srvSess.Recv(ctx); err != nil {
				return
			}
			got.Add(1)
		}
	}()
	wg.Wait()
	waitFor(t, func() bool { return got.Load() == senders*each })
}

func TestSendBatch(t *testing.T) {
	e := newEnv(t, nil)
	ctx := ctxT(t)
	cli, _ := e.dial(t, e.clientCfg(), nil)
	srvSess, _ := e.srv.Accept(ctx)

	const n = 300
	frames := make([]frame.Frame, 0, n)
	for i := 0; i < n; i++ {
		frames = append(frames, data(uint32(i%7+1), fmt.Sprintf("batch-%04d", i)))
	}
	// Send in chunks of 50, as the TUN reader would.
	for i := 0; i < n; i += 50 {
		if err := cli.SendBatch(ctx, frames[i:i+50]); err != nil {
			t.Fatal(err)
		}
	}
	var got []frame.Frame
	for len(got) < n {
		b, err := srvSess.RecvBatch(ctx)
		if err != nil {
			t.Fatalf("after %d frames: %v", len(got), err)
		}
		got = append(got, b...)
	}
	for i := range frames {
		if string(got[i].Payload) != string(frames[i].Payload) || got[i].StreamID != frames[i].StreamID {
			t.Fatalf("frame %d: got %q, want %q", i, got[i].Payload, frames[i].Payload)
		}
	}
	if d := srvSess.DroppedFrames(); d != 0 {
		t.Fatalf("%d frames dropped", d)
	}

	// Server → client direction too, and Recv mixed with RecvBatch.
	if err := srvSess.SendBatch(ctx, frames[:10]); err != nil {
		t.Fatal(err)
	}
	f, err := cli.Recv(ctx)
	if err != nil || string(f.Payload) != "batch-0000" {
		t.Fatalf("first frame: %q %v", f.Payload, err)
	}
	rest := 9
	for rest > 0 {
		b, err := cli.RecvBatch(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rest -= len(b)
	}
}

func TestSendBatchTooLarge(t *testing.T) {
	e := newEnv(t, nil)
	ctx := ctxT(t)
	cli, _ := e.dial(t, e.clientCfg(), nil)
	srvSess, _ := e.srv.Accept(ctx)
	big := frame.Frame{Type: frame.Data, StreamID: 1, Payload: make([]byte, cli.MaxFramesSize())}
	err := cli.SendBatch(ctx, []frame.Frame{data(1, "a"), big, data(1, "b")})
	if !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	for _, want := range []string{"a", "b"} {
		f, err := srvSess.Recv(ctx)
		if err != nil || string(f.Payload) != want {
			t.Fatalf("want %q, got %q %v", want, f.Payload, err)
		}
	}
}

func TestStreamLinkHandshake(t *testing.T) {
	// Dial must also work over a reliable stream; here the "server" side is
	// driven by hand through the same handshake code path.
	srvKey, _ := crypto.GenerateKeyPair(nil)
	cliKey, _ := crypto.GenerateKeyPair(nil)
	a, b := netPipe()
	srvLink := transport.NewStreamLink(b)
	go func() {
		pkt, err := srvLink.ReadPacket(context.Background())
		if err != nil {
			return
		}
		m := newHeaderMask(srvKey.Public[:])
		if !m.unmask(pkt) {
			return
		}
		body := handshakeBody(pkt, typeInit, initSize)
		if body == nil {
			return
		}
		hs, _ := crypto.NewHandshake(crypto.Config{Prologue: prologue, Static: srvKey})
		payload, _, _, err := hs.ReadMessage(nil, body[initHeaderSize:])
		if err != nil {
			return
		}
		hdr := []byte{typeResp, 0, 0, 0}
		hdr = append(hdr, payload[8:12]...)
		msg, _, _, _ := hs.WriteMessage(hdr, []byte{0, 0, 0, 7})
		msg, _ = m.finishHandshake(msg, nil)
		_ = srvLink.WritePacket(context.Background(), msg)
	}()
	s, err := Dial(ctxT(t), transport.NewStreamLink(a), ClientConfig{
		Static: cliKey, ServerStatic: srvKey.Public[:], HandshakeTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.current.Load().remoteIdx != 7 || !s.Props().Reliable {
		t.Fatalf("remote index %d, props %+v", s.current.Load().remoteIdx, s.Props())
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func netPipe() (net.Conn, net.Conn) { return net.Pipe() }

func TestObfsPaddingShapesAllDataPackets(t *testing.T) {
	const target = 600
	e := newEnv(t, nil)
	ctx := ctxT(t)
	cfg := e.clientCfg()
	cfg.Pad = func(ptLen, _ int) int { return target } // pad every packet up to target
	cli, rl := e.dial(t, cfg, nil)
	srv, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// A tiny frame: without padding its data packet would be a few dozen bytes.
	if err := cli.Send(ctx, data(1, "hi")); err != nil {
		t.Fatal(err)
	}
	f, err := srv.Recv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if f.Type != frame.Data || f.StreamID != 1 || string(f.Payload) != "hi" {
		t.Fatalf("padding not transparent on receive: %+v", f)
	}
	pkts := rl.packets(typeData)
	if len(pkts) == 0 {
		t.Fatal("no data packet recorded")
	}
	// Every data packet (our send, and any keepalive) is padded to exactly
	// target plaintext + DataOverhead on the wire.
	want := target + DataOverhead
	for i, p := range pkts {
		if len(p) != want {
			t.Fatalf("data packet %d = %d bytes, want %d (padding to target)", i, len(p), want)
		}
	}
}

func TestObfsPaddingIPUnit(t *testing.T) {
	// A profile in IP units says "this packet should be N bytes in an IP
	// capture". The session must hand PadFunc the full plaintext->IP
	// overhead (session framing + AEAD tag + UDP + IPv4 headers here) so
	// the IP-level size lands exactly on the bucket.
	const ipTarget = 700
	e := newEnv(t, nil)
	ctx := ctxT(t)
	cfg := e.clientCfg()
	var sawOverhead atomic.Int64
	cfg.Pad = func(ptLen, overhead int) int {
		sawOverhead.Store(int64(overhead))
		return ipTarget - overhead
	}
	cli, rl := e.dial(t, cfg, nil)
	if _, err := e.srv.Accept(ctx); err != nil {
		t.Fatal(err)
	}
	if err := cli.Send(ctx, data(1, "hi")); err != nil {
		t.Fatal(err)
	}
	wantOff := DataOverhead + transport.UDPHeader + transport.IPv4Header
	if got := int(sawOverhead.Load()); got != wantOff {
		t.Fatalf("PadFunc overhead = %d, want %d (DataOverhead+UDP+IPv4)", got, wantOff)
	}
	pkts := rl.packets(typeData)
	if len(pkts) == 0 {
		t.Fatal("no data packet recorded")
	}
	ipHdr := transport.UDPHeader + transport.IPv4Header
	for i, p := range pkts {
		if len(p)+ipHdr != ipTarget {
			t.Fatalf("data packet %d: IP size %d, want %d", i, len(p)+ipHdr, ipTarget)
		}
	}
}

func TestNoPadderMeansNoPaddingFrames(t *testing.T) {
	// Default path (no padder): a small send stays small — strictly less
	// than a padded packet would be — so the default wire is unchanged.
	e := newEnv(t, nil)
	ctx := ctxT(t)
	cli, rl := e.dial(t, e.clientCfg(), nil)
	if _, err := e.srv.Accept(ctx); err != nil {
		t.Fatal(err)
	}
	if err := cli.Send(ctx, data(1, "hi")); err != nil {
		t.Fatal(err)
	}
	pkts := rl.packets(typeData)
	if len(pkts) == 0 {
		t.Fatal("no data packet recorded")
	}
	if len(pkts[0]) >= 600+DataOverhead {
		t.Fatalf("unexpected large default packet %d: padding leaked into default path", len(pkts[0]))
	}
}

func TestObfsPaddingSkippedWhenTargetBelowSize(t *testing.T) {
	// A target smaller than the packet must leave it untouched (padding
	// never shrinks) and must not corrupt it.
	e := newEnv(t, nil)
	ctx := ctxT(t)
	cfg := e.clientCfg()
	cfg.Pad = func(ptLen, _ int) int { return 10 } // below any real frame
	cli, rl := e.dial(t, cfg, nil)
	srv, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	msg := "hello world" // 11 bytes payload, plaintext well over 10
	if err := cli.Send(ctx, data(1, msg)); err != nil {
		t.Fatal(err)
	}
	f, err := srv.Recv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(f.Payload) != msg {
		t.Fatalf("payload corrupted: %q", f.Payload)
	}
	for i, p := range rl.packets(typeData) {
		if len(p) >= 300 { // would indicate spurious padding
			t.Fatalf("data packet %d unexpectedly large (%d): padding applied below target", i, len(p))
		}
	}
}
