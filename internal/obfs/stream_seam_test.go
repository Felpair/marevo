package obfs_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Felpair/marevo/internal/crypto"
	"github.com/Felpair/marevo/internal/frame"
	"github.com/Felpair/marevo/internal/obfs"
	"github.com/Felpair/marevo/internal/session"
	"github.com/Felpair/marevo/internal/transport"
)

// xorObfs is a toy StreamObfuscator with the shape of a real one (obfs4):
// its own handshake on the raw conn — the client sends a 16-byte nonce,
// the server answers one byte — then every byte is XORed with a keystream
// derived from the nonce. It hides nothing; it exists to prove the seam:
// that a non-passthrough obfuscator carries the whole marevo stream path
// and that its handshake cannot hang either side.
type xorObfs struct{ silentServer bool }

func (xorObfs) Name() string { return "xor-test" }

func (x xorObfs) Client(_ context.Context, conn net.Conn, _ string) (net.Conn, error) {
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	if _, err := conn.Write(nonce[:]); err != nil {
		return nil, err
	}
	var ack [1]byte
	if _, err := io.ReadFull(conn, ack[:]); err != nil {
		return nil, err
	}
	return &xorConn{Conn: conn, key: nonce}, nil
}

func (x xorObfs) Server(_ context.Context, conn net.Conn) (net.Conn, error) {
	var nonce [16]byte
	if _, err := io.ReadFull(conn, nonce[:]); err != nil {
		return nil, err
	}
	if x.silentServer {
		select {} // never answers: a black hole after the first bytes
	}
	if _, err := conn.Write([]byte{1}); err != nil {
		return nil, err
	}
	return &xorConn{Conn: conn, key: nonce}, nil
}

type xorConn struct {
	net.Conn
	key      [16]byte
	rmu, wmu sync.Mutex
	rn, wn   uint64
}

func (c *xorConn) Read(p []byte) (int, error) {
	c.rmu.Lock()
	defer c.rmu.Unlock()
	n, err := c.Conn.Read(p)
	for i := 0; i < n; i++ {
		p[i] ^= c.key[c.rn%16] ^ byte(c.rn)
		c.rn++
	}
	return n, err
}

func (c *xorConn) Write(p []byte) (int, error) {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	b := make([]byte, len(p))
	for i := range p {
		b[i] = p[i] ^ c.key[c.wn%16] ^ byte(c.wn)
		c.wn++
	}
	return c.Conn.Write(b)
}

// tapConn records what the client actually puts on the wire.
type tapConn struct {
	net.Conn
	mu  sync.Mutex
	out bytes.Buffer
}

func (c *tapConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	c.out.Write(p)
	c.mu.Unlock()
	return c.Conn.Write(p)
}

func TestStreamSeamEndToEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srvKey, _ := crypto.GenerateKeyPair(nil)
	cliKey, _ := crypto.GenerateKeyPair(nil)
	so := xorObfs{}

	ln, err := transport.ListenTCPStream("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvSess := make(chan *session.Session, 1)
	srvErr := make(chan error, 1)
	go func() {
		conn, _, err := ln.Accept(ctx)
		if err != nil {
			srvErr <- err
			return
		}
		wc, err := obfs.ServerHandshake(ctx, so, conn)
		if err != nil {
			srvErr <- err
			return
		}
		s, err := session.Respond(ctx, transport.NewStreamLink(wc), session.RespondConfig{
			Static: srvKey, Authorize: session.AllowList(session.PeerKey(cliKey.Public)),
		})
		if err != nil {
			srvErr <- err
			return
		}
		srvSess <- s
	}()

	raw, err := transport.DialTCPStream(ctx, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	tap := &tapConn{Conn: raw}
	wc, err := obfs.ClientHandshake(ctx, so, tap, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cli, err := session.Dial(ctx, transport.NewStreamLink(wc), session.ClientConfig{
		Static: cliKey, ServerStatic: srvKey.Public[:], HandshakeTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	var srv *session.Session
	select {
	case srv = <-srvSess:
	case err := <-srvErr:
		t.Fatal(err)
	}
	defer srv.Close()

	msg := frame.Frame{Type: frame.Data, StreamID: 1, Payload: []byte("through the obfuscator")}
	if err := cli.Send(ctx, msg); err != nil {
		t.Fatal(err)
	}
	if f, err := srv.Recv(ctx); err != nil || string(f.Payload) != "through the obfuscator" {
		t.Fatalf("server recv: %v %q", err, f.Payload)
	}
	if err := srv.Send(ctx, frame.Frame{Type: frame.Data, StreamID: 1, Payload: []byte("and back")}); err != nil {
		t.Fatal(err)
	}
	if f, err := cli.Recv(ctx); err != nil || string(f.Payload) != "and back" {
		t.Fatalf("client recv: %v %q", err, f.Payload)
	}
	if !srv.Props().Reliable || !cli.Props().Reliable {
		t.Error("stream session must report a reliable link")
	}

	// The obfuscator really sits under marevo's framing: after its 16-byte
	// nonce, the client's first bytes are not marevo's plaintext length
	// prefix + init type, as they would be with the passthrough.
	tap.mu.Lock()
	wire := append([]byte(nil), tap.out.Bytes()...)
	tap.mu.Unlock()
	plain := wire[16:]
	var dec []byte
	key := [16]byte(wire[:16])
	for i, b := range plain {
		dec = append(dec, b^key[i%16]^byte(i))
	}
	if bytes.Equal(plain[:8], dec[:8]) {
		t.Fatal("wire bytes equal the de-obfuscated ones: obfuscator not applied")
	}
}

func TestStreamSeamSilentServerDoesNotHang(t *testing.T) {
	// A server that accepts and then never completes the obfuscator
	// handshake (what a black-holing middlebox looks like) must not hang
	// the client: ClientHandshake gives up when ctx does.
	ln, err := transport.ListenTCPStream("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, _, err := ln.Accept(context.Background())
		if err == nil {
			defer conn.Close()
			_, _ = io.Copy(io.Discard, conn) // read, never answer
		}
	}()
	raw, err := transport.DialTCPStream(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = obfs.ClientHandshake(ctx, xorObfs{}, raw, ln.Addr().String())
	if err == nil {
		t.Fatal("handshake with a silent server succeeded")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v, want context.DeadlineExceeded", err)
	}
	if el := time.Since(start); el > 2*time.Second {
		t.Fatalf("client hung for %v", el)
	}
}

func TestStreamSeamCancelUnblocks(t *testing.T) {
	// Cancelling ctx (client shutting down) unblocks a handshake stuck in
	// Read even when ctx has no deadline.
	a, b := net.Pipe()
	defer b.Close()
	go func() { _, _ = io.Copy(io.Discard, b) }()
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(100 * time.Millisecond); cancel() }()
	start := time.Now()
	if _, err := obfs.ClientHandshake(ctx, xorObfs{}, a, "pipe"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("cancel took %v", el)
	}
}

// greedyObfs behaves like lyrebird: it sets its own, much longer deadline
// on the raw conn before reading, then blocks reading a peer that never
// answers. Its declared bounds differ per side.
type greedyObfs struct{ client, server time.Duration }

func (greedyObfs) Name() string { return "greedy-test" }

func (g greedyObfs) HandshakeTimeout(server bool) time.Duration {
	if server {
		return g.server
	}
	return g.client
}

func (greedyObfs) block(conn net.Conn) (net.Conn, error) {
	_ = conn.SetDeadline(time.Now().Add(time.Hour)) // overrides ours
	var b [1]byte
	_, err := conn.Read(b[:])
	return nil, err
}

func (g greedyObfs) Client(_ context.Context, conn net.Conn, _ string) (net.Conn, error) {
	return g.block(conn)
}

func (g greedyObfs) Server(_ context.Context, conn net.Conn) (net.Conn, error) {
	return g.block(conn)
}

func TestHandshakeBoundSurvivesDeadlineOverride(t *testing.T) {
	so := greedyObfs{client: 150 * time.Millisecond, server: 400 * time.Millisecond}
	for _, side := range []struct {
		name string
		run  func(net.Conn) error
		want time.Duration
	}{
		{"client", func(c net.Conn) error {
			_, err := obfs.ClientHandshake(context.Background(), so, c, "pipe")
			return err
		}, so.client},
		{"server", func(c net.Conn) error {
			_, err := obfs.ServerHandshake(context.Background(), so, c)
			return err
		}, so.server},
	} {
		a, b := net.Pipe()
		start := time.Now()
		err := side.run(a)
		el := time.Since(start)
		b.Close()
		if !errors.Is(err, obfs.ErrHandshakeTimeout) {
			t.Errorf("%s: err = %v, want ErrHandshakeTimeout", side.name, err)
		}
		// The obfuscator's own 1h deadline must not extend the bound, and
		// each side uses its declared bound, not the 10s default.
		if el < side.want || el > side.want+500*time.Millisecond {
			t.Errorf("%s: took %v, want about %v", side.name, el, side.want)
		}
	}
}
