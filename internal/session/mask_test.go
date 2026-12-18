package session

import (
	"bytes"
	"context"
	"crypto/rand"
	"sync"
	"testing"
	"time"

	"github.com/Felpair/marevo/internal/transport"
)

func TestMaskRoundTrip(t *testing.T) {
	m := newHeaderMask(bytes.Repeat([]byte{7}, 32))
	for _, typ := range []byte{typeInit, typeResp, typeData} {
		p := make([]byte, 120)
		_, _ = rand.Read(p)
		p[0], p[1], p[2], p[3] = typ, 0, 0, 0
		orig := append([]byte(nil), p...)
		if err := m.mask(p); err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(p[:4], orig[:4]) {
			t.Fatalf("type %d: header unchanged by mask", typ)
		}
		if !bytes.Equal(p[maskSampleOff:], orig[maskSampleOff:]) {
			t.Fatalf("type %d: mask touched the sample or beyond", typ)
		}
		if !m.unmask(p) || !bytes.Equal(p, orig) {
			t.Fatalf("type %d: round trip failed", typ)
		}
	}
	if err := m.mask(make([]byte, minMaskedPacket-1)); err == nil {
		t.Fatal("short packet masked")
	}
	other := newHeaderMask(bytes.Repeat([]byte{8}, 32))
	p := make([]byte, 120)
	p[0] = typeData
	_ = m.mask(p)
	if other.unmask(p) && packetType(p) == typeData && bytes.Equal(p[1:16], make([]byte, 15)) {
		t.Fatal("a different node key unmasked the packet")
	}
}

// wireCapture dials n sessions and returns what crossed the wire: client
// inits, server responses, and client data packets of assorted sizes.
func wireCapture(t *testing.T, n int) (inits, resps, datas [][]byte) {
	t.Helper()
	var mu sync.Mutex
	e := newEnv(t, func(c *ServerConfig) {
		c.HandshakeRate = 1e6
		m := newHeaderMask(c.Static.Public[:])
		c.WrapLink = func(l transport.Link) transport.Link {
			return &tapLink{Link: l, mu: &mu, out: &resps, only: typeResp, mask: m}
		}
	})
	ctx := ctxT(t)
	for i := 0; i < n; i++ {
		cli, rl := e.dial(t, e.clientCfg(), nil)
		if _, err := e.srv.Accept(ctx); err != nil {
			t.Fatal(err)
		}
		// A PING-sized frame and a few small payloads: the sizes that would
		// otherwise be tiny, fixed and recognisable.
		_ = cli.Send(ctx, data(1, string(make([]byte, i%5))))
		inits = append(inits, rl.packets(typeInit)...)
		datas = append(datas, rl.packets(typeData)...)
		cli.Close()
	}
	return inits, resps, datas
}

// tapLink records server writes of one type (seen unmasked) as raw wire bytes.
type tapLink struct {
	transport.Link
	mu   *sync.Mutex
	out  *[][]byte
	only byte
	mask *headerMask
}

func (l *tapLink) WritePacket(ctx context.Context, p []byte) error {
	if packetType(peek(l.mask, p)) == l.only {
		l.mu.Lock()
		*l.out = append(*l.out, append([]byte(nil), p...))
		l.mu.Unlock()
	}
	return l.Link.WritePacket(ctx, p)
}

// noFixedBytes fails if any of the first minMaskedPacket byte positions
// takes one value in more than 1/8 of the packets. Uniform bytes over
// ~250 packets peak around 5-6 occurrences; a fixed byte hits all of them.
func noFixedBytes(t *testing.T, what string, ps [][]byte) {
	t.Helper()
	if len(ps) < 100 {
		t.Fatalf("%s: only %d packets captured", what, len(ps))
	}
	for i := 0; i < minMaskedPacket; i++ {
		var count [256]int
		for _, p := range ps {
			count[p[i]]++
		}
		for v, c := range count {
			if c > len(ps)/8 {
				t.Fatalf("%s: byte %d is %#02x in %d of %d packets", what, i, v, c, len(ps))
			}
		}
	}
}

func TestWireHasNoFixedBytes(t *testing.T) {
	const n = 250
	inits, resps, datas := wireCapture(t, n)

	noFixedBytes(t, "init", inits)
	noFixedBytes(t, "resp", resps)
	noFixedBytes(t, "data", datas)

	// The ephemeral X25519 key's top bit (byte 31 of e, bit 7) is always 0
	// in the clear; on the wire it must be a coin flip.
	set := 0
	for _, p := range inits {
		if p[initHeaderSize+31]&0x80 != 0 {
			set++
		}
	}
	if f := float64(set) / float64(len(inits)); f < 0.35 || f > 0.65 {
		t.Fatalf("ephemeral top bit set in %.2f of inits, want ~0.5", f)
	}

	// No fixed handshake sizes.
	for what, ps := range map[string][][]byte{"init": inits, "resp": resps} {
		sizes := map[int]bool{}
		for _, p := range ps {
			sizes[len(p)] = true
		}
		if len(sizes) < len(ps)/4 {
			t.Fatalf("%s: only %d distinct sizes in %d packets", what, len(sizes), len(ps))
		}
	}
	// No data packet shorter than the masking minimum.
	for _, p := range datas {
		if len(p) < minMaskedPacket {
			t.Fatalf("data packet of %d bytes on the wire", len(p))
		}
	}
}

func TestJunkIsDroppedSilently(t *testing.T) {
	// Random datagrams of handshake-like sizes: the node must not answer,
	// and must not open a session.
	e := newEnv(t, nil)
	c, err := transport.ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for i := 0; i < 200; i++ {
		p := make([]byte, 56+i)
		_, _ = rand.Read(p)
		_ = c.WriteTo(context.Background(), p, e.conn.LocalAddr())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	buf := make([]byte, 2000)
	if n, _, err := c.ReadFrom(ctx, buf); err == nil {
		t.Fatalf("node answered junk with %d bytes", n)
	}
	if len(e.srv.Sessions()) != 0 {
		t.Fatal("junk opened a session")
	}
}
