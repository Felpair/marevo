package session

import (
	"context"
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/Felpair/marevo/internal/transport"
)

// faultLink wraps a client link and injects data-plane faults on the write
// path (client → server): stochastic loss and duplication, and bounded
// reordering via a hold-back buffer. Deterministic given its seed. All work
// happens under mu, so the session's concurrent senders are serialized here —
// fine for a test link.
type faultLink struct {
	transport.Link
	mu           sync.Mutex
	rng          *rand.Rand
	loss         float64 // drop probability per packet
	dup          float64 // duplicate probability per packet
	reorderDepth int     // hold-back depth; 0 = in order
	buf          [][]byte
}

func newFaultLink(seed int64) *faultLink {
	return &faultLink{rng: rand.New(rand.NewSource(seed))}
}

func (l *faultLink) WritePacket(ctx context.Context, p []byte) error {
	return l.handle(ctx, [][]byte{p})
}

func (l *faultLink) WritePackets(ctx context.Context, ps [][]byte) error {
	return l.handle(ctx, ps)
}

func (l *faultLink) handle(ctx context.Context, ps [][]byte) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, p := range ps {
		q := append([]byte(nil), p...)
		if l.reorderDepth > 0 {
			l.buf = append(l.buf, q)
			if len(l.buf) <= l.reorderDepth {
				continue
			}
			i := l.rng.Intn(len(l.buf))
			q = l.buf[i]
			l.buf = append(l.buf[:i], l.buf[i+1:]...)
		}
		if err := l.send(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

// send applies loss/duplication to one packet. mu held.
func (l *faultLink) send(ctx context.Context, p []byte) error {
	if l.loss > 0 && l.rng.Float64() < l.loss {
		return nil // dropped
	}
	if err := l.Link.WritePacket(ctx, p); err != nil {
		return err
	}
	if l.dup > 0 && l.rng.Float64() < l.dup {
		_ = l.Link.WritePacket(ctx, p) // duplicate
	}
	return nil
}

// drain flushes the reorder hold-back in random order. Call before asserting
// receipt so the tail is not stuck in the buffer.
func (l *faultLink) drain(ctx context.Context) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.rng.Shuffle(len(l.buf), func(i, j int) { l.buf[i], l.buf[j] = l.buf[j], l.buf[i] })
	for _, p := range l.buf {
		_ = l.send(ctx, p)
	}
	l.buf = nil
}

// dialFault dials a client session over a fault-injecting link.
func (e *env) dialFault(t *testing.T, cfg ClientConfig, fl *faultLink) *Session {
	t.Helper()
	l, err := transport.DialUDP(e.addr, transport.DatagramLinkConfig{})
	if err != nil {
		t.Fatal(err)
	}
	fl.Link = l
	s, err := Dial(ctxT(t), fl, cfg)
	if err != nil {
		t.Fatalf("dial over fault link: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// collector drains a session's delivered data frames into a set, counting how
// many times each payload arrived.
type collector struct {
	mu   sync.Mutex
	seen map[string]int
}

func collect(ctx context.Context, s *Session) *collector {
	c := &collector{seen: map[string]int{}}
	go func() {
		for {
			f, err := s.Recv(ctx)
			if err != nil {
				return
			}
			c.mu.Lock()
			c.seen[string(f.Payload)]++
			c.mu.Unlock()
		}
	}()
	return c
}

func (c *collector) count() (distinct, dupes int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range c.seen {
		distinct++
		if n > 1 {
			dupes += n - 1
		}
	}
	return distinct, dupes
}

// TestReliabilityUnderLoss: with 20% client→server loss and tight liveness
// timers, the session must not falsely time out, loss is accounted, and
// traffic keeps getting through.
func TestReliabilityUnderLoss(t *testing.T) {
	timers := Timers{Keepalive: 80 * time.Millisecond, DeadTimeout: 2 * time.Second}
	e := newEnv(t, func(c *ServerConfig) { c.Timers = timers })
	ctx := ctxT(t)
	cfg := e.clientCfg()
	cfg.Timers = timers
	fl := newFaultLink(1)
	fl.loss = 0.20
	cli := e.dialFault(t, cfg, fl)
	srv, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	col := collect(ctx, srv)

	const n = 300
	for i := 0; i < n; i++ {
		if err := cli.Send(ctx, data(1, fmt.Sprintf("m%d", i))); err != nil {
			// A send may fail only if the session died — which is the failure.
			t.Fatalf("send %d failed, session dead under loss: %v (%v)", i, err, cli.Err())
		}
		time.Sleep(3 * time.Millisecond) // ~1s total, several DeadTimeout windows
	}
	time.Sleep(150 * time.Millisecond)

	if cli.State() != StateActive || srv.State() != StateActive {
		t.Fatalf("session died under 20%% loss: cli=%v srv=%v", cli.Err(), srv.Err())
	}
	distinct, _ := col.count()
	// ~80% expected; assert a generous lower bound to stay non-flaky.
	if distinct < n/2 {
		t.Fatalf("under 20%% loss only %d/%d delivered", distinct, n)
	}
	if srv.Stats().Lost == 0 {
		t.Fatal("loss not reflected in server stats")
	}
}

// TestReliabilityDuplication: every client→server packet is duplicated; the
// replay window must deliver each frame exactly once and count the dupes.
func TestReliabilityDuplication(t *testing.T) {
	e := newEnv(t, nil)
	ctx := ctxT(t)
	fl := newFaultLink(2)
	fl.dup = 1.0
	cli := e.dialFault(t, e.clientCfg(), fl)
	srv, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	col := collect(ctx, srv)

	const n = 150
	for i := 0; i < n; i++ {
		if err := cli.Send(ctx, data(1, fmt.Sprintf("d%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(300 * time.Millisecond)

	distinct, dupes := col.count()
	if distinct != n {
		t.Fatalf("delivered %d distinct frames, want %d", distinct, n)
	}
	if dupes != 0 {
		t.Fatalf("a frame was delivered more than once (%d dupes) — replay window failed", dupes)
	}
	if srv.Stats().Replayed < n {
		t.Fatalf("server caught only %d replays, expected >= %d", srv.Stats().Replayed, n)
	}
}

// TestReliabilityReorder: packets arrive out of order within a bounded window;
// all frames must still be delivered and nothing counted as lost.
func TestReliabilityReorder(t *testing.T) {
	e := newEnv(t, nil)
	ctx := ctxT(t)
	fl := newFaultLink(3)
	fl.reorderDepth = 12 // well within the replay window
	cli := e.dialFault(t, e.clientCfg(), fl)
	srv, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	col := collect(ctx, srv)

	const n = 200
	for i := 0; i < n; i++ {
		if err := cli.Send(ctx, data(1, fmt.Sprintf("r%d", i))); err != nil {
			t.Fatal(err)
		}
	}
	fl.drain(ctx) // flush the reorder hold-back
	time.Sleep(300 * time.Millisecond)

	distinct, dupes := col.count()
	if distinct != n || dupes != 0 {
		t.Fatalf("reorder: delivered %d distinct (%d dupes), want %d/0", distinct, dupes, n)
	}
	if lost := srv.Stats().Lost; lost != 0 {
		t.Fatalf("reordering within the window counted %d as lost", lost)
	}
}

// TestReliabilityRekeyUnderLoss: a client-driven rekey must still complete
// when the link is dropping 15% of packets (handshake retry/backoff + the
// asymmetric switch carry it through).
func TestReliabilityRekeyUnderLoss(t *testing.T) {
	timers := Timers{Keepalive: 60 * time.Millisecond, DeadTimeout: 5 * time.Second}
	e := newEnv(t, func(c *ServerConfig) { c.Timers = timers })
	ctx := ctxT(t)
	cfg := e.clientCfg()
	cfg.Timers = timers
	cfg.RekeyAfter = 150 * time.Millisecond
	cfg.RekeyLinger = 150 * time.Millisecond
	cfg.RekeyBackoff = 100 * time.Millisecond
	fl := newFaultLink(4)
	fl.loss = 0.15
	cli := e.dialFault(t, cfg, fl)
	srv, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}

	waitForMsg(t, 8*time.Second, func() bool {
		return cli.Stats().Generation >= 1 && srv.Stats().Generation >= 1
	}, "rekey completes despite 15% loss")

	if cli.State() != StateActive || srv.State() != StateActive {
		t.Fatalf("session died during rekey under loss: cli=%v srv=%v", cli.Err(), srv.Err())
	}
}
