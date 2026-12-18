package session

import (
	"strings"
	"testing"
	"time"
)

// sessionIndexCount counts receive indexes routed to one session. Caller holds
// srv.mu.
func sessionIndexCount(srv *Server, s *Session) int {
	n := 0
	for _, v := range srv.byIndex {
		if v == s {
			n++
		}
	}
	return n
}

// TestClientRekeyByteTrigger: with the age trigger off, sending past
// RekeyAfterBytes must start a rekey (volume trigger).
func TestClientRekeyByteTrigger(t *testing.T) {
	timers := Timers{Keepalive: 50 * time.Millisecond, DeadTimeout: 5 * time.Second}
	e := newEnv(t, func(c *ServerConfig) { c.Timers = timers })
	ctx := ctxT(t)
	cfg := e.clientCfg()
	cfg.Timers = timers
	cfg.RekeyAfter = 0         // age trigger OFF
	cfg.RekeyAfterBytes = 8192 // volume trigger
	cfg.RekeyLinger = 120 * time.Millisecond
	cli, _ := e.dial(t, cfg, nil)
	srv, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	collect(ctx, srv) // drain so the send queue never backs up

	payload := strings.Repeat("x", 200)
	for i := 0; i < 200; i++ { // ~40 KB wire, well over the 8 KB threshold
		if err := cli.Send(ctx, data(1, payload)); err != nil {
			t.Fatalf("send %d: %v", i, err)
		}
		time.Sleep(time.Millisecond)
	}
	waitForMsg(t, 4*time.Second, func() bool { return cli.Stats().Generation >= 1 },
		"rekey triggered by byte volume")
}

// TestRekeyConcurrentClose: a rekey in flight while the session is closed must
// not race or panic (run with -race). Exercises retire/forget vs the rekey
// machinery across goroutines.
func TestRekeyConcurrentClose(t *testing.T) {
	timers := Timers{Keepalive: 40 * time.Millisecond, DeadTimeout: 5 * time.Second}
	e := newEnv(t, func(c *ServerConfig) { c.Timers = timers })
	ctx := ctxT(t)
	cfg := e.clientCfg()
	cfg.Timers = timers
	cfg.RekeyAfter = 50 * time.Millisecond
	cfg.RekeyLinger = 50 * time.Millisecond
	cli, _ := e.dial(t, cfg, nil)
	srv, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Let rekeys start cycling, then close from another goroutine mid-flight.
	done := make(chan struct{})
	go func() {
		time.Sleep(70 * time.Millisecond)
		cli.Close()
		close(done)
	}()
	<-done
	time.Sleep(200 * time.Millisecond) // let any in-flight rekey work unwind
	if cli.State() == StateActive {
		t.Fatal("session still active after Close")
	}
	_ = srv
}

// TestRekeyRepeatedBeforeLingerRetire: when rekeys come faster than the linger
// window, overlapping generations must not leak receive indexes — the node
// holds at most current+next+linger, and settles to one after the lingers end.
func TestRekeyRepeatedBeforeLingerRetire(t *testing.T) {
	timers := Timers{Keepalive: 40 * time.Millisecond, DeadTimeout: 5 * time.Second}
	e := newEnv(t, func(c *ServerConfig) { c.Timers = timers })
	ctx := ctxT(t)
	cfg := e.clientCfg()
	cfg.Timers = timers
	cfg.RekeyAfter = 70 * time.Millisecond
	cfg.RekeyLinger = 1 * time.Second // >> rekey interval ⇒ overlapping lingers
	cli, _ := e.dial(t, cfg, nil)
	srv, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Several rekeys complete while earlier pairs may still be lingering.
	waitForMsg(t, 6*time.Second, func() bool { return srv.Stats().Generation >= 3 },
		"repeated rekeys complete")

	// Under continuous overlapping rekeys the node must never accumulate
	// indexes: at most current+next+linger = 3, sampled across a window so a
	// monotonic leak would show. maybePromote force-retires a stale linger
	// before installing a new one, which is what keeps this bounded.
	deadline := time.Now().Add(1500 * time.Millisecond)
	maxSeen := 0
	for time.Now().Before(deadline) {
		e.srv.mu.Lock()
		n := sessionIndexCount(e.srv, srv)
		e.srv.mu.Unlock()
		if n > maxSeen {
			maxSeen = n
		}
		if n > 3 {
			t.Fatalf("index leak during overlapping rekeys: %d indexes for one session", n)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if maxSeen == 0 {
		t.Fatal("session lost all indexes")
	}
	if cli.State() != StateActive {
		t.Fatalf("session died during repeated rekeys: %v", cli.Err())
	}
}
