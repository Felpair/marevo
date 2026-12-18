package session

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Felpair/marevo/internal/transport"
)

// respLink wraps the server's per-client link and interferes with
// handshake responses only: it can delay each one and drop the first few.
type respLink struct {
	transport.Link
	mask  *headerMask
	delay time.Duration
	drop  *atomic.Int32 // responses still to drop
}

func (l *respLink) WritePacket(ctx context.Context, p []byte) error {
	if packetType(peek(l.mask, p)) == typeResp {
		if l.drop != nil && l.drop.Add(-1) >= 0 {
			return nil
		}
		time.Sleep(l.delay)
	}
	return l.Link.WritePacket(ctx, p)
}

func retransmitEnv(t *testing.T, delay time.Duration, drop int32) *env {
	var d atomic.Int32
	d.Store(drop)
	return newEnv(t, func(c *ServerConfig) {
		m := newHeaderMask(c.Static.Public[:])
		c.WrapLink = func(l transport.Link) transport.Link {
			return &respLink{Link: l, mask: m, delay: delay, drop: &d}
		}
	})
}

// echoOnce checks the session carries data in both directions.
func echoOnce(t *testing.T, e *env, cli *Session) {
	t.Helper()
	ctx := ctxT(t)
	srv, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.Send(ctx, data(1, "ping")); err != nil {
		t.Fatal(err)
	}
	if f, err := srv.Recv(ctx); err != nil || string(f.Payload) != "ping" {
		t.Fatalf("server recv: %v %q", err, f.Payload)
	}
	if err := srv.Send(ctx, data(1, "pong")); err != nil {
		t.Fatal(err)
	}
	if f, err := cli.Recv(ctx); err != nil || string(f.Payload) != "pong" {
		t.Fatalf("client recv: %v %q", err, f.Payload)
	}
}

func TestHandshakeSlowResponse(t *testing.T) {
	// Every response takes 250ms, longer than the 100ms retry interval: the
	// client resends before any answer can arrive. Before retransmits were
	// idempotent each resend was a new handshake that replaced the previous
	// one on the server, so no response ever matched and Dial timed out.
	e := retransmitEnv(t, 250*time.Millisecond, 0)
	cli, _ := e.dial(t, e.clientCfg(), nil)
	echoOnce(t, e, cli)

	st := e.srv.Stats()
	if st.HandshakesOK != 1 {
		t.Errorf("HandshakesOK = %d, want 1 (repeats must not open new sessions)", st.HandshakesOK)
	}
	if st.HandshakesReplay != 0 {
		t.Errorf("HandshakesReplay = %d, want 0 (repeats are answered, not rejected)", st.HandshakesReplay)
	}
	if n := len(e.srv.Sessions()); n != 1 {
		t.Errorf("server has %d sessions, want 1", n)
	}
}

func TestHandshakeLostResponse(t *testing.T) {
	// The first two responses are lost: the client's repeats are answered
	// from the cache with the same response, the session is the first one.
	e := retransmitEnv(t, 0, 2)
	cli, _ := e.dial(t, e.clientCfg(), nil)
	echoOnce(t, e, cli)

	st := e.srv.Stats()
	if st.HandshakesOK != 1 || st.HandshakesRetransmitted < 2 {
		t.Errorf("OK=%d retransmitted=%d, want 1 and >= 2", st.HandshakesOK, st.HandshakesRetransmitted)
	}
}

func TestHandshakeRepeatFromOtherAddressIsReplay(t *testing.T) {
	// A captured init replayed from another address gets no answer: the
	// cache only serves the original sender, the rest is the usual replay.
	e := newEnv(t, nil)
	var initPkt atomic.Pointer[[]byte]
	cfg := e.clientCfg()
	cli, _ := e.dial(t, cfg, func(_ int, p []byte) bool {
		if packetType(p) == typeInit && initPkt.Load() == nil {
			// p is the unmasked view; the wire copy is what an observer
			// captured: re-mask it so the replay is byte-identical.
			cp := append([]byte(nil), p...)
			_ = newHeaderMask(e.srvKey.Public[:]).mask(cp)
			initPkt.Store(&cp)
		}
		return false
	})
	echoOnce(t, e, cli)

	other, err := transport.DialUDP(e.addr, transport.DatagramLinkConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if err := other.WritePacket(context.Background(), *initPkt.Load()); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return e.srv.Stats().HandshakesReplay == 1 })
	rctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if p, err := other.ReadPacket(rctx); err == nil {
		t.Fatalf("replayed init from another address got a %d-byte answer", len(p))
	}
	if st := e.srv.Stats(); st.HandshakesRetransmitted != 0 || st.HandshakesOK != 1 {
		t.Errorf("OK=%d retransmitted=%d, want 1 and 0", st.HandshakesOK, st.HandshakesRetransmitted)
	}
}
