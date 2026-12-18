package session

import (
	"testing"
	"time"

	"github.com/Felpair/marevo/internal/obfs/shaper"
	"github.com/Felpair/marevo/internal/transport"
)

// TestCoverPacketsEndToEnd runs a real session over the shaper with cover
// on: cover packets are sealed data packets of the padded size, the server
// accepts them without delivering anything, real data still flows, and the
// cover stops when the session closes.
func TestCoverPacketsEndToEnd(t *testing.T) {
	const ptTarget = 300
	e := newEnv(t, nil)
	ctx := ctxT(t)

	tmpl, err := shaper.NewTemplate([]float64{3, 3}, shaper.Config{Cover: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	udp, err := transport.DialUDP(e.addr, transport.DatagramLinkConfig{})
	if err != nil {
		t.Fatal(err)
	}
	rl := &recLink{Link: udp, mask: newHeaderMask(e.srvKey.Public[:])}
	shaped := tmpl.Wrap(rl)
	cfg := e.clientCfg()
	cfg.Pad = func(int, int) int { return ptTarget }
	cli, err := Dial(ctx, shaped, cfg)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}

	if err := cli.Send(ctx, data(1, "hello")); err != nil {
		t.Fatal(err)
	}
	if f, err := srv.Recv(ctx); err != nil || string(f.Payload) != "hello" {
		t.Fatalf("recv: %v %q", err, f.Payload)
	}
	// ~3ms gaps: within 150ms the gap after "hello" is filled with cover.
	waitFor(t, func() bool { return cli.Stats().CoverPackets >= 20 })
	waitFor(t, func() bool { return srv.Stats().RxPackets >= 20 })

	// Everything the client sent after the handshake is one size: real and
	// cover packets are indistinguishable by length.
	for i, p := range rl.packets(typeData) {
		if len(p) != ptTarget+DataOverhead {
			t.Fatalf("data packet %d is %d bytes, want %d", i, len(p), ptTarget+DataOverhead)
		}
	}
	// Cover delivered nothing: the next frame the server sees is real.
	if err := cli.Send(ctx, data(1, "world")); err != nil {
		t.Fatal(err)
	}
	if f, err := srv.Recv(ctx); err != nil || string(f.Payload) != "world" {
		t.Fatalf("after cover, recv: %v %q", err, f.Payload)
	}
	if st := srv.Stats(); st.Invalid != 0 || st.Replayed != 0 {
		t.Fatalf("server saw invalid=%d replayed=%d; cover must be valid traffic", st.Invalid, st.Replayed)
	}

	cli.Close()
	n := len(rl.packets(typeData))
	time.Sleep(50 * time.Millisecond)
	if m := len(rl.packets(typeData)); m != n {
		t.Fatalf("cover went on after Close: %d -> %d data packets", n, m)
	}
}
