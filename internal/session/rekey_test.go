package session

import (
	"sync"
	"testing"
	"time"

	"github.com/Felpair/marevo/internal/crypto"
)

// freshPair runs a fresh Noise_IK handshake between the env's client and
// server static keys and returns the two matching key pairs a rekey would
// install — cliKP for the client session, srvKP for the server session, each
// with a new receive index. It is the out-of-band handover of §5.1 done by
// hand, so the session-side state machine can be tested without the client
// re-handshake / node dispatch wiring (that is increment B).
func freshPair(t *testing.T, e *env, cliLocal, srvLocal uint32) (cliKP, srvKP *keypair) {
	t.Helper()
	chs, err := crypto.NewHandshake(crypto.Config{
		Initiator: true, Prologue: prologue, Static: e.cliKey, RemoteStatic: e.srvKey.Public[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	shs, err := crypto.NewHandshake(crypto.Config{Prologue: prologue, Static: e.srvKey})
	if err != nil {
		t.Fatal(err)
	}
	msg1, _, _, err := chs.WriteMessage(nil, make([]byte, initPayloadSize))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err = shs.ReadMessage(nil, msg1); err != nil {
		t.Fatal(err)
	}
	msg2, sSend, sRecv, err := shs.WriteMessage(nil, make([]byte, respPayloadSize))
	if err != nil {
		t.Fatal(err)
	}
	_, cSend, cRecv, err := chs.ReadMessage(nil, msg2)
	if err != nil {
		t.Fatal(err)
	}
	cliKP = newKeypair(cliLocal, srvLocal, cSend, cRecv)
	srvKP = newKeypair(srvLocal, cliLocal, sSend, sRecv)
	return cliKP, srvKP
}

// routeAndRetire wires the server index table for a pending next pair the way
// the node dispatch will in increment B: route its index to the session, and
// free it when linger retires.
func routeAndRetire(e *env, srv *Session, kp *keypair) {
	e.srv.mu.Lock()
	e.srv.byIndex[kp.localIdx] = srv
	e.srv.mu.Unlock()
	prev := srv.onRetire
	srv.onRetire = func(idx uint32) {
		e.srv.mu.Lock()
		if e.srv.byIndex[idx] == srv {
			delete(e.srv.byIndex, idx)
		}
		e.srv.mu.Unlock()
		if prev != nil {
			prev(idx)
		}
	}
}

func waitForMsg(t *testing.T, d time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timeout after %s waiting for: %s", d, msg)
}

func mustRecvData(t *testing.T, s *Session, want string) {
	t.Helper()
	ctx := ctxT(t)
	for {
		f, err := s.Recv(ctx)
		if err != nil {
			t.Fatalf("recv %q: %v", want, err)
		}
		if string(f.Payload) == want {
			return
		}
		// A stray data frame from earlier is unexpected in these tests.
		t.Fatalf("got %q, want %q", f.Payload, want)
	}
}

// TestRekeySeamlessHandover drives a rekey mid-stream and asserts both sides
// switch to the new keys, promote, retire the old pair, and keep carrying
// data across the switch with no loss (§10, §11.1).
func TestRekeySeamlessHandover(t *testing.T) {
	e := newEnv(t, nil)
	ctx := ctxT(t)
	cli, _ := e.dial(t, e.clientCfg(), nil)
	srv, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Baseline on the original keys.
	if err := cli.Send(ctx, data(1, "pre")); err != nil {
		t.Fatal(err)
	}
	mustRecvData(t, srv, "pre")

	oldCliIdx := cli.current.Load().localIdx
	oldSrvIdx := srv.current.Load().localIdx
	cliKP, srvKP := freshPair(t, e, oldCliIdx^0x5a5a5a5a, oldSrvIdx^0x5a5a5a5a)

	cli.rekeyLinger = 150 * time.Millisecond
	srv.rekeyLinger = 150 * time.Millisecond
	routeAndRetire(e, srv, srvKP)

	srv.beginNextResponder(srvKP)
	if !cli.beginNextInitiator(cliKP) {
		t.Fatal("beginNextInitiator rejected on a fresh session")
	}

	// Client is the initiator: it switched sending to next immediately.
	if cli.sending.Load() != cliKP {
		t.Fatal("initiator did not switch sending to next at begin")
	}
	// Responder has not switched yet (no packet on next received).
	if srv.sending.Load() == srvKP {
		t.Fatal("responder switched sending before receiving on next")
	}

	// Client → server on the new keys; the server must open it under next and
	// switch its send to next.
	if err := cli.Send(ctx, data(1, "afterA")); err != nil {
		t.Fatal(err)
	}
	mustRecvData(t, srv, "afterA")
	if srv.sending.Load() != srvKP {
		t.Fatal("responder did not switch sending after receiving on next")
	}

	// Server → client on the new keys completes promotion on both sides.
	if err := srv.Send(ctx, data(1, "afterB")); err != nil {
		t.Fatal(err)
	}
	mustRecvData(t, cli, "afterB")

	waitForMsg(t, 2*time.Second, func() bool {
		return cli.current.Load() == cliKP && srv.current.Load() == srvKP
	}, "both sides promote next→current")

	// Old pair lingers then retires on both sides; the server frees the index.
	waitForMsg(t, 3*time.Second, func() bool {
		return cli.linger.Load() == nil && srv.linger.Load() == nil
	}, "linger pair retired on both sides")
	e.srv.mu.Lock()
	_, stillRouted := e.srv.byIndex[oldSrvIdx]
	e.srv.mu.Unlock()
	if stillRouted {
		t.Fatal("server did not free the retired receive index")
	}

	// Traffic keeps flowing on the promoted keys.
	if err := cli.Send(ctx, data(1, "post")); err != nil {
		t.Fatal(err)
	}
	mustRecvData(t, srv, "post")
	if cli.rekeying.Load() || srv.rekeying.Load() {
		t.Fatal("rekeying flag still set after promotion")
	}
}

// TestRekeyIdleHandover is the deadlock regression (§10, §12): a session with
// no application data — only keepalives — must still complete the switch and
// retire the old keys. The symmetric "switch only after receiving on next"
// rule would hang here forever; the asymmetric rule does not.
func TestRekeyIdleHandover(t *testing.T) {
	timers := Timers{Keepalive: 60 * time.Millisecond, DeadTimeout: 5 * time.Second}
	e := newEnv(t, func(c *ServerConfig) { c.Timers = timers })
	ctx := ctxT(t)
	cfg := e.clientCfg()
	cfg.Timers = timers
	cli, _ := e.dial(t, cfg, nil)
	srv, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}

	oldCliIdx := cli.current.Load().localIdx
	oldSrvIdx := srv.current.Load().localIdx
	cliKP, srvKP := freshPair(t, e, oldCliIdx^0x33333333, oldSrvIdx^0x33333333)

	cli.rekeyLinger = 100 * time.Millisecond
	srv.rekeyLinger = 100 * time.Millisecond
	routeAndRetire(e, srv, srvKP)

	srv.beginNextResponder(srvKP)
	if !cli.beginNextInitiator(cliKP) {
		t.Fatal("beginNextInitiator rejected")
	}

	// No application sends at all — keepalive traffic alone must drive it.
	waitForMsg(t, 3*time.Second, func() bool {
		return cli.current.Load() == cliKP && srv.current.Load() == srvKP
	}, "idle session promotes via keepalives (deadlock regression)")
	waitForMsg(t, 2*time.Second, func() bool {
		return cli.linger.Load() == nil && srv.linger.Load() == nil
	}, "idle session retires old keys")

	// Session is still alive and usable after the idle handover.
	if cli.State() != StateActive || srv.State() != StateActive {
		t.Fatalf("session died during idle rekey: %v / %v", cli.Err(), srv.Err())
	}
	if err := cli.Send(ctx, data(1, "live")); err != nil {
		t.Fatal(err)
	}
	mustRecvData(t, srv, "live")
}

// TestRekeyNoConcurrent asserts the one-rekey-at-a-time rule (§6): a second
// begin while one is in flight is rejected, and is accepted again only after
// promotion clears the rekeying flag.
func TestRekeyNoConcurrent(t *testing.T) {
	e := newEnv(t, nil)
	ctx := ctxT(t)
	cli, _ := e.dial(t, e.clientCfg(), nil)
	srv, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}

	oldCliIdx := cli.current.Load().localIdx
	oldSrvIdx := srv.current.Load().localIdx
	cliKP, srvKP := freshPair(t, e, oldCliIdx^0x0f0f0f0f, oldSrvIdx^0x0f0f0f0f)
	cli.rekeyLinger = 150 * time.Millisecond
	srv.rekeyLinger = 150 * time.Millisecond
	routeAndRetire(e, srv, srvKP)

	srv.beginNextResponder(srvKP)
	if !cli.beginNextInitiator(cliKP) {
		t.Fatal("first begin rejected")
	}
	// Second init while the first is in flight must be refused.
	other, _ := freshPair(t, e, oldCliIdx^0x11111111, oldSrvIdx^0x11111111)
	if cli.beginNextInitiator(other) {
		t.Fatal("second concurrent rekey was accepted")
	}

	// Complete the first rekey.
	if err := cli.Send(ctx, data(1, "a")); err != nil {
		t.Fatal(err)
	}
	mustRecvData(t, srv, "a")
	if err := srv.Send(ctx, data(1, "b")); err != nil {
		t.Fatal(err)
	}
	mustRecvData(t, cli, "b")
	waitForMsg(t, 2*time.Second, func() bool { return !cli.rekeying.Load() }, "rekeying clears on promotion")

	// A new rekey is now allowed again.
	cliKP2, srvKP2 := freshPair(t, e, oldCliIdx^0x22222222, oldSrvIdx^0x22222222)
	routeAndRetire(e, srv, srvKP2)
	srv.beginNextResponder(srvKP2)
	if !cli.beginNextInitiator(cliKP2) {
		t.Fatal("begin rejected after the previous rekey completed")
	}
}

// TestClientRekeyEndToEnd exercises the whole client-driven rekey over real
// UDP: the client's age trigger fires, it re-handshakes over the live link,
// the node attaches the new pair to the same session, both promote, the old
// index is freed, and data keeps flowing — all without application traffic
// (keepalives alone drive it).
func TestClientRekeyEndToEnd(t *testing.T) {
	timers := Timers{Keepalive: 50 * time.Millisecond, DeadTimeout: 5 * time.Second}
	e := newEnv(t, func(c *ServerConfig) { c.Timers = timers })
	ctx := ctxT(t)
	cfg := e.clientCfg()
	cfg.Timers = timers
	cfg.RekeyAfter = 120 * time.Millisecond
	cfg.RekeyLinger = 120 * time.Millisecond
	cli, _ := e.dial(t, cfg, nil)
	srv, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}

	// Data path works before any rekey.
	if err := cli.Send(ctx, data(1, "hello")); err != nil {
		t.Fatal(err)
	}
	mustRecvData(t, srv, "hello")

	cliIdx0 := cli.current.Load().localIdx
	srvIdx0 := srv.current.Load().localIdx

	// Keepalives alone must drive a full rekey on both sides.
	waitForMsg(t, 5*time.Second, func() bool {
		return cli.Stats().Generation >= 1 && srv.Stats().Generation >= 1
	}, "client-driven rekey completes on both sides")

	if cli.current.Load().localIdx == cliIdx0 {
		t.Fatal("client key did not rotate")
	}
	if srv.current.Load().localIdx == srvIdx0 {
		t.Fatal("server key did not rotate")
	}
	if e.srv.Stats().Rekeys < 1 {
		t.Fatalf("server did not count the rekey handshake: %d", e.srv.Stats().Rekeys)
	}

	// The old server receive index is freed after linger.
	waitForMsg(t, 2*time.Second, func() bool {
		e.srv.mu.Lock()
		_, still := e.srv.byIndex[srvIdx0]
		e.srv.mu.Unlock()
		return !still
	}, "old server index freed after linger")

	// Data keeps flowing on the rotated keys, same session object.
	if err := cli.Send(ctx, data(1, "afterrekey")); err != nil {
		t.Fatal(err)
	}
	mustRecvData(t, srv, "afterrekey")

	if cli.State() != StateActive || srv.State() != StateActive {
		t.Fatalf("session not active after rekey: %v / %v", cli.Err(), srv.Err())
	}
}

// TestRekeyRetireNoRaceWithDecrypt guards the fix for the retire/decrypt data
// race: retiring a linger pair must not mutate its CipherState while the
// receive path may still be decrypting a packet under it. Run under -race.
func TestRekeyRetireNoRaceWithDecrypt(t *testing.T) {
	e := newEnv(t, nil)
	cliKP, srvKP := freshPair(t, e, 0x1001, 0x2002)

	// A packet sealed by the client that the server opens under srvKP.recv.
	var hdr [dataHeaderSize]byte
	putDataHeader(hdr[:], srvKP.localIdx, 0)
	ct, err := cliKP.send.EncryptWithNonce(nil, 0, hdr[:], []byte("in-flight"))
	if err != nil {
		t.Fatal(err)
	}

	// Minimal session holding srvKP as a linger pair already past its window.
	s := &Session{now: time.Now}
	s.linger.Store(srvKP)
	s.lingerUntil.Store(time.Now().Add(-time.Second).UnixNano())

	var wg sync.WaitGroup
	wg.Add(2)
	// Receiver: keep decrypting under the linger pair (the reader goroutine).
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			if _, err := srvKP.recv.DecryptWithNonce(nil, 0, hdr[:], ct); err != nil {
				t.Errorf("decrypt failed during concurrent retire: %v", err)
				return
			}
		}
	}()
	// Keepalive goroutine: retire the linger pair concurrently.
	go func() {
		defer wg.Done()
		for i := 0; i < 2000; i++ {
			s.retireLingerIfDue(time.Now())
			s.linger.Store(srvKP) // re-arm so retire keeps exercising the path
			s.lingerUntil.Store(time.Now().Add(-time.Second).UnixNano())
		}
	}()
	wg.Wait()
}

// TestSessionLossAccounting checks the receive-loss estimate: highest counter
// seen plus one, minus the number accepted, summed across key pairs and kept
// across a retire.
func TestSessionLossAccounting(t *testing.T) {
	s := &Session{now: time.Now}

	kp := newKeypair(1, 2, nil, nil)
	s.current.Store(kp)
	s.sending.Store(kp)
	if got := s.Lost(); got != 0 {
		t.Fatalf("fresh session Lost=%d, want 0", got)
	}

	// Saw counters up to 9 (top=10) but accepted only 8 → 2 lost.
	kp.rxTop.Store(10)
	kp.rxGot.Store(8)
	if got := s.Lost(); got != 2 {
		t.Fatalf("Lost=%d, want 2", got)
	}

	// Accepting everything up to the top clears the gap.
	kp.rxGot.Store(10)
	if got := s.Lost(); got != 0 {
		t.Fatalf("Lost=%d after full catch-up, want 0", got)
	}

	// A retired pair's loss carries into the base so a rekey does not reset it.
	// Model the post-promotion layout: a fresh current, the old pair lingering.
	kp.rxGot.Store(7) // 3 lost on the retiring pair
	fresh := newKeypair(5, 6, nil, nil)
	s.current.Store(fresh)
	s.sending.Store(fresh)
	s.rekeyMu.Lock()
	s.linger.Store(kp)
	s.retirePairLocked(kp)
	s.rekeyMu.Unlock()
	if got := s.Lost(); got != 3 {
		t.Fatalf("Lost=%d after retire, want 3 carried in base", got)
	}
}

// TestRekeyAbortKeepsCurrent asserts a failed/aborted rekey never drops the
// working session (§6, §11.4): abort discards next, restores the initiator's
// sending to current, and the session keeps carrying data.
func TestRekeyAbortKeepsCurrent(t *testing.T) {
	e := newEnv(t, nil)
	ctx := ctxT(t)
	cli, _ := e.dial(t, e.clientCfg(), nil)
	srv, err := e.srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}

	cur := cli.current.Load()
	oldCliIdx := cur.localIdx
	oldSrvIdx := srv.current.Load().localIdx
	cliKP, _ := freshPair(t, e, oldCliIdx^0x44444444, oldSrvIdx^0x44444444)

	if !cli.beginNextInitiator(cliKP) {
		t.Fatal("begin rejected")
	}
	if cli.sending.Load() != cliKP {
		t.Fatal("initiator did not switch to next")
	}
	cli.abortRekey()
	if cli.sending.Load() != cur {
		t.Fatal("abort did not restore sending to current")
	}
	if cli.next.Load() != nil || cli.rekeying.Load() {
		t.Fatal("abort left next or rekeying set")
	}

	// Session still works on the original keys.
	if err := cli.Send(ctx, data(1, "stillhere")); err != nil {
		t.Fatal(err)
	}
	mustRecvData(t, srv, "stillhere")
}
