package session

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/binary"
	"io"
	"sync"
	"time"

	"github.com/Felpair/marevo/internal/crypto"
)

// clientRekey drives client-initiated rekeys over the live link. The client
// is the initiator: it runs a fresh Noise_IK handshake in parallel with the
// running session (a typeInit with the rekey flag, answered by a typeResp),
// and on success installs the new pair as next and switches sending to it at
// once (REKEY-SPEC.md §4, §5.1). The handshake write happens from the
// keepalive goroutine (clientRekeyTick); the response is caught by the single
// link reader (onRekeyResp). mu guards the in-flight handshake across the two.
type clientRekey struct {
	static       crypto.KeyPair
	serverStatic []byte
	rand         io.Reader
	after        time.Duration
	jitter       time.Duration
	afterBytes   uint64
	backoff      time.Duration

	mu            sync.Mutex
	hs            *crypto.HandshakeState // in-flight handshake, nil when idle
	local         uint32                 // our receive index for the pending next
	deadline      time.Time              // give up on the in-flight handshake after this
	nextEligible  time.Time              // backoff gate: do not start before this
	triggerAt     time.Duration          // after + random jitter, recomputed each cycle
	bytesBaseline uint64                 // txBytes when the current key took over
	attempt       int                    // consecutive failures, for backoff
}

const (
	defaultRekeyBackoff     = 5 * time.Second
	clientRekeyHandshakeTTL = 5 * time.Second // wait for a typeResp this long
	clientRekeyWriteTimeout = 2 * time.Second
	maxRekeyBackoffShift    = 5 // cap exponential backoff at base<<5
)

// attachClientRekey wires a rekey driver onto a freshly dialed client session.
func (s *Session) attachClientRekey(cfg ClientConfig) {
	backoff := cfg.RekeyBackoff
	if backoff <= 0 {
		backoff = defaultRekeyBackoff
	}
	cr := &clientRekey{
		static: cfg.Static, serverStatic: cfg.ServerStatic, rand: cfg.Rand,
		after: cfg.RekeyAfter, jitter: cfg.RekeyJitter, afterBytes: cfg.RekeyAfterBytes,
		backoff: backoff,
	}
	cr.pickTrigger()
	s.clientRekey = cr
	// On promotion, reset the triggers from the new key's baseline.
	s.onPromote = func() {
		cr.mu.Lock()
		cr.pickTrigger()
		cr.bytesBaseline = s.txBytes.Load()
		cr.nextEligible = time.Time{}
		cr.attempt = 0
		cr.mu.Unlock()
	}
}

// pickTrigger re-randomizes the age threshold within [after, after+jitter).
// mu held (or during construction).
func (cr *clientRekey) pickTrigger() {
	cr.triggerAt = cr.after
	if cr.jitter > 0 {
		cr.triggerAt += time.Duration(cr.randUint64() % uint64(cr.jitter))
	}
}

// randUint64 draws from the injected randomness source (cr.rand), so jitter is
// deterministic in tests that inject a fixed reader, consistent with how the
// handshake draws its ephemeral. Falls back to crypto/rand when unset.
func (cr *clientRekey) randUint64() uint64 {
	r := cr.rand
	if r == nil {
		r = cryptorand.Reader
	}
	var b [8]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0
	}
	return binary.BigEndian.Uint64(b[:])
}

// clientRekeyTick is called each keepalive tick: it times out a stuck
// handshake and otherwise starts a rekey when a trigger has fired.
func (s *Session) clientRekeyTick(now time.Time) {
	cr := s.clientRekey
	cr.mu.Lock()
	defer cr.mu.Unlock()

	if cr.hs != nil { // a handshake is in flight
		if now.After(cr.deadline) {
			cr.hs = nil // give up; the response (if any) will be ignored
			cr.fail(s, now)
		}
		return
	}
	// Do not start while an overlap is already running, or during backoff.
	if s.rekeying.Load() || s.next.Load() != nil || now.Before(cr.nextEligible) {
		return
	}
	if !cr.triggered(s.KeyAge(), s.txBytes.Load()) {
		return
	}
	cr.startLocked(s, now)
}

// triggered reports whether the age or byte threshold has been reached.
func (cr *clientRekey) triggered(keyAge time.Duration, txBytes uint64) bool {
	if cr.after > 0 && keyAge >= cr.triggerAt {
		return true
	}
	if cr.afterBytes > 0 && txBytes-cr.bytesBaseline >= cr.afterBytes {
		return true
	}
	return false
}

// startLocked builds and sends a rekey init. mu held.
func (cr *clientRekey) startLocked(s *Session, now time.Time) {
	local, err := randomIndex(cr.rand)
	if err != nil {
		cr.fail(s, now)
		return
	}
	hs, err := crypto.NewHandshake(crypto.Config{
		Initiator: true, Prologue: prologue,
		Static: cr.static, RemoteStatic: cr.serverStatic, Rand: cr.rand,
	})
	if err != nil {
		cr.fail(s, now)
		return
	}
	var pl [initPayloadSize]byte
	binary.BigEndian.PutUint64(pl[:8], uint64(now.UnixNano()))
	binary.BigEndian.PutUint32(pl[8:12], local)
	pl[12] = initFlagRekey
	msg, _, _, err := hs.WriteMessage([]byte{typeInit, 0, 0, 0}, pl[:])
	if err == nil {
		msg, err = s.mask.finishHandshake(msg, cr.rand)
	}
	if err != nil {
		cr.fail(s, now)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), clientRekeyWriteTimeout)
	err = s.link.WritePacket(ctx, msg)
	cancel()
	if err != nil {
		cr.fail(s, now)
		return
	}
	cr.hs = hs
	cr.local = local
	cr.deadline = now.Add(clientRekeyHandshakeTTL)
}

// fail records a failed attempt — a handshake that could not be built, sent,
// or answered in time — bumps the session's failure metric, and sets the
// backoff gate. mu held. Disjoint from abortRekey, which counts cancelling an
// already-installed next, so the two never double-count.
func (cr *clientRekey) fail(s *Session, now time.Time) {
	cr.hs = nil
	shift := cr.attempt
	if shift > maxRekeyBackoffShift {
		shift = maxRekeyBackoffShift
	}
	cr.nextEligible = now.Add(cr.backoff << shift)
	cr.attempt++
	s.rekeyFailures.Add(1)
}

// onRekeyResp handles a typeResp for an in-flight rekey handshake. Called from
// the link reader goroutine.
func (s *Session) onRekeyResp(pkt []byte) {
	cr := s.clientRekey
	cr.mu.Lock()
	defer cr.mu.Unlock()
	if cr.hs == nil {
		return // no handshake in flight (already done or timed out)
	}
	body := handshakeBody(pkt, typeResp, respSize) // pkt already unmasked by the reader
	if body == nil || binary.BigEndian.Uint32(body[4:8]) != cr.local {
		return // not our response
	}
	payload, send, recv, err := cr.hs.ReadMessage(nil, body[respHeaderSize:])
	if err != nil || len(payload) != respPayloadSize {
		cr.fail(s, s.now())
		return
	}
	remote := binary.BigEndian.Uint32(payload)
	if remote == 0 {
		cr.fail(s, s.now())
		return
	}
	kp := newKeypair(cr.local, remote, send, recv)
	cr.hs = nil
	if !s.beginNextInitiator(kp) {
		// An overlap is somehow already running; drop this pair. It was never
		// installed, so letting the reference go is enough (GC reclaims it).
		cr.fail(s, s.now())
		return
	}
	cr.attempt = 0
	// The age baseline resets on promotion via onPromote; nothing else to do.
}
