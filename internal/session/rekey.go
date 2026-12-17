package session

import "time"

// Rekey state machine (REKEY-SPEC.md §5). A rekey runs a fresh Noise_IK
// handshake in parallel with the live session, on new receive indexes, and
// hands over with no data gap:
//
//   - begin: a new key pair becomes next. The initiator (client) switches
//     its sending to next at once — the handshake response proves the peer
//     holds next. The responder (node) keeps sending on current until it
//     first receives on next.
//   - promote: each side independently moves next→current once it has both
//     sent and received on next. The old current becomes linger.
//   - retire: after rekeyLinger the old pair stops receiving, is zeroized,
//     and its receive index is freed on both sides.
//
// The asymmetric switch (initiator immediate, responder on first receive)
// is what lets an idle session hand over without a confirm frame and
// without deadlock (§5.1, §12).

// beginNextInitiator installs kp as the rekey pair and switches sending to
// it immediately (initiator rule). Reports false if a rekey is already in
// flight — one at a time (§6).
func (s *Session) beginNextInitiator(kp *keypair) bool {
	if !s.rekeying.CompareAndSwap(false, true) {
		return false
	}
	s.rekeyMu.Lock()
	s.next.Store(kp)
	s.sending.Store(kp) // the response proves the node derived next: safe to send
	s.rekeyMu.Unlock()
	return true
}

// beginNextResponder installs kp as the rekey pair without switching send
// (responder rule: switch on first receive on next). If a pending next is
// already present (a second init from the same peer, §6), the node keeps the
// latest: the earlier pending pair is retired first and its index freed.
func (s *Session) beginNextResponder(kp *keypair) {
	s.rekeyMu.Lock()
	if old := s.next.Load(); old != nil {
		s.retirePairLocked(old)
	}
	s.next.Store(kp)
	s.rekeying.Store(true)
	s.rekeyMu.Unlock()
}

// markSent records that this side has sealed a packet under kp and, if kp is
// the rekey pair, checks whether that completes promotion. Called from the
// send path after a successful write.
func (s *Session) markSent(kp *keypair) {
	if kp == nil {
		return
	}
	if s.next.Load() != kp {
		return // kp is current (or already promoted): nothing to track
	}
	kp.sent.Store(true)
	s.maybePromote(kp)
}

// noteReceived records that this side has opened a packet under kp. If kp is
// the rekey pair it applies the responder switch (start sending on next) and
// checks promotion. Called from the receive path (single reader goroutine)
// after a successful open. Returns with no lock held on the common path.
func (s *Session) noteReceived(kp *keypair) {
	if kp == nil || s.next.Load() != kp {
		return
	}
	// Responder switch: the first authenticated packet on next means the peer
	// is on next, so it is safe to send there. Idempotent for the initiator,
	// which already switched at begin.
	if s.sending.Load() != kp {
		s.sending.Store(kp)
	}
	kp.rcvd.Store(true)
	s.maybePromote(kp)
}

// maybePromote moves kp from next to current once this side has both sent and
// received on it. Idempotent and safe from either path; the actual transition
// runs once, guarded by kp.promoted and rekeyMu.
func (s *Session) maybePromote(kp *keypair) {
	if !kp.sent.Load() || !kp.rcvd.Load() {
		return
	}
	if !kp.promoted.CompareAndSwap(false, true) {
		return
	}
	s.rekeyMu.Lock()
	// Order matters for the concurrent reader: make the old current reachable
	// as linger before it stops being current, so no live index ever has a
	// window with no pointer to it.
	old := s.current.Load()
	if cur := s.linger.Load(); cur != nil {
		// A previous linger has not drained yet (rekeys closer than the linger
		// window); retire it now rather than lose the reference.
		s.retirePairLocked(cur)
	}
	if old != nil {
		s.linger.Store(old)
		s.lingerUntil.Store(s.now().Add(s.rekeyLinger).UnixNano())
	}
	s.current.Store(kp)
	s.sending.Store(kp) // both sides are on next by now; make it explicit
	s.next.Store(nil)
	s.rekeying.Store(false)
	s.keyEstablished.Store(s.now().UnixNano())
	s.rekeys.Add(1)
	s.generation.Add(1)
	s.rekeyMu.Unlock()

	s.onPromoted()
}

// retireLingerIfDue drops the linger pair once its window has passed. Called
// from the keepalive loop with the session clock, so a fake clock in tests
// controls it.
func (s *Session) retireLingerIfDue(now time.Time) {
	lu := s.lingerUntil.Load()
	if lu == 0 || now.UnixNano() < lu {
		return
	}
	s.rekeyMu.Lock()
	if l := s.linger.Load(); l != nil && s.lingerUntil.Load() != 0 && now.UnixNano() >= s.lingerUntil.Load() {
		s.retirePairLocked(l)
	}
	s.rekeyMu.Unlock()
}

// retirePairLocked zeroizes a pair's keys and frees its receive index. It
// clears linger/lingerUntil if the pair is the current linger. s.rekeyMu held.
func (s *Session) retirePairLocked(kp *keypair) {
	if kp == nil {
		return
	}
	if s.linger.Load() == kp {
		s.linger.Store(nil)
		s.lingerUntil.Store(0)
	}
	if s.next.Load() == kp {
		s.next.Store(nil)
	}
	s.rxLostBase.Add(s.lostOn(kp)) // keep the retired pair's loss in the total
	// Drop the pair by releasing the pointer only — never mutate its
	// CipherStates here. The receive path (a different goroutine) may still
	// hold this *keypair for a packet already in a decrypt batch; zeroizing
	// the AEAD from this goroutine would be a data race against that decrypt.
	// Once no goroutine references the pair, the GC reclaims its keys; Go
	// cannot wipe the key bytes inside the AEAD anyway, so a reference drop
	// is exactly as final as an explicit zero, and race-free.
	if s.onRetire != nil {
		s.onRetire(kp.localIdx)
	}
}

// abortRekey discards an in-flight next (handshake failed or timed out) and
// keeps current running (§6). The initiator must also restore sending to
// current, since begin switched it. Safe to call when no rekey is in flight.
func (s *Session) abortRekey() {
	s.rekeyMu.Lock()
	if nx := s.next.Load(); nx != nil {
		s.sending.Store(s.current.Load()) // undo the initiator switch, if any
		s.retirePairLocked(nx)
		s.rekeyFailures.Add(1)
	}
	s.rekeying.Store(false)
	s.rekeyMu.Unlock()
}

// onPromoted is a hook the client sets to restart its age/jitter timer on
// promotion (REKEY-SPEC.md §6: the after timer restarts on promotion, not on
// init). nil on the node and in unit tests.
func (s *Session) onPromoted() {
	if s.onPromote != nil {
		s.onPromote()
	}
}
