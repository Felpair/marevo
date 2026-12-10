package crypto

// Sliding replay window for datagram transports, a bitmap ring in the
// style of RFC 6479. Not safe for concurrent use.
const (
	replayBlockBits  = 64
	replayRingBlocks = 32 // 2048-bit ring
	// ReplayWindowSize is how far behind the highest seen counter a packet
	// may arrive and still be accepted. One block is kept as slack for the ring.
	ReplayWindowSize = (replayRingBlocks - 1) * replayBlockBits
)

type ReplayWindow struct {
	last uint64 // highest accepted counter
	ring [replayRingBlocks]uint64
}

// Check is a cheap pre-check before decryption: it reports whether the
// counter might be accepted. It changes nothing.
func (w *ReplayWindow) Check(n uint64) bool {
	if n == reservedNonce {
		return false
	}
	if n > w.last {
		return true
	}
	if w.last-n >= ReplayWindowSize {
		return false // too old
	}
	return w.ring[(n/replayBlockBits)%replayRingBlocks]&(1<<(n%replayBlockBits)) == 0
}

// Update records the counter of a packet that has been decrypted
// successfully. It returns false if the packet is a replay or too old,
// in which case it must be dropped.
func (w *ReplayWindow) Update(n uint64) bool {
	if !w.Check(n) {
		return false
	}
	if n > w.last {
		cur, next := w.last/replayBlockBits, n/replayBlockBits
		diff := next - cur
		if diff > replayRingBlocks {
			diff = replayRingBlocks
		}
		for i := uint64(1); i <= diff; i++ {
			w.ring[(cur+i)%replayRingBlocks] = 0
		}
		w.last = n
	}
	w.ring[(n/replayBlockBits)%replayRingBlocks] |= 1 << (n % replayBlockBits)
	return true
}
