package session

import (
	"sync/atomic"

	"github.com/Felpair/marevo/internal/crypto"
)

// keypair groups everything tied to one session key pair: the two cipher
// states, the two wire indexes, the send counter and the receive replay
// window. The current pair lives in Session.current; rekey adds next and
// linger as further key pairs (REKEY-SPEC.md §5.4), so the receive path
// looks a packet's pair up by its local (receiver) index. Each pair has a
// distinct local index, so one index selects exactly one pair — a single
// AEAD open per packet, not the "try current then next" double-open the
// spec sketched.
//
// Not safe for concurrent use of the non-atomic fields: window and the
// cipher states are owned by one goroutine (the reader). counter and the
// three promotion flags are atomic; the *keypair pointers themselves live
// in atomics on Session.
type keypair struct {
	send, recv          *crypto.CipherState
	localIdx, remoteIdx uint32
	counter             atomic.Uint64
	window              crypto.ReplayWindow

	// Receive-loss accounting, updated serially by the reader. rxTop is the
	// highest accepted counter plus one (0 = none accepted), rxGot the count
	// of accepted packets. Counters are per key pair and gap-free at the
	// sender, so (rxTop - rxGot) is packets never delivered — loss, plus any
	// reorder past the replay window. Summed across pairs in Session.Lost.
	rxTop atomic.Uint64
	rxGot atomic.Uint64

	// Promotion bookkeeping (REKEY-SPEC.md §5.1), meaningful only while this
	// pair is the session's next. sent is set once this side has sealed a
	// packet under it; rcvd once this side has opened one under it. A pair
	// is promoted next→current once both are true — "sent" proves we are on
	// it, "rcvd" proves the peer is. promoted guards the one-shot transition.
	sent     atomic.Bool
	rcvd     atomic.Bool
	promoted atomic.Bool
}

func newKeypair(local, remote uint32, send, recv *crypto.CipherState) *keypair {
	return &keypair{send: send, recv: recv, localIdx: local, remoteIdx: remote}
}
