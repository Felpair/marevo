package session

import (
	"sync/atomic"

	"github.com/Felpair/marevo/internal/crypto"
)

// keypair groups everything tied to one session key pair: the two cipher
// states, the two wire indexes, the send counter and the receive replay
// window. The current pair lives in Session.current; rekey adds next and
// linger as further key pairs (REKEY-SPEC.md §5.4), so the receive path
// looks a packet's pair up by its local (receiver) index.
//
// Not safe for concurrent use of the non-atomic fields: window and the
// cipher states are owned by one goroutine (the reader). counter is atomic;
// the *keypair pointers themselves live in atomics on Session.
type keypair struct {
	send, recv          *crypto.CipherState
	localIdx, remoteIdx uint32
	counter             atomic.Uint64
	window              crypto.ReplayWindow
}

func newKeypair(local, remote uint32, send, recv *crypto.CipherState) *keypair {
	return &keypair{send: send, recv: recv, localIdx: local, remoteIdx: remote}
}
