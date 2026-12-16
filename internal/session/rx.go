package session

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/Felpair/marevo/internal/frame"
)

// rxBatcher decrypts a batch of received data packets in parallel, then
// applies them one at a time in receive order. The expensive AEAD Open
// runs across cores; the replay window, counters and frame dispatch stay
// single-goroutine, so no per-session locking is needed.
//
// One rxBatcher belongs to one reader goroutine (the UDP server's Serve or
// a session's linkReadLoop) and is reused across batches. A batch may hold
// packets of several sessions (the server), each decrypted with its own
// key; results are applied per session in order, which the independent
// replay windows require.
type rxBatcher struct {
	jobs    []rxJob
	arena   []byte // disjoint plaintext slots, one per job
	touched []*Session
}

type rxJob struct {
	s     *Session
	kp    *keypair
	from  netip.AddrPort
	nonce uint64
	hdr   [dataHeaderSize]byte
	ct    []byte // ciphertext, valid until the next read
	off   int    // plaintext slot in arena
	n     int    // slot capacity
	pt    []byte
	err   error
}

// add validates a packet cheaply (length, state, replay pre-check) and
// queues it. Called serially from the reader, so touching the key pair's
// replay window is safe.
func (b *rxBatcher) add(s *Session, pkt []byte, from netip.AddrPort) {
	if s == nil || len(pkt) < DataOverhead || s.State() != StateActive {
		return
	}
	idx := binary.BigEndian.Uint32(pkt[4:8])
	kp := s.findKeypair(idx)
	if kp == nil {
		return // unknown local index: not this session's key pair, drop
	}
	n := binary.BigEndian.Uint64(pkt[8:16])
	if !kp.window.Check(n) {
		s.replayed.Add(1)
		return
	}
	j := rxJob{s: s, kp: kp, from: from, nonce: n, ct: pkt[dataHeaderSize:]}
	copy(j.hdr[:], pkt[:dataHeaderSize])
	b.jobs = append(b.jobs, j)
}

// run decrypts the queued packets in parallel and applies them in order,
// then flushes every session that received a frame. It resets the batcher.
func (b *rxBatcher) run() {
	if len(b.jobs) == 0 {
		return
	}
	// Assign a disjoint output slot per job (an opened packet is never
	// larger than its ciphertext).
	total := 0
	for i := range b.jobs {
		b.jobs[i].off = total
		b.jobs[i].n = len(b.jobs[i].ct)
		total += b.jobs[i].n
	}
	if cap(b.arena) < total {
		b.arena = make([]byte, total)
	}

	parallelFor(len(b.jobs), func(i int) {
		j := &b.jobs[i]
		dst := b.arena[j.off : j.off : j.off+j.n]
		j.pt, j.err = j.kp.recv.DecryptWithNonce(dst, j.nonce, j.hdr[:], j.ct)
	})

	for i := range b.jobs {
		b.apply(&b.jobs[i])
	}
	for _, s := range b.touched {
		s.touched = false
		s.flush()
	}
	clear(b.touched)
	b.touched = b.touched[:0]
	clear(b.jobs)
	b.jobs = b.jobs[:0]
}

func (b *rxBatcher) apply(j *rxJob) {
	s := j.s
	if j.err != nil {
		s.invalid.Add(1)
		return
	}
	if !j.kp.window.Update(j.nonce) {
		s.replayed.Add(1)
		return
	}
	s.rxPackets.Add(1)
	s.rxBytes.Add(uint64(dataHeaderSize + len(j.ct)))
	j.kp.rxGot.Add(1)
	if top := j.nonce + 1; top > j.kp.rxTop.Load() {
		j.kp.rxTop.Store(top) // serial writer, so a plain store is safe
	}
	now := s.now().UnixNano()
	s.lastRecv.Store(now)
	s.waitingSince.Store(0)
	// Rekey: record a receive on this pair and, if it is next, apply the
	// responder switch and check promotion (§5.1). Cheap no-op off-rekey.
	s.noteReceived(j.kp)

	// Roaming: only an authenticated packet may move the peer address.
	if j.from.IsValid() {
		if r, ok := s.link.(remoteSetter); ok && r.Remote() != j.from {
			r.SetRemote(j.from)
		}
	}
	if err := frame.DecodePacket(j.pt, s.handleFrame); err != nil && !errors.Is(err, errStopDecode) {
		s.closeLocal(fmt.Errorf("%w: %v", ErrProtocol, err))
	}
	if !s.touched {
		s.touched = true
		b.touched = append(b.touched, s)
	}
}
