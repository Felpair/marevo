// Package session turns a transport.Link into an authenticated encrypted
// channel of frames: it runs the Noise IK handshake, seals and opens data
// packets, drops replays, answers pings and detects dead peers.
package session

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Felpair/marevo/internal/crypto"
	"github.com/Felpair/marevo/internal/frame"
	"github.com/Felpair/marevo/internal/transport"
)

var (
	ErrClosed           = errors.New("session: closed")
	ErrPeerClosed       = errors.New("session: closed by peer")
	ErrTimeout          = errors.New("session: peer timed out")
	ErrReplaced         = errors.New("session: replaced by a newer handshake from the same peer")
	ErrHandshakeTimeout = errors.New("session: handshake timed out")
	ErrTooLarge         = errors.New("session: frames do not fit into one packet")
	ErrRekeyRequired    = errors.New("session: message limit reached, new handshake required")
	ErrProtocol         = errors.New("session: protocol violation")
	ErrAcceptQueueFull  = errors.New("session: accept queue full")
)

// State of a session.
type State int32

const (
	StateHandshaking State = iota
	StateActive
	StateClosed
)

func (s State) String() string {
	switch s {
	case StateHandshaking:
		return "handshaking"
	case StateActive:
		return "active"
	case StateClosed:
		return "closed"
	}
	return fmt.Sprintf("State(%d)", int32(s))
}

// PeerKey is a peer's static X25519 public key, its identity.
type PeerKey [crypto.KeySize]byte

// Timers control liveness.
//
// Idle: each side sends PING after Keepalive without sending anything.
// Probing: once something was sent and nothing has come back for
// ProbeAfter, PINGs go out every ProbeInterval; if the peer stays silent
// for ProbeTimeout after that first unanswered send, it is declared dead.
// This catches a restarted or vanished peer in seconds instead of waiting
// for DeadTimeout, which only bounds total silence.
type Timers struct {
	Keepalive     time.Duration // default 15s
	ProbeAfter    time.Duration // default 1s
	ProbeInterval time.Duration // default 1s
	ProbeTimeout  time.Duration // default 10s
	DeadTimeout   time.Duration // default 4 × Keepalive
}

func (t Timers) withDefaults() Timers {
	if t.Keepalive <= 0 {
		t.Keepalive = 15 * time.Second
	}
	if t.ProbeAfter <= 0 {
		t.ProbeAfter = min(time.Second, t.Keepalive)
	}
	if t.ProbeInterval <= 0 {
		t.ProbeInterval = t.ProbeAfter
	}
	if t.ProbeTimeout <= 0 {
		t.ProbeTimeout = 10 * time.Second
	}
	if t.DeadTimeout <= 0 {
		t.DeadTimeout = 4 * t.Keepalive
	}
	return t
}

// defaultQueueSize is how many received frames may wait for Recv. The
// limit counts frames, not batches: with batching off every batch is one
// frame, and a batch-count limit would shrink the queue 32-fold (measured:
// 62 000 frames dropped in 5 s at -batch 1 with a 128-batch limit).
const defaultQueueSize = 2048

// arenaSize is the allocation unit for received payload copies: one
// allocation serves many frames instead of one per frame.
const arenaSize = 64 << 10

// Session is an established encrypted channel. Send is safe for concurrent
// use; Recv should be called from one goroutine.
type Session struct {
	peer PeerKey

	// Key pairs (REKEY-SPEC.md §5.4). current is the established pair; next is
	// the pair from an in-flight rekey (nil otherwise); linger is the retiring
	// old current, still able to receive until lingerUntil (nil otherwise).
	// sending is the pair Send seals under — current normally, next after the
	// switch, then the promoted pair. The receive path (findKeypair) accepts
	// any of current/next/linger by local index. All four are read lock-free;
	// rekeyMu serializes the begin/switch/promote/retire transitions.
	current atomic.Pointer[keypair]
	next    atomic.Pointer[keypair]
	linger  atomic.Pointer[keypair]
	sending atomic.Pointer[keypair]

	rekeyMu     sync.Mutex
	rekeying    atomic.Bool  // a rekey is in flight (set at begin, cleared on promote/abort)
	lingerUntil atomic.Int64 // unix-nanos the linger pair is retired at; 0 = none
	rekeyLinger time.Duration
	// rxLostBase carries forward the receive-loss of retired key pairs, so a
	// rekey does not reset the session's Lost count (§5.2 retire).
	rxLostBase atomic.Uint64

	// Rekey observability. keyEstablished is when the current key pair took
	// over (session start, then each promotion), the basis for key age and
	// the client's age trigger. generation counts completed rekeys.
	keyEstablished atomic.Int64
	rekeys         atomic.Uint64
	rekeyFailures  atomic.Uint64
	generation     atomic.Uint64
	// onRetire, if set, is called with a retired pair's local index when
	// linger ends, so the node can free it from its index table. Both sides
	// allocate a receive index per pair, so both retire one (§5.2).
	onRetire func(localIdx uint32)
	// onPromote, if set, fires when next→current promotion completes, so the
	// client can restart its age timer from promotion (§6). nil on the node.
	onPromote func()
	// clientRekey drives client-initiated rekeys; nil on the node and when no
	// rekey trigger is configured.
	clientRekey *clientRekey

	link     transport.Link
	ownsLink bool
	timers   Timers
	now      func() time.Time

	// pad, if set, maps a packet's plaintext length to a target length to
	// pad up to (via a PADDING frame, before sealing). nil means no
	// padding: the send path is byte-identical to a build without obfs.
	pad PadFunc
	// mask masks every packet this session sends and unmasks what its
	// link reader receives (mask.go). Never nil.
	mask *headerMask

	state    atomic.Int32
	in       chan []frame.Frame
	queued   atomic.Int64 // frames waiting in in
	queueMax int64
	dropped  atomic.Uint64

	// Traffic counters (wire bytes, headers included), read by metrics.
	rxPackets, rxBytes atomic.Uint64
	txPackets, txBytes atomic.Uint64
	coverPackets       atomic.Uint64
	invalid            atomic.Uint64 // failed authentication: forged or corrupted
	replayed           atomic.Uint64 // repeated or too old counter

	// Receive path, owned by the reader goroutine: frames decoded since
	// the last flush and the arena their payloads are copied into.
	pending []frame.Frame
	arena   []byte
	touched bool // already listed for flushing in the current server batch

	leftover    []frame.Frame // Recv: rest of the batch being handed out
	connectedAt int64         // unix-nanos the session became active, for uptime
	lastRecv    atomic.Int64
	lastSend    atomic.Int64
	lastPing    atomic.Int64
	// waitingSince is the time of the first send not followed by any
	// received packet; 0 when the peer has answered.
	waitingSince atomic.Int64
	rtt          atomic.Int64

	done      chan struct{}
	closeOnce sync.Once
	err       error
	onClose   []func()
}

type sessionParams struct {
	local, remote uint32
	peer          PeerKey
	send, recv    *crypto.CipherState
	link          transport.Link
	ownsLink      bool
	timers        Timers
	queue         int
	now           func() time.Time
	pad           PadFunc
	rekeyLinger   time.Duration // how long a retired pair still receives; default 5s
	mask          *headerMask   // required: header masking (mask.go)
}

// defaultRekeyLinger is how long the old key pair keeps receiving after a
// rekey, to drain reordered/in-flight packets (REKEY-SPEC.md §5.2).
const defaultRekeyLinger = 5 * time.Second

func newSession(p sessionParams) *Session {
	if p.queue <= 0 {
		p.queue = defaultQueueSize
	}
	if p.rekeyLinger <= 0 {
		p.rekeyLinger = defaultRekeyLinger
	}
	s := &Session{
		peer:        p.peer,
		link:        p.link,
		ownsLink:    p.ownsLink,
		timers:      p.timers.withDefaults(),
		now:         p.now,
		pad:         p.pad,
		mask:        p.mask,
		rekeyLinger: p.rekeyLinger,
		// Every batch holds at least one frame, so a channel as long as
		// the frame limit never blocks; the limit itself is enforced by
		// the queued counter.
		in:       make(chan []frame.Frame, p.queue),
		queueMax: int64(p.queue),
		done:     make(chan struct{}),
	}
	kp := newKeypair(p.local, p.remote, p.send, p.recv)
	s.current.Store(kp)
	s.sending.Store(kp)
	now := s.now().UnixNano()
	s.connectedAt = now
	s.keyEstablished.Store(now)
	s.lastRecv.Store(now)
	s.lastSend.Store(now)
	s.state.Store(int32(StateActive))
	return s
}

func (s *Session) start() {
	if cs, ok := s.link.(transport.CoverSink); ok {
		cs.SetCover(s.makeCover)
	}
	go s.keepaliveLoop()
}

// makeCover builds one cover packet for a CoverSink below this session: a
// data packet whose plaintext is a single PADDING frame, sized by the
// padder (so cover follows the size profile; under mode = "sample" it is a
// weighted draw from all buckets) or minimal without one. The receiver
// skips PADDING, so a cover packet delivers nothing; it is counted as sent
// traffic but never waits for a reply. It may be built and then not sent
// (the sink found a real packet already went out): the unused counter value
// looks like an ordinary lost packet to the peer's replay window.
func (s *Session) makeCover() ([]byte, error) {
	if s.State() != StateActive {
		return nil, s.closedErr()
	}
	size := frame.HeaderSize
	if s.pad != nil {
		if t := s.pad(frame.HeaderSize, DataOverhead+s.link.Props().HeaderOverhead); t > size {
			size = t
		}
	}
	if m := s.MaxFramesSize(); size > m {
		size = m
	}
	size = max(size, minDataPlaintext)
	ptb := getBuf()
	defer putBuf(ptb)
	pt, err := frame.AppendPadding((*ptb)[:0], size)
	if err != nil {
		return nil, err
	}
	kp := s.sending.Load()
	pkt, err := s.seal(kp, make([]byte, 0, len(pt)+DataOverhead), pt)
	if err != nil {
		return nil, err
	}
	s.txPackets.Add(1)
	s.txBytes.Add(uint64(len(pkt)))
	s.coverPackets.Add(1)
	s.markSent(kp)
	return pkt, nil
}

// PadFunc maps a packet's plaintext length to the plaintext length it should
// be padded to. overhead is the number of bytes between plaintext and the IP
// packet on the wire (marevo header and tag plus the link's UDP/IP headers;
// for stream links, just the marevo overhead), so a profile measured in IP
// lengths can convert both ways. A result below ptLen means "no padding".
type PadFunc func(ptLen, overhead int) int

// padTo appends a PADDING frame to dst so that a packet whose current
// plaintext length is curLen reaches the padder's target, clamped to
// MaxFramesSize so the packet still fits one datagram. It returns dst
// unchanged when padding is off (the default), when the packet already
// meets the target, or when the remaining gap is smaller than a frame
// header (which cannot be expressed). PADDING frames are skipped on
// receive, so only the wire size changes. Used by both send paths
// (SendBatch and sendFrames) so single sends and keepalives are shaped too.
func (s *Session) padTo(dst []byte, curLen int) []byte {
	if s.pad == nil {
		return dst
	}
	maxPT := s.MaxFramesSize()
	// overhead converts plaintext length to the IP-packet length the peer's
	// network sees: our header+tag, plus the link's UDP/IP headers.
	target := s.pad(curLen, DataOverhead+s.link.Props().HeaderOverhead)
	if target > maxPT {
		target = maxPT
	}
	if gap := target - curLen; gap >= frame.HeaderSize {
		// On the rare AppendPadding error the packet is sent unpadded: it is
		// safer to under-shape one packet than to drop or corrupt it, and
		// this is the hot send path where logging is undesirable. Deliberate.
		if padded, err := frame.AppendPadding(dst, gap); err == nil {
			return padded
		}
	}
	return dst
}

// Accessors.

func (s *Session) State() State          { return State(s.state.Load()) }
func (s *Session) Peer() PeerKey         { return s.peer }
func (s *Session) LocalIndex() uint32    { return s.current.Load().localIdx }
func (s *Session) Done() <-chan struct{} { return s.done }

// findKeypair returns the key pair that owns the given local (receive) index,
// or nil. During a rekey up to three pairs are receivable — current, next and
// the retiring linger — each with a distinct index, so one index selects one
// pair. An unknown index (a stale packet from a retired or previous session)
// returns nil and is dropped by the caller.
func (s *Session) findKeypair(idx uint32) *keypair {
	if kp := s.current.Load(); kp != nil && kp.localIdx == idx {
		return kp
	}
	if kp := s.next.Load(); kp != nil && kp.localIdx == idx {
		return kp
	}
	if kp := s.linger.Load(); kp != nil && kp.localIdx == idx {
		return kp
	}
	return nil
}

// liveIndices returns the local receive indexes of every live key pair
// (current, and next/linger during a rekey), for the server's index table.
func (s *Session) liveIndices() []uint32 {
	out := make([]uint32, 0, 3)
	if kp := s.current.Load(); kp != nil {
		out = append(out, kp.localIdx)
	}
	if kp := s.next.Load(); kp != nil {
		out = append(out, kp.localIdx)
	}
	if kp := s.linger.Load(); kp != nil {
		out = append(out, kp.localIdx)
	}
	return out
}

func (s *Session) RTT() time.Duration    { return time.Duration(s.rtt.Load()) }
func (s *Session) DroppedFrames() uint64 { return s.dropped.Load() }

// Age is how long the session has been up.
func (s *Session) Age() time.Duration {
	return s.now().Sub(time.Unix(0, s.connectedAt))
}

// lostOn estimates packets never delivered on a key pair: the highest counter
// seen plus one, minus the number accepted. Zero before any packet arrives.
func (s *Session) lostOn(kp *keypair) uint64 {
	if kp == nil {
		return 0
	}
	top := kp.rxTop.Load()
	if top == 0 {
		return 0
	}
	if got := kp.rxGot.Load(); top > got {
		return top - got
	}
	return 0
}

// Lost is the session's estimated receive loss across all its key pairs,
// including retired ones.
func (s *Session) Lost() uint64 {
	return s.rxLostBase.Load() + s.lostOn(s.current.Load()) +
		s.lostOn(s.next.Load()) + s.lostOn(s.linger.Load())
}

// KeyAge is how long the current key pair has been in use (since session
// start or the last promotion).
func (s *Session) KeyAge() time.Duration {
	return s.now().Sub(time.Unix(0, s.keyEstablished.Load()))
}

// Stats is a snapshot of a session's counters.
type Stats struct {
	RxPackets, RxBytes uint64
	TxPackets, TxBytes uint64
	Invalid, Replayed  uint64
	Lost               uint64
	DroppedFrames      uint64
	RTT                time.Duration
	Age                time.Duration
	// Rekey.
	Rekeys        uint64
	RekeyFailures uint64
	Generation    uint64
	Rekeying      bool
	KeyAge        time.Duration
	// CoverPackets are padding-only cover packets built for the obfs
	// shaper (included in TxPackets/TxBytes). A few may have been dropped
	// unsent when a real packet took their slot.
	CoverPackets uint64
}

// Stats returns the current counters; safe from any goroutine.
func (s *Session) Stats() Stats {
	return Stats{
		RxPackets: s.rxPackets.Load(), RxBytes: s.rxBytes.Load(),
		TxPackets: s.txPackets.Load(), TxBytes: s.txBytes.Load(),
		Invalid: s.invalid.Load(), Replayed: s.replayed.Load(),
		Lost:          s.Lost(),
		DroppedFrames: s.dropped.Load(), RTT: s.RTT(),
		Age:           s.Age(),
		Rekeys:        s.rekeys.Load(),
		RekeyFailures: s.rekeyFailures.Load(),
		Generation:    s.generation.Load(),
		Rekeying:      s.rekeying.Load(),
		KeyAge:        s.KeyAge(),
		CoverPackets:  s.coverPackets.Load(),
	}
}
func (s *Session) Props() transport.LinkProps { return s.link.Props() }

// Err returns why the session closed, or nil while it is active.
func (s *Session) Err() error {
	select {
	case <-s.done:
		return s.err
	default:
		return nil
	}
}

// MaxFramesSize is how many bytes of encoded frames fit into one packet.
func (s *Session) MaxFramesSize() int { return s.link.Props().MTU - DataOverhead }

// Send encodes frames into one packet, encrypts and sends it.
func (s *Session) Send(ctx context.Context, frames ...frame.Frame) error {
	return s.sendFrames(ctx, true, frames...)
}

// sendFrames: expectReply=false for PONG and CLOSE, which the peer never answers
// and which therefore must not start probing.
func (s *Session) sendFrames(ctx context.Context, expectReply bool, frames ...frame.Frame) error {
	if s.State() != StateActive {
		return s.closedErr()
	}
	kp := s.sending.Load()
	ptb := getBuf()
	defer putBuf(ptb)
	pt := (*ptb)[:0]
	var err error
	for i := range frames {
		if pt, err = frame.Append(pt, &frames[i]); err != nil {
			return err
		}
	}
	if len(pt) > s.MaxFramesSize() {
		return ErrTooLarge
	}
	pt = s.padTo(pt, len(pt))
	pt = padDataPlaintext(pt, len(pt))
	outb := getBuf()
	defer putBuf(outb)
	pkt, err := s.seal(kp, (*outb)[:0], pt)
	if err != nil {
		return err
	}
	if err := s.link.WritePacket(ctx, pkt); err != nil {
		return err
	}
	s.txPackets.Add(1)
	s.txBytes.Add(uint64(len(pkt)))
	now := s.now().UnixNano()
	s.lastSend.Store(now)
	if expectReply {
		s.waitingSince.CompareAndSwap(0, now)
	}
	s.markSent(kp)
	return nil
}

// seal builds a data packet around plaintext frames using the given key
// pair. EncryptWithNonce does not touch CipherState fields, so concurrent
// senders only share the atomic counter.
func (s *Session) seal(kp *keypair, dst, pt []byte) ([]byte, error) {
	n := kp.counter.Add(1) - 1
	if n >= rejectAfterMessages {
		return nil, ErrRekeyRequired
	}
	return s.sealN(kp, dst, n, pt)
}

// sealN builds a data packet with an already reserved counter value.
func (s *Session) sealN(kp *keypair, dst []byte, n uint64, pt []byte) ([]byte, error) {
	var hdr [dataHeaderSize]byte
	putDataHeader(hdr[:], kp.remoteIdx, n)
	start := len(dst)
	dst = append(dst, hdr[:]...)
	out, err := kp.send.EncryptWithNonce(dst, n, hdr[:], pt)
	if err != nil {
		return nil, err
	}
	if err := s.mask.mask(out[start:]); err != nil {
		return nil, err
	}
	return out, nil
}

// SendBatch sends every frame in its own packet, all handed to the link in
// one call, so a batch read from TUN leaves in one or a few system calls.
// Counter values for the whole batch are reserved at once. A frame too
// large for one packet is skipped and reported as ErrTooLarge after the
// rest are sent.
func (s *Session) SendBatch(ctx context.Context, frames []frame.Frame) error {
	if len(frames) == 0 {
		return nil
	}
	if s.State() != StateActive {
		return s.closedErr()
	}
	k := uint64(len(frames))
	kp := s.sending.Load()
	first := kp.counter.Add(k) - k
	if first+k > rejectAfterMessages {
		return ErrRekeyRequired
	}
	maxPT := s.MaxFramesSize()
	sb := sendBatchPool.Get().(*sendBatch)
	defer sb.release()

	// Phase 1 (serial): encode each frame into one plaintext arena and
	// record its offset and the counter value for its packet. Offsets, not
	// slices, survive the arena's growth.
	tooLarge := false
	for i := range frames {
		start := len(sb.pt)
		pt, err := frame.Append(sb.pt, &frames[i])
		if err != nil {
			return err
		}
		sb.pt = pt
		plen := len(pt) - start
		if plen > maxPT {
			tooLarge = true
			sb.pt = sb.pt[:start]
			continue
		}
		// Optional per-datagram size padding (obfs): extend this packet's
		// plaintext (the arena tail from start) toward the padder's target.
		sb.pt = s.padTo(sb.pt, plen)
		sb.pt = padDataPlaintext(sb.pt, len(sb.pt)-start)
		plen = len(sb.pt) - start
		sb.jobs = append(sb.jobs, sealJob{nonce: first + uint64(i), ptOff: start, ptLen: plen})
	}

	// Lay out the output arena so every packet has a disjoint slot.
	total := 0
	for i := range sb.jobs {
		sb.jobs[i].outOff = total
		total += sb.jobs[i].ptLen + DataOverhead
	}
	if cap(sb.out) < total {
		sb.out = make([]byte, total)
	}
	sb.out = sb.out[:total]

	// Phase 2 (parallel): seal each packet into its slot. sealN only reads
	// the CipherState, so sealing different packets is independent.
	parallelFor(len(sb.jobs), func(i int) {
		j := &sb.jobs[i]
		pt := sb.pt[j.ptOff : j.ptOff+j.ptLen]
		dst := sb.out[j.outOff : j.outOff : j.outOff+j.ptLen+DataOverhead]
		out, err := s.sealN(kp, dst, j.nonce, pt)
		j.outLen, j.err = len(out), err
	})

	// Phase 3 (serial): collect packets in order.
	for i := range sb.jobs {
		if sb.jobs[i].err != nil {
			return sb.jobs[i].err
		}
		j := sb.jobs[i]
		sb.pkts = append(sb.pkts, sb.out[j.outOff:j.outOff+j.outLen])
		sb.bytes += j.outLen
	}

	if len(sb.pkts) > 0 {
		if err := s.link.WritePackets(ctx, sb.pkts); err != nil {
			return err
		}
		s.txPackets.Add(uint64(len(sb.pkts)))
		s.txBytes.Add(uint64(sb.bytes))
		now := s.now().UnixNano()
		s.lastSend.Store(now)
		s.waitingSince.CompareAndSwap(0, now)
		s.markSent(kp)
	}
	if tooLarge {
		return ErrTooLarge
	}
	return nil
}

type sealJob struct {
	nonce          uint64
	ptOff, ptLen   int
	outOff, outLen int
	err            error
}

type sendBatch struct {
	pt    []byte // concatenated plaintexts
	out   []byte // concatenated sealed packets
	jobs  []sealJob
	pkts  [][]byte
	bytes int
}

var sendBatchPool = sync.Pool{New: func() any {
	return &sendBatch{
		pt:  make([]byte, 0, 128<<10),
		out: make([]byte, 0, 160<<10),
	}
}}

func (b *sendBatch) release() {
	if cap(b.out) > 2<<20 { // do not keep a rare huge batch
		b.out = make([]byte, 0, 160<<10)
		b.pt = make([]byte, 0, 128<<10)
	}
	b.pt = b.pt[:0]
	b.out = b.out[:0]
	b.bytes = 0
	clear(b.jobs)
	b.jobs = b.jobs[:0]
	clear(b.pkts)
	b.pkts = b.pkts[:0]
	sendBatchPool.Put(b)
}

// Recv returns the next incoming frame. PING, PONG, CLOSE and PADDING are
// handled inside the session and never returned. The payload belongs to
// the caller. Recv and RecvBatch must be called from one goroutine.
func (s *Session) Recv(ctx context.Context) (frame.Frame, error) {
	if len(s.leftover) == 0 {
		b, err := s.RecvBatch(ctx)
		if err != nil {
			return frame.Frame{}, err
		}
		s.leftover = b
	}
	f := s.leftover[0]
	s.leftover = s.leftover[1:]
	return f, nil
}

// RecvBatch returns the frames of the next received batch (at least one).
// The slice and payloads belong to the caller.
func (s *Session) RecvBatch(ctx context.Context) ([]frame.Frame, error) {
	if len(s.leftover) > 0 {
		b := s.leftover
		s.leftover = nil
		return b, nil
	}
	select {
	case b := <-s.in:
		s.queued.Add(-int64(len(b)))
		return b, nil
	default:
	}
	select {
	case b := <-s.in:
		s.queued.Add(-int64(len(b)))
		return b, nil
	case <-s.done:
		return nil, s.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// flush hands the frames decoded since the last flush to the receiver as
// one batch. Called by the reader after each batch of packets. If the
// receiver is too slow the batch is dropped and counted; blocking would
// stall every other session on the server's single reader.
func (s *Session) flush() {
	if len(s.pending) == 0 {
		return
	}
	b := s.pending
	s.pending = make([]frame.Frame, 0, cap(b))
	if s.queued.Load()+int64(len(b)) > s.queueMax {
		s.dropped.Add(uint64(len(b)))
		return
	}
	s.queued.Add(int64(len(b)))
	select {
	case s.in <- b:
	default: // cannot happen while queued <= queueMax; be safe anyway
		s.queued.Add(-int64(len(b)))
		s.dropped.Add(uint64(len(b)))
	}
}

// closeNotifyTimeout bounds how long Close waits for the CLOSE frame.
const closeNotifyTimeout = 200 * time.Millisecond

// Close tells the peer (best effort) and closes the session. It never
// blocks longer than closeNotifyTimeout, even if the link ignores ctx.
func (s *Session) Close() error {
	if s.State() == StateActive {
		sent := make(chan struct{})
		go func() {
			defer close(sent)
			ctx, cancel := context.WithTimeout(context.Background(), closeNotifyTimeout)
			defer cancel()
			_ = s.sendFrames(ctx, false, frame.Frame{Type: frame.Close, Payload: []byte{0, 0, 0, 0}})
		}()
		select {
		case <-sent:
		case <-time.After(closeNotifyTimeout):
			// closeLocal below closes an owned link, which unblocks the write.
		}
	}
	s.closeLocal(ErrClosed)
	return nil
}

func (s *Session) closeLocal(reason error) {
	s.closeOnce.Do(func() {
		s.state.Store(int32(StateClosed))
		s.err = reason
		close(s.done)
		if cs, ok := s.link.(transport.CoverSink); ok {
			cs.SetCover(nil)
		}
		for _, f := range s.onClose {
			f()
		}
		if s.ownsLink {
			_ = s.link.Close()
		}
	})
}

func (s *Session) closedErr() error {
	if err := s.Err(); err != nil {
		return err
	}
	return ErrClosed
}

type remoteSetter interface {
	Remote() netip.AddrPort
	SetRemote(netip.AddrPort)
}

var errStopDecode = errors.New("stop")

func (s *Session) handleFrame(f frame.Frame) error {
	switch f.Type {
	case frame.Ping:
		pong := frame.Frame{Type: frame.Pong, Payload: append([]byte(nil), f.Payload...)}
		ctx, cancel := context.WithTimeout(context.Background(), s.timers.Keepalive)
		_ = s.sendFrames(ctx, false, pong)
		cancel()
	case frame.Pong:
		sent := int64(binary.BigEndian.Uint64(f.Payload))
		if rtt := s.now().UnixNano() - sent; rtt > 0 && rtt < int64(time.Minute) {
			s.rtt.Store(rtt)
		}
	case frame.Close:
		s.closeLocal(ErrPeerClosed)
		return errStopDecode
	case frame.Rekey:
		// v1 does not send REKEY: nudge and confirm are deferred past v1
		// (REKEY-SPEC.md §5.3). Ignore a received one — an unknown reason
		// from a newer or confused peer must not break the session.
		return nil
	default:
		// Copy out of the decrypt buffer into the arena. Earlier frames
		// keep their part of an old arena when a new one is started.
		if cap(s.arena)-len(s.arena) < len(f.Payload) {
			s.arena = make([]byte, 0, max(arenaSize, len(f.Payload)))
		}
		start := len(s.arena)
		s.arena = append(s.arena, f.Payload...)
		f.Payload = s.arena[start:len(s.arena):len(s.arena)]
		s.pending = append(s.pending, f)
	}
	return nil
}

func (s *Session) keepaliveLoop() {
	tick := min(s.timers.Keepalive/4, s.timers.ProbeInterval/2)
	if tick < 5*time.Millisecond {
		tick = 5 * time.Millisecond
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
		}
		now := s.now()
		since := func(ns int64) time.Duration { return now.Sub(time.Unix(0, ns)) }

		s.retireLingerIfDue(now)
		if s.clientRekey != nil {
			s.clientRekeyTick(now)
		}

		if since(s.lastRecv.Load()) >= s.timers.DeadTimeout {
			s.closeLocal(ErrTimeout)
			return
		}
		if w := s.waitingSince.Load(); w != 0 {
			waited := since(w)
			if waited >= s.timers.ProbeTimeout {
				s.closeLocal(ErrTimeout)
				return
			}
			if waited >= s.timers.ProbeAfter && since(s.lastPing.Load()) >= s.timers.ProbeInterval {
				s.ping(now)
			}
			continue
		}
		if since(s.lastSend.Load()) >= s.timers.Keepalive {
			s.ping(now)
		}
	}
}

// ping sends a PING carrying the send time; the PONG gives the RTT.
// The send is bounded so a stuck link cannot stop the liveness checks.
func (s *Session) ping(now time.Time) {
	var p [8]byte
	binary.BigEndian.PutUint64(p[:], uint64(now.UnixNano()))
	s.lastPing.Store(now.UnixNano())
	ctx, cancel := context.WithTimeout(context.Background(), s.timers.Keepalive)
	_ = s.Send(ctx, frame.Frame{Type: frame.Ping, Payload: p[:]})
	cancel()
}

// Buffers for the send path.
var bufPool = sync.Pool{New: func() any {
	b := make([]byte, 0, transport.MaxPacketSize)
	return &b
}}

func getBuf() *[]byte  { return bufPool.Get().(*[]byte) }
func putBuf(b *[]byte) { bufPool.Put(b) }

func randomIndex(r io.Reader) (uint32, error) {
	if r == nil {
		r = rand.Reader
	}
	var b [4]byte
	for {
		if _, err := io.ReadFull(r, b[:]); err != nil {
			return 0, err
		}
		if v := binary.BigEndian.Uint32(b[:]); v != 0 {
			return v, nil
		}
	}
}
