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

const defaultQueueSize = 1024

// Session is an established encrypted channel. Send is safe for concurrent
// use; Recv should be called from one goroutine.
type Session struct {
	localIndex  uint32
	remoteIndex uint32
	peer        PeerKey

	send    *crypto.CipherState
	recv    *crypto.CipherState
	counter atomic.Uint64

	// Receive path: used only by the single reader goroutine
	// (client read loop or server dispatcher).
	replay crypto.ReplayWindow
	rbuf   []byte

	link     transport.Link
	ownsLink bool
	timers   Timers
	now      func() time.Time

	state    atomic.Int32
	in       chan frame.Frame
	dropped  atomic.Uint64
	lastRecv atomic.Int64
	lastSend atomic.Int64
	lastPing atomic.Int64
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
}

func newSession(p sessionParams) *Session {
	if p.queue <= 0 {
		p.queue = defaultQueueSize
	}
	s := &Session{
		localIndex:  p.local,
		remoteIndex: p.remote,
		peer:        p.peer,
		send:        p.send,
		recv:        p.recv,
		rbuf:        make([]byte, transport.MaxPacketSize),
		link:        p.link,
		ownsLink:    p.ownsLink,
		timers:      p.timers.withDefaults(),
		now:         p.now,
		in:          make(chan frame.Frame, p.queue),
		done:        make(chan struct{}),
	}
	now := s.now().UnixNano()
	s.lastRecv.Store(now)
	s.lastSend.Store(now)
	s.state.Store(int32(StateActive))
	return s
}

func (s *Session) start() { go s.keepaliveLoop() }

// Accessors.

func (s *Session) State() State               { return State(s.state.Load()) }
func (s *Session) Peer() PeerKey              { return s.peer }
func (s *Session) LocalIndex() uint32         { return s.localIndex }
func (s *Session) Done() <-chan struct{}      { return s.done }
func (s *Session) RTT() time.Duration         { return time.Duration(s.rtt.Load()) }
func (s *Session) DroppedFrames() uint64      { return s.dropped.Load() }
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
	outb := getBuf()
	defer putBuf(outb)
	pkt, err := s.seal((*outb)[:0], pt)
	if err != nil {
		return err
	}
	if err := s.link.WritePacket(ctx, pkt); err != nil {
		return err
	}
	now := s.now().UnixNano()
	s.lastSend.Store(now)
	if expectReply {
		s.waitingSince.CompareAndSwap(0, now)
	}
	return nil
}

// seal builds a data packet around plaintext frames. EncryptWithNonce does
// not touch CipherState fields, so concurrent senders only share the
// atomic counter.
func (s *Session) seal(dst, pt []byte) ([]byte, error) {
	n := s.counter.Add(1) - 1
	if n >= rejectAfterMessages {
		return nil, ErrRekeyRequired
	}
	var hdr [dataHeaderSize]byte
	putDataHeader(hdr[:], s.remoteIndex, n)
	dst = append(dst, hdr[:]...)
	return s.send.EncryptWithNonce(dst, n, hdr[:], pt)
}

// Recv returns the next incoming frame. PING, PONG, CLOSE and PADDING are
// handled inside the session and never returned. Payload is a private copy.
func (s *Session) Recv(ctx context.Context) (frame.Frame, error) {
	select {
	case f := <-s.in:
		return f, nil
	default:
	}
	select {
	case f := <-s.in:
		return f, nil
	case <-s.done:
		return frame.Frame{}, s.err
	case <-ctx.Done():
		return frame.Frame{}, ctx.Err()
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

// handleData processes one data packet. Must be called from a single
// goroutine. from is the source address on the server (for roaming) and
// the zero value on the client.
func (s *Session) handleData(pkt []byte, from netip.AddrPort) {
	if len(pkt) < DataOverhead || s.State() != StateActive {
		return
	}
	n := binary.BigEndian.Uint64(pkt[8:16])
	if !s.replay.Check(n) {
		return
	}
	var hdr [dataHeaderSize]byte
	copy(hdr[:], pkt[:dataHeaderSize])
	pt, err := s.recv.DecryptWithNonce(s.rbuf[:0], n, hdr[:], pkt[dataHeaderSize:])
	if err != nil {
		return // forged or corrupted: drop silently
	}
	if !s.replay.Update(n) {
		return
	}
	s.lastRecv.Store(s.now().UnixNano())
	s.waitingSince.Store(0)

	// Roaming: only an authenticated packet may move the peer address.
	if from.IsValid() {
		if r, ok := s.link.(remoteSetter); ok && r.Remote() != from {
			r.SetRemote(from)
		}
	}

	if err := frame.DecodePacket(pt, s.handleFrame); err != nil && !errors.Is(err, errStopDecode) {
		s.closeLocal(fmt.Errorf("%w: %v", ErrProtocol, err))
	}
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
		// Not implemented yet: a peer must not send it in this version.
		return fmt.Errorf("unexpected %s", f.Type)
	default:
		f.Payload = append([]byte(nil), f.Payload...)
		select {
		case s.in <- f:
		default:
			s.dropped.Add(1) // receiver too slow; flow control lives in mux
		}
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
