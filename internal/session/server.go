package session

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Felpair/marevo/internal/crypto"
	"github.com/Felpair/marevo/internal/transport"
)

var netipZero netip.AddrPort

// ServerConfig configures a Server.
type ServerConfig struct {
	Static crypto.KeyPair
	// Authorize decides whether a client key may connect. Required.
	Authorize func(PeerKey) bool
	// MaxClockSkew bounds the difference between the client's handshake
	// timestamp and the server clock (УС-03). Default 120s.
	MaxClockSkew time.Duration
	// MTU of per-client links; 0 means transport.DefaultDatagramPayload.
	MTU         int
	Timers      Timers
	QueueSize   int
	AcceptQueue int              // default 64
	Now         func() time.Time // default time.Now
	Rand        io.Reader        // default crypto/rand

	// Pad, if set, enables per-datagram size padding on every per-client
	// session's send path (see PadFunc). nil = off.
	Pad PadFunc

	// WrapLink, if set, wraps each per-client datagram Link before the
	// session uses it — the obfs module chain (shaper, cover) hooks in
	// here. nil = identity (default path, no wrapping).
	WrapLink func(transport.Link) transport.Link

	// HandshakeRate caps handshake processing to this many per second before
	// the expensive DH (УС-04). 0 uses a default; a very large value
	// effectively disables it. HandshakeBurst is the bucket depth (0 = 2×rate).
	HandshakeRate  float64
	HandshakeBurst int
}

// AllowList returns an Authorize func accepting exactly these keys.
func AllowList(keys ...PeerKey) func(PeerKey) bool {
	set := make(map[PeerKey]struct{}, len(keys))
	for _, k := range keys {
		set[k] = struct{}{}
	}
	return func(k PeerKey) bool { _, ok := set[k]; return ok }
}

// Server accepts sessions on one datagram socket. All packets are read by
// a single dispatcher goroutine (Serve) and routed by receiver index, so a
// client may change its address without a new handshake.
//
// The server never answers a packet it cannot authenticate: unknown keys,
// bad handshakes and garbage get silence, which makes the port look closed
// to active probes.
type Server struct {
	conn transport.PacketConn
	cfg  ServerConfig

	mu      sync.Mutex
	byIndex map[uint32]*Session
	byPeer  map[PeerKey]*Session
	lastTS  map[PeerKey]int64
	// Retransmitted message 1: the client resends the identical init until
	// it gets an answer, so a response that was lost or slow is answered
	// again from here, without a DH and without replacing the session that
	// the first copy created. Keyed by the raw init bytes; one entry per
	// peer (initByPeer holds its key for eviction).
	initCache  map[string]*initReply
	initByPeer map[PeerKey]string

	accept    chan *Session
	done      chan struct{}
	closeOnce sync.Once

	// Handshake outcomes and stray packets, read by metrics. The server
	// never answers failures, so these counters are the only trace of them.
	hsOK, hsBad, hsUnknownKey, hsClockSkew, hsReplay atomic.Uint64
	hsRekey, hsThrottled, hsRetransmit               atomic.Uint64
	unknownSession                                   atomic.Uint64

	hs *hsLimiter // handshake admission rate limiter (УС-04)

	mask *headerMask // header masking keyed by our static public key
}

// ServerStats is a snapshot of the server's counters.
type ServerStats struct {
	HandshakesOK uint64
	// Rejected handshakes by reason: malformed or not for this key,
	// unknown client key, clock difference too large, repeated message 1.
	HandshakesBad, HandshakesUnknownKey, HandshakesClockSkew, HandshakesReplay uint64
	// Rekeys are handshakes that added a key pair to a live session instead
	// of opening a new one.
	Rekeys uint64
	// HandshakesThrottled are inits dropped by the rate limiter before the DH.
	HandshakesThrottled uint64
	// HandshakesRetransmitted are repeated copies of an already answered
	// init that got the cached response again (lost or slow response).
	HandshakesRetransmitted uint64
	// UnknownSessionPackets are data packets for an index the server does
	// not have, e.g. from a client of a session closed or replaced.
	UnknownSessionPackets uint64
}

// Stats returns the server counters; safe from any goroutine.
func (s *Server) Stats() ServerStats {
	return ServerStats{
		HandshakesOK: s.hsOK.Load(), HandshakesBad: s.hsBad.Load(),
		HandshakesUnknownKey: s.hsUnknownKey.Load(), HandshakesClockSkew: s.hsClockSkew.Load(),
		HandshakesReplay: s.hsReplay.Load(), Rekeys: s.hsRekey.Load(),
		HandshakesThrottled:     s.hsThrottled.Load(),
		HandshakesRetransmitted: s.hsRetransmit.Load(),
		UnknownSessionPackets:   s.unknownSession.Load(),
	}
}

// Sessions returns the active sessions.
func (s *Server) Sessions() []*Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Session, 0, len(s.byPeer))
	for _, sess := range s.byPeer {
		out = append(out, sess)
	}
	return out
}

func NewServer(conn transport.PacketConn, cfg ServerConfig) (*Server, error) {
	if cfg.Authorize == nil {
		return nil, errors.New("session: ServerConfig.Authorize is required")
	}
	if cfg.MaxClockSkew <= 0 {
		cfg.MaxClockSkew = 120 * time.Second
	}
	if cfg.AcceptQueue <= 0 {
		cfg.AcceptQueue = 64
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.HandshakeRate == 0 {
		cfg.HandshakeRate = defaultHandshakeRate
	}
	if cfg.HandshakeBurst <= 0 {
		cfg.HandshakeBurst = int(2 * cfg.HandshakeRate)
	}
	return &Server{
		conn:       conn,
		cfg:        cfg,
		byIndex:    map[uint32]*Session{},
		byPeer:     map[PeerKey]*Session{},
		lastTS:     map[PeerKey]int64{},
		initCache:  map[string]*initReply{},
		initByPeer: map[PeerKey]string{},
		accept:     make(chan *Session, cfg.AcceptQueue),
		done:       make(chan struct{}),
		hs:         newHSLimiter(cfg.HandshakeRate, cfg.HandshakeBurst, cfg.Now),
		mask:       newHeaderMask(cfg.Static.Public[:]),
	}, nil
}

// Serve reads packets until ctx is done or the server is closed. ctx is
// watched once, by closing the server, rather than per packet: watching it
// on every read costs a timer registration and two deadline updates per
// datagram, which showed up in profiles at a few hundred Mbit/s.
func (s *Server) Serve(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { _ = s.Close() })
	defer stop()
	var rb rxBatcher
	for {
		dgs, err := s.conn.ReadBatch(context.Background())
		if err != nil {
			select {
			case <-s.done:
				return nil
			default:
			}
			return err
		}
		// Packets of one batch usually belong to one session: remember the
		// last lookup instead of taking the lock for every packet. The
		// batcher decrypts them across cores, then applies them in order.
		var lastIdx uint32
		var last *Session
		for _, d := range dgs {
			pkt := d.Data
			if !s.mask.unmask(pkt) {
				continue // not ours: random bytes, a probe, another protocol
			}
			switch packetType(pkt) {
			case typeInit:
				s.handleInit(ctx, pkt, d.Addr)
				last = nil // the index table may have changed
			case typeData:
				if len(pkt) < dataHeaderSize {
					continue
				}
				idx := binary.BigEndian.Uint32(pkt[4:8])
				if last == nil || idx != lastIdx {
					s.mu.Lock()
					last, lastIdx = s.byIndex[idx], idx
					s.mu.Unlock()
				}
				if last == nil {
					s.unknownSession.Add(1)
					continue
				}
				rb.add(last, pkt, d.Addr)
			}
		}
		rb.run()
	}
}

func (s *Server) handleInit(ctx context.Context, pkt []byte, from netip.AddrPort) {
	body := handshakeBody(pkt, typeInit, initSize)
	if body == nil {
		s.hsBad.Add(1)
		return
	}
	// A retransmission of an init we already answered: resend the cached
	// response. Checked before the limiter — it costs a map lookup, no DH.
	if r := s.cachedReply(pkt, from); r != nil {
		s.hsRetransmit.Add(1)
		_ = r.link.WritePacket(ctx, r.resp)
		return
	}
	// Admission control before any DH: a flood of well-formed inits must not
	// starve the single reader's data path (УС-04). Dropped cheaply here.
	if !s.hs.allow() {
		s.hsThrottled.Add(1)
		return
	}
	hs, err := crypto.NewHandshake(crypto.Config{Prologue: prologue, Static: s.cfg.Static, Rand: s.cfg.Rand})
	if err != nil {
		return
	}
	// Note: this costs two X25519 operations before the client is known;
	// the DoS cookie (УС-04) will gate it under load.
	payload, _, _, err := hs.ReadMessage(nil, body[initHeaderSize:])
	if err != nil || len(payload) != initPayloadSize {
		s.hsBad.Add(1)
		return
	}
	var peer PeerKey
	copy(peer[:], hs.PeerStatic())
	if !s.cfg.Authorize(peer) {
		s.hsUnknownKey.Add(1)
		return
	}

	ts := int64(binary.BigEndian.Uint64(payload[:8]))
	clientIndex := binary.BigEndian.Uint32(payload[8:12])
	flags := payload[12]
	if skew := s.cfg.Now().UnixNano() - ts; skew > int64(s.cfg.MaxClockSkew) || -skew > int64(s.cfg.MaxClockSkew) {
		s.hsClockSkew.Add(1)
		return
	}

	s.mu.Lock()
	if ts <= s.lastTS[peer] { // replayed or reordered message 1
		s.mu.Unlock()
		s.hsReplay.Add(1)
		return
	}
	s.lastTS[peer] = ts
	// Rekey: a flagged init from a peer with a live session adds a new key
	// pair to that session (REKEY-SPEC.md §4) instead of replacing it. An
	// unflagged init, or one with no live session, is a normal (re)connect.
	if flags&initFlagRekey != 0 {
		if existing := s.byPeer[peer]; existing != nil && existing.State() == StateActive {
			local, err := s.newIndexLocked()
			s.mu.Unlock()
			if err != nil {
				return
			}
			s.attachNext(ctx, existing, hs, clientIndex, local, from)
			return
		}
	}
	local, err := s.newIndexLocked()
	s.mu.Unlock()
	if err != nil {
		return
	}

	var rp [respPayloadSize]byte
	binary.BigEndian.PutUint32(rp[:], local)
	hdr := []byte{typeResp, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(hdr[4:], clientIndex)
	msg, send, recv, err := hs.WriteMessage(hdr, rp[:])
	if err == nil {
		msg, err = s.mask.finishHandshake(msg, s.cfg.Rand)
	}
	if err != nil {
		s.releaseIndex(local)
		return
	}
	dl, err := transport.NewDatagramLink(s.conn, from, transport.DatagramLinkConfig{MTU: s.cfg.MTU})
	if err != nil {
		s.releaseIndex(local)
		return
	}
	var link transport.Link = dl
	if s.cfg.WrapLink != nil {
		link = s.cfg.WrapLink(link)
	}
	sess := newSession(sessionParams{
		local: local, remote: clientIndex, peer: peer,
		send: send, recv: recv, link: link,
		timers: s.cfg.Timers, queue: s.cfg.QueueSize, now: s.cfg.Now,
		pad: s.cfg.Pad, mask: s.mask,
	})
	sess.onClose = append(sess.onClose, func() { s.forget(sess) })
	sess.onRetire = func(idx uint32) { s.forgetIndex(idx, sess) }

	s.mu.Lock()
	old := s.byPeer[peer]
	s.byIndex[local] = sess
	s.byPeer[peer] = sess
	if prev, ok := s.initByPeer[peer]; ok {
		delete(s.initCache, prev)
	}
	key := string(pkt) // copies: pkt is the reader's buffer
	s.initCache[key] = &initReply{
		from: from, resp: append([]byte(nil), msg...), sess: sess, link: link, at: s.cfg.Now(),
	}
	s.initByPeer[peer] = key
	s.mu.Unlock()
	if old != nil {
		old.closeLocal(ErrReplaced)
	}

	if err := link.WritePacket(ctx, msg); err != nil {
		sess.closeLocal(err)
		return
	}
	sess.start()
	s.hsOK.Add(1)
	select {
	case s.accept <- sess:
	default:
		sess.closeLocal(ErrAcceptQueueFull)
	}
}

// attachNext completes a rekey on the node side: it derives the new key pair
// from the (already read) handshake, routes its index to the existing
// session, installs it as that session's next, and answers with a typeResp.
// The existing session keeps running; the old key pair retires after linger.
// local is a freshly reserved index (byIndex[local] == nil).
func (s *Server) attachNext(ctx context.Context, existing *Session, hs *crypto.HandshakeState, clientIndex, local uint32, from netip.AddrPort) {
	var rp [respPayloadSize]byte
	binary.BigEndian.PutUint32(rp[:], local)
	hdr := []byte{typeResp, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(hdr[4:], clientIndex)
	msg, send, recv, err := hs.WriteMessage(hdr, rp[:])
	if err == nil {
		msg, err = s.mask.finishHandshake(msg, s.cfg.Rand)
	}
	if err != nil {
		s.releaseIndex(local)
		return
	}
	kp := newKeypair(local, clientIndex, send, recv)

	// Route the new index to the session and install next before answering,
	// so a data packet on the new key that races the response still lands.
	s.mu.Lock()
	s.byIndex[local] = existing
	s.mu.Unlock()
	existing.beginNextResponder(kp)

	dl, err := transport.NewDatagramLink(s.conn, from, transport.DatagramLinkConfig{MTU: s.cfg.MTU})
	if err != nil {
		existing.abortRekey() // retires kp and frees its index via onRetire
		return
	}
	if err := dl.WritePacket(ctx, msg); err != nil {
		existing.abortRekey()
		return
	}
	s.hsRekey.Add(1)
}

// newIndexLocked reserves a random unused index. s.mu must be held.
func (s *Server) newIndexLocked() (uint32, error) {
	for {
		idx, err := randomIndex(s.cfg.Rand)
		if err != nil {
			return 0, err
		}
		if _, used := s.byIndex[idx]; !used {
			s.byIndex[idx] = nil // reserved; lookups treat nil as unknown
			return idx, nil
		}
	}
}

func (s *Server) releaseIndex(idx uint32) {
	s.mu.Lock()
	if s.byIndex[idx] == nil {
		delete(s.byIndex, idx)
	}
	s.mu.Unlock()
}

func (s *Server) forget(sess *Session) {
	s.mu.Lock()
	for _, idx := range sess.liveIndices() { // current, and any next/linger mid-rekey
		if s.byIndex[idx] == sess {
			delete(s.byIndex, idx)
		}
	}
	if s.byPeer[sess.peer] == sess {
		delete(s.byPeer, sess.peer)
	}
	if key, ok := s.initByPeer[sess.peer]; ok && s.initCache[key].sess == sess {
		delete(s.initCache, key)
		delete(s.initByPeer, sess.peer)
	}
	s.mu.Unlock()
}

// initReplyTTL bounds how long a cached init response is resent. It covers
// a client's whole handshake (default timeout 10s) with margin; after that
// a copy of the init is treated as the replay it is.
const initReplyTTL = 15 * time.Second

// initReply is the response sent for one init, kept for retransmissions.
type initReply struct {
	from netip.AddrPort
	resp []byte
	sess *Session
	link transport.Link
	at   time.Time
}

// cachedReply returns the cached response for a byte-identical copy of an
// init that was already answered, or nil. It is only resent to the address
// the original came from, while the session it created is still active and
// within initReplyTTL: a copy from anywhere else, or later, falls through
// to the normal path, where the timestamp check rejects it as a replay. The
// response is no larger than the init, so resending it amplifies nothing.
func (s *Server) cachedReply(pkt []byte, from netip.AddrPort) *initReply {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.initCache[string(pkt)] // no allocation for a map lookup
	if r == nil || r.from != from || r.sess.State() != StateActive ||
		s.cfg.Now().Sub(r.at) > initReplyTTL {
		return nil
	}
	return r
}

// forgetIndex frees one of a session's receive indexes (a retired key pair),
// leaving the session's other indexes in place.
func (s *Server) forgetIndex(idx uint32, sess *Session) {
	s.mu.Lock()
	if s.byIndex[idx] == sess {
		delete(s.byIndex, idx)
	}
	s.mu.Unlock()
}

// Accept returns the next established session.
func (s *Server) Accept(ctx context.Context) (*Session, error) {
	select {
	case sess := <-s.accept:
		return sess, nil
	case <-s.done:
		return nil, ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// SessionCount is the number of active sessions.
func (s *Server) SessionCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byPeer)
}

// Close closes the socket and all sessions.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.done)
		err = s.conn.Close()
		s.mu.Lock()
		all := make([]*Session, 0, len(s.byPeer))
		for _, sess := range s.byPeer {
			all = append(all, sess)
		}
		s.mu.Unlock()
		for _, sess := range all {
			sess.closeLocal(ErrClosed)
		}
	})
	return err
}
