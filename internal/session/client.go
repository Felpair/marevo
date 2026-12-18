package session

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"time"

	"github.com/Felpair/marevo/internal/crypto"
	"github.com/Felpair/marevo/internal/transport"
)

// ClientConfig configures Dial.
type ClientConfig struct {
	Static       crypto.KeyPair
	ServerStatic []byte // the server's public key, known in advance (IK)

	// HandshakeTimeout bounds the whole handshake. Default 10s.
	HandshakeTimeout time.Duration
	// RetryInterval: on unreliable links, if no response arrives within
	// this time, the same message 1 is sent again. The copy is
	// byte-identical, so a response to any copy completes the handshake
	// (the server answers repeats from a cache, without a DH and without
	// opening a new session); a response slower than the interval is no
	// longer lost. The interval stays fixed rather than backing off: repeats
	// are cheap for the server, and on a lossy link every attempt within
	// HandshakeTimeout counts. Default 1s.
	RetryInterval time.Duration

	Timers    Timers
	QueueSize int
	Now       func() time.Time // default time.Now
	Rand      io.Reader        // default crypto/rand

	// Pad, if set, enables per-datagram size padding on the send path
	// (see PadFunc). nil = off.
	Pad PadFunc

	// Rekey triggers (client-driven, REKEY-SPEC.md §4). The client starts a
	// rekey once the current key is RekeyAfter old (plus up to RekeyJitter of
	// randomness, so peers desync) or RekeyAfterBytes have been sent on it.
	// Both default off (0): rekey is opt-in until configured. RekeyLinger is
	// how long the old key keeps receiving after the switch (default 5s);
	// RekeyBackoff is the base wait after a failed attempt (default 5s).
	RekeyAfter      time.Duration
	RekeyJitter     time.Duration
	RekeyAfterBytes uint64
	RekeyLinger     time.Duration
	RekeyBackoff    time.Duration
}

// rekeyEnabled reports whether any rekey trigger is configured.
func (c *ClientConfig) rekeyEnabled() bool {
	return c.RekeyAfter > 0 || c.RekeyAfterBytes > 0
}

func (c *ClientConfig) defaults() {
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = 10 * time.Second
	}
	if c.RetryInterval <= 0 {
		c.RetryInterval = time.Second
	}
	if c.Now == nil {
		c.Now = time.Now
	}
}

// Dial runs the handshake over link and returns an active session.
// Dial takes ownership of link: it is closed on failure and when the
// session closes.
func Dial(ctx context.Context, link transport.Link, cfg ClientConfig) (*Session, error) {
	cfg.defaults()
	hctx, cancel := context.WithTimeout(ctx, cfg.HandshakeTimeout)
	defer cancel()
	// Stream links do not observe ctx while blocked in Read: closing the
	// link is what unblocks them on timeout.
	stop := context.AfterFunc(hctx, func() { _ = link.Close() })

	retry := cfg.RetryInterval
	if link.Props().Reliable {
		retry = cfg.HandshakeTimeout // no point resending over a reliable link
	}

	fail := func(err error) (*Session, error) {
		stop()
		_ = link.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if hctx.Err() != nil {
			return nil, ErrHandshakeTimeout
		}
		return nil, err
	}

	mask := newHeaderMask(cfg.ServerStatic)
	var (
		local uint32
		hs    *crypto.HandshakeState
		msg   []byte
	)
	for hctx.Err() == nil {
		if hs == nil {
			// A new attempt: fresh index, ephemeral and timestamp. Repeats
			// below resend this exact message rather than starting over, so
			// a slow response to an earlier copy is still the right one.
			var err error
			if local, err = randomIndex(cfg.Rand); err != nil {
				return fail(err)
			}
			hs, err = crypto.NewHandshake(crypto.Config{
				Initiator:    true,
				Prologue:     prologue,
				Static:       cfg.Static,
				RemoteStatic: cfg.ServerStatic,
				Rand:         cfg.Rand,
			})
			if err != nil {
				return fail(err)
			}
			var payload [initPayloadSize]byte
			binary.BigEndian.PutUint64(payload[:8], uint64(cfg.Now().UnixNano()))
			binary.BigEndian.PutUint32(payload[8:], local)
			if msg, _, _, err = hs.WriteMessage([]byte{typeInit, 0, 0, 0}, payload[:]); err != nil {
				return fail(err)
			}
			if msg, err = mask.finishHandshake(msg, cfg.Rand); err != nil {
				return fail(err)
			}
		}
		if err := link.WritePacket(hctx, msg); err != nil {
			if hctx.Err() != nil {
				break
			}
			return fail(err)
		}

		actx, acancel := context.WithTimeout(hctx, retry)
		remote, send, recv, err := awaitResponse(actx, link, mask, hs, local)
		acancel()
		if err != nil {
			if errors.Is(err, errBadResponse) {
				// The handshake state has absorbed a bad message; it cannot
				// read the real one any more. Start a fresh attempt.
				hs = nil
			}
			continue
		}
		if !stop() {
			break // the timeout fired and closed the link meanwhile
		}

		var peer PeerKey
		copy(peer[:], cfg.ServerStatic)
		s := newSession(sessionParams{
			local: local, remote: remote, peer: peer,
			send: send, recv: recv,
			link: link, ownsLink: true,
			timers: cfg.Timers, queue: cfg.QueueSize, now: cfg.Now,
			pad: cfg.Pad, rekeyLinger: cfg.RekeyLinger, mask: mask,
		})
		if cfg.rekeyEnabled() {
			s.attachClientRekey(cfg)
		}
		go s.linkReadLoop()
		s.start()
		return s, nil
	}
	return fail(ErrHandshakeTimeout)
}

var errBadResponse = errors.New("session: bad handshake response")

func awaitResponse(ctx context.Context, link transport.Link, mask *headerMask, hs *crypto.HandshakeState, local uint32) (uint32, *crypto.CipherState, *crypto.CipherState, error) {
	for {
		pkt, err := link.ReadPacket(ctx)
		if err != nil {
			return 0, nil, nil, err
		}
		if !mask.unmask(pkt) {
			continue // noise
		}
		body := handshakeBody(pkt, typeResp, respSize)
		if body == nil || binary.BigEndian.Uint32(body[4:8]) != local {
			continue // stale response to an earlier attempt, or noise
		}
		payload, send, recv, err := hs.ReadMessage(nil, body[respHeaderSize:])
		if err != nil || len(payload) != respPayloadSize {
			return 0, nil, nil, errBadResponse
		}
		remote := binary.BigEndian.Uint32(payload)
		if remote == 0 {
			return 0, nil, nil, errBadResponse
		}
		return remote, send, recv, nil
	}
}

// linkReadLoop reads packets from the session's own Link and dispatches
// data packets addressed to this session. Used by both the client (Dial)
// and the stream responder (Respond); the UDP server demuxes separately.
func (s *Session) linkReadLoop() {
	var rb rxBatcher
	for {
		pkts, err := s.link.ReadPackets(context.Background())
		if err != nil {
			s.closeLocal(err)
			return
		}
		for _, pkt := range pkts {
			if !s.mask.unmask(pkt) {
				continue
			}
			switch {
			case packetType(pkt) == typeData && len(pkt) >= dataHeaderSize &&
				s.findKeypair(binary.BigEndian.Uint32(pkt[4:8])) != nil:
				rb.add(s, pkt, netipZero)
			case packetType(pkt) == typeResp && s.clientRekey != nil:
				// Response to an in-flight client-driven rekey handshake.
				s.onRekeyResp(pkt)
			}
		}
		rb.run()
	}
}
