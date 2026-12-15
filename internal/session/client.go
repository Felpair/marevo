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
	// RetryInterval: on unreliable links a fresh message 1 is sent this
	// often until a response arrives. Default 1s.
	RetryInterval time.Duration

	Timers    Timers
	QueueSize int
	Now       func() time.Time // default time.Now
	Rand      io.Reader        // default crypto/rand

	// Pad, if set, enables per-datagram size padding on the send path:
	// it maps a packet's plaintext length to a target length. nil = off.
	Pad func(ptLen int) int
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

	for hctx.Err() == nil {
		local, err := randomIndex(cfg.Rand)
		if err != nil {
			return fail(err)
		}
		hs, err := crypto.NewHandshake(crypto.Config{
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

		msg, _, _, err := hs.WriteMessage([]byte{typeInit, 0, 0, 0}, payload[:])
		if err != nil {
			return fail(err)
		}
		if err := link.WritePacket(hctx, msg); err != nil {
			if hctx.Err() != nil {
				break
			}
			return fail(err)
		}

		actx, acancel := context.WithTimeout(hctx, retry)
		remote, send, recv, err := awaitResponse(actx, link, hs, local)
		acancel()
		if err != nil {
			continue // timeout or bad response: try again with a fresh handshake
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
			pad: cfg.Pad,
		})
		go s.linkReadLoop()
		s.start()
		return s, nil
	}
	return fail(ErrHandshakeTimeout)
}

var errBadResponse = errors.New("session: bad handshake response")

func awaitResponse(ctx context.Context, link transport.Link, hs *crypto.HandshakeState, local uint32) (uint32, *crypto.CipherState, *crypto.CipherState, error) {
	for {
		pkt, err := link.ReadPacket(ctx)
		if err != nil {
			return 0, nil, nil, err
		}
		if len(pkt) != respSize || packetType(pkt) != typeResp ||
			binary.BigEndian.Uint32(pkt[4:8]) != local {
			continue // stale response to an earlier attempt, or noise
		}
		payload, send, recv, err := hs.ReadMessage(nil, pkt[respHeaderSize:])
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
			if packetType(pkt) == typeData && len(pkt) >= dataHeaderSize &&
				s.findKeypair(binary.BigEndian.Uint32(pkt[4:8])) != nil {
				rb.add(s, pkt, netipZero)
			}
		}
		rb.run()
	}
}
