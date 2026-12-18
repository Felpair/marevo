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

// RespondConfig configures the responder side of a handshake over one Link.
//
// Respond is the stream counterpart of the UDP Server: a stream transport
// (HTTP/2) hands one Link per client, so there is no index demultiplexing
// to do and no shared socket — each session owns its Link, exactly like a
// client's. The wire protocol and crypto are identical to the UDP path.
type RespondConfig struct {
	Static       crypto.KeyPair
	Authorize    func(PeerKey) bool // required
	MaxClockSkew time.Duration      // default 120s
	Timers       Timers
	QueueSize    int
	Now          func() time.Time // default time.Now
	Rand         io.Reader        // default crypto/rand

	// Pad, if set, enables per-datagram size padding on the send path
	// (see PadFunc). nil = off.
	Pad PadFunc
}

var (
	ErrNotAuthorized = errors.New("session: client key not authorized")
	ErrClockSkew     = errors.New("session: client clock too far from ours")
	ErrBadInit       = errors.New("session: malformed first handshake message")
)

// Respond runs the responder handshake over link and returns an active
// session. On any error the link is left for the caller to close. Respond
// takes ownership only on success; the session then closes the link.
func Respond(ctx context.Context, link transport.Link, cfg RespondConfig) (*Session, error) {
	if cfg.Authorize == nil {
		return nil, errors.New("session: RespondConfig.Authorize is required")
	}
	if cfg.MaxClockSkew <= 0 {
		cfg.MaxClockSkew = 120 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	pkt, err := link.ReadPacket(ctx)
	if err != nil {
		return nil, err
	}
	mask := newHeaderMask(cfg.Static.Public[:])
	if !mask.unmask(pkt) {
		return nil, ErrBadInit
	}
	body := handshakeBody(pkt, typeInit, initSize)
	if body == nil {
		return nil, ErrBadInit
	}
	hs, err := crypto.NewHandshake(crypto.Config{Prologue: prologue, Static: cfg.Static, Rand: cfg.Rand})
	if err != nil {
		return nil, err
	}
	payload, _, _, err := hs.ReadMessage(nil, body[initHeaderSize:])
	if err != nil || len(payload) != initPayloadSize {
		return nil, ErrBadInit
	}
	var peer PeerKey
	copy(peer[:], hs.PeerStatic())
	if !cfg.Authorize(peer) {
		return nil, ErrNotAuthorized
	}
	ts := int64(binary.BigEndian.Uint64(payload[:8]))
	clientIndex := binary.BigEndian.Uint32(payload[8:])
	if skew := cfg.Now().UnixNano() - ts; skew > int64(cfg.MaxClockSkew) || -skew > int64(cfg.MaxClockSkew) {
		return nil, ErrClockSkew
	}

	local, err := randomIndex(cfg.Rand)
	if err != nil {
		return nil, err
	}
	var rp [respPayloadSize]byte
	binary.BigEndian.PutUint32(rp[:], local)
	hdr := []byte{typeResp, 0, 0, 0, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(hdr[4:], clientIndex)
	msg, send, recv, err := hs.WriteMessage(hdr, rp[:])
	if err == nil {
		msg, err = mask.finishHandshake(msg, cfg.Rand)
	}
	if err != nil {
		return nil, err
	}
	if err := link.WritePacket(ctx, msg); err != nil {
		return nil, err
	}

	s := newSession(sessionParams{
		local: local, remote: clientIndex, peer: peer,
		send: send, recv: recv,
		link: link, ownsLink: true,
		timers: cfg.Timers, queue: cfg.QueueSize, now: cfg.Now,
		pad: cfg.Pad, mask: mask,
	})
	go s.linkReadLoop()
	s.start()
	return s, nil
}
