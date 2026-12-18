// Package transport moves encrypted Marevo packets between two endpoints.
// It knows nothing about keys or frames: a packet is an opaque byte slice
// produced by the session layer.
//
// Two kinds of carriers exist: datagram (UDP: unreliable, unordered,
// packet boundaries preserved) and stream (TCP, HTTP/2: reliable, ordered,
// no boundaries). Link hides the difference so session and obfs work with
// one interface.
package transport

import (
	"context"
	"errors"
	"io"
	"net/netip"
)

const (
	// MaxPacketSize is the largest packet any link carries (Noise limit).
	MaxPacketSize = 65535
	// DefaultDatagramPayload is a safe UDP payload for typical paths:
	// 1500 (Ethernet) - 40 (IPv6) - 8 (UDP) - 52 slack for PPPoE, tunnels.
	// PMTUD may raise or lower it later.
	DefaultDatagramPayload = 1400
)

var (
	ErrClosed         = errors.New("transport: link closed")
	ErrPacketTooLarge = errors.New("transport: packet exceeds link MTU")
	ErrEmptyPacket    = errors.New("transport: empty packet")
)

// LinkProps describes what the carrier guarantees. The session layer uses
// it to pick explicit nonces + replay window (unreliable) or implicit
// counters (reliable and ordered).
type LinkProps struct {
	Reliable bool
	Ordered  bool
	// MTU is the largest packet WritePacket accepts.
	MTU int
	// HeaderOverhead is how many bytes of network headers below the marevo
	// packet each packet carries on the wire (UDP+IPv4 = 28, UDP+IPv6 = 48),
	// so size padding can aim at a target IP-packet length. 0 for stream
	// links, where marevo packets are not 1:1 with IP packets.
	HeaderOverhead int
}

// UDP/IP header sizes for HeaderOverhead.
const (
	UDPHeader  = 8
	IPv4Header = 20
	IPv6Header = 40
)

// Link carries whole packets in both directions. This is the FrameLink of
// ТЗ §4.3; it carries encrypted packets (one or more frames each), hence
// the method names.
//
// ReadPacket may be called from one goroutine at a time; WritePacket is
// safe for concurrent use.
type Link interface {
	// WritePacket sends one packet. The slice may be reused after return.
	WritePacket(ctx context.Context, p []byte) error
	// WritePackets sends several packets with as few system calls as the
	// carrier allows (sendmmsg, UDP GSO, one Write on a stream).
	WritePackets(ctx context.Context, ps [][]byte) error
	// ReadPacket returns the next packet. The returned slice is valid only
	// until the next ReadPacket or ReadPackets call.
	ReadPacket(ctx context.Context) ([]byte, error)
	// ReadPackets blocks for at least one packet and returns all that are
	// ready. The slices are valid until the next read call.
	ReadPackets(ctx context.Context) ([][]byte, error)
	Props() LinkProps
	io.Closer
}

// PacketConn is a datagram socket that talks to many peers. Servers read
// from it and route packets by session id, not by address, so a client can
// change its address (roaming) without a new handshake.
type PacketConn interface {
	ReadFrom(ctx context.Context, buf []byte) (n int, from netip.AddrPort, err error)
	WriteTo(ctx context.Context, p []byte, to netip.AddrPort) error
	// ReadBatch and WriteBatch move many datagrams per system call; see
	// UDPConn for the slice lifetime rules.
	ReadBatch(ctx context.Context) ([]Datagram, error)
	WriteBatch(ctx context.Context, dgs []Datagram) error
	LocalAddr() netip.AddrPort
	io.Closer
}

// StreamTransport opens and accepts reliable byte streams (TCP, HTTP/2).
// Each stream becomes a Link through NewStreamLink.
type StreamTransport interface {
	Open(ctx context.Context) (io.ReadWriteCloser, error)
	Accept(ctx context.Context) (io.ReadWriteCloser, error)
	io.Closer
}

// CoverSource builds one sealed cover packet: an ordinary data packet that
// carries only padding, indistinguishable from data on the wire. It returns
// an error once the session that provides it is closed.
type CoverSource func() ([]byte, error)

// CoverSink is implemented by Link wrappers that can send cover packets
// (the obfs timing shaper fills gaps with them). A wrapper sits below the
// encryption and cannot build such packets itself, so the session that owns
// the link hands it a source when it starts and SetCover(nil) when it
// closes. SetCover must not block.
type CoverSink interface {
	SetCover(CoverSource)
}
