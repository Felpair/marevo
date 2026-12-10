package transport

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// DatagramLink is a Link to one peer over a shared PacketConn.
//
// It is used on the client, which owns the socket. On the server one socket
// serves all clients, so the session layer reads the PacketConn itself and
// writes through per-peer DatagramLinks created with Owned=false.
type DatagramLink struct {
	conn   PacketConn
	remote atomic.Pointer[netip.AddrPort]
	mtu    int
	owned  bool
	buf    []byte
	closed atomic.Bool
}

// DatagramLinkConfig configures NewDatagramLink.
type DatagramLinkConfig struct {
	// MTU is the largest packet; 0 means DefaultDatagramPayload.
	MTU int
	// Owned: Close also closes the PacketConn, and ReadPacket is allowed.
	Owned bool
}

func NewDatagramLink(conn PacketConn, remote netip.AddrPort, cfg DatagramLinkConfig) (*DatagramLink, error) {
	if !remote.IsValid() {
		return nil, fmt.Errorf("transport: invalid remote address %v", remote)
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = DefaultDatagramPayload
	}
	if mtu < 576-48 || mtu > MaxPacketSize {
		return nil, fmt.Errorf("transport: MTU %d out of range", mtu)
	}
	l := &DatagramLink{conn: conn, mtu: mtu, owned: cfg.Owned}
	l.remote.Store(&remote)
	if cfg.Owned {
		l.buf = make([]byte, MaxPacketSize)
	}
	return l, nil
}

// DialUDP opens an ephemeral UDP socket and returns an owning link to server.
func DialUDP(server string, cfg DatagramLinkConfig) (*DatagramLink, error) {
	remote, err := netip.ParseAddrPort(server)
	if err != nil {
		return nil, err
	}
	conn, err := ListenUDP(":0")
	if err != nil {
		return nil, err
	}
	cfg.Owned = true
	l, err := NewDatagramLink(conn, remote, cfg)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return l, nil
}

func (l *DatagramLink) Props() LinkProps { return LinkProps{MTU: l.mtu} }

// Remote is the current peer address.
func (l *DatagramLink) Remote() netip.AddrPort { return *l.remote.Load() }

// SetRemote switches the peer address. The session layer calls it after an
// authenticated packet arrives from a new address (roaming).
func (l *DatagramLink) SetRemote(a netip.AddrPort) { l.remote.Store(&a) }

func (l *DatagramLink) WritePacket(ctx context.Context, p []byte) error {
	if l.closed.Load() {
		return ErrClosed
	}
	if len(p) > l.mtu {
		return ErrPacketTooLarge
	}
	return l.conn.WriteTo(ctx, p, l.Remote())
}

// ReadPacket returns the next datagram from the current remote address.
// Datagrams from other addresses are dropped here; roaming is decided by
// the session layer, which reads the PacketConn directly on the server.
func (l *DatagramLink) ReadPacket(ctx context.Context) ([]byte, error) {
	if !l.owned {
		return nil, errors.New("transport: ReadPacket on a non-owning link")
	}
	for {
		if l.closed.Load() {
			return nil, ErrClosed
		}
		n, from, err := l.conn.ReadFrom(ctx, l.buf)
		if err != nil {
			return nil, err
		}
		if from == l.Remote() {
			return l.buf[:n], nil
		}
	}
}

func (l *DatagramLink) Close() error {
	if l.closed.Swap(true) || !l.owned {
		return nil
	}
	return l.conn.Close()
}

// StreamLink carries packets over a byte stream, each prefixed with its
// length as a 2-byte big-endian integer.
type StreamLink struct {
	rwc    io.ReadWriteCloser
	r      *bufio.Reader
	buf    []byte
	wmu    sync.Mutex
	wbuf   []byte
	closed atomic.Bool
}

const streamHeader = 2

func NewStreamLink(rwc io.ReadWriteCloser) *StreamLink {
	return &StreamLink{
		rwc:  rwc,
		r:    bufio.NewReaderSize(rwc, 64<<10),
		buf:  make([]byte, MaxPacketSize),
		wbuf: make([]byte, 0, streamHeader+MaxPacketSize),
	}
}

func (l *StreamLink) Props() LinkProps {
	return LinkProps{Reliable: true, Ordered: true, MTU: MaxPacketSize}
}

// WritePacket writes header and packet with one Write call so concurrent
// writers never interleave. If the stream supports deadlines (net.Conn),
// ctx cancellation aborts a blocked Write; the link is then closed, since
// half a packet may already be on the wire.
func (l *StreamLink) WritePacket(ctx context.Context, p []byte) error {
	switch {
	case len(p) == 0:
		return ErrEmptyPacket
	case len(p) > MaxPacketSize:
		return ErrPacketTooLarge
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	l.wmu.Lock()
	defer l.wmu.Unlock()
	if l.closed.Load() {
		return ErrClosed
	}
	l.wbuf = binary.BigEndian.AppendUint16(l.wbuf[:0], uint16(len(p)))
	l.wbuf = append(l.wbuf, p...)
	if d, ok := l.rwc.(interface{ SetWriteDeadline(time.Time) error }); ok {
		defer unblockOnDone(ctx, d.SetWriteDeadline)()
	}
	_, err := l.rwc.Write(l.wbuf)
	return l.ctxErr(ctx, err)
}

// ReadPacket reads the next length-prefixed packet. A stream that ends in
// the middle of a packet yields io.ErrUnexpectedEOF; a clean end yields io.EOF.
// With deadline support, ctx cancellation aborts a blocked read and closes
// the link (the stream position is no longer known); without it, ctx is
// checked between packets only.
func (l *StreamLink) ReadPacket(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if d, ok := l.rwc.(interface{ SetReadDeadline(time.Time) error }); ok {
		defer unblockOnDone(ctx, d.SetReadDeadline)()
	}
	var h [streamHeader]byte
	if _, err := io.ReadFull(l.r, h[:]); err != nil {
		return nil, l.ctxErr(ctx, err)
	}
	n := int(binary.BigEndian.Uint16(h[:]))
	if n == 0 {
		return nil, ErrEmptyPacket
	}
	if _, err := io.ReadFull(l.r, l.buf[:n]); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return nil, l.ctxErr(ctx, err)
	}
	return l.buf[:n], nil
}

func (l *StreamLink) Close() error {
	if l.closed.Swap(true) {
		return nil
	}
	return l.rwc.Close()
}

func (l *StreamLink) mapErr(err error) error {
	if err != nil && l.closed.Load() {
		return ErrClosed
	}
	return err
}

// ctxErr maps an I/O error. A deadline hit because ctx ended leaves the
// stream in an unknown position, so the link is closed.
func (l *StreamLink) ctxErr(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	if cerr := deadlineCause(ctx, err); cerr != nil {
		_ = l.Close()
		return cerr
	}
	return l.mapErr(err)
}
