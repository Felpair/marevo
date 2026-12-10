package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Datagram is one UDP datagram with its peer address.
type Datagram struct {
	Data []byte
	Addr netip.AddrPort
}

// UDPOptions control how many datagrams move per system call.
//
// Batch > 1 uses recvmmsg/sendmmsg: up to Batch datagrams per call instead
// of one. GSO (UDP_SEGMENT) hands the kernel one buffer with many equal-
// sized datagrams for the same peer, which it splits itself; GRO (UDP_GRO)
// lets the kernel deliver several datagrams of one flow as one buffer.
// GSO and GRO need Batch > 1. All three are switched off automatically
// where the kernel or platform lacks them; Options reports what is in use.
type UDPOptions struct {
	Batch int
	GSO   bool
	GRO   bool
}

// DefaultBatch is the number of datagrams moved per system call.
const DefaultBatch = 32

// DefaultUDPOptions turns everything on.
func DefaultUDPOptions() UDPOptions { return UDPOptions{Batch: DefaultBatch, GSO: true, GRO: true} }

func (o UDPOptions) String() string {
	return fmt.Sprintf("batch=%d gso=%t gro=%t", o.Batch, o.GSO, o.GRO)
}

// UDPConn is a PacketConn over a UDP socket.
type UDPConn struct {
	conn   *net.UDPConn
	raw    syscall.RawConn
	closed atomic.Bool
	opts   UDPOptions  // what is actually in use
	b      *batchState // nil: one datagram per system call

	rmu       sync.Mutex // one reader at a time: read deadlines are per socket
	pending   []Datagram // read but not yet returned by ReadFrom
	single    []byte
	singleOut [1]Datagram

	wmu sync.Mutex // batch writes share scratch buffers

	coalesced atomic.Uint64 // GRO buffers that held more than one datagram
}

// ListenUDP opens a UDP socket on addr, e.g. ":51820", with default options.
func ListenUDP(addr string) (*UDPConn, error) { return ListenUDPWith(addr, DefaultUDPOptions()) }

// ListenUDPWith opens a UDP socket with the given batching options.
func ListenUDPWith(addr string, opts UDPOptions) (*UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	setSocketBuffers(c, SocketBufferSize)
	raw, err := c.SyscallConn()
	if err != nil {
		c.Close()
		return nil, err
	}
	u := &UDPConn{conn: c, raw: raw}
	if opts.Batch <= 1 {
		opts = UDPOptions{Batch: 1}
	} else {
		u.b, opts = newBatchState(raw, opts)
	}
	u.opts = opts
	if u.b == nil {
		u.single = make([]byte, MaxPacketSize)
	}
	return u, nil
}

// SocketBufferSize is the requested UDP send and receive buffer. The
// default (~200 KB) overflows at a few hundred Mbit/s: one reader goroutine
// cannot drain a burst fast enough and the kernel drops datagrams, which
// TCP inside the tunnel sees as heavy loss. 4 MB absorbs bursts without
// adding much standing delay.
const SocketBufferSize = 4 << 20

// Buffers reports the receive and send buffer sizes the kernel granted.
func (u *UDPConn) Buffers() (rcv, snd int) { return socketBuffers(u.conn) }

// Options reports the batching features in use (after the kernel check).
func (u *UDPConn) Options() UDPOptions {
	o := u.opts
	if u.b != nil {
		o.GSO = u.b.gsoOn()
	}
	return o
}

// Coalesced counts received GRO buffers that carried several datagrams.
func (u *UDPConn) Coalesced() uint64 { return u.coalesced.Load() }

func (u *UDPConn) LocalAddr() netip.AddrPort {
	return u.conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

// ReadFrom returns the next datagram, copied into buf. With batching it
// serves datagrams from the last batch before reading a new one, so it can
// be mixed freely with ReadBatch. Empty datagrams are skipped.
func (u *UDPConn) ReadFrom(ctx context.Context, buf []byte) (int, netip.AddrPort, error) {
	u.rmu.Lock()
	defer u.rmu.Unlock()
	if len(u.pending) == 0 {
		dgs, err := u.readLocked(ctx)
		if err != nil {
			return 0, netip.AddrPort{}, err
		}
		u.pending = dgs
	}
	d := u.pending[0]
	u.pending = u.pending[1:]
	return copy(buf, d.Data), d.Addr, nil
}

// ReadBatch blocks until at least one datagram arrives and returns every
// datagram that is ready, up to the batch size (more with GRO, which may
// pack several into one receive). The Data slices stay valid until the
// next ReadBatch or ReadFrom.
func (u *UDPConn) ReadBatch(ctx context.Context) ([]Datagram, error) {
	u.rmu.Lock()
	defer u.rmu.Unlock()
	if len(u.pending) > 0 {
		dgs := u.pending
		u.pending = nil
		return dgs, nil
	}
	return u.readLocked(ctx)
}

func (u *UDPConn) readLocked(ctx context.Context) ([]Datagram, error) {
	stop := unblockOnDone(ctx, u.conn.SetReadDeadline)
	defer stop()
	for {
		var dgs []Datagram
		var err error
		if u.b != nil {
			dgs, err = u.b.read(u.raw, &u.coalesced)
		} else {
			dgs, err = u.readOne()
		}
		if err != nil {
			return nil, u.mapErr(ctx, err)
		}
		if len(dgs) > 0 {
			return dgs, nil
		}
	}
}

func (u *UDPConn) readOne() ([]Datagram, error) {
	n, from, err := u.conn.ReadFromUDPAddrPort(u.single)
	if err != nil {
		return nil, err
	}
	if n == 0 {
		return nil, nil
	}
	// A dual-stack socket reports IPv4 peers as ::ffff:a.b.c.d;
	// unmap so addresses compare equal to plain IPv4.
	u.singleOut[0] = Datagram{Data: u.single[:n], Addr: netip.AddrPortFrom(from.Addr().Unmap(), from.Port())}
	return u.singleOut[:], nil
}

// WriteTo sends one datagram. Size limits are enforced by the link above.
func (u *UDPConn) WriteTo(ctx context.Context, p []byte, to netip.AddrPort) error {
	if len(p) == 0 {
		return ErrEmptyPacket
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err := u.conn.WriteToUDPAddrPort(p, to)
	return u.mapErr(ctx, err)
}

// WriteBatch sends all datagrams, using as few system calls as the
// options allow. Context cancellation is checked before sending only.
func (u *UDPConn) WriteBatch(ctx context.Context, dgs []Datagram) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	for i := range dgs {
		if len(dgs[i].Data) == 0 {
			return ErrEmptyPacket
		}
	}
	if u.b == nil || len(dgs) == 1 {
		for _, d := range dgs {
			if err := u.WriteTo(ctx, d.Data, d.Addr); err != nil {
				return err
			}
		}
		return nil
	}
	u.wmu.Lock()
	defer u.wmu.Unlock()
	return u.mapErr(ctx, u.b.write(u.raw, dgs))
}

func (u *UDPConn) Close() error {
	if u.closed.Swap(true) {
		return nil
	}
	return u.conn.Close()
}

func (u *UDPConn) mapErr(ctx context.Context, err error) error {
	switch {
	case err == nil:
		return nil
	case u.closed.Load() || errors.Is(err, net.ErrClosed):
		return ErrClosed
	}
	if cerr := deadlineCause(ctx, err); cerr != nil {
		return cerr
	}
	return err
}

// deadlineCause returns the context error if err is a socket deadline hit
// caused by ctx. The socket timer may fire a moment before ctx's own timer,
// so a passed ctx deadline counts even while ctx.Err() is still nil.
func deadlineCause(ctx context.Context, err error) error {
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		return nil
	}
	if cerr := ctx.Err(); cerr != nil {
		return cerr
	}
	if d, ok := ctx.Deadline(); ok && !time.Now().Before(d) {
		return context.DeadlineExceeded
	}
	return nil
}

// unblockOnDone makes a blocking socket call return when ctx is done by
// moving the deadline into the past. The returned func must be called
// after the blocking call; it clears the deadline. If the cancellation
// callback already started, it waits for it to finish first: otherwise the
// callback could set a past deadline after we cleared it, and the next,
// unrelated read on the socket would fail at once with a timeout.
func unblockOnDone(ctx context.Context, setDeadline func(time.Time) error) func() {
	if ctx.Done() == nil {
		return func() {} // context.Background: nothing to watch
	}
	if d, ok := ctx.Deadline(); ok {
		_ = setDeadline(d)
	}
	fired := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		_ = setDeadline(time.Unix(1, 0))
		close(fired)
	})
	return func() {
		if !stop() {
			<-fired
		}
		_ = setDeadline(time.Time{})
	}
}
