package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// UDPConn is a PacketConn over a UDP socket.
type UDPConn struct {
	conn   *net.UDPConn
	closed atomic.Bool
	rmu    sync.Mutex // one reader at a time: read deadlines are per socket
}

// ListenUDP opens a UDP socket on addr, e.g. ":51820" or "[::]:443".
func ListenUDP(addr string) (*UDPConn, error) {
	ua, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	c, err := net.ListenUDP("udp", ua)
	if err != nil {
		return nil, err
	}
	return &UDPConn{conn: c}, nil
}

func (u *UDPConn) LocalAddr() netip.AddrPort {
	return u.conn.LocalAddr().(*net.UDPAddr).AddrPort()
}

// ReadFrom blocks until a datagram arrives, ctx is done or the socket closes.
// Empty datagrams are skipped.
func (u *UDPConn) ReadFrom(ctx context.Context, buf []byte) (int, netip.AddrPort, error) {
	u.rmu.Lock()
	defer u.rmu.Unlock()
	stop := unblockOnDone(ctx, u.conn.SetReadDeadline)
	defer stop()
	for {
		n, from, err := u.conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return 0, netip.AddrPort{}, u.mapErr(ctx, err)
		}
		if n == 0 {
			continue
		}
		// A dual-stack socket reports IPv4 peers as ::ffff:a.b.c.d;
		// unmap so addresses compare equal to plain IPv4.
		return n, netip.AddrPortFrom(from.Addr().Unmap(), from.Port()), nil
	}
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
// after the blocking call; it also clears the deadline.
func unblockOnDone(ctx context.Context, setDeadline func(time.Time) error) func() {
	if ctx.Done() == nil {
		return func() {} // context.Background: nothing to watch
	}
	if d, ok := ctx.Deadline(); ok {
		_ = setDeadline(d)
	}
	stop := context.AfterFunc(ctx, func() { _ = setDeadline(time.Unix(1, 0)) })
	return func() {
		stop()
		_ = setDeadline(time.Time{})
	}
}
