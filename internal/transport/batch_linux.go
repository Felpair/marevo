//go:build linux && (amd64 || arm64)

package transport

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// mmsghdr is struct mmsghdr on 64-bit Linux: msghdr + received length.
type mmsghdr struct {
	Hdr unix.Msghdr
	Len uint32
	_   [4]byte
}

const (
	// Kernel limits for UDP GSO: at most 64 segments, and the whole buffer
	// must fit into one IP packet's 16-bit length.
	gsoMaxSegments = 64
	gsoMaxBytes    = 65000
	// Space for one control message carrying an int (UDP_GRO segment size).
	groOOBSize = unix.SizeofCmsghdr + 8
)

var ne = binary.NativeEndian

type batchState struct {
	v6  bool        // socket family: AF_INET6 sockets need v4-mapped addresses
	gso atomic.Bool // can be switched off at runtime if the kernel refuses
	gro bool

	rhdrs  []mmsghdr
	riov   []unix.Iovec
	rbufs  [][]byte
	rnames []unix.RawSockaddrAny
	roob   [][]byte
	out    []Datagram

	whdrs  []mmsghdr
	wiov   []unix.Iovec
	wnames []unix.RawSockaddrAny
	wgso   []byte
	woob   []byte
	single []Datagram
}

func newBatchState(raw syscall.RawConn, opts UDPOptions) (*batchState, UDPOptions) {
	b := &batchState{}
	var sockErr error
	_ = raw.Control(func(fd uintptr) {
		sa, err := unix.Getsockname(int(fd))
		if err != nil {
			sockErr = err
			return
		}
		_, b.v6 = sa.(*unix.SockaddrInet6)
		if opts.GSO && unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_SEGMENT, 0) != nil {
			opts.GSO = false
		}
		if opts.GRO && unix.SetsockoptInt(int(fd), unix.IPPROTO_UDP, unix.UDP_GRO, 1) != nil {
			opts.GRO = false
		}
	})
	if sockErr != nil {
		return nil, UDPOptions{Batch: 1}
	}
	b.gso.Store(opts.GSO)
	b.gro = opts.GRO

	n := opts.Batch
	b.rhdrs = make([]mmsghdr, n)
	b.riov = make([]unix.Iovec, n)
	b.rbufs = make([][]byte, n)
	b.rnames = make([]unix.RawSockaddrAny, n)
	b.roob = make([][]byte, n)
	b.out = make([]Datagram, 0, n*4)
	for i := 0; i < n; i++ {
		b.rbufs[i] = make([]byte, MaxPacketSize)
		b.riov[i].Base = &b.rbufs[i][0]
		b.riov[i].SetLen(len(b.rbufs[i]))
		b.rhdrs[i].Hdr.Iov = &b.riov[i]
		b.rhdrs[i].Hdr.SetIovlen(1)
		b.rhdrs[i].Hdr.Name = (*byte)(unsafe.Pointer(&b.rnames[i]))
		if b.gro {
			b.roob[i] = make([]byte, groOOBSize)
			b.rhdrs[i].Hdr.Control = &b.roob[i][0]
		}
	}
	b.whdrs = make([]mmsghdr, n)
	b.wiov = make([]unix.Iovec, n)
	b.wnames = make([]unix.RawSockaddrAny, n)
	b.wgso = make([]byte, 0, gsoMaxBytes)
	b.woob = make([]byte, unix.CmsgSpace(2))
	return b, opts
}

func (b *batchState) gsoOn() bool { return b.gso.Load() }

// read receives up to len(rhdrs) messages with one recvmmsg and splits
// GRO buffers back into datagrams.
func (b *batchState) read(raw syscall.RawConn, coalesced *atomic.Uint64) ([]Datagram, error) {
	for i := range b.rhdrs {
		h := &b.rhdrs[i]
		h.Hdr.Namelen = unix.SizeofSockaddrAny
		h.Hdr.Flags = 0
		h.Len = 0
		if b.gro {
			h.Hdr.SetControllen(len(b.roob[i]))
		}
	}
	var n int
	var serr error
	err := raw.Read(func(fd uintptr) bool {
		n, serr = recvmmsg(int(fd), b.rhdrs)
		return !errors.Is(serr, unix.EAGAIN)
	})
	if err == nil {
		err = serr
	}
	if err != nil {
		return nil, err
	}

	b.out = b.out[:0]
	for i := 0; i < n; i++ {
		h := &b.rhdrs[i]
		size := int(h.Len)
		if size == 0 || h.Hdr.Flags&unix.MSG_TRUNC != 0 {
			continue
		}
		addr := addrFromRaw(&b.rnames[i])
		data := b.rbufs[i][:size]
		seg := size
		if b.gro {
			if g := groSegment(b.roob[i][:h.Hdr.Controllen]); g > 0 && g < size {
				seg = g
				coalesced.Add(1)
			}
		}
		for len(data) > 0 {
			k := min(seg, len(data))
			b.out = append(b.out, Datagram{Data: data[:k:k], Addr: addr})
			data = data[k:]
		}
	}
	return b.out, nil
}

// write sends datagrams. Runs of equal-sized datagrams to one peer (the
// last may be shorter) go out as one GSO buffer; everything else is
// collected and sent with sendmmsg.
func (b *batchState) write(raw syscall.RawConn, dgs []Datagram) error {
	if !b.gso.Load() {
		return b.sendmmsg(raw, dgs)
	}
	start := 0 // first datagram not yet sent
	flush := func(end int) error {
		if end > start {
			if err := b.sendmmsg(raw, dgs[start:end]); err != nil {
				return err
			}
		}
		start = end
		return nil
	}
	for i := 0; i < len(dgs); {
		seg := len(dgs[i].Data)
		j, total := i+1, seg
		for j < len(dgs) && j-i < gsoMaxSegments &&
			dgs[j].Addr == dgs[i].Addr &&
			len(dgs[j-1].Data) == seg && len(dgs[j].Data) <= seg &&
			total+len(dgs[j].Data) <= gsoMaxBytes {
			total += len(dgs[j].Data)
			j++
		}
		if j-i < 2 {
			i = j // a lone datagram: leave it for sendmmsg
			continue
		}
		if err := flush(i); err != nil {
			return err
		}
		err := b.sendGSO(raw, dgs[i:j], seg)
		if errors.Is(err, unix.EIO) || errors.Is(err, unix.EINVAL) {
			// Some drivers and virtual devices refuse GSO with EIO: turn
			// it off for good and resend these datagrams one by one.
			b.gso.Store(false)
			err = b.sendmmsg(raw, dgs[i:j])
		}
		if err != nil {
			return err
		}
		start = j
		i = j
	}
	return flush(len(dgs))
}

func (b *batchState) sendGSO(raw syscall.RawConn, run []Datagram, seg int) error {
	buf := b.wgso[:0]
	for _, d := range run {
		buf = append(buf, d.Data...)
	}
	h := (*unix.Cmsghdr)(unsafe.Pointer(&b.woob[0]))
	h.Level = unix.IPPROTO_UDP
	h.Type = unix.UDP_SEGMENT
	h.SetLen(unix.CmsgLen(2))
	ne.PutUint16(b.woob[unix.CmsgLen(0):], uint16(seg))

	sa, err := b.sockaddr(run[0].Addr)
	if err != nil {
		return err
	}
	var serr error
	werr := raw.Write(func(fd uintptr) bool {
		_, serr = unix.SendmsgN(int(fd), buf, b.woob, sa, 0)
		return !errors.Is(serr, unix.EAGAIN)
	})
	if werr != nil {
		return werr
	}
	return serr
}

func (b *batchState) sendmmsg(raw syscall.RawConn, dgs []Datagram) error {
	for len(dgs) > 0 {
		k := min(len(dgs), len(b.whdrs))
		for i := 0; i < k; i++ {
			h := &b.whdrs[i]
			*h = mmsghdr{}
			b.wiov[i].Base = &dgs[i].Data[0]
			b.wiov[i].SetLen(len(dgs[i].Data))
			h.Hdr.Iov = &b.wiov[i]
			h.Hdr.SetIovlen(1)
			nl, err := b.putRaw(&b.wnames[i], dgs[i].Addr)
			if err != nil {
				return err
			}
			h.Hdr.Name = (*byte)(unsafe.Pointer(&b.wnames[i]))
			h.Hdr.Namelen = nl
		}
		var sent int
		var serr error
		err := raw.Write(func(fd uintptr) bool {
			sent, serr = sendmmsg(int(fd), b.whdrs[:k])
			return !errors.Is(serr, unix.EAGAIN)
		})
		if err == nil {
			err = serr
		}
		if err != nil {
			return err
		}
		if sent == 0 {
			return io.ErrShortWrite
		}
		dgs = dgs[sent:]
	}
	return nil
}

func recvmmsg(fd int, hs []mmsghdr) (int, error) {
	n, _, e := unix.Syscall6(unix.SYS_RECVMMSG, uintptr(fd), uintptr(unsafe.Pointer(&hs[0])), uintptr(len(hs)), 0, 0, 0)
	if e != 0 {
		return 0, e
	}
	return int(n), nil
}

func sendmmsg(fd int, hs []mmsghdr) (int, error) {
	n, _, e := unix.Syscall6(unix.SYS_SENDMMSG, uintptr(fd), uintptr(unsafe.Pointer(&hs[0])), uintptr(len(hs)), 0, 0, 0)
	if e != 0 {
		return 0, e
	}
	return int(n), nil
}

// groSegment finds the UDP_GRO control message and returns the segment
// size, or 0. Parsed by hand to avoid allocating per message.
func groSegment(oob []byte) int {
	for len(oob) >= unix.SizeofCmsghdr {
		h := (*unix.Cmsghdr)(unsafe.Pointer(&oob[0]))
		l := int(h.Len)
		if l < unix.SizeofCmsghdr || l > len(oob) {
			return 0
		}
		if h.Level == unix.IPPROTO_UDP && h.Type == unix.UDP_GRO {
			data := oob[unix.CmsgLen(0):l]
			switch {
			case len(data) >= 4:
				return int(ne.Uint32(data))
			case len(data) >= 2:
				return int(ne.Uint16(data))
			}
			return 0
		}
		next := unix.CmsgSpace(l - unix.CmsgLen(0))
		if next <= 0 || next > len(oob) {
			return 0
		}
		oob = oob[next:]
	}
	return 0
}

func addrFromRaw(sa *unix.RawSockaddrAny) netip.AddrPort {
	switch sa.Addr.Family {
	case unix.AF_INET:
		p := (*unix.RawSockaddrInet4)(unsafe.Pointer(sa))
		port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&p.Port))[:])
		return netip.AddrPortFrom(netip.AddrFrom4(p.Addr), port)
	case unix.AF_INET6:
		p := (*unix.RawSockaddrInet6)(unsafe.Pointer(sa))
		port := binary.BigEndian.Uint16((*[2]byte)(unsafe.Pointer(&p.Port))[:])
		return netip.AddrPortFrom(netip.AddrFrom16(p.Addr).Unmap(), port)
	}
	return netip.AddrPort{}
}

var errFamily = errors.New("transport: address family does not match the socket")

// putRaw writes a into sa in the socket's family and returns its length.
func (b *batchState) putRaw(sa *unix.RawSockaddrAny, a netip.AddrPort) (uint32, error) {
	*sa = unix.RawSockaddrAny{}
	if b.v6 {
		p := (*unix.RawSockaddrInet6)(unsafe.Pointer(sa))
		p.Family = unix.AF_INET6
		binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&p.Port))[:], a.Port())
		p.Addr = a.Addr().As16() // IPv4 becomes ::ffff:a.b.c.d
		return unix.SizeofSockaddrInet6, nil
	}
	ip := a.Addr().Unmap()
	if !ip.Is4() {
		return 0, errFamily
	}
	p := (*unix.RawSockaddrInet4)(unsafe.Pointer(sa))
	p.Family = unix.AF_INET
	binary.BigEndian.PutUint16((*[2]byte)(unsafe.Pointer(&p.Port))[:], a.Port())
	p.Addr = ip.As4()
	return unix.SizeofSockaddrInet4, nil
}

func (b *batchState) sockaddr(a netip.AddrPort) (unix.Sockaddr, error) {
	if b.v6 {
		return &unix.SockaddrInet6{Port: int(a.Port()), Addr: a.Addr().As16()}, nil
	}
	ip := a.Addr().Unmap()
	if !ip.Is4() {
		return nil, errFamily
	}
	return &unix.SockaddrInet4{Port: int(a.Port()), Addr: ip.As4()}, nil
}
