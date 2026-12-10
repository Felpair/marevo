//go:build linux

package tun

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

const cloneDevice = "/dev/net/tun"

type device struct {
	f    *os.File
	raw  syscall.RawConn
	name string
	mtu  int

	// Offload mode (IFF_VNET_HDR): every packet on the fd carries a
	// virtio header; with tso the kernel may hand over TCP superpackets.
	vnet bool
	tso  bool

	// Read side, used by the single reader.
	rbuf    []byte   // one raw read: virtio header + up to 64 KB packet
	ov      [][]byte // segments that did not fit the caller's buffers
	ovSizes []int
	ovNext  int
	ovCount int

	bad atomic.Uint64 // malformed packets from the kernel, dropped
}

// Open creates the interface, sets its address and MTU and brings it up.
// Requires CAP_NET_ADMIN (run as root or grant the capability).
func Open(cfg Config) (Device, error) {
	if cfg.MTU == 0 {
		cfg.MTU = DefaultMTU
	}
	if cfg.MTU < 576 || cfg.MTU > 65535 {
		return nil, fmt.Errorf("tun: MTU %d out of range", cfg.MTU)
	}
	if !cfg.Addr.IsValid() || !cfg.Addr.Addr().Is4() {
		return nil, fmt.Errorf("tun: need an IPv4 address with prefix, got %v", cfg.Addr)
	}

	fd, err := unix.Open(cloneDevice, unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("tun: open %s: %w", cloneDevice, err)
	}
	ifr, err := unix.NewIfreq(cfg.Name)
	if err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("tun: interface name %q: %w", cfg.Name, err)
	}
	// IFF_TUN: layer 3, raw IP. IFF_NO_PI: no 4-byte packet info prefix.
	// IFF_VNET_HDR: a virtio header before every packet, needed for offloads.
	flags := uint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if cfg.Offload {
		flags |= unix.IFF_VNET_HDR
	}
	ifr.SetUint16(flags)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		if errors.Is(err, unix.EBUSY) {
			return nil, fmt.Errorf("tun: interface %q is already in use: is another marevo-node or marevo-client running? (%w)", cfg.Name, err)
		}
		if errors.Is(err, unix.EPERM) {
			return nil, fmt.Errorf("tun: creating %q needs root or CAP_NET_ADMIN (%w)", cfg.Name, err)
		}
		return nil, fmt.Errorf("tun: TUNSETIFF: %w", err)
	}
	name := ifr.Name()

	// Non-blocking fd: os.File then uses the runtime poller, so Read does
	// not pin an OS thread and Close interrupts a blocked Read.
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	f := os.NewFile(uintptr(fd), cloneDevice)
	raw, err := f.SyscallConn()
	if err != nil {
		f.Close()
		return nil, err
	}
	d := &device{f: f, raw: raw, name: name, mtu: cfg.MTU}
	if cfg.Offload {
		d.vnet = true
		// Checksum offload and TSO: the kernel may skip checksums and send
		// superpackets. If the kernel refuses, packets still carry the
		// header but arrive as ordinary segments.
		d.tso = unix.IoctlSetInt(fd, unix.TUNSETOFFLOAD, unix.TUN_F_CSUM|unix.TUN_F_TSO4|unix.TUN_F_TSO6) == nil
		d.rbuf = make([]byte, virtioHdrLen+65535)
		d.ov = make([][]byte, 64)
		for i := range d.ov {
			d.ov[i] = make([]byte, cfg.MTU+maxHeadLen)
		}
		d.ovSizes = make([]int, len(d.ov))
	}

	if err := configure(name, cfg); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// configure sets MTU, IPv4 address and netmask and brings the link up,
// using the classic interface ioctls on an AF_INET socket.
func configure(name string, cfg Config) error {
	s, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(s)

	// The tunnel carries IPv4 only. Without this the kernel gives the
	// interface a link-local IPv6 address and starts sending router
	// solicitations into the tunnel. Missing file = IPv6 off: fine.
	_ = os.WriteFile("/proc/sys/net/ipv6/conf/"+name+"/disable_ipv6", []byte("1\n"), 0o644)

	set := func(req uint, what string, fill func(*unix.Ifreq) error) error {
		ifr, err := unix.NewIfreq(name)
		if err != nil {
			return err
		}
		if err := fill(ifr); err != nil {
			return err
		}
		if err := unix.IoctlIfreq(s, req, ifr); err != nil {
			return fmt.Errorf("tun: set %s on %s: %w", what, name, err)
		}
		return nil
	}

	if err := set(unix.SIOCSIFMTU, "MTU", func(r *unix.Ifreq) error {
		r.SetUint32(uint32(cfg.MTU))
		return nil
	}); err != nil {
		return err
	}
	addr := cfg.Addr.Addr().As4()
	if err := set(unix.SIOCSIFADDR, "address", func(r *unix.Ifreq) error {
		return r.SetInet4Addr(addr[:])
	}); err != nil {
		return err
	}
	mask := net.CIDRMask(cfg.Addr.Bits(), 32)
	if err := set(unix.SIOCSIFNETMASK, "netmask", func(r *unix.Ifreq) error {
		return r.SetInet4Addr(mask)
	}); err != nil {
		return err
	}

	ifr, err := unix.NewIfreq(name)
	if err != nil {
		return err
	}
	if err := unix.IoctlIfreq(s, unix.SIOCGIFFLAGS, ifr); err != nil {
		return fmt.Errorf("tun: get flags: %w", err)
	}
	ifr.SetUint16(ifr.Uint16() | unix.IFF_UP | unix.IFF_RUNNING)
	if err := unix.IoctlIfreq(s, unix.SIOCSIFFLAGS, ifr); err != nil {
		return fmt.Errorf("tun: bring %s up: %w", name, err)
	}
	return nil
}

func (d *device) Name() string { return d.name }
func (d *device) MTU() int     { return d.mtu }

// Offload reports whether the kernel hands over TCP superpackets.
func (d *device) Offload() bool { return d.tso }

// Malformed counts packets from the kernel that could not be parsed.
func (d *device) Malformed() uint64 { return d.bad.Load() }

// Close removes the interface (a TUN without IFF_PERSIST disappears when
// its last fd is closed).
func (d *device) Close() error { return d.f.Close() }

func (d *device) Read(p []byte) (int, error) {
	if !d.vnet {
		return d.f.Read(p)
	}
	sizes := [1]int{}
	if _, err := d.ReadBatch([][]byte{p}, sizes[:]); err != nil {
		return 0, err
	}
	return sizes[0], nil
}

var zeroVirtioHdr [virtioHdrLen]byte

func (d *device) Write(p []byte) (int, error) {
	if !d.vnet {
		return d.f.Write(p)
	}
	n, err := d.writev([][]byte{zeroVirtioHdr[:], p})
	return max(n-virtioHdrLen, 0), err
}

func (d *device) writev(iovs [][]byte) (int, error) {
	var n int
	var werr error
	err := d.raw.Write(func(fd uintptr) bool {
		n, werr = unix.Writev(int(fd), iovs)
		return !errors.Is(werr, unix.EAGAIN)
	})
	if err != nil {
		return n, err
	}
	return n, werr
}

// ReadBatch drains the TUN queue. The fd is non-blocking: read until
// EAGAIN, and only wait in the runtime poller when nothing was read yet.
// In offload mode one read may bring a TCP superpacket, which is split
// into segments here; segments that do not fit are kept for the next call.
func (d *device) ReadBatch(bufs [][]byte, sizes []int) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	n := d.takeOverflow(bufs, sizes)
	if n == len(bufs) {
		return n, nil
	}
	var rerr error
	err := d.raw.Read(func(fd uintptr) bool {
		for n < len(bufs) && d.ovCount == 0 {
			target := bufs[n]
			if d.vnet {
				target = d.rbuf
			}
			k, e := unix.Read(int(fd), target)
			switch {
			case errors.Is(e, unix.EINTR):
				continue
			case errors.Is(e, unix.EAGAIN):
				return n > 0 // nothing yet: let the poller wait
			case e != nil:
				rerr = e
				return true
			}
			if !d.vnet {
				sizes[n] = k
				n++
				continue
			}
			m, perr := d.unpack(d.rbuf[:k], bufs[n:], sizes[n:])
			if perr != nil {
				d.bad.Add(1)
				continue
			}
			n += m
		}
		return true
	})
	if n > 0 {
		return n, nil // report packets first; an error will repeat next call
	}
	if err != nil {
		return 0, err
	}
	return 0, rerr
}

// unpack turns one raw offload read into ordinary packets in out.
func (d *device) unpack(raw []byte, out [][]byte, sizes []int) (int, error) {
	h, err := decodeVirtioHdr(raw)
	if err != nil {
		return 0, err
	}
	pkt := raw[virtioHdrLen:]
	switch h.gsoType &^ gsoECN {
	case gsoNone:
		if h.flags&vnetNeedsCsum != 0 {
			if err := finishChecksum(pkt, h.csumStart, h.csumOffset); err != nil {
				return 0, err
			}
		}
		if len(pkt) > cap(out[0]) {
			return 0, errTooBig
		}
		sizes[0] = copy(out[0][:cap(out[0])], pkt)
		return 1, nil
	case gsoTCPv4, gsoTCPv6:
		cnt, err := segmentCount(pkt, h)
		if err != nil {
			return 0, err
		}
		if cnt <= len(out) {
			return splitTCP(pkt, h, out, sizes)
		}
		// Not enough room: split into the overflow buffers and hand out
		// what fits now, the rest on the next call.
		m, err := splitTCP(pkt, h, d.ov, d.ovSizes)
		if err != nil {
			return 0, err
		}
		d.ovNext, d.ovCount = 0, m
		return d.takeOverflow(out, sizes), nil
	}
	return 0, errBadGSO
}

func (d *device) takeOverflow(bufs [][]byte, sizes []int) int {
	n := 0
	for n < len(bufs) && d.ovCount > 0 {
		sz := d.ovSizes[d.ovNext]
		sizes[n] = copy(bufs[n][:cap(bufs[n])], d.ov[d.ovNext][:sz])
		n++
		d.ovNext++
		d.ovCount--
	}
	return n
}

// WriteBatch writes packets into the kernel. In offload mode consecutive
// segments of one TCP flow are merged into one superpacket (one write for
// up to 64 KB); everything else is written one by one. Errors on single
// packets do not stop the batch; the first error is returned.
func (d *device) WriteBatch(pkts [][]byte) error {
	if !d.vnet {
		var first error
		for _, p := range pkts {
			if _, err := d.f.Write(p); err != nil && first == nil {
				first = err
			}
		}
		return first
	}
	w := writerPool.Get().(*batchWriter)
	defer writerPool.Put(w)
	w.c.reset()
	for _, p := range pkts {
		w.c.add(p)
	}
	var first error
	for i := range w.c.groups {
		g := &w.c.groups[i]
		var err error
		if g.single || len(g.parts) == 1 {
			_, err = d.writev([][]byte{zeroVirtioHdr[:], g.first})
		} else {
			h, head := g.header(w.head[:])
			h.encode(w.vhdr[:])
			w.iovs = append(w.iovs[:0], w.vhdr[:], head)
			w.iovs = append(w.iovs, g.parts...)
			_, err = d.writev(w.iovs)
			clear(w.iovs)
		}
		if err != nil && first == nil {
			first = err
		}
	}
	w.c.reset()
	return first
}

type batchWriter struct {
	c    coalescer
	vhdr [virtioHdrLen]byte
	head [maxHeadLen]byte
	iovs [][]byte
}

var writerPool = sync.Pool{New: func() any { return &batchWriter{} }}
