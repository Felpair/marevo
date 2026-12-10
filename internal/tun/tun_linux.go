//go:build linux

package tun

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

const cloneDevice = "/dev/net/tun"

type device struct {
	f    *os.File
	raw  syscall.RawConn
	name string
	mtu  int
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
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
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

func (d *device) Name() string                { return d.name }
func (d *device) MTU() int                    { return d.mtu }
func (d *device) Read(p []byte) (int, error)  { return d.f.Read(p) }
func (d *device) Write(p []byte) (int, error) { return d.f.Write(p) }

// ReadBatch drains the TUN queue. The fd is non-blocking: read until
// EAGAIN, and only wait in the runtime poller when nothing was read yet.
// Without offloads each packet is still one read(2); the gain is that the
// whole batch then goes out through the tunnel together.
func (d *device) ReadBatch(bufs [][]byte, sizes []int) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	n := 0
	var rerr error
	err := d.raw.Read(func(fd uintptr) bool {
		for n < len(bufs) {
			k, e := unix.Read(int(fd), bufs[n])
			switch {
			case e == nil:
				sizes[n] = k
				n++
			case errors.Is(e, unix.EINTR):
				continue
			case errors.Is(e, unix.EAGAIN):
				return n > 0 // nothing yet: let the poller wait
			default:
				rerr = e
				return true
			}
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

// Close removes the interface (a TUN without IFF_PERSIST disappears when
// its last fd is closed).
func (d *device) Close() error { return d.f.Close() }
