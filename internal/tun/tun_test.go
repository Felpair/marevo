package tun

import (
	"encoding/binary"
	"net/netip"
	"os"
	"runtime"
	"testing"
	"time"
)

func ipv4(src, dst string) []byte {
	p := make([]byte, 28)
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:4], 28)
	p[8] = 64
	p[9] = 17 // UDP
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(p[12:16], s[:])
	copy(p[16:20], d[:])
	return p
}

func TestAddrs(t *testing.T) {
	p := ipv4("10.77.0.2", "10.77.0.1")
	if a, ok := Src(p); !ok || a.String() != "10.77.0.2" {
		t.Fatalf("src %v %v", a, ok)
	}
	if a, ok := Dst(p); !ok || a.String() != "10.77.0.1" {
		t.Fatalf("dst %v %v", a, ok)
	}

	v6 := make([]byte, 40)
	v6[0] = 0x60
	d6 := netip.MustParseAddr("fd00::1").As16()
	copy(v6[24:40], d6[:])
	if a, ok := Dst(v6); !ok || a.String() != "fd00::1" {
		t.Fatalf("v6 dst %v %v", a, ok)
	}

	for _, bad := range [][]byte{nil, {0x45}, make([]byte, 19), {0x41, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, make([]byte, 39)} {
		if _, ok := Dst(bad); ok {
			t.Fatalf("accepted %x", bad)
		}
	}
}

func TestOpenNeedsIPv4(t *testing.T) {
	if _, err := Open(Config{Addr: netip.MustParsePrefix("fd00::1/64")}); err == nil {
		t.Fatal("IPv6 address accepted")
	}
}

// TestDevice needs Linux, root and /dev/net/tun; it is skipped otherwise.
func TestDevice(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs root on Linux")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("no /dev/net/tun")
	}
	d, err := Open(Config{Name: "mtest0", Addr: netip.MustParsePrefix("10.199.0.1/24")})
	if err != nil {
		t.Fatal(err)
	}
	if d.Name() != "mtest0" || d.MTU() != DefaultMTU {
		t.Fatalf("name %q mtu %d", d.Name(), d.MTU())
	}

	// A packet written into the device enters the kernel as if it arrived
	// on mtest0; one sent by the kernel to the subnet comes out of Read.
	done := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 2000)
		for {
			n, err := d.Read(buf)
			if err != nil {
				close(done)
				return
			}
			if dst, ok := Dst(buf[:n]); ok && dst.String() == "10.199.0.2" {
				done <- append([]byte(nil), buf[:n]...)
				return
			}
		}
	}()
	// The kernel routes 10.199.0.0/24 to mtest0, so a UDP datagram to
	// 10.199.0.2 must appear on the device.
	sendUDP(t, "10.199.0.2:9999")
	select {
	case p, ok := <-done:
		if !ok {
			t.Fatal("read failed")
		}
		if src, _ := Src(p); src.String() != "10.199.0.1" {
			t.Fatalf("unexpected source %v", src)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("packet did not reach the device")
	}

	// ReadBatch: several datagrams sent at once come out in one call
	// (or a few, if the kernel hands them over while we read).
	for i := 0; i < 5; i++ {
		sendUDP(t, "10.199.0.2:9999")
	}
	bufs := make([][]byte, 8)
	for i := range bufs {
		bufs[i] = make([]byte, 2000)
	}
	sizes := make([]int, 8)
	got := 0
	for got < 5 {
		n, err := d.ReadBatch(bufs, sizes)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			if dst, ok := Dst(bufs[i][:sizes[i]]); ok && dst.String() == "10.199.0.2" {
				got++
			}
		}
	}

	// Close must unblock a pending Read.
	readErr := make(chan error, 1)
	go func() {
		_, err := d.Read(make([]byte, 2000))
		readErr <- err
	}()
	time.Sleep(50 * time.Millisecond)
	d.Close()
	select {
	case <-readErr:
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not unblock Read")
	}
}
