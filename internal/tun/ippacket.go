package tun

import "net/netip"

// Src and Dst read the source and destination address of a raw IPv4 or
// IPv6 packet. ok is false for anything that is not a well-formed header.

func Src(p []byte) (netip.Addr, bool) { return addrAt(p, 12, 8) }
func Dst(p []byte) (netip.Addr, bool) { return addrAt(p, 16, 24) }

func addrAt(p []byte, off4, off6 int) (netip.Addr, bool) {
	if len(p) == 0 {
		return netip.Addr{}, false
	}
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 || p[0]&0x0f < 5 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom4([4]byte(p[off4 : off4+4])), true
	case 6:
		if len(p) < 40 {
			return netip.Addr{}, false
		}
		return netip.AddrFrom16([16]byte(p[off6 : off6+16])), true
	}
	return netip.Addr{}, false
}
