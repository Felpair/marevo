//go:build linux

package route

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// Netlink messages use the host byte order.
var ne = binary.NativeEndian

var seq atomic.Uint32

// Get asks the kernel which route it would use for dst (like `ip route get`).
func Get(dst netip.Addr) (Route, error) {
	if !dst.Is4() {
		return Route{}, fmt.Errorf("route: IPv4 only, got %v", dst)
	}
	msg := rtmsg(32, 0, 0, 0)
	msg = appendAttr(msg, unix.RTA_DST, dst.AsSlice())

	replies, err := request(unix.RTM_GETROUTE, 0, msg)
	if err != nil {
		if errors.Is(err, unix.ENETUNREACH) || errors.Is(err, unix.EHOSTUNREACH) {
			return Route{}, ErrNoRoute
		}
		return Route{}, err
	}
	for _, m := range replies {
		if m.Header.Type != unix.RTM_NEWROUTE {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&m)
		if err != nil {
			return Route{}, err
		}
		r := Route{Dst: netip.PrefixFrom(dst, 32)}
		for _, a := range attrs {
			switch a.Attr.Type {
			case unix.RTA_GATEWAY:
				if gw, ok := netip.AddrFromSlice(a.Value); ok {
					r.Gateway = gw
				}
			case unix.RTA_OIF:
				if len(a.Value) >= 4 {
					r.IfIndex = int(ne.Uint32(a.Value))
				}
			}
		}
		return r, nil
	}
	return Route{}, ErrNoRoute
}

// Add creates a route in the main table. It fails with ErrExists if an
// identical destination is already routed in that table.
func Add(r Route) error {
	err := change(unix.RTM_NEWROUTE, unix.NLM_F_CREATE|unix.NLM_F_EXCL, r)
	if errors.Is(err, unix.EEXIST) {
		return ErrExists
	}
	return err
}

// Delete removes a route added with Add.
func Delete(r Route) error {
	err := change(unix.RTM_DELROUTE, 0, r)
	if errors.Is(err, unix.ESRCH) {
		return ErrNoRoute
	}
	return err
}

func change(typ uint16, flags uint16, r Route) error {
	if !r.Dst.IsValid() || !r.Dst.Addr().Is4() {
		return fmt.Errorf("route: IPv4 prefix required, got %v", r.Dst)
	}
	if r.IfIndex <= 0 && !r.Gateway.IsValid() {
		return errors.New("route: need a gateway or an interface")
	}
	scope := uint8(unix.RT_SCOPE_UNIVERSE)
	if !r.Gateway.IsValid() {
		scope = unix.RT_SCOPE_LINK
	}
	if typ == unix.RTM_DELROUTE {
		scope = unix.RT_SCOPE_NOWHERE // match any scope, like iproute2
	}
	dst := r.Dst.Masked()
	msg := rtmsg(uint8(dst.Bits()), unix.RT_TABLE_MAIN, unix.RTPROT_BOOT, scope)
	msg = appendAttr(msg, unix.RTA_DST, dst.Addr().AsSlice())
	if r.Gateway.IsValid() {
		msg = appendAttr(msg, unix.RTA_GATEWAY, r.Gateway.AsSlice())
	}
	if r.IfIndex > 0 {
		var oif [4]byte
		ne.PutUint32(oif[:], uint32(r.IfIndex))
		msg = appendAttr(msg, unix.RTA_OIF, oif[:])
	}
	_, err := request(typ, flags|unix.NLM_F_ACK, msg)
	return err
}

// rtmsg builds struct rtmsg (12 bytes) for AF_INET.
func rtmsg(dstLen, table, proto, scope uint8) []byte {
	b := make([]byte, unix.SizeofRtMsg)
	b[0] = unix.AF_INET
	b[1] = dstLen
	b[4] = table
	b[5] = proto
	b[6] = scope
	if table != 0 {
		b[7] = unix.RTN_UNICAST
	}
	return b
}

// appendAttr appends one rtattr (length, type, value), padded to 4 bytes.
func appendAttr(b []byte, typ uint16, val []byte) []byte {
	n := unix.SizeofRtAttr + len(val)
	var h [unix.SizeofRtAttr]byte
	ne.PutUint16(h[0:2], uint16(n))
	ne.PutUint16(h[2:4], typ)
	b = append(b, h[:]...)
	b = append(b, val...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// request sends one rtnetlink message and collects the replies until the
// kernel acknowledges it or answers with an error.
func request(typ, flags uint16, body []byte) ([]syscall.NetlinkMessage, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("route: netlink socket: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}

	s := seq.Add(1)
	msg := make([]byte, unix.SizeofNlMsghdr, unix.SizeofNlMsghdr+len(body))
	ne.PutUint32(msg[0:4], uint32(unix.SizeofNlMsghdr+len(body)))
	ne.PutUint16(msg[4:6], typ)
	ne.PutUint16(msg[6:8], flags|unix.NLM_F_REQUEST)
	ne.PutUint32(msg[8:12], s)
	msg = append(msg, body...)
	if err := unix.Sendto(fd, msg, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return nil, err
	}

	acked := flags&unix.NLM_F_ACK != 0
	var out []syscall.NetlinkMessage
	buf := make([]byte, 1<<16)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			if m.Header.Seq != s {
				continue
			}
			switch m.Header.Type {
			case unix.NLMSG_ERROR:
				if len(m.Data) < 4 {
					return nil, errors.New("route: short netlink error")
				}
				if code := int32(ne.Uint32(m.Data[:4])); code != 0 {
					return nil, syscall.Errno(-code)
				}
				return out, nil // ACK
			case unix.NLMSG_DONE:
				return out, nil
			default:
				out = append(out, m)
				if !acked {
					return out, nil // a GET without ACK answers with one message
				}
			}
		}
	}
}
