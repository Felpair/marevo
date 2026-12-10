package tun

// TUN offloads: with IFF_VNET_HDR every packet on the TUN fd is preceded by
// a virtio_net_hdr, and TUNSETOFFLOAD lets the kernel hand us TCP
// "superpackets" of up to 64 KB (TSO) instead of MTU-sized segments. We
// split them into segments before encryption, and on the way back we merge
// consecutive segments of one TCP flow into a superpacket again (like GRO)
// so the kernel takes many segments in one write.
//
// This file is pure packet arithmetic, independent of the OS, so it can be
// tested anywhere. The system calls are in tun_linux.go.

import (
	"encoding/binary"
	"errors"
)

// virtio_net_hdr (without num_buffers): 10 bytes, little-endian.
const virtioHdrLen = 10

const (
	vnetNeedsCsum = 1 // VIRTIO_NET_HDR_F_NEEDS_CSUM

	gsoNone  = 0    // VIRTIO_NET_HDR_GSO_NONE
	gsoTCPv4 = 1    // VIRTIO_NET_HDR_GSO_TCPV4
	gsoTCPv6 = 4    // VIRTIO_NET_HDR_GSO_TCPV6
	gsoECN   = 0x80 // VIRTIO_NET_HDR_GSO_ECN
)

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10
	tcpURG = 0x20
	tcpECE = 0x40
	tcpCWR = 0x80
)

var (
	errBadVirtioHdr = errors.New("tun: malformed virtio header")
	errBadGSO       = errors.New("tun: malformed GSO packet")
	errTooBig       = errors.New("tun: segment does not fit the buffer")
)

type virtioHdr struct {
	flags      uint8
	gsoType    uint8
	hdrLen     uint16
	gsoSize    uint16
	csumStart  uint16
	csumOffset uint16
}

func decodeVirtioHdr(b []byte) (virtioHdr, error) {
	if len(b) < virtioHdrLen {
		return virtioHdr{}, errBadVirtioHdr
	}
	le := binary.LittleEndian
	return virtioHdr{
		flags:      b[0],
		gsoType:    b[1],
		hdrLen:     le.Uint16(b[2:]),
		gsoSize:    le.Uint16(b[4:]),
		csumStart:  le.Uint16(b[6:]),
		csumOffset: le.Uint16(b[8:]),
	}, nil
}

func (h virtioHdr) encode(b []byte) {
	le := binary.LittleEndian
	b[0], b[1] = h.flags, h.gsoType
	le.PutUint16(b[2:], h.hdrLen)
	le.PutUint16(b[4:], h.gsoSize)
	le.PutUint16(b[6:], h.csumStart)
	le.PutUint16(b[8:], h.csumOffset)
}

// --- Internet checksum (RFC 1071) ---

// sum16 adds b as big-endian 16-bit words to an unfolded sum.
func sum16(b []byte, s uint64) uint64 {
	for len(b) >= 8 {
		s += uint64(binary.BigEndian.Uint16(b)) + uint64(binary.BigEndian.Uint16(b[2:])) +
			uint64(binary.BigEndian.Uint16(b[4:])) + uint64(binary.BigEndian.Uint16(b[6:]))
		b = b[8:]
	}
	for len(b) >= 2 {
		s += uint64(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		s += uint64(b[0]) << 8
	}
	return s
}

func fold(s uint64) uint16 {
	for s > 0xffff {
		s = (s >> 16) + (s & 0xffff)
	}
	return uint16(s)
}

// pseudoSum is the unfolded TCP/UDP pseudo-header sum.
func pseudoSum(src, dst []byte, proto uint8, length int) uint64 {
	s := sum16(src, 0)
	s = sum16(dst, s)
	return s + uint64(proto) + uint64(length)
}

// finishChecksum completes a checksum the kernel left partial
// (NEEDS_CSUM without GSO): the field holds the pseudo-header sum, the
// rest of the sum is over the bytes from csumStart to the end.
func finishChecksum(pkt []byte, start, offset uint16) error {
	at := int(start) + int(offset)
	if int(start) > len(pkt) || at+2 > len(pkt) {
		return errBadVirtioHdr
	}
	initial := binary.BigEndian.Uint16(pkt[at:])
	pkt[at], pkt[at+1] = 0, 0
	binary.BigEndian.PutUint16(pkt[at:], ^fold(sum16(pkt[start:], uint64(initial))))
	return nil
}

// --- Splitting a TSO superpacket into segments ---

// tcpLayout validates a GSO TCP packet and returns the IP header length
// and the full header length (IP + TCP). The kernel's hdr_len is not
// trusted; it is computed from the headers.
func tcpLayout(pkt []byte, h virtioHdr) (iph, hdrs int, v6 bool, err error) {
	t := h.gsoType &^ gsoECN
	if len(pkt) < 1 || h.gsoSize == 0 {
		return 0, 0, false, errBadGSO
	}
	switch {
	case t == gsoTCPv4 && pkt[0]>>4 == 4:
		iph = int(pkt[0]&0x0f) * 4
		if iph < 20 || len(pkt) < iph || pkt[9] != 6 {
			return 0, 0, false, errBadGSO
		}
	case t == gsoTCPv6 && pkt[0]>>4 == 6:
		iph, v6 = 40, true // extension headers are not used with TSO here
		if len(pkt) < iph || pkt[6] != 6 {
			return 0, 0, false, errBadGSO
		}
	default:
		return 0, 0, false, errBadGSO
	}
	if int(h.csumStart) != iph || h.csumOffset != 16 || len(pkt) < iph+20 {
		return 0, 0, false, errBadGSO
	}
	thl := int(pkt[iph+12]>>4) * 4
	if thl < 20 || len(pkt) < iph+thl {
		return 0, 0, false, errBadGSO
	}
	return iph, iph + thl, v6, nil
}

// segmentCount is how many segments a GSO packet splits into.
func segmentCount(pkt []byte, h virtioHdr) (int, error) {
	_, hdrs, _, err := tcpLayout(pkt, h)
	if err != nil {
		return 0, err
	}
	data := len(pkt) - hdrs
	if data <= 0 {
		return 1, nil
	}
	return (data + int(h.gsoSize) - 1) / int(h.gsoSize), nil
}

// splitTCP cuts a TSO superpacket into segments of gsoSize payload bytes,
// writing complete packets with correct IP and TCP checksums into out.
// Per segment: TCP sequence advances by the payload already sent; FIN and
// PSH stay only on the last segment, CWR only on the first; for IPv4 the
// ID increments, total length and header checksum are recomputed; for IPv6
// the payload length is set.
func splitTCP(pkt []byte, h virtioHdr, out [][]byte, sizes []int) (int, error) {
	iph, hdrs, v6, err := tcpLayout(pkt, h)
	if err != nil {
		return 0, err
	}
	gso := int(h.gsoSize)
	srcOff, alen := 12, 4
	if v6 {
		srcOff, alen = 8, 16
	}
	src, dst := pkt[srcOff:srcOff+alen], pkt[srcOff+alen:srcOff+2*alen]
	seq0 := binary.BigEndian.Uint32(pkt[iph+4:])
	id0 := uint16(0)
	if !v6 {
		id0 = binary.BigEndian.Uint16(pkt[4:])
	}

	n := 0
	for off := hdrs; off < len(pkt) || n == 0; n++ {
		if n == len(out) {
			return n, errTooBig
		}
		end := min(off+gso, len(pkt))
		total := hdrs + (end - off)
		o := out[n]
		if cap(o) < total {
			return n, errTooBig
		}
		o = o[:total]
		copy(o, pkt[:hdrs])
		copy(o[hdrs:], pkt[off:end])

		if v6 {
			binary.BigEndian.PutUint16(o[4:], uint16(total-iph))
		} else {
			binary.BigEndian.PutUint16(o[2:], uint16(total))
			binary.BigEndian.PutUint16(o[4:], id0+uint16(n))
			o[10], o[11] = 0, 0
			binary.BigEndian.PutUint16(o[10:], ^fold(sum16(o[:iph], 0)))
		}
		tcp := o[iph:]
		binary.BigEndian.PutUint32(tcp[4:], seq0+uint32(off-hdrs))
		if end != len(pkt) {
			tcp[13] &^= tcpFIN | tcpPSH
		}
		if n > 0 {
			tcp[13] &^= tcpCWR
		}
		tcp[16], tcp[17] = 0, 0
		binary.BigEndian.PutUint16(tcp[16:], ^fold(sum16(tcp, pseudoSum(src, dst, 6, len(tcp)))))

		sizes[n] = total
		off = end
		if end == len(pkt) {
			n++
			break
		}
	}
	return n, nil
}

// --- Merging segments into a superpacket (GRO-like) ---

// maxSuperpacket is the largest IPv4 packet: its length field is 16 bits.
const maxSuperpacket = 65535

// maxOpenFlows bounds how many TCP flows are merged in parallel within one
// batch; more flows than this simply merge less.
const maxOpenFlows = 8

// tcp4Info describes an IPv4 TCP packet that may be merged.
type tcp4Info struct {
	thl     int
	payload int
	seq     uint32
	flags   uint8
}

// parseTCP4 accepts only what can be merged safely: IPv4 without options
// and without fragmentation, a TCP header that fits, a length field that
// matches the buffer.
func parseTCP4(p []byte) (tcp4Info, bool) {
	if len(p) < 40 || p[0] != 0x45 || p[9] != 6 {
		return tcp4Info{}, false
	}
	if int(binary.BigEndian.Uint16(p[2:])) != len(p) {
		return tcp4Info{}, false
	}
	if binary.BigEndian.Uint16(p[6:])&0x3fff != 0 { // MF flag or fragment offset
		return tcp4Info{}, false
	}
	thl := int(p[32]>>4) * 4
	if thl < 20 || 20+thl > len(p) {
		return tcp4Info{}, false
	}
	return tcp4Info{
		thl:     thl,
		payload: len(p) - 20 - thl,
		seq:     binary.BigEndian.Uint32(p[24:]),
		flags:   p[33],
	}, true
}

// mergeable: a data segment with ACK, optionally PSH, nothing else.
func mergeable(i tcp4Info) bool {
	return i.payload > 0 && i.flags&tcpACK != 0 &&
		i.flags&^(tcpACK|tcpPSH) == 0
}

// sameFlow compares everything that must be identical between segments
// for one header to describe them all: addresses, ports, TOS, TTL, DF,
// ack number, window and TCP options.
func sameFlow(a []byte, ai tcp4Info, b []byte, bi tcp4Info) bool {
	if ai.thl != bi.thl || a[1] != b[1] || a[8] != b[8] || a[6]&0x40 != b[6]&0x40 {
		return false
	}
	if string(a[12:20]) != string(b[12:20]) || string(a[20:24]) != string(b[20:24]) {
		return false
	}
	if string(a[28:32]) != string(b[28:32]) || string(a[34:36]) != string(b[34:36]) {
		return false // ack number, window
	}
	return string(a[40:20+ai.thl]) == string(b[40:20+bi.thl]) // options
}

// group is one write to the TUN: either a single packet or a merged run.
type group struct {
	first   []byte
	info    tcp4Info
	parts   [][]byte // payloads, for a merged run
	single  bool     // not mergeable: written as is
	closed  bool     // nothing may follow (PSH or a short segment seen)
	nextSeq uint32
	total   int
	psh     bool
}

// coalescer plans the writes for a batch of packets. It keeps packet order
// within every flow; groups are written in the order they were started.
type coalescer struct {
	groups []group
	open   []int // indexes into groups of mergeable runs still open
}

func (c *coalescer) reset() {
	clear(c.groups)
	c.groups = c.groups[:0]
	c.open = c.open[:0]
}

func (c *coalescer) add(p []byte) {
	info, ok := parseTCP4(p)
	if !ok || !mergeable(info) {
		c.closeFlowOf(p, ok, info)
		c.groups = append(c.groups, group{first: p, single: true})
		return
	}
	for k, gi := range c.open {
		g := &c.groups[gi]
		// The flow is identified by addresses and ports only: a segment
		// of the same flow that cannot continue the run (other ack,
		// window, options, a gap) must end it, or a later segment could
		// join the old run and overtake this one.
		if string(g.first[12:24]) != string(p[12:24]) {
			continue
		}
		if !g.closed && sameFlow(g.first, g.info, p, info) &&
			info.seq == g.nextSeq && info.payload <= g.info.payload &&
			g.total+info.payload <= maxSuperpacket {
			g.parts = append(g.parts, p[20+info.thl:])
			g.nextSeq += uint32(info.payload)
			g.total += info.payload
			g.psh = info.flags&tcpPSH != 0
			g.closed = g.psh || info.payload < g.info.payload
			return
		}
		// Same flow but not a continuation: the old run ends here.
		c.open = append(c.open[:k], c.open[k+1:]...)
		break
	}
	c.startRun(p, info)
}

// closeFlowOf ends the open run of p's flow, so that a later segment of
// the flow cannot jump over p.
func (c *coalescer) closeFlowOf(p []byte, parsed bool, info tcp4Info) {
	if !parsed {
		return
	}
	for k, gi := range c.open {
		if g := &c.groups[gi]; string(g.first[12:24]) == string(p[12:24]) {
			c.open = append(c.open[:k], c.open[k+1:]...)
			return
		}
	}
}

func (c *coalescer) startRun(p []byte, info tcp4Info) {
	c.groups = append(c.groups, group{
		first:   p,
		info:    info,
		parts:   [][]byte{p[20+info.thl:]},
		nextSeq: info.seq + uint32(info.payload),
		total:   len(p),
		psh:     info.flags&tcpPSH != 0,
		closed:  info.flags&tcpPSH != 0,
	})
	if len(c.open) == maxOpenFlows {
		c.open = c.open[1:]
	}
	c.open = append(c.open, len(c.groups)-1)
}

// maxHeadLen is the largest IPv4 (no options) + TCP header: 20 + 60.
const maxHeadLen = 80

// header returns the virtio header and the IP+TCP header for a merged
// run, written into head (maxHeadLen bytes; a shorter buffer is replaced). For CHECKSUM_PARTIAL the
// TCP checksum field holds the folded pseudo-header sum, not inverted;
// the kernel finishes it for every segment it cuts out.
func (g *group) header(head []byte) (virtioHdr, []byte) {
	hl := 20 + g.info.thl
	if cap(head) < hl {
		head = make([]byte, maxHeadLen)
	}
	head = head[:hl]
	copy(head, g.first[:hl])
	binary.BigEndian.PutUint16(head[2:], uint16(g.total))
	head[10], head[11] = 0, 0
	binary.BigEndian.PutUint16(head[10:], ^fold(sum16(head[:20], 0)))
	if g.psh {
		head[33] |= tcpPSH
	}
	tcpLen := g.total - 20
	binary.BigEndian.PutUint16(head[36:], fold(pseudoSum(head[12:16], head[16:20], 6, tcpLen)))
	return virtioHdr{
		flags:      vnetNeedsCsum,
		gsoType:    gsoTCPv4,
		hdrLen:     uint16(hl),
		gsoSize:    uint16(g.info.payload),
		csumStart:  20,
		csumOffset: 16,
	}, head
}
