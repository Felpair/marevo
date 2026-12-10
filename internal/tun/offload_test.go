package tun

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

type seg struct {
	src, dst     string
	sport, dport uint16
	seq, ack     uint32
	flags        uint8
	win          uint16
	id           uint16
	opts         []byte
	payload      []byte
	tos, ttl     uint8
}

// build makes a valid IPv4 TCP packet with correct checksums.
func build(s seg) []byte {
	thl := 20 + len(s.opts)
	p := make([]byte, 20+thl+len(s.payload))
	p[0], p[1] = 0x45, s.tos
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	binary.BigEndian.PutUint16(p[4:], s.id)
	p[6] = 0x40 // DF
	p[8] = s.ttl
	if p[8] == 0 {
		p[8] = 64
	}
	p[9] = 6
	a, b := netip.MustParseAddr(s.src).As4(), netip.MustParseAddr(s.dst).As4()
	copy(p[12:], a[:])
	copy(p[16:], b[:])
	binary.BigEndian.PutUint16(p[10:], ^fold(sum16(p[:20], 0)))
	t := p[20:]
	binary.BigEndian.PutUint16(t[0:], s.sport)
	binary.BigEndian.PutUint16(t[2:], s.dport)
	binary.BigEndian.PutUint32(t[4:], s.seq)
	binary.BigEndian.PutUint32(t[8:], s.ack)
	t[12] = byte(thl/4) << 4
	t[13] = s.flags
	w := s.win
	if w == 0 {
		w = 501
	}
	binary.BigEndian.PutUint16(t[14:], w)
	copy(t[20:], s.opts)
	copy(t[thl:], s.payload)
	binary.BigEndian.PutUint16(t[16:], ^fold(sum16(t, pseudoSum(p[12:16], p[16:20], 6, len(t)))))
	return p
}

func ipOK(p []byte) bool { return fold(sum16(p[:20], 0)) == 0xffff }

func tcpOK(p []byte) bool {
	t := p[20:]
	return fold(sum16(t, pseudoSum(p[12:16], p[16:20], 6, len(t)))) == 0xffff
}

func data(n int, seed byte) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i*7)
	}
	return b
}

func bufs(n, size int) ([][]byte, []int) {
	out := make([][]byte, n)
	for i := range out {
		out[i] = make([]byte, size)
	}
	return out, make([]int, n)
}

var tsOpt = []byte{1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2} // NOP NOP Timestamp

func TestChecksumKnownHeader(t *testing.T) {
	// The classic IPv4 header example: checksum 0xb861 is valid.
	h := []byte{0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0xb8, 0x61, 0xc0, 0xa8, 0, 1, 0xc0, 0xa8, 0, 0xc7}
	if fold(sum16(h, 0)) != 0xffff {
		t.Fatal("known valid header fails")
	}
	h[10], h[11] = 0, 0
	if got := ^fold(sum16(h, 0)); got != 0xb861 {
		t.Fatalf("checksum %#04x, want 0xb861", got)
	}
}

func TestVirtioHdrRoundTrip(t *testing.T) {
	h := virtioHdr{flags: 1, gsoType: gsoTCPv4, hdrLen: 52, gsoSize: 1320, csumStart: 20, csumOffset: 16}
	b := make([]byte, virtioHdrLen)
	h.encode(b)
	got, err := decodeVirtioHdr(b)
	if err != nil || got != h {
		t.Fatalf("got %+v %v", got, err)
	}
	if _, err := decodeVirtioHdr(b[:9]); err == nil {
		t.Fatal("short header accepted")
	}
}

func superHdr(p []byte, gso int) virtioHdr {
	return virtioHdr{flags: vnetNeedsCsum, gsoType: gsoTCPv4, hdrLen: uint16(20 + 20 + len(tsOpt)),
		gsoSize: uint16(gso), csumStart: 20, csumOffset: 16}
}

func TestSplitTCP(t *testing.T) {
	payload := data(10000, 3)
	sp := build(seg{src: "10.77.0.2", dst: "198.51.100.2", sport: 40000, dport: 443,
		seq: 1000, ack: 77, flags: tcpACK | tcpPSH | tcpFIN, id: 500, opts: tsOpt, payload: payload})
	// The kernel leaves the TCP checksum partial; any value must be fine.
	sp[36], sp[37] = 0x12, 0x34
	out, sizes := bufs(16, 1500)
	n, err := splitTCP(sp, superHdr(sp, 1320), out, sizes)
	if err != nil || n != 8 {
		t.Fatalf("n=%d err=%v, want 8 segments", n, err)
	}
	var joined []byte
	for i := 0; i < n; i++ {
		p := out[i][:sizes[i]]
		if !ipOK(p) || !tcpOK(p) {
			t.Fatalf("segment %d: bad checksum", i)
		}
		if int(binary.BigEndian.Uint16(p[2:])) != len(p) {
			t.Fatalf("segment %d: total length", i)
		}
		if id := binary.BigEndian.Uint16(p[4:]); id != uint16(500+i) {
			t.Fatalf("segment %d: id %d", i, id)
		}
		if seq := binary.BigEndian.Uint32(p[24:]); seq != uint32(1000+1320*i) {
			t.Fatalf("segment %d: seq %d", i, seq)
		}
		last := i == n-1
		if f := p[33]; (f&(tcpFIN|tcpPSH) != 0) != last || f&tcpACK == 0 {
			t.Fatalf("segment %d: flags %#x", i, f)
		}
		joined = append(joined, p[52:]...)
	}
	if !bytes.Equal(joined, payload) {
		t.Fatal("payload changed")
	}
	if sizes[n-1] != 52+10000-7*1320 {
		t.Fatalf("last segment size %d", sizes[n-1])
	}
}

func TestSplitTCPv6(t *testing.T) {
	// Minimal IPv6 + TCP superpacket, 3 segments.
	payload := data(2500, 9)
	p := make([]byte, 40+20+len(payload))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], uint16(20+len(payload)))
	p[6], p[7] = 6, 64
	s6, d6 := netip.MustParseAddr("fd00::1").As16(), netip.MustParseAddr("fd00::2").As16()
	copy(p[8:], s6[:])
	copy(p[24:], d6[:])
	p[40+12] = 5 << 4
	p[40+13] = tcpACK
	copy(p[60:], payload)
	h := virtioHdr{flags: vnetNeedsCsum, gsoType: gsoTCPv6, hdrLen: 60, gsoSize: 1000, csumStart: 40, csumOffset: 16}
	out, sizes := bufs(4, 1500)
	n, err := splitTCP(p, h, out, sizes)
	if err != nil || n != 3 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	for i := 0; i < n; i++ {
		o := out[i][:sizes[i]]
		if int(binary.BigEndian.Uint16(o[4:])) != len(o)-40 {
			t.Fatalf("segment %d: payload length", i)
		}
		tcp := o[40:]
		if fold(sum16(tcp, pseudoSum(o[8:24], o[24:40], 6, len(tcp)))) != 0xffff {
			t.Fatalf("segment %d: bad TCP checksum", i)
		}
	}
}

func TestSplitRejectsMalformed(t *testing.T) {
	sp := build(seg{src: "10.0.0.1", dst: "10.0.0.2", sport: 1, dport: 2, flags: tcpACK, payload: data(3000, 1)})
	good := virtioHdr{flags: vnetNeedsCsum, gsoType: gsoTCPv4, hdrLen: 40, gsoSize: 1000, csumStart: 20, csumOffset: 16}
	out, sizes := bufs(8, 1500)
	if _, err := splitTCP(sp, good, out, sizes); err != nil {
		t.Fatalf("good packet rejected: %v", err)
	}
	cases := map[string]func(h *virtioHdr) []byte{
		"zero gso size": func(h *virtioHdr) []byte { h.gsoSize = 0; return sp },
		"wrong start":   func(h *virtioHdr) []byte { h.csumStart = 24; return sp },
		"wrong offset":  func(h *virtioHdr) []byte { h.csumOffset = 6; return sp },
		"v6 type on v4": func(h *virtioHdr) []byte { h.gsoType = gsoTCPv6; return sp },
		"truncated":     func(h *virtioHdr) []byte { return sp[:30] },
		"udp protocol":  func(h *virtioHdr) []byte { b := append([]byte(nil), sp...); b[9] = 17; return b },
		"too few bufs":  func(h *virtioHdr) []byte { h.gsoSize = 100; return sp },
		"segment > buf": func(h *virtioHdr) []byte { h.gsoSize = 3000; return sp },
	}
	for name, mut := range cases {
		h := good
		p := mut(&h)
		o, sz := bufs(8, 1500)
		if name == "segment > buf" {
			o, sz = bufs(8, 1000)
		}
		if _, err := splitTCP(p, h, o, sz); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestFinishChecksum(t *testing.T) {
	p := build(seg{src: "10.0.0.1", dst: "10.0.0.2", sport: 5, dport: 6, flags: tcpACK | tcpPSH, payload: data(333, 5)})
	want := append([]byte(nil), p...)
	// What the kernel hands over with NEEDS_CSUM: pseudo-header sum only.
	binary.BigEndian.PutUint16(p[36:], fold(pseudoSum(p[12:16], p[16:20], 6, len(p)-20)))
	if err := finishChecksum(p, 20, 16); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(p, want) {
		t.Fatalf("checksum %x, want %x", p[36:38], want[36:38])
	}
	if err := finishChecksum(p, 20, 1000); err == nil {
		t.Fatal("offset past the end accepted")
	}
}

// flow makes n consecutive segments of one flow, payload size each, the
// last one shorter and with PSH, IDs consecutive.
func flow(sport uint16, n, size int, seq uint32) [][]byte {
	var ps [][]byte
	for i := 0; i < n; i++ {
		sz, f := size, uint8(tcpACK)
		if i == n-1 {
			sz, f = size/3, tcpACK|tcpPSH
		}
		ps = append(ps, build(seg{src: "198.51.100.2", dst: "10.77.0.2", sport: 443, dport: sport,
			seq: seq, ack: 9, flags: f, id: uint16(100 + i), opts: tsOpt, payload: data(sz, byte(i))}))
		seq += uint32(sz)
	}
	return ps
}

// superpacket concatenates a merged group the way WriteBatch hands it to
// the kernel, and returns it with its virtio header.
func superpacket(g *group) (virtioHdr, []byte) {
	h, head := g.header(make([]byte, maxHeadLen))
	p := append([]byte(nil), head...)
	for _, part := range g.parts[0:] {
		p = append(p, part...)
	}
	return h, p
}

func TestCoalesceRoundTrip(t *testing.T) {
	// Merging then splitting (what the kernel does with our write) must
	// give back the original segments byte for byte.
	orig := flow(50000, 40, 1320, 7777)
	var c coalescer
	for _, p := range orig {
		c.add(p)
	}
	if len(c.groups) != 1 || len(c.groups[0].parts) != 40 {
		t.Fatalf("groups=%d parts=%d, want 1 group of 40", len(c.groups), len(c.groups[0].parts))
	}
	h, sp := superpacket(&c.groups[0])
	if h.gsoType != gsoTCPv4 || h.gsoSize != 1320 || h.hdrLen != 52 {
		t.Fatalf("header %+v", h)
	}
	if !ipOK(sp) || int(binary.BigEndian.Uint16(sp[2:])) != len(sp) {
		t.Fatal("superpacket IP header invalid")
	}
	out, sizes := bufs(64, 1500)
	n, err := splitTCP(sp, h, out, sizes)
	if err != nil || n != 40 {
		t.Fatalf("split: n=%d err=%v", n, err)
	}
	for i := range orig {
		if !bytes.Equal(out[i][:sizes[i]], orig[i]) {
			t.Fatalf("segment %d differs after merge+split", i)
		}
	}
}

func TestCoalesceRules(t *testing.T) {
	a := flow(1001, 4, 1000, 0)
	b := flow(1002, 4, 1000, 50000)
	pureACK := build(seg{src: "10.77.0.2", dst: "198.51.100.2", sport: 1001, dport: 443, flags: tcpACK})
	udp := append([]byte(nil), a[0]...)
	udp[9] = 17
	syn := build(seg{src: "198.51.100.2", dst: "10.77.0.2", sport: 443, dport: 1003, flags: tcpSYN | tcpACK, payload: []byte{1}})

	// 1000 bytes, then 300 (short, no PSH), then 1000 continuing: the run
	// must stop after the short one, since every segment but the last of
	// a run has to be exactly gso_size.
	mk := func(seq uint32, n int) []byte {
		return build(seg{src: "198.51.100.2", dst: "10.77.0.2", sport: 443, dport: 1004,
			seq: seq, ack: 9, flags: tcpACK, opts: tsOpt, payload: data(n, 1)})
	}
	short := [][]byte{mk(0, 1000), mk(1000, 300), mk(1300, 1000)}

	type want struct {
		parts  int
		single bool
	}
	cases := []struct {
		name string
		in   [][]byte
		out  []want
	}{
		{"one flow merges", a, []want{{4, false}}},
		{"interleaved flows merge separately", [][]byte{a[0], b[0], a[1], b[1], a[2], b[2], a[3], b[3]},
			[]want{{4, false}, {4, false}}},
		{"other direction is another flow", [][]byte{a[0], pureACK, a[1]}, []want{{2, false}, {0, true}}},
		{"non-TCP is written alone", [][]byte{udp, a[1]}, []want{{0, true}, {1, false}}},
		{"SYN is written alone", [][]byte{syn}, []want{{0, true}}},
		{"gap starts a new run", [][]byte{a[0], a[2]}, []want{{1, false}, {1, false}}},
		{"nothing after PSH", [][]byte{a[3], a[3]}, []want{{1, false}, {1, false}}},
		{"short segment ends the run", short, []want{{2, false}, {1, false}}},
	}
	for _, tc := range cases {
		var c coalescer
		for _, p := range tc.in {
			c.add(p)
		}
		if len(c.groups) != len(tc.out) {
			t.Errorf("%s: %d groups, want %d", tc.name, len(c.groups), len(tc.out))
			continue
		}
		for i, w := range tc.out {
			g := c.groups[i]
			if g.single != w.single || (!w.single && len(g.parts) != w.parts) {
				t.Errorf("%s: group %d single=%v parts=%d, want %+v", tc.name, i, g.single, len(g.parts), w)
			}
		}
	}

	// Same flow, different ack: must not merge, and a later segment must
	// not jump back into the old run.
	x0 := build(seg{src: "1.1.1.1", dst: "2.2.2.2", sport: 1, dport: 2, seq: 0, ack: 1, flags: tcpACK, payload: data(100, 1)})
	x1 := build(seg{src: "1.1.1.1", dst: "2.2.2.2", sport: 1, dport: 2, seq: 100, ack: 2, flags: tcpACK, payload: data(100, 2)})
	x2 := build(seg{src: "1.1.1.1", dst: "2.2.2.2", sport: 1, dport: 2, seq: 200, ack: 1, flags: tcpACK, payload: data(100, 3)})
	var c coalescer
	for _, p := range [][]byte{x0, x1, x2} {
		c.add(p)
	}
	if len(c.groups) != 3 {
		t.Fatalf("ack change: %d groups, want 3 (order must be kept)", len(c.groups))
	}

	// IPv4 options and fragments are not merged.
	opt := build(seg{src: "1.1.1.1", dst: "2.2.2.2", sport: 1, dport: 2, flags: tcpACK, payload: data(10, 1)})
	opt[0] = 0x46
	frag := append([]byte(nil), a[0]...)
	frag[6] |= 0x20
	for _, p := range [][]byte{opt, frag} {
		if _, ok := parseTCP4(p); ok {
			t.Fatal("options or fragment accepted for merging")
		}
	}
}

func FuzzSplit(f *testing.F) {
	sp := build(seg{src: "10.0.0.1", dst: "10.0.0.2", sport: 1, dport: 2, flags: tcpACK, payload: data(3000, 1)})
	f.Add(sp, uint16(1000), uint16(20), uint16(16), uint8(gsoTCPv4))
	f.Fuzz(func(t *testing.T, p []byte, gso, start, off uint16, typ uint8) {
		h := virtioHdr{flags: vnetNeedsCsum, gsoType: typ, gsoSize: gso, csumStart: start, csumOffset: off}
		out, sizes := bufs(8, 1500)
		_, _ = splitTCP(append([]byte(nil), p...), h, out, sizes)
		_ = finishChecksum(append([]byte(nil), p...), start, off)
	})
}

func FuzzCoalesce(f *testing.F) {
	for _, p := range flow(1, 3, 500, 0) {
		f.Add(p, p)
	}
	f.Fuzz(func(t *testing.T, a, b []byte) {
		var c coalescer
		c.add(a)
		c.add(b)
		c.add(a)
		for i := range c.groups {
			if g := &c.groups[i]; !g.single {
				_, _ = g.header(make([]byte, maxHeadLen))
			}
		}
	})
}
