"""Minimal, dependency-free reader for classic libpcap files.

tcpdump writes this format by default. Only the fields a traffic-analysis
study needs are decoded: timestamp, 5-tuple, IP length and L4 payload
length. No scapy/dpkt/tshark required, so nothing extra to install on the
capture host.

    for p in pcap.read("tunnel.pcap"):
        p.ts, p.src, p.dst, p.sport, p.dport, p.proto, p.ip_len, p.payload_len

Supports link types Ethernet (1), raw IPv4/IPv6 (101/12/14), Linux cooked
v1/v2 (113/276) and BSD/null loopback (0), over IPv4 and IPv6 (without
extension-header chains). pcapng is rejected with a clear message.
"""
import socket
import struct
from dataclasses import dataclass


@dataclass
class Packet:
    ts: float
    proto: str  # "tcp", "udp" or "other"
    src: str
    dst: str
    sport: int
    dport: int
    ip_len: int       # IP total length (header + payload), encap-independent
    payload_len: int  # L4 payload bytes (0 for non-TCP/UDP)
    wire_len: int      # bytes on the capture link (orig_len)


class PcapError(Exception):
    pass


_LINK_RAW = {12, 14, 101}  # raw IP variants


def read(path):
    with open(path, "rb") as f:
        yield from _read(f)


def _read(f):
    hdr = f.read(24)
    if len(hdr) < 24:
        raise PcapError("file too short to be a pcap")
    magic = hdr[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        raise PcapError("this is a pcapng file; capture with 'tcpdump -w' (classic pcap) "
                        "or convert with 'editcap -F pcap in.pcapng out.pcap'")
    if magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian, nano = ">", magic == b"\xa1\xb2\x3c\x4d"
    elif magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian, nano = "<", magic == b"\x4d\x3c\xb2\xa1"
    else:
        raise PcapError("not a libpcap file (bad magic %r)" % magic)
    linktype = struct.unpack(endian + "I", hdr[20:24])[0]

    rec = struct.Struct(endian + "IIII")
    while True:
        rh = f.read(16)
        if len(rh) < 16:
            return
        ts_sec, ts_frac, incl, orig = rec.unpack(rh)
        data = f.read(incl)
        if len(data) < incl:
            return
        ts = ts_sec + ts_frac / (1e9 if nano else 1e6)
        p = _parse(linktype, data, orig)
        if p is not None:
            p.ts = ts
            yield p


def _parse(linktype, data, orig):
    if linktype == 1:            # Ethernet
        if len(data) < 14:
            return None
        eth = struct.unpack(">H", data[12:14])[0]
        off, ethertype = 14, eth
        while ethertype == 0x8100 and len(data) >= off + 4:  # 802.1Q VLAN
            ethertype = struct.unpack(">H", data[off + 2:off + 4])[0]
            off += 4
        return _l3(ethertype, data, off, orig)
    if linktype in _LINK_RAW:     # raw IP: version nibble decides
        if not data:
            return None
        return _l3(0x0800 if data[0] >> 4 == 4 else 0x86DD, data, 0, orig)
    if linktype == 113:           # Linux SLL
        if len(data) < 16:
            return None
        return _l3(struct.unpack(">H", data[14:16])[0], data, 16, orig)
    if linktype == 276:           # Linux SLL2
        if len(data) < 20:
            return None
        return _l3(struct.unpack(">H", data[0:2])[0], data, 20, orig)
    if linktype == 0:             # BSD loopback / null: 4-byte address family
        if len(data) < 4:
            return None
        fam = struct.unpack("=I", data[:4])[0]
        et = 0x0800 if fam in (2,) else 0x86DD if fam in (24, 28, 30) else 0
        return _l3(et, data, 4, orig)
    return None


def _l3(ethertype, data, off, orig):
    if ethertype == 0x0800:
        return _ipv4(data, off, orig)
    if ethertype == 0x86DD:
        return _ipv6(data, off, orig)
    return None


def _ports(proto, data, off):
    if proto in ("tcp", "udp") and len(data) >= off + 4:
        sport, dport = struct.unpack(">HH", data[off:off + 4])
        return sport, dport
    return 0, 0


def _ipv4(data, off, orig):
    if len(data) < off + 20:
        return None
    ihl = (data[off] & 0x0F) * 4
    if ihl < 20 or len(data) < off + ihl:
        return None
    total = struct.unpack(">H", data[off + 2:off + 4])[0]
    pnum = data[off + 9]
    src = socket.inet_ntop(socket.AF_INET, data[off + 12:off + 16])
    dst = socket.inet_ntop(socket.AF_INET, data[off + 16:off + 20])
    proto = {6: "tcp", 17: "udp"}.get(pnum, "other")
    l4 = off + ihl
    sport, dport = _ports(proto, data, l4)
    payload = max(total - ihl - (_tcp_hlen(data, l4) if proto == "tcp" else 8 if proto == "udp" else 0), 0)
    return Packet(0.0, proto, src, dst, sport, dport, total, payload, orig)


def _ipv6(data, off, orig):
    if len(data) < off + 40:
        return None
    plen = struct.unpack(">H", data[off + 4:off + 6])[0]
    pnum = data[off + 6]
    src = socket.inet_ntop(socket.AF_INET6, data[off + 8:off + 24])
    dst = socket.inet_ntop(socket.AF_INET6, data[off + 24:off + 40])
    proto = {6: "tcp", 17: "udp"}.get(pnum, "other")
    l4 = off + 40
    sport, dport = _ports(proto, data, l4)
    payload = max(plen - (_tcp_hlen(data, l4) if proto == "tcp" else 8 if proto == "udp" else 0), 0)
    return Packet(0.0, proto, src, dst, sport, dport, 40 + plen, payload, orig)


def _tcp_hlen(data, l4):
    if len(data) < l4 + 13:
        return 20
    return ((data[l4 + 12] >> 4) & 0x0F) * 4
