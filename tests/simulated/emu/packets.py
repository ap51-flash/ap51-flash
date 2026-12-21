# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: Sven Eckelmann <sven@narfation.org>
"""Minimal ethernet/ARP/IPv4/UDP/TCP/ICMP packet builder and parser.

Every received IPv4 frame is checked strictly (header and payload checksums,
lengths) because ap51-flash crafts all of its frames by hand.
"""

import ipaddress
import struct
from dataclasses import dataclass, field

ETH_P_IP = 0x0800
ETH_P_ARP = 0x0806

ARPOP_REQUEST = 1
ARPOP_REPLY = 2

IPPROTO_ICMP = 1
IPPROTO_TCP = 6
IPPROTO_UDP = 17

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10

BCAST_MAC = b"\xff" * 6
ZERO_MAC = b"\x00" * 6


class PacketError(Exception):
    pass


def mac(text):
    """Convert "aa:bb:cc:dd:ee:ff" (or raw bytes) to 6 bytes."""
    if isinstance(text, (bytes, bytearray)):
        if len(text) != 6:
            raise ValueError(f"invalid MAC length: {text!r}")
        return bytes(text)
    return bytes(int(x, 16) for x in text.replace("-", ":").split(":"))


def mac_str(raw):
    return ":".join(f"{b:02x}" for b in raw)


def ip(text):
    if isinstance(text, (bytes, bytearray)):
        return bytes(text)
    return ipaddress.IPv4Address(text).packed


def ip_str(raw):
    return str(ipaddress.IPv4Address(bytes(raw)))


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total > 0xFFFF:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _pseudo_hdr(src, dst, proto, length):
    return src + dst + struct.pack("!BBH", 0, proto, length)


# --------------------------------------------------------------------------
# builders
# --------------------------------------------------------------------------


def eth(dst, src, ethertype, payload):
    return mac(dst) + mac(src) + struct.pack("!H", ethertype) + payload


def arp(op, sha, spa, tha, tpa):
    return (
        struct.pack("!HHBBH", 1, ETH_P_IP, 6, 4, op)
        + mac(sha)
        + ip(spa)
        + mac(tha)
        + ip(tpa)
    )


def arp_frame(op, sha, spa, tha, tpa, eth_dst=None):
    if eth_dst is None:
        eth_dst = BCAST_MAC if op == ARPOP_REQUEST else tha
    return eth(eth_dst, sha, ETH_P_ARP, arp(op, sha, spa, tha, tpa))


def ipv4(src, dst, proto, payload, ttl=64, ident=0):
    hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        20 + len(payload),
        ident,
        0x4000,
        ttl,
        proto,
        0,
        ip(src),
        ip(dst),
    )
    csum = checksum(hdr)
    return hdr[:10] + struct.pack("!H", csum) + hdr[12:] + payload


def udp(src_ip, dst_ip, sport, dport, payload):
    length = 8 + len(payload)
    hdr = struct.pack("!HHHH", sport, dport, length, 0)
    csum = checksum(
        _pseudo_hdr(ip(src_ip), ip(dst_ip), IPPROTO_UDP, length) + hdr + payload
    )
    if csum == 0:
        csum = 0xFFFF
    return struct.pack("!HHHH", sport, dport, length, csum) + payload


def tcp(
    src_ip,
    dst_ip,
    sport,
    dport,
    seq,
    ack,
    flags,
    payload=b"",
    window=8192,
    options=b"",
    doff=None,
):
    if doff is None:
        doff = (20 + len(options)) // 4
    hdr = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        doff << 4,
        flags,
        window,
        0,
        0,
    )
    hdr += options
    seg = hdr + payload
    csum = checksum(_pseudo_hdr(ip(src_ip), ip(dst_ip), IPPROTO_TCP, len(seg)) + seg)
    return seg[:16] + struct.pack("!H", csum) + seg[18:]


def icmp_echo(ident, seq, payload, reply=False):
    typ = 0 if reply else 8
    hdr = struct.pack("!BBHHH", typ, 0, 0, ident, seq)
    csum = checksum(hdr + payload)
    return struct.pack("!BBHHH", typ, 0, csum, ident, seq) + payload


# --------------------------------------------------------------------------
# parser
# --------------------------------------------------------------------------


@dataclass
class Frame:
    raw: bytes
    dst: bytes
    src: bytes
    ethertype: int
    # ARP
    arp_op: int = None
    sha: bytes = None
    spa: bytes = None
    tha: bytes = None
    tpa: bytes = None
    # IPv4
    ip_src: bytes = None
    ip_dst: bytes = None
    ip_proto: int = None
    ttl: int = None
    # UDP/TCP
    sport: int = None
    dport: int = None
    payload: bytes = b""
    # TCP
    seq: int = None
    ack: int = None
    flags: int = None
    tcp_options: bytes = b""
    # ICMP
    icmp_type: int = None
    icmp_code: int = None
    icmp_id: int = None
    icmp_seq: int = None
    errors: list = field(default_factory=list)

    @property
    def is_arp(self):
        return self.arp_op is not None

    @property
    def is_udp(self):
        return self.ip_proto == IPPROTO_UDP and self.sport is not None

    @property
    def is_tcp(self):
        return self.ip_proto == IPPROTO_TCP and self.seq is not None

    @property
    def is_icmp(self):
        return self.ip_proto == IPPROTO_ICMP and self.icmp_type is not None


def parse(raw):
    """Parse a frame. Malformed IPv4 frames raise PacketError."""
    if len(raw) < 14:
        raise PacketError("short ethernet frame")

    dst, src, ethertype = raw[0:6], raw[6:12], struct.unpack("!H", raw[12:14])[0]
    frame = Frame(raw=raw, dst=dst, src=src, ethertype=ethertype)
    body = raw[14:]

    if ethertype == ETH_P_ARP:
        if len(body) < 28:
            raise PacketError("short ARP frame")
        hrd, pro, hln, pln, op = struct.unpack("!HHBBH", body[:8])
        if (hrd, pro, hln, pln) != (1, ETH_P_IP, 6, 4):
            raise PacketError(f"unexpected ARP header {hrd} {pro} {hln} {pln}")
        frame.arp_op = op
        frame.sha = body[8:14]
        frame.spa = body[14:18]
        frame.tha = body[18:24]
        frame.tpa = body[24:28]
        return frame

    if ethertype != ETH_P_IP:
        return frame

    if len(body) < 20:
        raise PacketError("short IPv4 frame")

    ver_ihl, _tos, tot_len, _ident, _frag, ttl, proto, _csum = struct.unpack(
        "!BBHHHBBH", body[:12]
    )
    if ver_ihl >> 4 != 4:
        raise PacketError("not IPv4")
    ihl = (ver_ihl & 0xF) * 4
    if ihl < 20 or tot_len < ihl or tot_len > len(body):
        raise PacketError(
            f"bad IPv4 lengths ihl={ihl} tot_len={tot_len} frame={len(body)}"
        )
    if checksum(body[:ihl]) != 0:
        raise PacketError("bad IPv4 header checksum")

    frame.ip_src = body[12:16]
    frame.ip_dst = body[16:20]
    frame.ip_proto = proto
    frame.ttl = ttl
    l4 = body[ihl:tot_len]

    if proto == IPPROTO_UDP:
        if len(l4) < 8:
            raise PacketError("short UDP packet")
        sport, dport, length, csum = struct.unpack("!HHHH", l4[:8])
        if length != len(l4):
            raise PacketError(f"bad UDP length {length} != {len(l4)}")
        if csum == 0:
            raise PacketError("UDP checksum missing")
        if checksum(_pseudo_hdr(frame.ip_src, frame.ip_dst, proto, length) + l4) != 0:
            raise PacketError("bad UDP checksum")
        frame.sport, frame.dport = sport, dport
        frame.payload = l4[8:]
    elif proto == IPPROTO_TCP:
        if len(l4) < 20:
            raise PacketError("short TCP segment")
        sport, dport, seq, ack, doff, flags = struct.unpack("!HHIIBB", l4[:14])
        doff = (doff >> 4) * 4
        if doff < 20 or doff > len(l4):
            raise PacketError("bad TCP data offset")
        if checksum(_pseudo_hdr(frame.ip_src, frame.ip_dst, proto, len(l4)) + l4) != 0:
            raise PacketError("bad TCP checksum")
        frame.sport, frame.dport = sport, dport
        frame.seq, frame.ack, frame.flags = seq, ack, flags
        frame.tcp_options = l4[20:doff]
        frame.payload = l4[doff:]
    elif proto == IPPROTO_ICMP:
        if len(l4) < 8:
            raise PacketError("short ICMP packet")
        if checksum(l4) != 0:
            raise PacketError("bad ICMP checksum")
        typ, code, _csum, ident, seq = struct.unpack("!BBHHH", l4[:8])
        frame.icmp_type, frame.icmp_code = typ, code
        frame.icmp_id, frame.icmp_seq = ident, seq
        frame.payload = l4[8:]

    return frame


# --------------------------------------------------------------------------
# TFTP
# --------------------------------------------------------------------------

TFTP_RRQ = 1
TFTP_WRQ = 2
TFTP_DATA = 3
TFTP_ACK = 4
TFTP_ERROR = 5


def tftp_request(opcode, filename, mode="octet", options=None):
    data = struct.pack("!H", opcode) + filename.encode() + b"\0" + mode.encode() + b"\0"
    for key, value in (options or {}).items():
        data += key.encode() + b"\0" + str(value).encode() + b"\0"
    return data


def tftp_ack(block):
    return struct.pack("!HH", TFTP_ACK, block & 0xFFFF)


def tftp_data(block, payload):
    return struct.pack("!HH", TFTP_DATA, block & 0xFFFF) + payload


def tftp_error(code, msg):
    return struct.pack("!HH", TFTP_ERROR, code) + msg.encode() + b"\0"


def tftp_parse(payload):
    if len(payload) < 4:
        raise PacketError("short TFTP packet")
    opcode, block = struct.unpack("!HH", payload[:4])
    return opcode, block, payload[4:]


def tftp_parse_request(payload):
    """Return (opcode, filename, mode) of a RRQ/WRQ."""
    opcode = struct.unpack("!H", payload[:2])[0]
    parts = payload[2:].split(b"\0")
    if len(parts) < 3:
        raise PacketError(f"malformed TFTP request {payload!r}")
    return opcode, parts[0].decode(), parts[1].decode()
