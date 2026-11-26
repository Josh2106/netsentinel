"""Packet decoding and pcap/pcapng I/O.

We use :mod:`dpkt` rather than scapy for the offline path. dpkt is a thin,
pure-Python decoder that parses on demand, which makes it roughly an order of
magnitude faster than scapy's layered dissectors when reading large captures,
and it reads both pcap and pcapng without extra dependencies. Scapy is only
used (optionally) for live capture, where its cross-platform ``sniff`` wrapper
around libpcap/Npcap is worth the weight; the raw bytes it captures are fed
through the same decoder below so both paths produce identical
:class:`Packet` objects.
"""

from __future__ import annotations

import logging
import socket
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

import dpkt

log = logging.getLogger(__name__)

# TCP flag bits (RFC 793 / RFC 3168).
FIN = 0x01
SYN = 0x02
RST = 0x04
PSH = 0x08
ACK = 0x10
URG = 0x20
ECE = 0x40
CWR = 0x80

FLAG_CHARS: dict[str, int] = {
    "F": FIN,
    "S": SYN,
    "R": RST,
    "P": PSH,
    "A": ACK,
    "U": URG,
    "E": ECE,
    "C": CWR,
}

# libpcap link-layer header types we understand.
DLT_NULL = 0
DLT_EN10MB = 1
DLT_RAW = 101
DLT_RAW_ALT = (12, 14)
DLT_LINUX_SLL = 113

PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


@dataclass(frozen=True, slots=True)
class Packet:
    """A decoded L3/L4 packet, independent of the capture library.

    ``length`` is the IP datagram length on the wire; ``payload`` is the L4
    payload (TCP/UDP data or the ICMP body).
    """

    ts: float
    src: str
    dst: str
    proto: str  # "tcp" | "udp" | "icmp" | "ip"
    sport: int = 0
    dport: int = 0
    length: int = 0
    payload: bytes = b""
    tcp_flags: int = 0
    icmp_type: int | None = None
    icmp_code: int | None = None
    ttl: int = 64
    fragment: bool = False

    def has_flags(self, mask: int) -> bool:
        return (self.tcp_flags & mask) == mask

    def flag_string(self) -> str:
        return "".join(c for c, bit in FLAG_CHARS.items() if self.tcp_flags & bit)


def _inet(addr: bytes) -> str:
    if len(addr) == 4:
        return socket.inet_ntop(socket.AF_INET, addr)
    return socket.inet_ntop(socket.AF_INET6, addr)


def _decode_ip(ts: float, ip: dpkt.ip.IP | dpkt.ip6.IP6) -> Packet | None:
    if isinstance(ip, dpkt.ip.IP):
        src, dst = _inet(ip.src), _inet(ip.dst)
        ttl = int(ip.ttl)
        length = int(ip.len)
        not_first_fragment = bool(ip.offset)
        fragment = bool(ip.mf) or not_first_fragment
    else:
        src, dst = _inet(ip.src), _inet(ip.dst)
        ttl = int(ip.hlim)
        length = int(ip.plen) + 40
        fragment = False
        not_first_fragment = False

    l4 = ip.data
    if not_first_fragment or isinstance(l4, bytes):
        # Non-initial fragment or unknown L4: no transport header to parse.
        return Packet(
            ts=ts,
            src=src,
            dst=dst,
            proto="ip",
            length=length,
            ttl=ttl,
            payload=bytes(l4) if isinstance(l4, bytes) else b"",
            fragment=fragment,
        )
    if isinstance(l4, dpkt.tcp.TCP):
        return Packet(
            ts=ts,
            src=src,
            dst=dst,
            proto="tcp",
            sport=int(l4.sport),
            dport=int(l4.dport),
            length=length,
            payload=bytes(l4.data),
            tcp_flags=int(l4.flags),
            ttl=ttl,
            fragment=fragment,
        )
    if isinstance(l4, dpkt.udp.UDP):
        return Packet(
            ts=ts,
            src=src,
            dst=dst,
            proto="udp",
            sport=int(l4.sport),
            dport=int(l4.dport),
            length=length,
            payload=bytes(l4.data),
            ttl=ttl,
            fragment=fragment,
        )
    if isinstance(l4, dpkt.icmp.ICMP | dpkt.icmp6.ICMP6):
        body = l4.data
        payload = bytes(body.data) if hasattr(body, "data") else bytes(body)
        return Packet(
            ts=ts,
            src=src,
            dst=dst,
            proto="icmp",
            length=length,
            payload=payload,
            icmp_type=int(l4.type),
            icmp_code=int(l4.code),
            ttl=ttl,
            fragment=fragment,
        )
    return Packet(ts=ts, src=src, dst=dst, proto="ip", length=length, ttl=ttl, fragment=fragment)


def decode_frame(ts: float, buf: bytes, linktype: int = DLT_EN10MB) -> Packet | None:
    """Decode one captured frame. Returns ``None`` for non-IP or malformed frames."""
    try:
        if linktype == DLT_EN10MB:
            l3 = dpkt.ethernet.Ethernet(buf).data
        elif linktype == DLT_LINUX_SLL:
            l3 = dpkt.sll.SLL(buf).data
        elif linktype == DLT_NULL:
            l3 = dpkt.loopback.Loopback(buf).data
        elif linktype == DLT_RAW or linktype in DLT_RAW_ALT:
            version = buf[0] >> 4 if buf else 0
            l3 = dpkt.ip.IP(buf) if version == 4 else dpkt.ip6.IP6(buf)
        else:
            return None
    except (dpkt.UnpackError, IndexError, ValueError):
        return None
    if not isinstance(l3, dpkt.ip.IP | dpkt.ip6.IP6):
        return None
    try:
        return _decode_ip(ts, l3)
    except (dpkt.UnpackError, ValueError, AttributeError):  # pragma: no cover - defensive
        return None


@dataclass
class ReadStats:
    frames: int = 0
    decoded: int = 0
    skipped: int = 0
    linktype: int = DLT_EN10MB
    errors: list[str] = field(default_factory=list)


def _open_reader(fh: BinaryIO) -> dpkt.pcap.Reader | dpkt.pcapng.Reader:
    magic = fh.read(4)
    fh.seek(0)
    if magic == PCAPNG_MAGIC:
        return dpkt.pcapng.Reader(fh)
    return dpkt.pcap.Reader(fh)


def read_pcap(path: str | Path, stats: ReadStats | None = None) -> Iterator[Packet]:
    """Stream decoded packets from a pcap or pcapng file.

    Frames that are not IP, or are truncated, are counted in ``stats.skipped``
    rather than raising, because real captures routinely contain ARP, LLDP and
    snap-length-truncated frames.
    """
    stats = stats if stats is not None else ReadStats()
    with Path(path).open("rb") as fh:
        reader = _open_reader(fh)
        stats.linktype = int(reader.datalink())
        try:
            for ts, buf in reader:
                stats.frames += 1
                pkt = decode_frame(float(ts), bytes(buf), stats.linktype)
                if pkt is None:
                    stats.skipped += 1
                    continue
                stats.decoded += 1
                yield pkt
        except (dpkt.NeedData, dpkt.UnpackError) as exc:
            # Truncated trailing record: keep what we have.
            stats.errors.append(f"truncated capture: {exc}")
            log.warning("capture %s ended with a truncated record", path)


def write_pcap(
    path: str | Path, frames: Iterable[tuple[float, bytes]], linktype: int = DLT_EN10MB
) -> int:
    """Write ``(timestamp, frame_bytes)`` records to a classic pcap file."""
    count = 0
    with Path(path).open("wb") as fh:
        writer = dpkt.pcap.Writer(fh, linktype=linktype)
        for ts, buf in frames:
            writer.writepkt(buf, ts=ts)
            count += 1
    return count
