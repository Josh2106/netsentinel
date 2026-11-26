from __future__ import annotations

import socket
from pathlib import Path

import dpkt
import pytest

from netsentinel.packets import (
    ACK,
    DLT_LINUX_SLL,
    DLT_NULL,
    DLT_RAW,
    FIN,
    PSH,
    SYN,
    Packet,
    ReadStats,
    decode_frame,
    read_pcap,
    write_pcap,
)
from netsentinel.synth import dns_message, icmp_echo_frame, tcp_frame, udp_frame

from conftest import SAMPLE_PCAP


def test_decode_tcp_frame() -> None:
    frame = tcp_frame("10.0.0.1", "10.0.0.2", 1234, 80, SYN | ACK, payload=b"hi")
    pkt = decode_frame(1.5, frame)
    assert pkt == Packet(
        ts=1.5,
        src="10.0.0.1",
        dst="10.0.0.2",
        proto="tcp",
        sport=1234,
        dport=80,
        length=42,
        payload=b"hi",
        tcp_flags=SYN | ACK,
    )
    assert pkt.has_flags(SYN)
    assert not pkt.has_flags(FIN)
    assert pkt.flag_string() == "SA"


def test_decode_udp_and_icmp() -> None:
    q = dns_message("example.com", txid=7)
    udp = decode_frame(0.0, udp_frame("10.0.0.1", "10.0.0.53", 5353, 53, q))
    assert udp is not None and udp.proto == "udp" and udp.dport == 53 and udp.payload == q
    icmp = decode_frame(0.0, icmp_echo_frame("10.0.0.1", "10.0.0.2", 1, 1))
    assert icmp is not None and icmp.proto == "icmp" and icmp.icmp_type == 8
    assert icmp.icmp_code == 0
    assert b"synthetic-ping" in icmp.payload


def test_non_ip_and_garbage_frames_are_skipped() -> None:
    arp = dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_ARP, data=dpkt.arp.ARP())
    assert decode_frame(0.0, bytes(arp)) is None
    assert decode_frame(0.0, b"\x00\x01") is None
    assert decode_frame(0.0, b"\x00" * 20, linktype=9999) is None


def _ip_bytes(proto: int = dpkt.ip.IP_PROTO_TCP) -> bytes:
    tcp = dpkt.tcp.TCP(sport=1, dport=2, flags=PSH | ACK, data=b"x")
    ip = dpkt.ip.IP(
        src=socket.inet_aton("1.1.1.1"), dst=socket.inet_aton("2.2.2.2"), p=proto, data=tcp
    )
    ip.len = 20 + len(bytes(tcp))
    return bytes(ip)


def test_raw_ip_linktype() -> None:
    pkt = decode_frame(0.0, _ip_bytes(), linktype=DLT_RAW)
    assert pkt is not None and pkt.src == "1.1.1.1" and pkt.dport == 2


def test_linux_sll_and_loopback_linktypes() -> None:
    sll = dpkt.sll.SLL(ethtype=dpkt.ethernet.ETH_TYPE_IP, data=dpkt.ip.IP(_ip_bytes()))
    pkt = decode_frame(0.0, bytes(sll), linktype=DLT_LINUX_SLL)
    assert pkt is not None and pkt.proto == "tcp"
    loop = dpkt.loopback.Loopback(family=socket.AF_INET, data=dpkt.ip.IP(_ip_bytes()))
    loop_bytes = bytes(loop)
    pkt = decode_frame(0.0, loop_bytes, linktype=DLT_NULL)
    assert pkt is not None and pkt.dst == "2.2.2.2"


def test_ipv6_udp() -> None:
    udp = dpkt.udp.UDP(sport=1000, dport=53, data=b"q")
    udp.ulen = 9
    ip6 = dpkt.ip6.IP6(
        src=socket.inet_pton(socket.AF_INET6, "2001:db8::1"),
        dst=socket.inet_pton(socket.AF_INET6, "2001:db8::2"),
        nxt=dpkt.ip.IP_PROTO_UDP,
        hlim=60,
        data=udp,
        plen=len(bytes(udp)),
    )
    eth = dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP6, data=ip6)
    pkt = decode_frame(0.0, bytes(eth))
    assert pkt is not None
    assert (pkt.src, pkt.proto, pkt.dport, pkt.ttl) == ("2001:db8::1", "udp", 53, 60)


def test_unknown_l4_protocol_becomes_ip() -> None:
    ip = dpkt.ip.IP(
        src=socket.inet_aton("1.1.1.1"), dst=socket.inet_aton("2.2.2.2"), p=47, data=b"\x00" * 8
    )
    ip.len = 28
    pkt = decode_frame(0.0, bytes(ip), linktype=DLT_RAW)
    assert pkt is not None and pkt.proto == "ip" and pkt.sport == 0


def test_non_first_fragment_has_no_ports() -> None:
    ip = dpkt.ip.IP(
        src=socket.inet_aton("1.1.1.1"),
        dst=socket.inet_aton("2.2.2.2"),
        p=dpkt.ip.IP_PROTO_TCP,
        data=b"\x00" * 16,
    )
    ip.offset = 64
    ip.len = 36
    pkt = decode_frame(0.0, bytes(ip), linktype=DLT_RAW)
    assert pkt is not None and pkt.fragment and pkt.proto == "ip"


def test_pcap_roundtrip(tmp_path: Path) -> None:
    frames = [(1.0 + i, tcp_frame("10.0.0.1", "10.0.0.2", 1000 + i, 80, SYN)) for i in range(5)]
    path = tmp_path / "x.pcap"
    assert write_pcap(path, frames) == 5
    stats = ReadStats()
    pkts = list(read_pcap(path, stats))
    assert [p.sport for p in pkts] == [1000, 1001, 1002, 1003, 1004]
    assert pkts[0].ts == pytest.approx(1.0)
    assert stats.frames == stats.decoded == 5 and stats.skipped == 0


def test_pcapng_is_supported(tmp_path: Path) -> None:
    path = tmp_path / "x.pcapng"
    with path.open("wb") as fh:
        w = dpkt.pcapng.Writer(fh)
        w.writepkt(tcp_frame("10.0.0.1", "10.0.0.2", 1, 2, SYN), ts=3.0)
    pkts = list(read_pcap(path))
    assert len(pkts) == 1 and pkts[0].ts == pytest.approx(3.0)


def test_truncated_capture_keeps_complete_records(tmp_path: Path) -> None:
    path = tmp_path / "t.pcap"
    write_pcap(path, [(float(i), tcp_frame("10.0.0.1", "10.0.0.2", 1, 2, SYN)) for i in range(3)])
    data = path.read_bytes()
    # Cut inside the last record's 16-byte header: reader stops cleanly, keeps the rest.
    path.write_bytes(data[:-62])
    stats = ReadStats()
    pkts = list(read_pcap(path, stats))
    assert len(pkts) == 2
    assert stats.errors and "truncated" in stats.errors[0]


def test_snaplen_truncated_frame_is_decoded_best_effort(tmp_path: Path) -> None:
    path = tmp_path / "s.pcap"
    write_pcap(path, [(0.0, tcp_frame("10.0.0.1", "10.0.0.2", 1, 2, SYN)[:40])])
    pkts = list(read_pcap(path))
    # IP header survives, TCP header does not: we keep the L3 view.
    assert len(pkts) == 1 and pkts[0].proto == "ip" and pkts[0].src == "10.0.0.1"


def test_sample_pcap_is_present_and_decodes() -> None:
    stats = ReadStats()
    pkts = list(read_pcap(SAMPLE_PCAP, stats))
    assert len(pkts) > 1000
    assert stats.skipped == 0
    assert {p.proto for p in pkts} == {"tcp", "udp", "icmp"}
