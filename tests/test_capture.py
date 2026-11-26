from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from netsentinel.capture import IterableSource, LiveSource, PcapSource
from netsentinel.packets import SYN, write_pcap
from netsentinel.synth import tcp_frame

from conftest import make_packet as P


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, s: float) -> None:
        self.sleeps.append(s)
        self.now += s


@pytest.fixture
def small_pcap(tmp_path: Path) -> Path:
    path = tmp_path / "p.pcap"
    write_pcap(
        path,
        [
            (100.0 + t, tcp_frame("10.0.0.1", "10.0.0.2", 1000 + i, 80, SYN))
            for i, t in enumerate([0.0, 1.0, 3.0])
        ],
    )
    return path


def test_pcap_source_without_pacing(small_pcap: Path) -> None:
    fc = FakeClock()
    pkts = list(PcapSource(small_pcap, sleep=fc.sleep, clock=fc.clock))
    assert len(pkts) == 3 and fc.sleeps == []


def test_pcap_source_paces_at_speed(small_pcap: Path) -> None:
    fc = FakeClock()
    list(PcapSource(small_pcap, speed=2.0, sleep=fc.sleep, clock=fc.clock))
    assert fc.sleeps == pytest.approx([0.5, 1.0])  # gaps 1 s and 2 s at 2x


def test_pcap_source_caps_long_gaps(small_pcap: Path) -> None:
    fc = FakeClock()
    list(PcapSource(small_pcap, speed=0.1, sleep=fc.sleep, clock=fc.clock, max_gap=2.0))
    assert max(fc.sleeps) == 2.0


def test_pcap_source_loop_shifts_timestamps(small_pcap: Path) -> None:
    src = PcapSource(small_pcap, loop=True)
    it = iter(src)
    ts = [next(it).ts for _ in range(6)]
    assert ts[:3] == pytest.approx([100.0, 101.0, 103.0])
    assert ts[3:] == pytest.approx([104.0, 105.0, 107.0])  # +duration +1 s
    assert ts == sorted(ts)


def test_pcap_source_rejects_bad_speed(small_pcap: Path) -> None:
    with pytest.raises(ValueError, match="positive"):
        PcapSource(small_pcap, speed=0)


def test_iterable_source() -> None:
    pkts = [P(0.0), P(1.0)]
    assert list(IterableSource(pkts)) == pkts


class FakeEther:
    """Stands in for a scapy Ether packet: bytes() and a .time attribute."""

    def __init__(self, raw: bytes, ts: float) -> None:
        self._raw, self.time = raw, ts

    def __bytes__(self) -> bytes:
        return self._raw


FakeEther.__name__ = "Ether"


def test_live_source_with_fake_sniffer() -> None:
    frames = [
        FakeEther(tcp_frame("10.0.0.1", "10.0.0.2", 1, 22, SYN), 5.0),
        FakeEther(b"\x00garbage", 6.0),
    ]
    seen: dict[str, Any] = {}

    def sniff(**kwargs: Any) -> None:
        seen.update(kwargs)
        for f in frames:
            kwargs["prn"](f)

    src = LiveSource("eth0", bpf="tcp", sniffer=sniff)
    pkts = list(src)
    assert len(pkts) == 1 and pkts[0].dport == 22 and pkts[0].ts == 5.0
    assert seen["iface"] == "eth0" and seen["filter"] == "tcp" and seen["store"] is False
    assert seen["stop_filter"](None) is False
    src.stop()
    assert seen["stop_filter"](None) is True


def test_live_source_drops_when_queue_full() -> None:
    def sniff(**kwargs: Any) -> None:
        for _ in range(5):
            kwargs["prn"](FakeEther(tcp_frame("10.0.0.1", "10.0.0.2", 1, 22, SYN), 1.0))

    src = LiveSource("eth0", sniffer=sniff, queue_size=2)
    # Fill the queue synchronously before anything consumes it.
    sniff(prn=src._on_packet)
    assert src.dropped == 3


def test_live_source_surfaces_capture_errors() -> None:
    def sniff(**_: Any) -> None:
        raise PermissionError("Operation not permitted")

    with pytest.raises(RuntimeError, match="capture failed"):
        list(LiveSource("eth0", sniffer=sniff))
