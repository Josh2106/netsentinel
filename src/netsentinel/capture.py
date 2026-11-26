"""Packet sources: pcap files (optionally paced for replay), live capture, and test fakes.

Every source is just an iterable of :class:`~netsentinel.packets.Packet`, so the
detector never knows whether it is reading a file or an interface.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any, Protocol, cast

from netsentinel.packets import DLT_EN10MB, DLT_RAW, Packet, ReadStats, decode_frame, read_pcap

log = logging.getLogger(__name__)


class PacketSource(Protocol):
    def __iter__(self) -> Iterator[Packet]: ...


class PcapSource:
    """Read a capture file. With ``speed`` set, sleep to reproduce the original timing
    (``speed=10`` plays ten times faster than real time); ``loop`` repeats forever,
    shifting timestamps so each pass continues where the last ended."""

    def __init__(
        self,
        path: str | Path,
        speed: float | None = None,
        loop: bool = False,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
        max_gap: float = 5.0,
    ) -> None:
        if speed is not None and speed <= 0:
            raise ValueError("speed must be positive")
        self.path = Path(path)
        self.speed = speed
        self.loop = loop
        self.max_gap = max_gap
        self._sleep = sleep
        self._clock = clock
        self.stats = ReadStats()

    def __iter__(self) -> Iterator[Packet]:
        offset = 0.0
        while True:
            first_ts: float | None = None
            last_ts = 0.0
            wall_start = self._clock()
            for pkt in read_pcap(self.path, self.stats):
                if first_ts is None:
                    first_ts = pkt.ts
                if self.speed is not None:
                    due = (pkt.ts - first_ts) / self.speed
                    delay = due - (self._clock() - wall_start)
                    if delay > 0:
                        self._sleep(min(delay, self.max_gap))
                last_ts = pkt.ts
                yield _shift(pkt, offset) if offset else pkt
            if not self.loop or first_ts is None:
                return
            offset += (last_ts - first_ts) + 1.0


def _shift(pkt: Packet, offset: float) -> Packet:
    return Packet(
        ts=pkt.ts + offset,
        src=pkt.src,
        dst=pkt.dst,
        proto=pkt.proto,
        sport=pkt.sport,
        dport=pkt.dport,
        length=pkt.length,
        payload=pkt.payload,
        tcp_flags=pkt.tcp_flags,
        icmp_type=pkt.icmp_type,
        icmp_code=pkt.icmp_code,
        ttl=pkt.ttl,
        fragment=pkt.fragment,
    )


class IterableSource:
    """Wraps any iterable of packets (used by tests and as a fake capture device)."""

    def __init__(self, packets: Iterable[Packet]) -> None:
        self._packets = packets

    def __iter__(self) -> Iterator[Packet]:
        return iter(self._packets)


SnifferFactory = Callable[..., Any]


class LiveSource:
    """Live capture through scapy's ``sniff`` (libpcap / Npcap).

    Requires the optional ``scapy`` dependency (``pip install netsentinel[live]``)
    and capture privileges: root or CAP_NET_RAW on Linux, Npcap on Windows.
    Frames are re-decoded with netsentinel's own decoder so live and offline
    analysis behave identically.

    ``sniffer`` is injectable so the threading/queue logic can be tested
    without a network interface.
    """

    _STOP = object()

    def __init__(
        self,
        iface: str | None,
        bpf: str | None = None,
        count: int = 0,
        sniffer: SnifferFactory | None = None,
        queue_size: int = 10_000,
    ) -> None:
        self.iface = iface
        self.bpf = bpf
        self.count = count
        self._sniffer = sniffer
        self._queue: queue.Queue[object] = queue.Queue(maxsize=queue_size)
        self._stop = threading.Event()
        self.dropped = 0

    def _resolve_sniffer(self) -> SnifferFactory:
        if self._sniffer is not None:
            return self._sniffer
        try:
            from scapy.all import sniff  # noqa: PLC0415 - optional dependency
        except ImportError as exc:  # pragma: no cover - depends on environment
            raise RuntimeError(
                "live capture needs scapy: pip install 'netsentinel[live]' "
                "(and Npcap on Windows / root or CAP_NET_RAW on Linux)"
            ) from exc
        return cast(SnifferFactory, sniff)

    def _on_packet(self, frame: Any) -> None:
        try:
            raw = bytes(frame)
            ts = float(getattr(frame, "time", time.time()))
            linktype = DLT_EN10MB if type(frame).__name__ == "Ether" else DLT_RAW
            self._queue.put_nowait((ts, raw, linktype))
        except queue.Full:
            self.dropped += 1

    def _run(self, sniff: SnifferFactory) -> None:
        try:
            sniff(
                iface=self.iface,
                filter=self.bpf,
                prn=self._on_packet,
                store=False,
                count=self.count,
                stop_filter=lambda _: self._stop.is_set(),
            )
        except Exception as exc:
            self._queue.put(exc)
        finally:
            self._queue.put(self._STOP)

    def stop(self) -> None:
        self._stop.set()

    def __iter__(self) -> Iterator[Packet]:
        sniff = self._resolve_sniffer()
        thread = threading.Thread(
            target=self._run, args=(sniff,), daemon=True, name="netsentinel-capture"
        )
        thread.start()
        while True:
            item = self._queue.get()
            if item is self._STOP:
                return
            if isinstance(item, Exception):
                raise RuntimeError(f"capture failed on {self.iface!r}: {item}") from item
            ts, raw, linktype = cast(tuple[float, bytes, int], item)
            pkt = decode_frame(ts, raw, linktype)
            if pkt is not None:
                yield pkt
