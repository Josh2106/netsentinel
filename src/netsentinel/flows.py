"""Bidirectional flow assembly and CICFlowMeter-style flow features.

A flow is the set of packets sharing a canonical 5-tuple
``(proto, endpoint_a, endpoint_b)`` where the two endpoints are sorted so both
directions map to the same key. The *initiator* (the sender of the first
packet seen) defines the forward direction.

Flows end when any of these happen:

* TCP teardown: a RST, or a FIN from both sides.
* Idle timeout: no packet for ``idle_timeout`` seconds.
* Active timeout: the flow has been open for ``active_timeout`` seconds, in
  which case it is exported and a fresh flow continues (as CICFlowMeter does).

Timeouts are evaluated against *packet* time, not wall-clock time, so offline
analysis of a pcap is deterministic and independent of how fast we read it.
"""

from __future__ import annotations

import math
from collections import OrderedDict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field

from netsentinel.packets import ACK, CWR, ECE, FIN, PSH, RST, SYN, URG, Packet


class RunningStats:
    """Welford's online mean/variance with min/max. Population std."""

    __slots__ = ("_m2", "count", "max", "mean", "min")

    def __init__(self) -> None:
        self.count = 0
        self.mean = 0.0
        self._m2 = 0.0
        self.min = math.inf
        self.max = -math.inf

    def push(self, x: float) -> None:
        self.count += 1
        delta = x - self.mean
        self.mean += delta / self.count
        self._m2 += delta * (x - self.mean)
        self.min = min(self.min, x)
        self.max = max(self.max, x)

    @property
    def std(self) -> float:
        if self.count < 2:
            return 0.0
        return math.sqrt(max(self._m2 / self.count, 0.0))

    def safe_min(self) -> float:
        return 0.0 if self.count == 0 else self.min

    def safe_max(self) -> float:
        return 0.0 if self.count == 0 else self.max


@dataclass(frozen=True, slots=True, order=True)
class FlowKey:
    proto: str
    a_ip: str
    a_port: int
    b_ip: str
    b_port: int

    @classmethod
    def from_packet(cls, pkt: Packet) -> FlowKey:
        a = (pkt.src, pkt.sport)
        b = (pkt.dst, pkt.dport)
        if b < a:
            a, b = b, a
        return cls(pkt.proto, a[0], a[1], b[0], b[1])

    def __str__(self) -> str:
        return f"{self.proto}:{self.a_ip}:{self.a_port}<->{self.b_ip}:{self.b_port}"


FLOW_FEATURE_NAMES: tuple[str, ...] = (
    "duration",
    "fwd_packets",
    "bwd_packets",
    "total_packets",
    "fwd_bytes",
    "bwd_bytes",
    "total_bytes",
    "fwd_payload_bytes",
    "bwd_payload_bytes",
    "flow_bytes_per_s",
    "flow_packets_per_s",
    "flow_iat_mean",
    "flow_iat_std",
    "flow_iat_min",
    "flow_iat_max",
    "fwd_iat_mean",
    "fwd_iat_std",
    "bwd_iat_mean",
    "bwd_iat_std",
    "payload_mean",
    "payload_std",
    "payload_min",
    "payload_max",
    "fwd_payload_mean",
    "bwd_payload_mean",
    "syn_count",
    "fin_count",
    "rst_count",
    "psh_count",
    "ack_count",
    "urg_count",
    "ece_count",
    "cwr_count",
    "down_up_ratio",
)

_FLAG_FIELDS = (
    (SYN, "syn"),
    (FIN, "fin"),
    (RST, "rst"),
    (PSH, "psh"),
    (ACK, "ack"),
    (URG, "urg"),
    (ECE, "ece"),
    (CWR, "cwr"),
)


@dataclass(slots=True)
class Flow:
    """Mutable per-flow accumulator. Use :meth:`features` for the feature vector."""

    key: FlowKey
    src: str
    sport: int
    dst: str
    dport: int
    proto: str
    start: float
    last: float
    fwd_packets: int = 0
    bwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    fwd_payload_bytes: int = 0
    bwd_payload_bytes: int = 0
    flag_counts: dict[str, int] = field(
        default_factory=lambda: dict.fromkeys(
            ("syn", "fin", "rst", "psh", "ack", "urg", "ece", "cwr"), 0
        )
    )
    flow_iat: RunningStats = field(default_factory=RunningStats)
    fwd_iat: RunningStats = field(default_factory=RunningStats)
    bwd_iat: RunningStats = field(default_factory=RunningStats)
    payload: RunningStats = field(default_factory=RunningStats)
    fwd_payload: RunningStats = field(default_factory=RunningStats)
    bwd_payload: RunningStats = field(default_factory=RunningStats)
    _last_fwd: float | None = None
    _last_bwd: float | None = None
    # TCP state, used to derive the KDD "flag" (connection status) feature.
    orig_syn: bool = False
    resp_synack: bool = False
    orig_fin: bool = False
    resp_fin: bool = False
    orig_rst: bool = False
    resp_rst: bool = False
    icmp_type: int | None = None
    end_reason: str = "open"

    @classmethod
    def start_from(cls, pkt: Packet, key: FlowKey | None = None) -> Flow:
        return cls(
            key=key or FlowKey.from_packet(pkt),
            src=pkt.src,
            sport=pkt.sport,
            dst=pkt.dst,
            dport=pkt.dport,
            proto=pkt.proto,
            start=pkt.ts,
            last=pkt.ts,
            icmp_type=pkt.icmp_type,
        )

    @property
    def flow_id(self) -> str:
        return f"{self.key}@{self.start:.6f}"

    def is_forward(self, pkt: Packet) -> bool:
        return pkt.src == self.src and pkt.sport == self.sport

    def add(self, pkt: Packet) -> None:
        forward = self.is_forward(pkt)
        # Out-of-order capture timestamps are clamped so IATs stay non-negative.
        ts = max(pkt.ts, self.last)
        if self.fwd_packets + self.bwd_packets > 0:
            self.flow_iat.push(ts - self.last)
        self.last = ts
        plen = len(pkt.payload)
        self.payload.push(plen)
        if forward:
            if self._last_fwd is not None:
                self.fwd_iat.push(ts - self._last_fwd)
            self._last_fwd = ts
            self.fwd_packets += 1
            self.fwd_bytes += pkt.length
            self.fwd_payload_bytes += plen
            self.fwd_payload.push(plen)
        else:
            if self._last_bwd is not None:
                self.bwd_iat.push(ts - self._last_bwd)
            self._last_bwd = ts
            self.bwd_packets += 1
            self.bwd_bytes += pkt.length
            self.bwd_payload_bytes += plen
            self.bwd_payload.push(plen)

        if pkt.proto == "tcp":
            flags = pkt.tcp_flags
            for bit, name in _FLAG_FIELDS:
                if flags & bit:
                    self.flag_counts[name] += 1
            if forward:
                if flags & SYN and not flags & ACK:
                    self.orig_syn = True
                if flags & FIN:
                    self.orig_fin = True
                if flags & RST:
                    self.orig_rst = True
            else:
                if flags & SYN and flags & ACK:
                    self.resp_synack = True
                if flags & FIN:
                    self.resp_fin = True
                if flags & RST:
                    self.resp_rst = True

    @property
    def packets(self) -> int:
        return self.fwd_packets + self.bwd_packets

    @property
    def duration(self) -> float:
        return max(self.last - self.start, 0.0)

    def is_closed(self) -> bool:
        return self.proto == "tcp" and (
            self.orig_rst or self.resp_rst or (self.orig_fin and self.resp_fin)
        )

    def features(self) -> dict[str, float]:
        dur = self.duration
        total_packets = self.packets
        total_bytes = self.fwd_bytes + self.bwd_bytes
        # Single-packet flows have zero duration; rates are reported as 0, not inf.
        rate_div = dur if dur > 0 else 0.0
        fc = self.flag_counts
        return {
            "duration": dur,
            "fwd_packets": float(self.fwd_packets),
            "bwd_packets": float(self.bwd_packets),
            "total_packets": float(total_packets),
            "fwd_bytes": float(self.fwd_bytes),
            "bwd_bytes": float(self.bwd_bytes),
            "total_bytes": float(total_bytes),
            "fwd_payload_bytes": float(self.fwd_payload_bytes),
            "bwd_payload_bytes": float(self.bwd_payload_bytes),
            "flow_bytes_per_s": total_bytes / rate_div if rate_div else 0.0,
            "flow_packets_per_s": total_packets / rate_div if rate_div else 0.0,
            "flow_iat_mean": self.flow_iat.mean,
            "flow_iat_std": self.flow_iat.std,
            "flow_iat_min": self.flow_iat.safe_min(),
            "flow_iat_max": self.flow_iat.safe_max(),
            "fwd_iat_mean": self.fwd_iat.mean,
            "fwd_iat_std": self.fwd_iat.std,
            "bwd_iat_mean": self.bwd_iat.mean,
            "bwd_iat_std": self.bwd_iat.std,
            "payload_mean": self.payload.mean,
            "payload_std": self.payload.std,
            "payload_min": self.payload.safe_min(),
            "payload_max": self.payload.safe_max(),
            "fwd_payload_mean": self.fwd_payload.mean,
            "bwd_payload_mean": self.bwd_payload.mean,
            "syn_count": float(fc["syn"]),
            "fin_count": float(fc["fin"]),
            "rst_count": float(fc["rst"]),
            "psh_count": float(fc["psh"]),
            "ack_count": float(fc["ack"]),
            "urg_count": float(fc["urg"]),
            "ece_count": float(fc["ece"]),
            "cwr_count": float(fc["cwr"]),
            "down_up_ratio": self.bwd_packets / self.fwd_packets if self.fwd_packets else 0.0,
        }

    def summary(self) -> dict[str, object]:
        """Compact JSON-friendly description (used by the dashboard)."""
        return {
            "flow_id": self.flow_id,
            "proto": self.proto,
            "src": self.src,
            "sport": self.sport,
            "dst": self.dst,
            "dport": self.dport,
            "start": self.start,
            "duration": round(self.duration, 6),
            "packets": self.packets,
            "bytes": self.fwd_bytes + self.bwd_bytes,
            "end_reason": self.end_reason,
        }


@dataclass(frozen=True, slots=True)
class FlowConfig:
    idle_timeout: float = 60.0
    active_timeout: float = 300.0
    #: How long a closed TCP flow's key is remembered so trailing ACKs / retransmits
    #: after the final FIN are absorbed instead of spawning a bogus new flow.
    close_grace: float = 2.0
    #: Hard cap on concurrently tracked flows, so a SYN flood cannot exhaust memory.
    max_flows: int = 200_000
    sweep_interval: float = 1.0


class FlowAssembler:
    """Incrementally groups packets into flows.

    ``add`` returns the flow the packet belongs to and any flows that finished
    as a consequence (teardown, timeouts or eviction). Call :meth:`flush` at the
    end of the input to export flows still open.
    """

    def __init__(self, config: FlowConfig | None = None) -> None:
        self.config = config or FlowConfig()
        self._active: OrderedDict[FlowKey, Flow] = OrderedDict()
        self._recently_closed: dict[FlowKey, float] = {}
        self._last_sweep = -math.inf
        self.absorbed_packets = 0
        self.evicted_flows = 0

    def __len__(self) -> int:
        return len(self._active)

    def add(self, pkt: Packet) -> tuple[Flow | None, list[Flow]]:
        finished: list[Flow] = []
        if pkt.ts - self._last_sweep >= self.config.sweep_interval:
            finished.extend(self._sweep(pkt.ts))
            self._last_sweep = pkt.ts

        key = FlowKey.from_packet(pkt)
        flow = self._active.get(key)

        if flow is None:
            closed_at = self._recently_closed.get(key)
            is_new_syn = pkt.proto == "tcp" and pkt.has_flags(SYN) and not pkt.tcp_flags & ACK
            if (
                closed_at is not None
                and pkt.ts - closed_at <= self.config.close_grace
                and not is_new_syn
            ):
                self.absorbed_packets += 1
                return None, finished
            flow = Flow.start_from(pkt, key)
            self._active[key] = flow
            if len(self._active) > self.config.max_flows:
                _, victim = self._active.popitem(last=False)
                victim.end_reason = "evicted"
                self.evicted_flows += 1
                finished.append(victim)
        elif pkt.ts - flow.start >= self.config.active_timeout:
            flow.end_reason = "active_timeout"
            finished.append(self._active.pop(key))
            flow = Flow.start_from(pkt, key)
            self._active[key] = flow
        else:
            self._active.move_to_end(key)

        flow.add(pkt)
        if flow.is_closed():
            flow.end_reason = "rst" if (flow.orig_rst or flow.resp_rst) else "fin"
            self._active.pop(key, None)
            self._recently_closed[key] = pkt.ts
            finished.append(flow)
        return flow, finished

    def _sweep(self, now: float) -> list[Flow]:
        expired: list[Flow] = []
        idle = self.config.idle_timeout
        # _active is kept in LRU order, so we can stop at the first non-idle flow.
        while self._active:
            key, flow = next(iter(self._active.items()))
            if now - flow.last < idle:
                break
            del self._active[key]
            flow.end_reason = "idle_timeout"
            expired.append(flow)
        grace = self.config.close_grace
        self._recently_closed = {k: t for k, t in self._recently_closed.items() if now - t <= grace}
        return expired

    def flush(self) -> list[Flow]:
        flows = list(self._active.values())
        for f in flows:
            f.end_reason = "end_of_capture"
        self._active.clear()
        self._recently_closed.clear()
        return flows


def assemble(packets: Iterable[Packet], config: FlowConfig | None = None) -> Iterator[Flow]:
    """Convenience generator: packets in, finished flows out (in completion order)."""
    asm = FlowAssembler(config)
    for pkt in packets:
        _, done = asm.add(pkt)
        yield from done
    yield from asm.flush()
