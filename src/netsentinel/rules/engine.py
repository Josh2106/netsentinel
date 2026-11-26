"""Compiled rule matcher.

Rules are compiled once into three structures:

1. **Port index** - per protocol, ``dst_port -> rules`` for unidirectional rules
   whose destination ports are a small finite set; bidirectional (``<>``) rules
   are indexed by their port set and looked up with both packet ports. Rules
   with ``any`` or negated ports go into a per-protocol generic bucket.
2. **Fast-pattern prefilter** - each rule with at least one positive content
   contributes its longest one to a single Aho-Corasick automaton. A content
   rule is only evaluated if its fast pattern occurs in the payload.
3. **Threshold tracker** - per ``(sid, tracked ip)`` counting windows.

For a packet, candidate rules are the union of the index buckets, filtered by
the prefilter, then checked exactly (addresses, ports, flags, contents, pcre).
"""

from __future__ import annotations

import ipaddress
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from functools import lru_cache

from netsentinel.packets import Packet
from netsentinel.rules.ahocorasick import AhoCorasick
from netsentinel.rules.model import Action, Direction, Rule, ThresholdType, Track

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


@lru_cache(maxsize=65536)
def _ip(text: str) -> IPAddress:
    return ipaddress.ip_address(text)


@dataclass(frozen=True, slots=True)
class RuleMatch:
    rule: Rule
    packet: Packet


@dataclass(slots=True)
class _Window:
    start: float
    count: int = 0
    fired: bool = False


class ThresholdTracker:
    """Implements Suricata ``threshold`` semantics on packet timestamps."""

    def __init__(self, max_entries: int = 100_000) -> None:
        self._state: dict[tuple[int, str], _Window] = {}
        self.max_entries = max_entries

    def allow(self, rule: Rule, pkt: Packet) -> bool:
        th = rule.threshold
        if th is None:
            return True
        ip = pkt.src if th.track is Track.BY_SRC else pkt.dst
        key = (rule.sid, ip)
        win = self._state.get(key)
        if win is None or pkt.ts - win.start >= th.seconds:
            if win is None and len(self._state) >= self.max_entries:
                self._prune(pkt.ts)
            win = _Window(start=pkt.ts)
            self._state[key] = win
        win.count += 1
        if th.type is ThresholdType.LIMIT:
            return win.count <= th.count
        if th.type is ThresholdType.THRESHOLD:
            return win.count % th.count == 0
        if win.count >= th.count and not win.fired:
            win.fired = True
            return True
        return False

    def _prune(self, now: float) -> None:
        # Windows are at most 1 day in practice; drop anything older than that,
        # and if still full, drop the oldest half (bounded memory beats accuracy here).
        self._state = {k: w for k, w in self._state.items() if now - w.start < 86_400}
        if len(self._state) >= self.max_entries:
            keep = sorted(self._state.items(), key=lambda kv: kv[1].start)
            self._state = dict(keep[len(keep) // 2 :])

    def __len__(self) -> int:
        return len(self._state)


@dataclass
class EngineStats:
    packets: int = 0
    candidates: int = 0
    evaluated: int = 0
    matches: int = 0
    suppressed_by_threshold: int = 0
    suppressed_by_pass: int = 0
    per_sid: dict[int, int] = field(default_factory=lambda: defaultdict(int))


def header_matches(rule: Rule, pkt: Packet) -> bool:
    if rule.proto not in ("ip", pkt.proto):
        return False
    src, dst = _ip(pkt.src), _ip(pkt.dst)

    def oriented(s: IPAddress, sp: int, d: IPAddress, dp: int) -> bool:
        return (
            rule.src.matches(s)
            and rule.dst.matches(d)
            and rule.src_ports.matches(sp)
            and rule.dst_ports.matches(dp)
        )

    if oriented(src, pkt.sport, dst, pkt.dport):
        return True
    return rule.direction is Direction.BOTH and oriented(dst, pkt.dport, src, pkt.sport)


def options_match(rule: Rule, pkt: Packet, payload: bytes, payload_lower: bytes) -> bool:
    if rule.flags is not None and not rule.flags.matches(pkt.tcp_flags):
        return False
    if rule.itype is not None and pkt.icmp_type != rule.itype:
        return False
    for c in rule.contents:
        if not c.matches(payload, payload_lower):
            return False
    return all(p.matches(payload) for p in rule.pcres)


def _fast_pattern(rule: Rule) -> bytes | None:
    positives = [c.pattern for c in rule.contents if not c.negated]
    if not positives:
        return None
    return max(positives, key=len).lower()


class RuleEngine:
    def __init__(self, rules: Sequence[Rule], max_payload: int = 65_536) -> None:
        self.rules: list[Rule] = list(rules)
        self.max_payload = max_payload
        self.thresholds = ThresholdTracker()
        self.stats = EngineStats()

        self._port_index: dict[str, dict[int, list[int]]] = defaultdict(lambda: defaultdict(list))
        self._either_index: dict[str, dict[int, list[int]]] = defaultdict(lambda: defaultdict(list))
        self._generic: dict[str, list[int]] = defaultdict(list)

        fast_patterns: dict[bytes, list[int]] = {}
        self._needs_pattern: dict[int, int] = {}  # rule idx -> pattern id
        for idx, rule in enumerate(self.rules):
            for proto in ("tcp", "udp", "icmp") if rule.proto == "ip" else (rule.proto,):
                self._index_rule(idx, rule, proto)
            fp = _fast_pattern(rule)
            if fp is not None:
                fast_patterns.setdefault(fp, []).append(idx)
        self._ac = AhoCorasick(fast_patterns.keys()) if fast_patterns else None
        for pid, pat in enumerate(fast_patterns):
            for idx in fast_patterns[pat]:
                self._needs_pattern[idx] = pid

    def _index_rule(self, idx: int, rule: Rule, proto: str) -> None:
        ports = rule.dst_ports.finite_ports()
        if ports is None:
            self._generic[proto].append(idx)
            return
        target = self._either_index if rule.direction is Direction.BOTH else self._port_index
        for port in ports:
            target[proto][port].append(idx)

    def _candidates(self, pkt: Packet) -> list[int]:
        proto = pkt.proto if pkt.proto in ("tcp", "udp", "icmp") else "tcp"
        cands: set[int] = set(self._generic.get(proto, ()))
        by_port = self._port_index.get(proto)
        if by_port:
            cands.update(by_port.get(pkt.dport, ()))
        either = self._either_index.get(proto)
        if either:
            cands.update(either.get(pkt.dport, ()))
            cands.update(either.get(pkt.sport, ()))
        if pkt.proto == "ip":
            # Non-TCP/UDP/ICMP packets can only match protocol-agnostic "ip" rules.
            cands = {i for i in cands if self.rules[i].proto == "ip"}
        return sorted(cands)

    def match(self, pkt: Packet) -> list[RuleMatch]:
        self.stats.packets += 1
        cands = self._candidates(pkt)
        if not cands:
            return []
        self.stats.candidates += len(cands)
        payload = pkt.payload[: self.max_payload]
        payload_lower = payload.lower()
        present: set[int] | None = None

        hits: list[Rule] = []
        for idx in cands:
            pid = self._needs_pattern.get(idx)
            if pid is not None:
                if not payload:
                    continue
                if present is None:
                    present = self._ac.search(payload_lower) if self._ac else set()
                if pid not in present:
                    continue
            rule = self.rules[idx]
            self.stats.evaluated += 1
            if header_matches(rule, pkt) and options_match(rule, pkt, payload, payload_lower):
                hits.append(rule)

        if any(r.action is Action.PASS for r in hits):
            self.stats.suppressed_by_pass += len(hits)
            return []

        out: list[RuleMatch] = []
        for rule in sorted(hits, key=lambda r: (r.priority, r.sid)):
            if not self.thresholds.allow(rule, pkt):
                self.stats.suppressed_by_threshold += 1
                continue
            self.stats.matches += 1
            self.stats.per_sid[rule.sid] += 1
            out.append(RuleMatch(rule, pkt))
        return out

    def match_all(self, packets: Iterable[Packet]) -> list[RuleMatch]:
        out: list[RuleMatch] = []
        for pkt in packets:
            out.extend(self.match(pkt))
        return out
