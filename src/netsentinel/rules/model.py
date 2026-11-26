"""Immutable data model for parsed rules.

Every object here has a ``render`` method producing canonical rule text, so
``parse_rule(rule.render()) == rule`` holds for any parsed rule (this is
checked by a Hypothesis round-trip test).
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from enum import StrEnum

from netsentinel.packets import FLAG_CHARS

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class Action(StrEnum):
    ALERT = "alert"
    LOG = "log"
    PASS = "pass"  # noqa: S105 - rule action keyword, not a password
    DROP = "drop"  # treated as alert: netsentinel is a passive IDS, it cannot drop


class Direction(StrEnum):
    TO = "->"
    BOTH = "<>"


PROTOCOLS = ("tcp", "udp", "icmp", "ip")


@dataclass(frozen=True, slots=True)
class AddressSpec:
    """A set of addresses: (any-of ``include``) and not (any-of ``exclude``).

    An empty ``include`` means "any". ``negated`` inverts the whole set (``!x``).
    """

    include: tuple[IPNetwork, ...] = ()
    exclude: tuple[IPNetwork, ...] = ()
    negated: bool = False

    @property
    def is_any(self) -> bool:
        return not self.include and not self.exclude and not self.negated

    def matches(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        hit = (not self.include or any(ip in n for n in self.include)) and not any(
            ip in n for n in self.exclude
        )
        return hit != self.negated

    def render(self) -> str:
        if self.is_any:
            return "any"
        items = [str(n) for n in self.include] + [f"!{n}" for n in self.exclude]
        body = items[0] if len(items) == 1 and not self.exclude else f"[{','.join(items)}]"
        return f"!{body}" if self.negated else body


@dataclass(frozen=True, slots=True)
class PortSpec:
    """A set of ports as inclusive ranges, same include/exclude semantics as addresses."""

    include: tuple[tuple[int, int], ...] = ()
    exclude: tuple[tuple[int, int], ...] = ()
    negated: bool = False

    @property
    def is_any(self) -> bool:
        return not self.include and not self.exclude and not self.negated

    def matches(self, port: int) -> bool:
        hit = (not self.include or any(lo <= port <= hi for lo, hi in self.include)) and not any(
            lo <= port <= hi for lo, hi in self.exclude
        )
        return hit != self.negated

    def finite_ports(self, limit: int = 64) -> frozenset[int] | None:
        """The exact set of matching ports if it is small and positive, else ``None``.

        Used by the engine to index rules by destination port.
        """
        if self.negated or self.exclude or not self.include:
            return None
        ports: set[int] = set()
        for lo, hi in self.include:
            if hi - lo + 1 + len(ports) > limit:
                return None
            ports.update(range(lo, hi + 1))
        return frozenset(ports)

    @staticmethod
    def _render_range(r: tuple[int, int]) -> str:
        lo, hi = r
        if lo == hi:
            return str(lo)
        if hi == 65535:
            return f"{lo}:"
        if lo == 0:
            return f":{hi}"
        return f"{lo}:{hi}"

    def render(self) -> str:
        if self.is_any:
            return "any"
        items = [self._render_range(r) for r in self.include] + [
            f"!{self._render_range(r)}" for r in self.exclude
        ]
        body = items[0] if len(items) == 1 and not self.exclude else f"[{','.join(items)}]"
        return f"!{body}" if self.negated else body


def _escape_content(data: bytes) -> str:
    """Render bytes as Snort content text: printable ASCII verbatim, the rest as |hex|."""
    out: list[str] = []
    hex_run: list[str] = []
    for b in data:
        ch = chr(b)
        if 0x20 <= b < 0x7F and ch not in '"|;\\:':
            if hex_run:
                out.append("|" + " ".join(hex_run) + "|")
                hex_run = []
            out.append(ch)
        else:
            hex_run.append(f"{b:02x}")
    if hex_run:
        out.append("|" + " ".join(hex_run) + "|")
    return "".join(out)


@dataclass(frozen=True, slots=True)
class ContentMatch:
    pattern: bytes
    nocase: bool = False
    negated: bool = False

    def matches(self, payload: bytes, payload_lower: bytes) -> bool:
        found = self.pattern.lower() in payload_lower if self.nocase else self.pattern in payload
        return found != self.negated

    def render(self) -> str:
        neg = "!" if self.negated else ""
        text = f'content:{neg}"{_escape_content(self.pattern)}";'
        return text + (" nocase;" if self.nocase else "")


@dataclass(frozen=True, slots=True)
class PcreMatch:
    source: str  # pattern body between the slashes, as written
    modifiers: str = ""
    negated: bool = False
    regex: re.Pattern[bytes] = field(compare=False, hash=False, repr=False, default=re.compile(b""))

    def matches(self, payload: bytes) -> bool:
        return (self.regex.search(payload) is not None) != self.negated

    def render(self) -> str:
        neg = "!" if self.negated else ""
        return f'pcre:{neg}"/{self.source}/{self.modifiers}";'


class FlagMode(StrEnum):
    EXACT = ""
    PLUS = "+"  # all listed bits set, others may be set too
    ANY = "*"  # at least one listed bit set
    NOT = "!"  # none of the listed bits set


_FLAG_ORDER = "FSRPAUEC"


def _flag_str(bits: int) -> str:
    return "".join(c for c in _FLAG_ORDER if bits & FLAG_CHARS[c]) or "0"


@dataclass(frozen=True, slots=True)
class FlagsMatch:
    bits: int
    mode: FlagMode = FlagMode.EXACT
    ignore: int = 0  # bits masked out before comparison (",CE" syntax)

    def matches(self, flags: int) -> bool:
        f = flags & ~self.ignore
        if self.mode is FlagMode.EXACT:
            return f == self.bits
        if self.mode is FlagMode.PLUS:
            return f & self.bits == self.bits
        if self.mode is FlagMode.ANY:
            return bool(f & self.bits)
        return not f & self.bits

    def render(self) -> str:
        head = f"{self.mode.value}{_flag_str(self.bits)}"
        tail = f",{_flag_str(self.ignore)}" if self.ignore else ""
        return f"flags:{head}{tail};"


class ThresholdType(StrEnum):
    LIMIT = "limit"  # alert on the first N matches per window
    THRESHOLD = "threshold"  # alert on every Nth match in the window
    BOTH = "both"  # alert once per window, after N matches


class Track(StrEnum):
    BY_SRC = "by_src"
    BY_DST = "by_dst"


@dataclass(frozen=True, slots=True)
class Threshold:
    type: ThresholdType
    track: Track
    count: int
    seconds: int

    def render(self) -> str:
        return (
            f"threshold: type {self.type.value}, track {self.track.value}, "
            f"count {self.count}, seconds {self.seconds};"
        )


@dataclass(frozen=True, slots=True)
class Rule:
    action: Action
    proto: str
    src: AddressSpec
    src_ports: PortSpec
    direction: Direction
    dst: AddressSpec
    dst_ports: PortSpec
    msg: str
    sid: int
    rev: int = 1
    contents: tuple[ContentMatch, ...] = ()
    pcres: tuple[PcreMatch, ...] = ()
    flags: FlagsMatch | None = None
    itype: int | None = None
    threshold: Threshold | None = None
    classtype: str | None = None
    priority: int = 3
    references: tuple[str, ...] = ()

    def render(self) -> str:
        opts: list[str] = [f'msg:"{_escape_msg(self.msg)}";']
        opts.extend(c.render() for c in self.contents)
        opts.extend(p.render() for p in self.pcres)
        if self.flags is not None:
            opts.append(self.flags.render())
        if self.itype is not None:
            opts.append(f"itype:{self.itype};")
        if self.threshold is not None:
            opts.append(self.threshold.render())
        if self.classtype is not None:
            opts.append(f"classtype:{self.classtype};")
        opts.extend(f"reference:{r};" for r in self.references)
        opts.append(f"priority:{self.priority};")
        opts.append(f"sid:{self.sid};")
        opts.append(f"rev:{self.rev};")
        header = " ".join(
            [
                self.action.value,
                self.proto,
                self.src.render(),
                self.src_ports.render(),
                self.direction.value,
                self.dst.render(),
                self.dst_ports.render(),
            ]
        )
        return f"{header} ({' '.join(opts)})"

    def __str__(self) -> str:
        return self.render()


def _escape_msg(msg: str) -> str:
    return msg.replace("\\", "\\\\").replace('"', '\\"').replace(";", "\\;")
