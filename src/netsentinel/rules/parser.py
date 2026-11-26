"""Parser for a Suricata/Snort-compatible rule subset.

Grammar (informal)::

    rule    := action proto addr ports dir addr ports "(" options ")"
    action  := alert | log | pass | drop
    proto   := tcp | udp | icmp | ip
    addr    := any | [!] ip | [!] cidr | [!] $VAR | [!] "[" addr ("," addr)* "]"
    ports   := any | [!] port | [!] lo:hi | lo: | :hi | [!] $VAR | [!] "[" ports,... "]"
    dir     := "->" | "<>"
    options := (name [":" value] ";")*

Supported options: ``msg sid rev content nocase pcre flags itype threshold
classtype priority reference``. Anything else is rejected with a
:class:`RuleParseError` rather than silently ignored, because a rule that
quietly drops a constraint matches far more than its author intended.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from netsentinel.packets import FLAG_CHARS
from netsentinel.rules.model import (
    PROTOCOLS,
    Action,
    AddressSpec,
    ContentMatch,
    Direction,
    FlagMode,
    FlagsMatch,
    IPNetwork,
    PcreMatch,
    PortSpec,
    Rule,
    Threshold,
    ThresholdType,
    Track,
)

#: Default priorities for common classtypes (mirrors Suricata's classification.config).
CLASSTYPE_PRIORITIES: dict[str, int] = {
    "attempted-admin": 1,
    "attempted-user": 1,
    "policy-violation": 1,
    "trojan-activity": 1,
    "web-application-attack": 1,
    "unsuccessful-user": 1,
    "attempted-recon": 2,
    "bad-unknown": 2,
    "suspicious-login": 2,
    "successful-recon-limited": 2,
    "denial-of-service": 2,
    "attempted-dos": 2,
    "network-scan": 3,
    "misc-activity": 3,
    "protocol-command-decode": 3,
    "not-suspicious": 3,
}

DEFAULT_VARIABLES: dict[str, str] = {
    "HOME_NET": "[10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]",
    "EXTERNAL_NET": "any",
    "HTTP_PORTS": "[80,8000,8008,8080,8888]",
    "DNS_SERVERS": "any",
}

_MAX_VAR_DEPTH = 8
_CLASSTYPE_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_PCRE_FLAGS = {"i": re.IGNORECASE, "s": re.DOTALL, "m": re.MULTILINE, "x": re.VERBOSE}


class RuleParseError(ValueError):
    def __init__(self, message: str, line: int | None = None, source: str | None = None):
        self.line = line
        self.source = source
        where = f"{source}:{line}: " if source and line else (f"line {line}: " if line else "")
        super().__init__(f"{where}{message}")


# --------------------------------------------------------------------------- helpers


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    """Split on ``sep`` outside of square brackets."""
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in text:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth < 0:
                raise RuleParseError(f"unbalanced ']' in {text!r}")
        if ch == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if depth != 0:
        raise RuleParseError(f"unbalanced '[' in {text!r}")
    parts.append("".join(cur))
    return [p.strip() for p in parts]


def _resolve_var(name: str, variables: Mapping[str, str], depth: int) -> str:
    if depth > _MAX_VAR_DEPTH:
        raise RuleParseError(f"variable ${name} nests too deeply (cycle?)")
    if name not in variables:
        raise RuleParseError(f"undefined variable ${name}")
    return variables[name]


# --------------------------------------------------------------------------- addresses


def parse_address(
    text: str, variables: Mapping[str, str] | None = None, _depth: int = 0
) -> AddressSpec:
    variables = DEFAULT_VARIABLES if variables is None else variables
    s = text.strip()
    if not s:
        raise RuleParseError("empty address")
    if s == "any":
        return AddressSpec()
    if s.startswith("!"):
        inner = parse_address(s[1:], variables, _depth + 1)
        if inner.is_any:
            raise RuleParseError("'!any' matches nothing")
        if inner.negated:
            return AddressSpec(inner.include, inner.exclude, negated=False)
        return AddressSpec(inner.include, inner.exclude, negated=True)
    if s.startswith("$"):
        return parse_address(_resolve_var(s[1:], variables, _depth), variables, _depth + 1)
    if s.startswith("["):
        if not s.endswith("]"):
            raise RuleParseError(f"unterminated address list {s!r}")
        include: list[IPNetwork] = []
        exclude: list[IPNetwork] = []
        items = _split_top_level(s[1:-1])
        if not any(items):
            raise RuleParseError("empty address list")
        for item in items:
            if not item:
                raise RuleParseError(f"empty element in address list {s!r}")
            sub = parse_address(item, variables, _depth + 1)
            if sub.negated:
                if sub.exclude:
                    raise RuleParseError(f"nested negation not supported: {item!r}")
                exclude.extend(sub.include)
            else:
                include.extend(sub.include)
                exclude.extend(sub.exclude)
        return AddressSpec(tuple(include), tuple(exclude))
    try:
        return AddressSpec((ipaddress.ip_network(s, strict=False),))
    except ValueError as exc:
        raise RuleParseError(f"invalid address {s!r}") from exc


# --------------------------------------------------------------------------- ports


def _parse_port_number(text: str) -> int:
    if not text.isdigit():
        raise RuleParseError(f"invalid port {text!r}")
    value = int(text)
    if not 0 <= value <= 65535:
        raise RuleParseError(f"port out of range: {value}")
    return value


def _parse_port_range(text: str) -> tuple[int, int]:
    if ":" in text:
        lo_s, hi_s = text.split(":", 1)
        lo = _parse_port_number(lo_s) if lo_s else 0
        hi = _parse_port_number(hi_s) if hi_s else 65535
        if not lo_s and not hi_s:
            raise RuleParseError("port range ':' needs at least one bound")
        if lo > hi:
            raise RuleParseError(f"empty port range {text!r}")
        return lo, hi
    p = _parse_port_number(text)
    return p, p


def parse_ports(text: str, variables: Mapping[str, str] | None = None, _depth: int = 0) -> PortSpec:
    variables = DEFAULT_VARIABLES if variables is None else variables
    s = text.strip()
    if not s:
        raise RuleParseError("empty port")
    if s == "any":
        return PortSpec()
    if s.startswith("!"):
        inner = parse_ports(s[1:], variables, _depth + 1)
        if inner.is_any:
            raise RuleParseError("'!any' matches nothing")
        return PortSpec(inner.include, inner.exclude, negated=not inner.negated)
    if s.startswith("$"):
        return parse_ports(_resolve_var(s[1:], variables, _depth), variables, _depth + 1)
    if s.startswith("["):
        if not s.endswith("]"):
            raise RuleParseError(f"unterminated port list {s!r}")
        include: list[tuple[int, int]] = []
        exclude: list[tuple[int, int]] = []
        for item in _split_top_level(s[1:-1]):
            if not item:
                raise RuleParseError(f"empty element in port list {s!r}")
            sub = parse_ports(item, variables, _depth + 1)
            if sub.negated:
                if sub.exclude:
                    raise RuleParseError(f"nested negation not supported: {item!r}")
                exclude.extend(sub.include)
            else:
                include.extend(sub.include)
                exclude.extend(sub.exclude)
        return PortSpec(tuple(include), tuple(exclude))
    return PortSpec((_parse_port_range(s),))


# --------------------------------------------------------------------------- options


def _split_options(body: str) -> list[tuple[str, str | None]]:
    """Split ``name:value; name; ...`` honouring quotes and backslash escapes."""
    opts: list[tuple[str, str | None]] = []
    cur: list[str] = []
    in_quotes = False
    i = 0
    while i < len(body):
        ch = body[i]
        if ch == "\\" and i + 1 < len(body):
            cur.append(body[i : i + 2])
            i += 2
            continue
        if ch == '"':
            in_quotes = not in_quotes
        if ch == ";" and not in_quotes:
            opts.append(_split_name_value("".join(cur)))
            cur = []
        else:
            cur.append(ch)
        i += 1
    if in_quotes:
        raise RuleParseError("unterminated quoted string in options")
    if "".join(cur).strip():
        raise RuleParseError(f"option without trailing ';': {''.join(cur).strip()!r}")
    return opts


def _split_name_value(raw: str) -> tuple[str, str | None]:
    raw = raw.strip()
    if not raw:
        raise RuleParseError("empty option (double ';')")
    if ":" in raw:
        name, value = raw.split(":", 1)
        return name.strip().lower(), value.strip()
    return raw.lower(), None


def _unquote(value: str | None, name: str) -> str:
    if value is None or len(value) < 2 or not (value.startswith('"') and value.endswith('"')):
        raise RuleParseError(f"{name} requires a quoted string")
    return value[1:-1]


def _unescape_text(text: str) -> str:
    out, i = [], 0
    while i < len(text):
        if text[i] == "\\" and i + 1 < len(text):
            out.append(text[i + 1])
            i += 2
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


def parse_content(text: str) -> bytes:
    """Decode Snort content syntax: ``abc|0d 0a|def`` with ``\\"`` style escapes."""
    out = bytearray()
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\":
            if i + 1 >= len(text):
                raise RuleParseError("dangling backslash in content")
            out.extend(text[i + 1].encode("latin-1"))
            i += 2
        elif ch == "|":
            end = text.find("|", i + 1)
            if end == -1:
                raise RuleParseError("unterminated |hex| block in content")
            hex_body = text[i + 1 : end].replace(" ", "")
            if len(hex_body) % 2 or not re.fullmatch(r"[0-9A-Fa-f]*", hex_body) or not hex_body:
                raise RuleParseError(f"invalid hex in content: |{text[i + 1 : end]}|")
            out.extend(bytes.fromhex(hex_body))
            i = end + 1
        else:
            try:
                out.extend(ch.encode("latin-1"))
            except UnicodeEncodeError as exc:
                raise RuleParseError(f"non-latin-1 character in content: {ch!r}") from exc
            i += 1
    if not out:
        raise RuleParseError("content must not be empty")
    return bytes(out)


def _parse_flags(value: str) -> FlagsMatch:
    text, _, mask_text = value.partition(",")
    text = text.strip()
    mode = FlagMode.EXACT
    if text and text[0] in "+*!":
        mode = FlagMode(text[0])
        text = text[1:]
    elif text and text[-1] in "+*":
        mode = FlagMode(text[-1])
        text = text[:-1]

    def bits_of(chars: str) -> int:
        legacy = {"1": "C", "2": "E"}
        bits = 0
        if chars == "0":
            return 0
        if not chars:
            raise RuleParseError("flags value is empty")
        for raw in chars.upper():
            c = legacy.get(raw, raw)
            if c not in FLAG_CHARS:
                raise RuleParseError(f"unknown TCP flag {c!r}")
            bits |= FLAG_CHARS[c]
        return bits

    bits = bits_of(text)
    ignore = bits_of(mask_text.strip()) if mask_text.strip() else 0
    if mode is not FlagMode.EXACT and bits == 0:
        raise RuleParseError(f"flag modifier {mode.value!r} needs at least one flag")
    return FlagsMatch(bits=bits, mode=mode, ignore=ignore)


def _parse_threshold(value: str) -> Threshold:
    fields: dict[str, str] = {}
    for part in value.split(","):
        bits = part.split()
        if len(bits) != 2:
            raise RuleParseError(f"malformed threshold field {part.strip()!r}")
        key, val = bits[0].lower(), bits[1]
        if key in fields:
            raise RuleParseError(f"duplicate threshold field {key!r}")
        fields[key] = val
    missing = {"type", "track", "count", "seconds"} - fields.keys()
    if missing:
        raise RuleParseError(f"threshold missing {', '.join(sorted(missing))}")
    if set(fields) - {"type", "track", "count", "seconds"}:
        raise RuleParseError(f"unknown threshold field in {value!r}")
    try:
        ttype = ThresholdType(fields["type"])
        track = Track(fields["track"])
    except ValueError as exc:
        raise RuleParseError(f"invalid threshold value: {exc}") from exc
    count, seconds = (
        _positive_int(fields["count"], "count"),
        _positive_int(fields["seconds"], "seconds"),
    )
    return Threshold(type=ttype, track=track, count=count, seconds=seconds)


def _positive_int(value: str | None, name: str, maximum: int | None = None) -> int:
    if value is None or not value.isdigit() or int(value) <= 0:
        raise RuleParseError(f"{name} must be a positive integer, got {value!r}")
    n = int(value)
    if maximum is not None and n > maximum:
        raise RuleParseError(f"{name} must be <= {maximum}, got {n}")
    return n


def _parse_pcre(value: str) -> PcreMatch:
    negated = value.startswith("!")
    body = _unquote(value[1:] if negated else value, "pcre")
    if not body.startswith("/") or body.rfind("/") == 0:
        raise RuleParseError('pcre must look like "/pattern/flags"')
    end = body.rfind("/")
    source, modifiers = body[1:end], body[end + 1 :]
    flags = 0
    for m in modifiers:
        if m not in _PCRE_FLAGS:
            raise RuleParseError(f"unsupported pcre modifier {m!r} (supported: ismx)")
        flags |= _PCRE_FLAGS[m]
    try:
        regex = re.compile(source.encode("latin-1"), flags)
    except (re.error, UnicodeEncodeError) as exc:
        raise RuleParseError(f"invalid pcre {source!r}: {exc}") from exc
    return PcreMatch(source=source, modifiers=modifiers, negated=negated, regex=regex)


# --------------------------------------------------------------------------- rules


def _split_header(header: str) -> list[str]:
    tokens: list[str] = []
    cur: list[str] = []
    depth = 0
    for ch in header.strip():
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch.isspace() and depth == 0:
            if cur:
                tokens.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        tokens.append("".join(cur))
    return tokens


def parse_rule(text: str, variables: Mapping[str, str] | None = None) -> Rule:  # noqa: PLR0915
    """Parse a single rule. Raises :class:`RuleParseError` on any problem."""
    text = text.strip()
    open_paren = text.find("(")
    if open_paren == -1 or not text.endswith(")"):
        raise RuleParseError("rule must have an option block '( ... )'")
    header = _split_header(text[:open_paren])
    if len(header) != 7:
        raise RuleParseError(
            f"header needs 7 fields (action proto src sport dir dst dport), got {len(header)}"
        )
    action_s, proto, src_s, sport_s, dir_s, dst_s, dport_s = header
    try:
        action = Action(action_s.lower())
    except ValueError as exc:
        raise RuleParseError(f"unknown action {action_s!r}") from exc
    proto = proto.lower()
    if proto not in PROTOCOLS:
        raise RuleParseError(f"unsupported protocol {proto!r} (supported: {', '.join(PROTOCOLS)})")
    try:
        direction = Direction(dir_s)
    except ValueError as exc:
        raise RuleParseError(f"direction must be '->' or '<>', got {dir_s!r}") from exc

    src = parse_address(src_s, variables)
    dst = parse_address(dst_s, variables)
    sports = parse_ports(sport_s, variables)
    dports = parse_ports(dport_s, variables)
    if proto in ("icmp", "ip") and not (sports.is_any and dports.is_any):
        raise RuleParseError(f"{proto} rules cannot constrain ports")

    msg: str | None = None
    sid: int | None = None
    rev = 1
    priority: int | None = None
    classtype: str | None = None
    contents: list[ContentMatch] = []
    pcres: list[PcreMatch] = []
    flags: FlagsMatch | None = None
    itype: int | None = None
    threshold: Threshold | None = None
    references: list[str] = []
    seen: set[str] = set()

    for name, value in _split_options(text[open_paren + 1 : -1]):
        if name in {"msg", "sid", "rev", "flags", "itype", "threshold", "classtype", "priority"}:
            if name in seen:
                raise RuleParseError(f"duplicate option {name!r}")
            seen.add(name)
        if name == "msg":
            msg = _unescape_text(_unquote(value, "msg"))
        elif name == "sid":
            sid = _positive_int(value, "sid")
        elif name == "rev":
            rev = _positive_int(value, "rev")
        elif name == "priority":
            priority = _positive_int(value, "priority", maximum=255)
        elif name == "classtype":
            if value is None or not _CLASSTYPE_RE.match(value):
                raise RuleParseError(f"invalid classtype {value!r}")
            classtype = value
        elif name == "content":
            if value is None:
                raise RuleParseError("content requires a value")
            negated = value.startswith("!")
            raw = _unquote(value[1:] if negated else value, "content")
            contents.append(ContentMatch(parse_content(raw), negated=negated))
        elif name == "nocase":
            if value is not None:
                raise RuleParseError("nocase takes no value")
            if not contents:
                raise RuleParseError("nocase must follow a content option")
            last = contents[-1]
            contents[-1] = ContentMatch(last.pattern, nocase=True, negated=last.negated)
        elif name == "pcre":
            if value is None:
                raise RuleParseError("pcre requires a value")
            pcres.append(_parse_pcre(value))
        elif name == "flags":
            if proto != "tcp":
                raise RuleParseError("flags is only valid for tcp rules")
            if value is None:
                raise RuleParseError("flags requires a value")
            flags = _parse_flags(value)
        elif name == "itype":
            if proto != "icmp":
                raise RuleParseError("itype is only valid for icmp rules")
            if value is None or not value.isdigit() or int(value) > 255:
                raise RuleParseError(f"itype must be 0-255, got {value!r}")
            itype = int(value)
        elif name == "threshold":
            if value is None:
                raise RuleParseError("threshold requires a value")
            threshold = _parse_threshold(value)
        elif name == "reference":
            if not value:
                raise RuleParseError("reference requires a value")
            references.append(value)
        else:
            raise RuleParseError(f"unsupported option {name!r}")

    if msg is None:
        raise RuleParseError("missing required option 'msg'")
    if sid is None:
        raise RuleParseError("missing required option 'sid'")
    if priority is None:
        priority = CLASSTYPE_PRIORITIES.get(classtype or "", 3)

    return Rule(
        action=action,
        proto=proto,
        src=src,
        src_ports=sports,
        direction=direction,
        dst=dst,
        dst_ports=dports,
        msg=msg,
        sid=sid,
        rev=rev,
        contents=tuple(contents),
        pcres=tuple(pcres),
        flags=flags,
        itype=itype,
        threshold=threshold,
        classtype=classtype,
        priority=priority,
        references=tuple(references),
    )


@dataclass
class RuleSet:
    rules: list[Rule] = field(default_factory=list)
    errors: list[RuleParseError] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.rules)


def parse_rules(
    text: str, variables: Mapping[str, str] | None = None, source: str = "<string>"
) -> RuleSet:
    """Parse a rules file body. Collects errors per line instead of failing fast."""
    result = RuleSet()
    buf: list[str] = []
    start_line = 0
    for lineno, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not buf and (not line or line.startswith("#")):
            continue
        if not buf:
            start_line = lineno
        if line.endswith("\\"):
            buf.append(line[:-1])
            continue
        buf.append(line)
        rule_text = " ".join(buf)
        buf = []
        try:
            result.rules.append(parse_rule(rule_text, variables))
        except RuleParseError as exc:
            result.errors.append(RuleParseError(str(exc), start_line, source))
    if buf:
        result.errors.append(
            RuleParseError("file ends inside a continued line", start_line, source)
        )
    return result


def load_rules(paths: Iterable[str | Path], variables: Mapping[str, str] | None = None) -> RuleSet:
    """Load ``*.rules`` files (directories are searched non-recursively)."""
    merged = RuleSet()
    files: list[Path] = []
    for p in map(Path, paths):
        files.extend(sorted(p.glob("*.rules")) if p.is_dir() else [p])
    sids: dict[int, str] = {}
    for f in files:
        rs = parse_rules(f.read_text(encoding="utf-8"), variables, source=str(f))
        merged.errors.extend(rs.errors)
        for rule in rs.rules:
            if rule.sid in sids:
                merged.errors.append(
                    RuleParseError(
                        f"duplicate sid {rule.sid} (first defined in {sids[rule.sid]})",
                        None,
                        str(f),
                    )
                )
                continue
            sids[rule.sid] = str(f)
            merged.rules.append(rule)
    return merged
