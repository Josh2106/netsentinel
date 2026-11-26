from __future__ import annotations

import ipaddress
from pathlib import Path

import pytest

from netsentinel.packets import ACK, CWR, ECE, FIN, PSH, SYN, URG
from netsentinel.rules.model import (
    Action,
    ContentMatch,
    Direction,
    FlagMode,
    ThresholdType,
    Track,
)
from netsentinel.rules.parser import (
    RuleParseError,
    load_rules,
    parse_address,
    parse_content,
    parse_ports,
    parse_rule,
    parse_rules,
)

from conftest import RULES_DIR

BASIC = 'alert tcp any any -> any 80 (msg:"test"; sid:1;)'


def ip(s: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    return ipaddress.ip_address(s)


def test_minimal_rule() -> None:
    r = parse_rule(BASIC)
    assert r.action is Action.ALERT and r.proto == "tcp" and r.direction is Direction.TO
    assert r.src.is_any and r.src_ports.is_any and r.dst.is_any
    assert r.dst_ports.matches(80) and not r.dst_ports.matches(81)
    assert (r.msg, r.sid, r.rev, r.priority) == ("test", 1, 1, 3)


def test_full_rule_with_all_options() -> None:
    r = parse_rule(
        "alert tcp $EXTERNAL_NET any <> [10.0.0.0/8,!10.1.0.0/16] [80,8000:8080] "
        '(msg:"Full \\"quoted\\" msg\\; ok"; content:"GET "; content:"|0d 0a|Host|3a|"; nocase; '
        'content:!"curl"; pcre:"/user=\\w+/i"; flags:PA+; '
        "threshold: type both, track by_dst, count 5, seconds 60; "
        "classtype:web-application-attack; reference:url,example.org; sid:42; rev:3;)"
    )
    assert r.direction is Direction.BOTH
    assert r.msg == 'Full "quoted" msg; ok'
    assert r.contents == (
        ContentMatch(b"GET "),
        ContentMatch(b"\r\nHost:", nocase=True),
        ContentMatch(b"curl", negated=True),
    )
    assert r.pcres[0].source == "user=\\w+" and r.pcres[0].modifiers == "i"
    assert r.pcres[0].matches(b"x USER=bob")
    assert r.flags is not None and r.flags.mode is FlagMode.PLUS
    assert r.flags.bits == PSH | ACK
    assert r.threshold is not None
    assert (r.threshold.type, r.threshold.track) == (ThresholdType.BOTH, Track.BY_DST)
    assert (r.threshold.count, r.threshold.seconds) == (5, 60)
    assert r.priority == 1  # from classtype default
    assert r.references == ("url,example.org",)
    assert (r.sid, r.rev) == (42, 3)
    assert r.dst.matches(ip("10.2.3.4")) and not r.dst.matches(ip("10.1.2.3"))
    assert not r.dst.matches(ip("192.168.1.1"))
    assert r.dst_ports.matches(8080) and r.dst_ports.matches(80)
    assert not r.dst_ports.matches(8081)


def test_explicit_priority_overrides_classtype() -> None:
    r = parse_rule(
        'alert udp any any -> any 53 (msg:"m"; classtype:attempted-admin; priority:4; sid:9;)'
    )
    assert r.priority == 4


@pytest.mark.parametrize(
    ("text", "inside", "outside"),
    [
        ("any", ["1.2.3.4", "::1"], []),
        ("192.168.0.0/16", ["192.168.5.5"], ["10.0.0.1"]),
        ("!192.168.0.0/16", ["10.0.0.1"], ["192.168.5.5"]),
        ("[10.0.0.1,10.0.0.2]", ["10.0.0.2"], ["10.0.0.3"]),
        ("[!10.0.0.1]", ["10.0.0.2"], ["10.0.0.1"]),
        ("![10.0.0.0/24,10.0.1.0/24]", ["10.0.2.1"], ["10.0.1.9"]),
        ("[10.0.0.0/8,[172.16.0.0/12,!172.16.5.0/24]]", ["172.16.1.1", "10.9.9.9"], ["172.16.5.1"]),
        ("2001:db8::/32", ["2001:db8::1"], ["2001:db9::1"]),
        ("$HOME_NET", ["192.168.1.1", "10.1.1.1"], ["8.8.8.8"]),
    ],
)
def test_address_parsing(text: str, inside: list[str], outside: list[str]) -> None:
    spec = parse_address(text)
    for a in inside:
        assert spec.matches(ip(a)), a
    for a in outside:
        assert not spec.matches(ip(a)), a


def test_double_negation_cancels() -> None:
    assert parse_address("!!10.0.0.1").matches(ip("10.0.0.1"))


@pytest.mark.parametrize(
    ("text", "inside", "outside"),
    [
        ("any", [0, 65535], []),
        ("80", [80], [81]),
        ("1024:", [1024, 65535], [1023]),
        (":1023", [0, 1023], [1024]),
        ("8000:8080", [8000, 8080], [7999, 8081]),
        ("!80", [81], [80]),
        ("[80,443,8000:8010]", [443, 8005], [444]),
        ("[1:1000,!22]", [21, 23], [22, 1001]),
        ("![53,123]", [54], [53, 123]),
        ("$HTTP_PORTS", [8080], [443]),
    ],
)
def test_port_parsing(text: str, inside: list[int], outside: list[int]) -> None:
    spec = parse_ports(text)
    for p in inside:
        assert spec.matches(p), p
    for p in outside:
        assert not spec.matches(p), p


def test_finite_ports() -> None:
    assert parse_ports("[80,443]").finite_ports() == frozenset({80, 443})
    assert parse_ports("any").finite_ports() is None
    assert parse_ports("!80").finite_ports() is None
    assert parse_ports("1024:").finite_ports() is None  # too large to enumerate


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("abc", b"abc"),
        ("|41 42|C", b"ABC"),
        ("a|0d0a|b", b"a\r\nb"),
        ('say \\"hi\\"', b'say "hi"'),
        ("semi\\;colon", b"semi;colon"),
        ("back\\\\slash", b"back\\slash"),
    ],
)
def test_content_decoding(text: str, expected: bytes) -> None:
    assert parse_content(text) == expected


@pytest.mark.parametrize(
    ("value", "bits", "mode", "ignore"),
    [
        ("S", SYN, FlagMode.EXACT, 0),
        ("SA", SYN | ACK, FlagMode.EXACT, 0),
        ("S+", SYN, FlagMode.PLUS, 0),
        ("+S", SYN, FlagMode.PLUS, 0),
        ("*SF", SYN | FIN, FlagMode.ANY, 0),
        ("!R", 0x04, FlagMode.NOT, 0),
        ("S,CE", SYN, FlagMode.EXACT, CWR | ECE),
        ("S,12", SYN, FlagMode.EXACT, CWR | ECE),
        ("0", 0, FlagMode.EXACT, 0),
        ("FPU", FIN | PSH | URG, FlagMode.EXACT, 0),
    ],
)
def test_flags_option(value: str, bits: int, mode: FlagMode, ignore: int) -> None:
    r = parse_rule(f'alert tcp any any -> any any (msg:"f"; flags:{value}; sid:1;)')
    assert r.flags is not None
    assert (r.flags.bits, r.flags.mode, r.flags.ignore) == (bits, mode, ignore)


def test_flag_match_semantics() -> None:
    def rule(v: str):  # type: ignore[no-untyped-def]
        r = parse_rule(f'alert tcp any any -> any any (msg:"f"; flags:{v}; sid:1;)')
        assert r.flags is not None
        return r.flags

    assert rule("S").matches(SYN) and not rule("S").matches(SYN | ACK)
    assert rule("S,CE").matches(SYN | ECE | CWR)
    assert rule("S+").matches(SYN | ACK) and not rule("S+").matches(ACK)
    assert rule("*SF").matches(FIN | ACK) and not rule("*SF").matches(ACK)
    assert rule("!R").matches(SYN) and not rule("!R").matches(0x04 | ACK)
    assert rule("0").matches(0) and not rule("0").matches(ACK)


def test_itype_option() -> None:
    r = parse_rule('alert icmp any any -> any any (msg:"ping"; itype:8; sid:2;)')
    assert r.itype == 8


@pytest.mark.parametrize(
    ("rule", "message"),
    [
        ("", "option block"),
        ('alert tcp any any -> any 80 msg:"x"; sid:1;', "option block"),
        ('alert tcp any any any 80 (msg:"x"; sid:1;)', "7 fields"),
        ('alarm tcp any any -> any 80 (msg:"x"; sid:1;)', "unknown action"),
        ('alert http any any -> any 80 (msg:"x"; sid:1;)', "unsupported protocol"),
        ('alert tcp any any <- any 80 (msg:"x"; sid:1;)', "direction"),
        ('alert tcp 999.1.1.1 any -> any 80 (msg:"x"; sid:1;)', "invalid address"),
        ('alert tcp !any any -> any 80 (msg:"x"; sid:1;)', "matches nothing"),
        ('alert tcp [10.0.0.1 any -> any 80 (msg:"x"; sid:1;)', "7 fields"),
        ('alert tcp [10.0.0.1,] any -> any 80 (msg:"x"; sid:1;)', "empty element"),
        ('alert tcp [] any -> any 80 (msg:"x"; sid:1;)', "empty address list"),
        ('alert tcp $NOPE any -> any 80 (msg:"x"; sid:1;)', "undefined variable"),
        ('alert tcp any any -> any 70000 (msg:"x"; sid:1;)', "out of range"),
        ('alert tcp any any -> any 90:80 (msg:"x"; sid:1;)', "empty port range"),
        ('alert tcp any any -> any abc (msg:"x"; sid:1;)', "invalid port"),
        ('alert tcp any any -> any : (msg:"x"; sid:1;)', "at least one bound"),
        ('alert tcp any any -> any [80,![1:10,!5]] (msg:"x"; sid:1;)', "nested negation"),
        ('alert icmp any any -> any 80 (msg:"x"; sid:1;)', "cannot constrain ports"),
        ("alert tcp any any -> any 80 (sid:1;)", "missing required option 'msg'"),
        ('alert tcp any any -> any 80 (msg:"x";)', "missing required option 'sid'"),
        ('alert tcp any any -> any 80 (msg:"x"; sid:0;)', "positive integer"),
        ('alert tcp any any -> any 80 (msg:"x"; sid:abc;)', "positive integer"),
        ('alert tcp any any -> any 80 (msg:"x"; sid:1; sid:2;)', "duplicate option"),
        ("alert tcp any any -> any 80 (msg:x; sid:1;)", "quoted string"),
        ('alert tcp any any -> any 80 (msg:"x; sid:1;)', "unterminated quoted"),
        ('alert tcp any any -> any 80 (msg:"x"; sid:1)', "trailing ';'"),
        ('alert tcp any any -> any 80 (msg:"x";; sid:1;)', "empty option"),
        ('alert tcp any any -> any 80 (msg:"x"; nocase; sid:1;)', "must follow a content"),
        ('alert tcp any any -> any 80 (msg:"x"; content:"a"; nocase:1; sid:1;)', "takes no value"),
        ('alert tcp any any -> any 80 (msg:"x"; content:""; sid:1;)', "must not be empty"),
        ('alert tcp any any -> any 80 (msg:"x"; content:"|zz|"; sid:1;)', "invalid hex"),
        ('alert tcp any any -> any 80 (msg:"x"; content:"|41"; sid:1;)', "unterminated |hex|"),
        ('alert tcp any any -> any 80 (msg:"x"; content; sid:1;)', "requires a value"),
        ('alert tcp any any -> any 80 (msg:"x"; pcre:"abc"; sid:1;)', "pcre must look like"),
        ('alert tcp any any -> any 80 (msg:"x"; pcre:"/a(/"; sid:1;)', "invalid pcre"),
        ('alert tcp any any -> any 80 (msg:"x"; pcre:"/a/Q"; sid:1;)', "unsupported pcre modifier"),
        ('alert udp any any -> any 53 (msg:"x"; flags:S; sid:1;)', "only valid for tcp"),
        ('alert tcp any any -> any 80 (msg:"x"; flags:SZ; sid:1;)', "unknown TCP flag"),
        ('alert tcp any any -> any 80 (msg:"x"; flags:+; sid:1;)', "flags value is empty"),
        ('alert tcp any any -> any 80 (msg:"x"; flags:+0; sid:1;)', "needs at least one flag"),
        ('alert tcp any any -> any 80 (msg:"x"; itype:8; sid:1;)', "only valid for icmp"),
        ('alert icmp any any -> any any (msg:"x"; itype:300; sid:1;)', "itype must be"),
        (
            'alert tcp any any -> any 80 (msg:"x"; threshold: type limit, track by_src; sid:1;)',
            "threshold missing",
        ),
        (
            'alert tcp any any -> any 80 (msg:"x"; threshold: type sometimes, track by_src, '
            "count 1, seconds 1; sid:1;)",
            "invalid threshold value",
        ),
        (
            'alert tcp any any -> any 80 (msg:"x"; threshold: type limit, track by_src, count 0, '
            "seconds 1; sid:1;)",
            "positive integer",
        ),
        (
            'alert tcp any any -> any 80 (msg:"x"; threshold: type limit, type limit, '
            "track by_src, count 1, seconds 1; sid:1;)",
            "duplicate threshold field",
        ),
        (
            'alert tcp any any -> any 80 (msg:"x"; threshold: type limit track by_src; sid:1;)',
            "malformed threshold",
        ),
        (
            'alert tcp any any -> any 80 (msg:"x"; threshold: type limit, track by_src, count 1, '
            "seconds 1, burst 3; sid:1;)",
            "unknown threshold field",
        ),
        ('alert tcp any any -> any 80 (msg:"x"; classtype:Bad Type; sid:1;)', "invalid classtype"),
        ('alert tcp any any -> any 80 (msg:"x"; priority:999; sid:1;)', "<= 255"),
        ('alert tcp any any -> any 80 (msg:"x"; reference:; sid:1;)', "reference requires"),
        ('alert tcp any any -> any 80 (msg:"x"; depth:10; sid:1;)', "unsupported option 'depth'"),
    ],
)
def test_malformed_rules_are_rejected(rule: str, message: str) -> None:
    with pytest.raises(RuleParseError) as exc:
        parse_rule(rule)
    assert message in str(exc.value)


def test_variable_cycles_are_detected() -> None:
    with pytest.raises(RuleParseError, match="nests too deeply"):
        parse_address("$A", {"A": "$B", "B": "$A"})


def test_custom_variables() -> None:
    r = parse_rule(
        'alert tcp $SERVERS any -> any $PORTS (msg:"v"; sid:1;)',
        {"SERVERS": "[10.9.0.0/16]", "PORTS": "[22,2222]"},
    )
    assert r.src.matches(ip("10.9.1.1")) and r.dst_ports.matches(2222)


def test_parse_rules_collects_errors_with_line_numbers() -> None:
    text = "\n".join(
        [
            "# comment",
            "",
            BASIC,
            'alert tcp any any -> any 80 (msg:"broken";)',
            'alert tcp any any -> any 81 (msg:"continued"; \\',
            "    sid:2;)",
        ]
    )
    rs = parse_rules(text, source="t.rules")
    assert [r.sid for r in rs.rules] == [1, 2]
    assert len(rs) == 2
    assert len(rs.errors) == 1 and rs.errors[0].line == 4
    assert str(rs.errors[0]).startswith("t.rules:4:")


def test_unterminated_continuation() -> None:
    rs = parse_rules(BASIC + "\n" + 'alert tcp any any -> any 81 (msg:"x"; \\')
    assert len(rs.rules) == 1 and "continued line" in str(rs.errors[0])


def test_load_rules_detects_duplicate_sids(tmp_path: Path) -> None:
    (tmp_path / "a.rules").write_text(BASIC + "\n")
    (tmp_path / "b.rules").write_text(BASIC.replace('"test"', '"dup"') + "\n")
    rs = load_rules([tmp_path])
    assert len(rs.rules) == 1
    assert "duplicate sid 1" in str(rs.errors[0])


def test_shipped_rules_all_parse() -> None:
    rs = load_rules([RULES_DIR])
    assert rs.errors == []
    assert 25 <= len(rs.rules) <= 40
    assert len({r.sid for r in rs.rules}) == len(rs.rules)
    for r in rs.rules:
        assert r.classtype, f"sid {r.sid} has no classtype"
        assert parse_rule(r.render()) == r


def test_render_is_canonical_and_reparses() -> None:
    r = parse_rule(
        'alert tcp any any -> any [80,1024:,:10] (msg:"c"; content:"a|00|b;"; nocase; sid:5;)'
    )
    text = r.render()
    assert "[80,1024:,:10]" in text
    assert 'content:"a|00|b|3b|"; nocase;' in text
    assert parse_rule(text) == r
    assert str(r) == text
