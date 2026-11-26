"""Hypothesis property tests: rule rendering and parsing are inverse operations."""

from __future__ import annotations

import contextlib
import ipaddress
import re

from hypothesis import assume, given, settings
from hypothesis import strategies as st

from netsentinel.rules.model import (
    Action,
    AddressSpec,
    ContentMatch,
    Direction,
    FlagMode,
    FlagsMatch,
    PcreMatch,
    PortSpec,
    Rule,
    Threshold,
    ThresholdType,
    Track,
)
from netsentinel.rules.parser import RuleParseError, parse_rule

networks = st.one_of(
    st.builds(
        lambda a, p: ipaddress.ip_network(f"{a}/{p}", strict=False),
        st.ip_addresses(v=4),
        st.integers(8, 32),
    ),
    st.builds(
        lambda a, p: ipaddress.ip_network(f"{a}/{p}", strict=False),
        st.ip_addresses(v=6),
        st.integers(16, 128),
    ),
)


@st.composite
def addresses(draw: st.DrawFn) -> AddressSpec:
    include = tuple(draw(st.lists(networks, max_size=3)))
    exclude = tuple(draw(st.lists(networks, max_size=2)))
    negated = draw(st.booleans())
    assume(include or exclude or not negated)
    return AddressSpec(include, exclude, negated)


port_ranges = st.tuples(st.integers(0, 65535), st.integers(0, 65535)).map(
    lambda t: (min(t), max(t))
)


@st.composite
def portspecs(draw: st.DrawFn) -> PortSpec:
    include = tuple(draw(st.lists(port_ranges, max_size=3)))
    exclude = tuple(draw(st.lists(port_ranges, max_size=2)))
    negated = draw(st.booleans())
    assume(include or exclude or not negated)
    return PortSpec(include, exclude, negated)


PCRE_SOURCES = [
    "abc",
    "^GET\\s+/",
    "user=\\w+",
    "[0-9]{3,5}",
    "(foo|bar)baz",
    "a.*?b",
    "\\x00\\x01",
    "\\/etc\\/passwd",
]


@st.composite
def pcres(draw: st.DrawFn) -> PcreMatch:
    src = draw(st.sampled_from(PCRE_SOURCES))
    mods = "".join(sorted(draw(st.sets(st.sampled_from("ismx")))))
    flags = 0
    for m in mods:
        flags |= {"i": re.I, "s": re.S, "m": re.M, "x": re.X}[m]
    return PcreMatch(
        source=src,
        modifiers=mods,
        negated=draw(st.booleans()),
        regex=re.compile(src.encode(), flags),
    )


@st.composite
def flag_matches(draw: st.DrawFn) -> FlagsMatch:
    mode = draw(st.sampled_from(list(FlagMode)))
    bits = draw(st.integers(0 if mode is FlagMode.EXACT else 1, 255))
    return FlagsMatch(bits=bits, mode=mode, ignore=draw(st.integers(0, 255)))


thresholds = st.builds(
    Threshold,
    st.sampled_from(list(ThresholdType)),
    st.sampled_from(list(Track)),
    st.integers(1, 10_000),
    st.integers(1, 86_400),
)
contents = st.builds(ContentMatch, st.binary(min_size=1, max_size=24), st.booleans(), st.booleans())
text = st.text(alphabet=st.characters(min_codepoint=32, max_codepoint=126), max_size=40)
classtypes = st.from_regex(r"\A[a-z0-9][a-z0-9-]{0,20}\Z")
references = st.from_regex(r"\A[a-z0-9][a-z0-9,./_-]{0,30}\Z")


@st.composite
def rules(draw: st.DrawFn) -> Rule:
    proto = draw(st.sampled_from(["tcp", "udp", "icmp", "ip"]))
    has_ports = proto in ("tcp", "udp")
    return Rule(
        action=draw(st.sampled_from(list(Action))),
        proto=proto,
        src=draw(addresses()),
        src_ports=draw(portspecs()) if has_ports else PortSpec(),
        direction=draw(st.sampled_from(list(Direction))),
        dst=draw(addresses()),
        dst_ports=draw(portspecs()) if has_ports else PortSpec(),
        msg=draw(text),
        sid=draw(st.integers(1, 2**31)),
        rev=draw(st.integers(1, 100)),
        contents=tuple(draw(st.lists(contents, max_size=3))),
        pcres=tuple(draw(st.lists(pcres(), max_size=2))),
        flags=draw(st.none() | flag_matches()) if proto == "tcp" else None,
        itype=draw(st.none() | st.integers(0, 255)) if proto == "icmp" else None,
        threshold=draw(st.none() | thresholds),
        classtype=draw(st.none() | classtypes),
        priority=draw(st.integers(1, 255)),
        references=tuple(draw(st.lists(references, max_size=2))),
    )


@settings(max_examples=400, deadline=None)
@given(rules())
def test_render_parse_roundtrip(rule: Rule) -> None:
    assert parse_rule(rule.render()) == rule


@settings(max_examples=200, deadline=None)
@given(rules())
def test_render_is_a_fixed_point(rule: Rule) -> None:
    once = parse_rule(rule.render()).render()
    assert parse_rule(once).render() == once


@settings(max_examples=300, deadline=None)
@given(st.text(max_size=120))
def test_parser_never_crashes_on_garbage(garbage: str) -> None:
    """Arbitrary input either parses or raises RuleParseError - never anything else."""
    with contextlib.suppress(RuleParseError):
        parse_rule(garbage)


@settings(max_examples=200, deadline=None)
@given(st.binary(min_size=1, max_size=40))
def test_content_escaping_roundtrip(data: bytes) -> None:
    r = Rule(
        action=Action.ALERT,
        proto="tcp",
        src=AddressSpec(),
        src_ports=PortSpec(),
        direction=Direction.TO,
        dst=AddressSpec(),
        dst_ports=PortSpec(),
        msg="m",
        sid=1,
        contents=(ContentMatch(data),),
    )
    assert parse_rule(r.render()).contents[0].pattern == data
