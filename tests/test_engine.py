from __future__ import annotations

from collections import Counter

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from netsentinel.packets import ACK, PSH, RST, SYN, read_pcap
from netsentinel.rules.ahocorasick import AhoCorasick
from netsentinel.rules.engine import RuleEngine, ThresholdTracker
from netsentinel.rules.parser import load_rules, parse_rule, parse_rules

from conftest import RULES_DIR, SAMPLE_PCAP
from conftest import make_packet as P


def engine(*rules: str) -> RuleEngine:
    rs = parse_rules("\n".join(rules))
    assert not rs.errors, rs.errors
    return RuleEngine(rs.rules)


def sids(eng: RuleEngine, pkt) -> list[int]:  # type: ignore[no-untyped-def]
    return [m.rule.sid for m in eng.match(pkt)]


# ------------------------------------------------------------------ Aho-Corasick


def test_aho_corasick_finds_overlapping_patterns() -> None:
    ac = AhoCorasick([b"he", b"she", b"his", b"hers"])
    assert ac.search(b"ushers") == {0, 1, 3}
    assert ac.search(b"nothing") == set()
    assert len(ac) == 4


def test_aho_corasick_rejects_empty_pattern() -> None:
    with pytest.raises(ValueError, match="empty"):
        AhoCorasick([b""])


@settings(max_examples=300, deadline=None)
@given(
    st.lists(st.binary(min_size=1, max_size=5), min_size=1, max_size=12), st.binary(max_size=200)
)
def test_aho_corasick_agrees_with_naive_search(patterns: list[bytes], data: bytes) -> None:
    ac = AhoCorasick(patterns)
    assert ac.search(data) == {i for i, p in enumerate(patterns) if p in data}


# ------------------------------------------------------------------ matching


def test_header_matching_addresses_ports_and_direction() -> None:
    eng = engine(
        'alert tcp 10.0.0.0/8 any -> 192.168.1.10 80 (msg:"a"; sid:1;)',
        'alert tcp any any <> 192.168.1.10 22 (msg:"b"; sid:2;)',
        'alert udp any any -> any 53 (msg:"c"; sid:3;)',
        'alert ip any any -> 192.168.1.10 any (msg:"d"; sid:4;)',
    )
    assert sids(eng, P(src="10.1.1.1", dst="192.168.1.10", dport=80)) == [1, 4]
    assert sids(eng, P(src="8.8.8.8", dst="192.168.1.10", dport=80)) == [4]
    # <> matches the reverse direction too
    assert sids(eng, P(src="192.168.1.10", dst="1.2.3.4", sport=22, dport=5555)) == [2]
    assert sids(eng, P(src="1.2.3.4", dst="192.168.1.10", sport=5555, dport=22)) == [2, 4]
    assert sids(eng, P(proto="udp", dport=53, dst="9.9.9.9")) == [3]
    assert sids(eng, P(proto="icmp", sport=0, dport=0, dst="192.168.1.10")) == [4]


def test_non_l4_packets_only_match_ip_rules() -> None:
    eng = engine(
        'alert tcp any any -> any any (msg:"t"; sid:1;)',
        'alert ip any any -> any any (msg:"i"; sid:2;)',
    )
    assert sids(eng, P(proto="ip", sport=0, dport=0)) == [2]


def test_content_nocase_negation_and_pcre() -> None:
    eng = engine(
        'alert tcp any any -> any any (msg:"cs"; content:"Admin"; sid:1;)',
        'alert tcp any any -> any any (msg:"ci"; content:"admin"; nocase; sid:2;)',
        'alert tcp any any -> any any (msg:"neg"; content:"GET"; content:!"curl"; sid:3;)',
        'alert tcp any any -> any any (msg:"re"; pcre:"/id=[0-9]+/"; sid:4;)',
        'alert tcp any any -> any any (msg:"negre"; content:"x"; pcre:!"/y/"; sid:5;)',
    )
    assert sids(eng, P(payload=b"ADMIN panel")) == [2]
    assert sids(eng, P(payload=b"Admin panel")) == [1, 2]
    assert sids(eng, P(payload=b"GET / UA: chrome")) == [3]
    assert sids(eng, P(payload=b"GET / UA: curl/8")) == []
    assert sids(eng, P(payload=b"?id=42")) == [4]
    assert sids(eng, P(payload=b"x alone")) == [5]
    assert sids(eng, P(payload=b"x and y")) == []
    assert sids(eng, P(payload=b"")) == []


def test_prefilter_skips_rules_whose_fast_pattern_is_absent() -> None:
    eng = engine(
        'alert tcp any any -> any any (msg:"a"; content:"needle"; sid:1;)',
        'alert tcp any any -> any any (msg:"b"; content:"other"; sid:2;)',
    )
    assert sids(eng, P(payload=b"haystack with a needle")) == [1]
    assert eng.stats.evaluated == 1  # rule 2 never reached the exact check


def test_flags_and_itype() -> None:
    eng = engine(
        'alert tcp any any -> any any (msg:"syn"; flags:S; sid:1;)',
        'alert icmp any any -> any any (msg:"echo"; itype:8; sid:2;)',
    )
    assert sids(eng, P(flags=SYN)) == [1]
    assert sids(eng, P(flags=SYN | ACK)) == []
    assert sids(eng, P(proto="icmp", sport=0, dport=0, icmp_type=8)) == [2]
    assert sids(eng, P(proto="icmp", sport=0, dport=0, icmp_type=0)) == []


def test_pass_rule_suppresses_other_matches() -> None:
    eng = engine(
        'alert tcp any any -> any 80 (msg:"a"; sid:1;)',
        'pass tcp 10.0.0.5 any -> any 80 (msg:"allow scanner"; sid:2;)',
    )
    assert sids(eng, P(src="10.0.0.9")) == [1]
    assert sids(eng, P(src="10.0.0.5")) == []
    assert eng.stats.suppressed_by_pass == 2


def test_matches_are_ordered_by_priority() -> None:
    eng = engine(
        'alert tcp any any -> any any (msg:"low"; priority:3; sid:1;)',
        'alert tcp any any -> any any (msg:"high"; priority:1; sid:2;)',
    )
    assert sids(eng, P()) == [2, 1]


def test_port_index_and_generic_bucket() -> None:
    eng = engine(
        'alert tcp any any -> any [80,443] (msg:"web"; sid:1;)',
        'alert tcp any any -> any 1024: (msg:"high ports"; sid:2;)',
        'alert tcp any any <> any 23 (msg:"telnet"; sid:3;)',
    )
    assert 0 not in eng._generic["tcp"] and 0 in eng._port_index["tcp"][443]
    assert 1 in eng._generic["tcp"]
    assert sids(eng, P(dport=443)) == [1]
    assert sids(eng, P(dport=5000)) == [2]
    assert sids(eng, P(sport=23, dport=5000)) == [2, 3]


def test_payload_is_capped() -> None:
    eng = RuleEngine(
        [parse_rule('alert tcp any any -> any any (msg:"m"; content:"tail"; sid:1;)')],
        max_payload=10,
    )
    assert sids(eng, P(payload=b"x" * 50 + b"tail")) == []


# ------------------------------------------------------------------ thresholds


def _threshold_rule(kind: str, count: int = 3, seconds: int = 10, track: str = "by_src"):  # type: ignore[no-untyped-def]
    return parse_rule(
        f'alert tcp any any -> any any (msg:"t"; threshold: type {kind}, '
        f"track {track}, count {count}, seconds {seconds}; sid:7;)"
    )


def _fire_pattern(kind: str, n: int, src_fn=lambda i: "10.0.0.1", dt: float = 1.0) -> list[bool]:  # type: ignore[no-untyped-def]
    rule = _threshold_rule(kind)
    tracker = ThresholdTracker()
    return [tracker.allow(rule, P(ts=i * dt, src=src_fn(i))) for i in range(n)]


def test_threshold_limit_alerts_first_n_per_window() -> None:
    assert _fire_pattern("limit", 6) == [True, True, True, False, False, False]


def test_threshold_threshold_alerts_every_nth() -> None:
    assert _fire_pattern("threshold", 7) == [False, False, True, False, False, True, False]


def test_threshold_both_alerts_once_after_n() -> None:
    assert _fire_pattern("both", 7) == [False, False, True, False, False, False, False]


def test_threshold_window_resets() -> None:
    # dt = 6 s with a 10 s window: windows start at t=0 and t=12
    assert _fire_pattern("limit", 4, dt=6.0) == [True, True, True, True]
    fired = _fire_pattern("both", 6, dt=4.0)  # windows [0,4,8] [12,16,20]
    assert fired == [False, False, True, False, False, True]


def test_threshold_tracks_sources_independently() -> None:
    fired = _fire_pattern("both", 6, src_fn=lambda i: f"10.0.0.{i % 2}")
    assert fired == [False, False, False, False, True, True]


def test_threshold_by_dst_and_no_threshold() -> None:
    rule = _threshold_rule("limit", count=1, track="by_dst")
    tr = ThresholdTracker()
    assert tr.allow(rule, P(dst="1.1.1.1")) and not tr.allow(rule, P(dst="1.1.1.1"))
    assert tr.allow(rule, P(dst="2.2.2.2"))
    plain = parse_rule('alert tcp any any -> any any (msg:"p"; sid:1;)')
    assert all(tr.allow(plain, P()) for _ in range(5))


def test_threshold_tracker_memory_is_bounded() -> None:
    rule = _threshold_rule("limit", count=1)
    tr = ThresholdTracker(max_entries=100)
    for i in range(1000):
        tr.allow(rule, P(ts=float(i), src=f"10.{i // 250}.{i % 250}.1"))
    assert len(tr) <= 100


# ------------------------------------------------------------------ shipped rules


def test_shipped_rules_on_sample_capture() -> None:
    rs = load_rules([RULES_DIR])
    eng = RuleEngine(rs.rules)
    hits = Counter(m.rule.sid for m in eng.match_all(read_pcap(SAMPLE_PCAP)))
    expected = {
        1000001,  # SYN sweep
        1000002,
        1000004,  # NULL / XMAS
        1000006,  # ICMP sweep
        1000008,  # RST responses
        1000009,
        1000010,  # scanner user-agents
        1000101,  # SSH brute force
        1000106,
        1000201,
        1000202,  # FTP failures + cleartext creds
        1000203,  # HTTP basic auth
        1000301,
        1000302,
        1000303,
        1000304,
        1000307,  # DNS
        1000401,
        1000402,
        1000403,
        1000404,
        1000405,  # web
    }
    assert expected <= set(hits)
    assert hits[1000001] == 1  # "both" threshold fires once per window
    # benign browsing must not trip the SYN-sweep or brute-force rules
    assert eng.stats.per_sid[1000001] == 1


def test_benign_http_session_raises_no_alerts() -> None:
    eng = RuleEngine(load_rules([RULES_DIR]).rules)
    client, server = "192.168.10.11", "192.168.10.20"
    pkts = [
        P(0.0, client, server, sport=50000, dport=80, flags=SYN),
        P(0.1, server, client, sport=80, dport=50000, flags=SYN | ACK),
        P(
            0.2,
            client,
            server,
            sport=50000,
            dport=80,
            flags=PSH | ACK,
            payload=b"GET /index.html HTTP/1.1\r\nHost: intranet\r\nUser-Agent: Firefox\r\n\r\n",
        ),
        P(
            0.3,
            server,
            client,
            sport=80,
            dport=50000,
            flags=PSH | ACK,
            payload=b"HTTP/1.1 200 OK\r\n\r\nhello",
        ),
        P(0.4, client, server, sport=50000, dport=80, flags=RST),
    ]
    assert eng.match_all(pkts) == []
