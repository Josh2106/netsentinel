from __future__ import annotations

import pytest

from netsentinel.flows import Flow, assemble
from netsentinel.kdd_features import (
    FLOW_KDD_FEATURES,
    KDDFeatureExtractor,
    connection_flag,
    protocol_type_of,
    service_of,
)
from netsentinel.packets import ACK, FIN, RST, SYN, URG

from conftest import make_packet as P

C, S = "10.0.0.1", "10.0.0.2"


def flow_of(*specs: tuple[bool, int]) -> Flow:
    """Build a TCP flow from (is_forward, flags) steps."""
    pkts = []
    for i, (fwd, flags) in enumerate(specs):
        if fwd:
            pkts.append(P(i * 0.1, C, S, sport=40000, dport=80, flags=flags))
        else:
            pkts.append(P(i * 0.1, S, C, sport=80, dport=40000, flags=flags))
    flows = list(assemble(pkts))
    assert len(flows) == 1
    return flows[0]


@pytest.mark.parametrize(
    ("steps", "expected"),
    [
        ([(True, SYN)], "S0"),
        ([(True, SYN), (False, RST | ACK)], "REJ"),
        ([(True, SYN), (True, RST)], "RSTOS0"),
        ([(True, SYN), (True, FIN)], "SH"),
        ([(True, SYN), (False, SYN | ACK), (True, ACK)], "S1"),
        (
            [(True, SYN), (False, SYN | ACK), (True, ACK), (True, FIN | ACK), (False, FIN | ACK)],
            "SF",
        ),
        ([(True, SYN), (False, SYN | ACK), (True, ACK), (True, FIN | ACK)], "S2"),
        ([(True, SYN), (False, SYN | ACK), (True, ACK), (False, FIN | ACK)], "S3"),
        ([(True, SYN), (False, SYN | ACK), (True, RST)], "RSTO"),
        ([(True, SYN), (False, SYN | ACK), (False, RST)], "RSTR"),
        ([(True, ACK), (False, ACK)], "OTH"),
    ],
)
def test_connection_flag(steps: list[tuple[bool, int]], expected: str) -> None:
    assert connection_flag(flow_of(*steps)) == expected


def test_udp_and_icmp_are_sf_and_mapped_to_services() -> None:
    dns = next(assemble([P(0, C, S, proto="udp", sport=5000, dport=53)]))
    assert connection_flag(dns) == "SF" and service_of(dns) == "domain_u"
    echo = next(assemble([P(0, C, S, proto="icmp", sport=0, dport=0, icmp_type=8)]))
    assert service_of(echo) == "eco_i" and protocol_type_of(echo) == "icmp"
    other_icmp = next(assemble([P(0, C, S, proto="icmp", sport=0, dport=0, icmp_type=42)]))
    assert service_of(other_icmp) == "oth_i"


@pytest.mark.parametrize(
    ("proto", "port", "service"),
    [
        ("tcp", 80, "http"),
        ("tcp", 22, "ssh"),
        ("tcp", 6001, "X11"),
        ("tcp", 31337, "private"),
        ("udp", 123, "ntp_u"),
        ("udp", 9999, "private"),
        ("tcp", 0, "other"),
    ],
)
def test_service_mapping(proto: str, port: int, service: str) -> None:
    f = next(assemble([P(0, C, S, proto=proto, sport=1234, dport=port)]))
    assert service_of(f) == service


def test_non_l4_protocol_maps_to_other() -> None:
    f = next(assemble([P(0, C, S, proto="ip", sport=0, dport=0)]))
    assert service_of(f) == "other" and protocol_type_of(f) == "tcp"


def test_traffic_window_features_for_a_port_scan() -> None:
    ex = KDDFeatureExtractor()
    feats = []
    for i, port in enumerate(range(1, 21)):
        f = flow_of((True, SYN), (False, RST | ACK))
        f.dport = port
        f.last = 100 + i * 0.01
        feats.append(ex.transform(f))
    last = feats[-1]
    assert set(last) == set(FLOW_KDD_FEATURES)
    assert last["count"] == 20  # 20 connections to the same host within 2 s
    assert last["rerror_rate"] == 1.0 and last["serror_rate"] == 0.0
    assert float(last["diff_srv_rate"]) > 0.5  # many different services
    assert last["dst_host_count"] == 20
    assert last["flag"] == "REJ"


def test_time_window_expires_old_connections() -> None:
    ex = KDDFeatureExtractor(time_window=2.0)
    f = flow_of((True, SYN))
    f.last = 0.0
    ex.transform(f)
    f2 = flow_of((True, SYN))
    f2.last = 5.0
    out = ex.transform(f2)
    assert out["count"] == 1  # the first one fell out of the 2 s window
    assert out["dst_host_count"] == 2  # but is still in the 255-connection host window
    assert out["serror_rate"] == 1.0


def test_basic_fields() -> None:
    f = flow_of((True, SYN | URG), (False, SYN | ACK))
    out = KDDFeatureExtractor().transform(f)
    assert out["urgent"] == 1 and out["land"] == 0 and out["protocol_type"] == "tcp"
