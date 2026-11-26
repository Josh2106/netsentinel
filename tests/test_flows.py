from __future__ import annotations

import math
import statistics

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from netsentinel.flows import (
    FLOW_FEATURE_NAMES,
    FlowAssembler,
    FlowConfig,
    FlowKey,
    RunningStats,
    assemble,
)
from netsentinel.packets import ACK, FIN, PSH, RST, SYN, URG, Packet

from conftest import make_packet as P

C, S = "10.0.0.1", "10.0.0.2"


def handshake_session(t0: float = 0.0, sport: int = 40000) -> list[Packet]:
    return [
        P(t0 + 0.0, C, S, sport=sport, dport=80, flags=SYN),
        P(t0 + 0.1, S, C, sport=80, dport=sport, flags=SYN | ACK),
        P(t0 + 0.2, C, S, sport=sport, dport=80, flags=ACK),
        P(t0 + 0.3, C, S, sport=sport, dport=80, flags=PSH | ACK, payload=b"GET / HTTP/1.1\r\n"),
        P(t0 + 0.5, S, C, sport=80, dport=sport, flags=PSH | ACK, payload=b"x" * 100),
        P(t0 + 0.6, C, S, sport=sport, dport=80, flags=FIN | ACK),
        P(t0 + 0.7, S, C, sport=80, dport=sport, flags=FIN | ACK),
    ]


def test_running_stats_matches_statistics_module() -> None:
    xs = [1.0, 4.0, 4.0, 9.5, 0.25]
    rs = RunningStats()
    for x in xs:
        rs.push(x)
    assert rs.count == 5
    assert rs.mean == pytest.approx(statistics.fmean(xs))
    assert rs.std == pytest.approx(statistics.pstdev(xs))
    assert (rs.min, rs.max) == (0.25, 9.5)
    empty = RunningStats()
    assert (empty.std, empty.safe_min(), empty.safe_max()) == (0.0, 0.0, 0.0)


def test_flow_key_is_direction_independent() -> None:
    a = P(src=C, dst=S, sport=1, dport=2)
    b = P(src=S, dst=C, sport=2, dport=1)
    assert FlowKey.from_packet(a) == FlowKey.from_packet(b)
    assert "tcp:" in str(FlowKey.from_packet(a))


def test_bidirectional_tcp_session_features() -> None:
    flows = list(assemble(handshake_session()))
    assert len(flows) == 1
    f = flows[0]
    assert (f.src, f.dst, f.sport, f.dport) == (C, S, 40000, 80)
    assert f.end_reason == "fin"
    feat = f.features()
    assert set(feat) == set(FLOW_FEATURE_NAMES)
    assert feat["duration"] == pytest.approx(0.7)
    assert feat["fwd_packets"] == 4 and feat["bwd_packets"] == 3
    assert feat["fwd_payload_bytes"] == 16 and feat["bwd_payload_bytes"] == 100
    assert feat["syn_count"] == 2 and feat["fin_count"] == 2 and feat["ack_count"] == 6
    assert feat["psh_count"] == 2
    assert feat["flow_iat_mean"] == pytest.approx(0.7 / 6)
    assert feat["flow_iat_min"] == pytest.approx(0.1)
    assert feat["flow_iat_max"] == pytest.approx(0.2)
    # forward packets at 0.0, 0.2, 0.3, 0.6 -> IATs 0.2, 0.1, 0.3
    assert feat["fwd_iat_mean"] == pytest.approx(0.2)
    assert feat["fwd_iat_std"] == pytest.approx(statistics.pstdev([0.2, 0.1, 0.3]))
    assert feat["payload_max"] == 100 and feat["payload_min"] == 0
    assert feat["flow_packets_per_s"] == pytest.approx(7 / 0.7)
    assert feat["down_up_ratio"] == pytest.approx(0.75)
    assert f.orig_syn and f.resp_synack and f.orig_fin and f.resp_fin


def test_rst_closes_flow_immediately() -> None:
    asm = FlowAssembler()
    asm.add(P(0.0, C, S, sport=1, dport=22, flags=SYN))
    _, done = asm.add(P(0.01, S, C, sport=22, dport=1, flags=RST | ACK))
    assert len(done) == 1 and done[0].end_reason == "rst" and len(asm) == 0


def test_trailing_ack_after_close_is_absorbed() -> None:
    asm = FlowAssembler()
    for p in handshake_session():
        asm.add(p)
    flow, done = asm.add(P(0.75, C, S, sport=40000, dport=80, flags=ACK))
    assert flow is None and done == []
    assert asm.absorbed_packets == 1
    # but a fresh SYN on the same 5-tuple starts a new flow
    flow, _ = asm.add(P(0.8, C, S, sport=40000, dport=80, flags=SYN))
    assert flow is not None and len(asm) == 1


def test_idle_timeout_expires_flows_in_packet_time() -> None:
    asm = FlowAssembler(FlowConfig(idle_timeout=5.0))
    asm.add(P(0.0, C, S, proto="udp", sport=5000, dport=53))
    _, done = asm.add(P(2.0, "10.0.0.9", S, proto="udp", sport=5001, dport=53))
    assert done == []
    _, done = asm.add(P(10.0, "10.0.0.7", S, proto="udp", sport=5002, dport=53))
    assert [f.src for f in done] == [C, "10.0.0.9"]
    assert all(f.end_reason == "idle_timeout" for f in done)


def test_active_timeout_splits_long_flows() -> None:
    asm = FlowAssembler(FlowConfig(active_timeout=10.0, idle_timeout=100.0))
    exported = []
    for t in range(0, 25, 2):
        _, done = asm.add(P(float(t), C, S, proto="udp", sport=1, dport=2))
        exported += done
    # 0..24 every 2 s with a 10 s active timeout -> exported at t=10 and t=20
    assert [f.end_reason for f in exported] == ["active_timeout", "active_timeout"]
    assert [f.packets for f in exported] == [5, 5]
    assert len(asm.flush()) == 1


def test_active_timeout_reason() -> None:
    asm = FlowAssembler(FlowConfig(active_timeout=1.0))
    asm.add(P(0.0, C, S, proto="udp", sport=1, dport=2))
    _, done = asm.add(P(1.5, C, S, proto="udp", sport=1, dport=2))
    assert [f.end_reason for f in done] == ["active_timeout"]


def test_max_flows_evicts_least_recently_used() -> None:
    asm = FlowAssembler(FlowConfig(max_flows=2))
    asm.add(P(0.0, C, S, proto="udp", sport=1, dport=9))
    asm.add(P(0.1, C, S, proto="udp", sport=2, dport=9))
    asm.add(P(0.2, C, S, proto="udp", sport=1, dport=9))  # touch flow 1
    _, done = asm.add(P(0.3, C, S, proto="udp", sport=3, dport=9))
    assert [f.sport for f in done] == [2] and done[0].end_reason == "evicted"
    assert asm.evicted_flows == 1


def test_out_of_order_timestamps_never_give_negative_iat() -> None:
    flows = list(
        assemble(
            [
                P(1.0, C, S, proto="udp"),
                P(0.5, C, S, proto="udp"),
                P(1.2, S, C, proto="udp", sport=80, dport=40000),
            ]
        )
    )
    feat = flows[0].features()
    assert feat["flow_iat_min"] >= 0 and feat["duration"] >= 0


def test_single_packet_flow_rates_are_zero_not_inf() -> None:
    f = next(assemble([P(0.0, C, S, flags=SYN)]))
    feat = f.features()
    assert feat["flow_bytes_per_s"] == 0.0 and feat["flow_packets_per_s"] == 0.0
    assert f.end_reason == "end_of_capture"
    assert f.summary()["packets"] == 1


# ------------------------------------------------------------------ property tests

ips = st.sampled_from(["10.0.0.1", "10.0.0.2", "10.0.0.3"])
ports = st.sampled_from([22, 53, 80, 40000])
packets = st.builds(
    P,
    ts=st.floats(min_value=0, max_value=1000, allow_nan=False),
    src=ips,
    dst=ips,
    proto=st.sampled_from(["tcp", "udp"]),
    sport=ports,
    dport=ports,
    flags=st.integers(min_value=0, max_value=SYN | ACK | FIN | RST | PSH | URG),
    payload=st.binary(max_size=64),
)


@settings(max_examples=150, deadline=None)
@given(st.lists(packets, max_size=60))
def test_flow_feature_invariants(pkts: list[Packet]) -> None:
    pkts = sorted(pkts, key=lambda p: p.ts)
    flows = list(assemble(pkts, FlowConfig(idle_timeout=30, active_timeout=120)))
    total = sum(f.packets for f in flows)
    asm_absorbed = len(pkts) - total
    assert asm_absorbed >= 0  # every packet lands in exactly one flow or is absorbed
    for f in flows:
        feat = f.features()
        assert feat["total_packets"] == feat["fwd_packets"] + feat["bwd_packets"] >= 1
        assert feat["fwd_packets"] >= 1  # the initiator always sent the first packet
        assert feat["total_bytes"] == feat["fwd_bytes"] + feat["bwd_bytes"]
        assert feat["duration"] >= 0
        for k in ("flow_iat", "fwd_iat", "bwd_iat", "payload"):
            assert feat[f"{k}_std"] >= 0
        assert feat["payload_min"] <= feat["payload_mean"] + 1e-9
        assert feat["payload_mean"] <= feat["payload_max"] + 1e-9
        assert feat["flow_iat_min"] <= feat["flow_iat_max"] or f.packets == 1
        assert feat["flow_iat_max"] <= feat["duration"] + 1e-9
        assert all(math.isfinite(v) for v in feat.values())
