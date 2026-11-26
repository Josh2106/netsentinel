from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from netsentinel.alerts import Alert, AlertAggregator, fuse, level, priority_weight
from netsentinel.capture import IterableSource, PcapSource
from netsentinel.detector import Detector, Event
from netsentinel.ml.model import ModelBundle
from netsentinel.ml.scorer import AnomalyScorer
from netsentinel.packets import SYN
from netsentinel.rules.engine import RuleEngine
from netsentinel.rules.parser import load_rules, parse_rules

from conftest import RULES_DIR, SAMPLE_PCAP
from conftest import make_packet as P


def rule_alert(
    ts: float = 0.0,
    sid: int = 1,
    priority: int = 2,
    src: str = "10.0.0.1",
    dst: str = "10.0.0.2",
    **kw: Any,
) -> Alert:
    return Alert(
        kind="rule",
        signature=f"sig {sid}",
        ts=ts,
        proto="tcp",
        src=src,
        sport=1,
        dst=dst,
        dport=80,
        sid=sid,
        priority=priority,
        **kw,
    )


# ------------------------------------------------------------------ severity


def test_priority_weights_and_levels() -> None:
    assert priority_weight(1) > priority_weight(2) > priority_weight(3) > priority_weight(9)
    assert priority_weight(None) == 0.0
    assert level(0.95) == "critical" and level(0.75) == "high"
    assert level(0.5) == "medium" and level(0.1) == "low"


def test_fusion_is_noisy_or() -> None:
    assert fuse(None, 0.8) == pytest.approx(0.8)
    assert fuse(2, None) == pytest.approx(0.65)
    assert fuse(2, 0.8) == pytest.approx(1 - 0.35 * 0.2)
    assert fuse(1, 1.0) == 1.0
    # monotone in both inputs, clamped
    assert fuse(3, 0.5) < fuse(2, 0.5) < fuse(1, 0.5)
    assert fuse(None, 2.0) == 1.0 and fuse(None, -1) == 0.0


def test_alert_json_and_rescore() -> None:
    a = rule_alert(priority=2)
    assert a.severity == "medium" and a.first_seen == a.last_seen == 0.0
    a.anomaly_score = 0.9
    a.rescore()
    assert a.severity == "critical"
    d = json.loads(a.to_json())
    assert d["sid"] == 1 and d["anomaly_score"] == 0.9 and d["severity"] == "critical"


# ------------------------------------------------------------------ aggregation


def test_aggregator_dedups_within_window() -> None:
    agg = AlertAggregator(window=10)
    a1, new1 = agg.add(rule_alert(ts=0))
    a2, new2 = agg.add(rule_alert(ts=5))
    assert new1 and not new2 and a1 is a2 and a1.count == 2 and a1.last_seen == 5
    a3, new3 = agg.add(rule_alert(ts=20))  # gap > window -> new incident
    assert new3 and a3 is not a1 and a3.id != a1.id
    _, new4 = agg.add(rule_alert(ts=21, dst="10.9.9.9"))
    assert new4
    assert len(agg) == 3 and [a.first_seen for a in agg.alerts()] == [0, 20, 21]


def test_aggregator_keeps_max_anomaly_score() -> None:
    agg = AlertAggregator()
    a, _ = agg.add(rule_alert(ts=0, anomaly_score=0.2))
    agg.add(rule_alert(ts=1, anomaly_score=0.9))
    agg.add(rule_alert(ts=2, anomaly_score=0.1))
    assert a.anomaly_score == 0.9 and a.severity == "critical"


def test_anomaly_alerts_aggregate_per_source() -> None:
    agg = AlertAggregator()
    for i in range(5):
        agg.add(
            Alert(
                kind="anomaly",
                signature="ML probe",
                ts=float(i),
                proto="tcp",
                src="203.0.113.5",
                sport=1,
                dst=f"10.0.0.{i}",
                dport=i,
                anomaly_score=0.7,
            )
        )
    assert len(agg) == 1 and agg.alerts()[0].count == 5


def test_aggregator_flow_links_and_eviction() -> None:
    agg = AlertAggregator(max_alerts=4)
    agg.add(rule_alert(ts=0, flow_id="f1"))
    assert agg.alerts_for_flow("f1")[0].sid == 1
    agg.forget_flow("f1")
    assert agg.alerts_for_flow("f1") == []
    for i in range(10):
        agg.add(rule_alert(ts=float(i), sid=100 + i, flow_id=f"g{i}"))
    assert len(agg) <= 4


# ------------------------------------------------------------------ detector


def test_detector_rules_only_on_synthetic_packets() -> None:
    rs = parse_rules('alert tcp any any -> any 22 (msg:"ssh syn"; flags:S; sid:5; priority:1;)')
    det = Detector(engine=RuleEngine(rs.rules))
    events = list(
        det.run(
            IterableSource(
                [
                    P(0.0, dport=22, flags=SYN),
                    P(0.1, dport=22, flags=SYN, sport=40001),
                    P(0.2, dport=80, flags=SYN, sport=40002),
                ]
            )
        )
    )
    alerts = [e for e in events if e.type == "alert"]
    flows = [e for e in events if e.type == "flow"]
    assert [e.new for e in alerts] == [True, False]
    assert alerts[-1].data["count"] == 2 and alerts[-1].data["severity"] == "high"
    assert len(flows) == 3
    assert det.stats.packets == 3 and det.stats.rule_hits == 2 and det.stats.flows == 3
    assert Event("flow", {"a": 1}).to_dict() == {"type": "flow", "new": True, "data": {"a": 1}}


def test_detector_with_model_fuses_scores(flow_bundle_path: Path) -> None:
    scorer = AnomalyScorer.from_path(flow_bundle_path, threshold=0.0)  # flag every flow
    rs = parse_rules('alert tcp any any -> any 22 (msg:"ssh"; flags:S; sid:5; priority:3;)')
    det = Detector(engine=RuleEngine(rs.rules), scorer=scorer, score_batch=2)
    events = list(det.run([P(0.0, dport=22, flags=SYN), P(5.0, dport=80, flags=SYN, sport=2)]))
    rule_updates = [e for e in events if e.type == "alert" and e.data["kind"] == "rule"]
    assert rule_updates[0].data["anomaly_score"] is None
    assert rule_updates[-1].data["anomaly_score"] is not None  # fused after flow scoring
    anomalies = [e for e in events if e.type == "alert" and e.data["kind"] == "anomaly"]
    assert anomalies and "category" in anomalies[0].data["details"]
    flows = [e for e in events if e.type == "flow"]
    assert len(flows) == 2 and all("anomaly_score" in f.data for f in flows)
    assert det.stats.anomalous_flows == 2


def test_scorer_rejects_full_feature_model(flow_bundle_path: Path) -> None:
    bundle = ModelBundle.load(flow_bundle_path)
    bundle.feature_set = "full"
    with pytest.raises(ValueError, match="flow"):
        AnomalyScorer(bundle)
    assert AnomalyScorer(ModelBundle.load(flow_bundle_path)).score([]) == []


def test_detector_end_to_end_on_sample_pcap(flow_bundle_path: Path) -> None:
    det = Detector(
        engine=RuleEngine(load_rules([RULES_DIR]).rules),
        scorer=AnomalyScorer.from_path(flow_bundle_path),
    )
    for _ in det.run(PcapSource(SAMPLE_PCAP)):
        pass
    alerts = det.alerts()
    assert det.stats.flows > 400
    kinds = {a.kind for a in alerts}
    assert "rule" in kinds
    assert all(0.0 <= a.severity_score <= 1.0 for a in alerts)
    assert len({a.id for a in alerts}) == len(alerts)
