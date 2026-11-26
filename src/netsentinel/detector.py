"""The detection pipeline: packets -> flows -> rule hits + anomaly scores -> fused alerts.

::

    Packet --+--> FlowAssembler --(finished flows)--> KDD featurizer --> batch --> model
             |                                                                    |
             +--> RuleEngine --(rule hits)--> AlertAggregator <--(scores, fusion)--+
                                                    |
                                                Events (alert upserts, flow summaries)

The detector is synchronous and transport-agnostic: ``process`` takes one
packet and returns the events it caused; ``scan``, ``live`` and ``replay`` all
drive it the same way and only differ in where packets come from and where
events go.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any, Literal

from netsentinel.alerts import Alert, AlertAggregator
from netsentinel.flows import Flow, FlowAssembler, FlowConfig
from netsentinel.ml.scorer import AnomalyScorer, FlowScore
from netsentinel.packets import Packet
from netsentinel.rules.engine import RuleEngine, RuleMatch


@dataclass(frozen=True, slots=True)
class Event:
    type: Literal["alert", "flow"]
    data: dict[str, Any]
    new: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {"type": self.type, "new": self.new, "data": self.data}


@dataclass
class DetectorStats:
    packets: int = 0
    flows: int = 0
    rule_hits: int = 0
    anomalous_flows: int = 0
    first_ts: float | None = None
    last_ts: float | None = None
    per_category: dict[str, int] = field(default_factory=dict)


class Detector:
    def __init__(
        self,
        engine: RuleEngine | None = None,
        scorer: AnomalyScorer | None = None,
        flow_config: FlowConfig | None = None,
        dedup_window: float = 60.0,
        score_batch: int = 256,
        score_latency: float = 1.0,
    ) -> None:
        self.engine = engine
        self.scorer = scorer
        self.assembler = FlowAssembler(flow_config)
        self.aggregator = AlertAggregator(dedup_window)
        self.score_batch = score_batch
        self.score_latency = score_latency
        self.stats = DetectorStats()
        self._pending: list[tuple[Flow, dict[str, float | str]]] = []

    # ------------------------------------------------------------------ public API

    def process(self, pkt: Packet) -> list[Event]:
        st = self.stats
        st.packets += 1
        st.first_ts = pkt.ts if st.first_ts is None else st.first_ts
        st.last_ts = pkt.ts
        events: list[Event] = []

        flow, finished = self.assembler.add(pkt)
        if self.engine is not None:
            for match in self.engine.match(pkt):
                events.append(self._rule_alert(match, flow))
        for f in finished:
            events.extend(self._on_flow_finished(f))
        if self._pending and (
            len(self._pending) >= self.score_batch
            or pkt.ts - self._pending[0][0].last >= self.score_latency
        ):
            events.extend(self._score_pending())
        return events

    def flush(self) -> list[Event]:
        events: list[Event] = []
        for f in self.assembler.flush():
            events.extend(self._on_flow_finished(f))
        events.extend(self._score_pending())
        return events

    def run(self, packets: Iterable[Packet]) -> Iterator[Event]:
        for pkt in packets:
            yield from self.process(pkt)
        yield from self.flush()

    def alerts(self) -> list[Alert]:
        return self.aggregator.alerts()

    # ------------------------------------------------------------------ internals

    def _rule_alert(self, match: RuleMatch, flow: Flow | None) -> Event:
        rule, pkt = match.rule, match.packet
        self.stats.rule_hits += 1
        alert = Alert(
            kind="rule",
            signature=rule.msg,
            ts=pkt.ts,
            proto=pkt.proto,
            src=pkt.src,
            sport=pkt.sport,
            dst=pkt.dst,
            dport=pkt.dport,
            sid=rule.sid,
            rev=rule.rev,
            classtype=rule.classtype,
            priority=rule.priority,
            action=rule.action.value,
            flow_id=flow.flow_id if flow is not None else None,
        )
        canonical, new = self.aggregator.add(alert)
        return Event("alert", canonical.to_dict(), new)

    def _on_flow_finished(self, flow: Flow) -> list[Event]:
        self.stats.flows += 1
        if self.scorer is None:
            self.aggregator.forget_flow(flow.flow_id)
            return [Event("flow", flow.summary())]
        self._pending.append((flow, self.scorer.featurize(flow)))
        return []

    def _score_pending(self) -> list[Event]:
        if not self._pending or self.scorer is None:
            return []
        batch, self._pending = self._pending, []
        events: list[Event] = []
        for s in self.scorer.score(batch):
            events.extend(self._apply_score(s, self.scorer.threshold))
        return events

    def _apply_score(self, s: FlowScore, threshold: float) -> list[Event]:
        flow = s.flow
        events: list[Event] = []
        summary = flow.summary()
        summary.update(
            anomaly_score=round(s.attack_probability, 4),
            category=s.category,
            iforest_score=round(s.iforest_score, 4),
        )
        events.append(Event("flow", summary))

        # Fuse: escalate rule alerts seen on this flow by the flow's anomaly score.
        for alert in self.aggregator.alerts_for_flow(flow.flow_id):
            if alert.anomaly_score is None or s.attack_probability > alert.anomaly_score:
                alert.anomaly_score = s.attack_probability
                alert.rescore()
                events.append(Event("alert", alert.to_dict(), new=False))
        self.aggregator.forget_flow(flow.flow_id)

        if s.attack_probability >= threshold:
            self.stats.anomalous_flows += 1
            self.stats.per_category[s.category] = self.stats.per_category.get(s.category, 0) + 1
            alert = Alert(
                kind="anomaly",
                signature=f"ML: flow resembles NSL-KDD '{s.category}' traffic",
                ts=flow.last,
                proto=flow.proto,
                src=flow.src,
                sport=flow.sport,
                dst=flow.dst,
                dport=flow.dport,
                anomaly_score=s.attack_probability,
                flow_id=flow.flow_id,
                details={
                    "category": s.category,
                    "category_probability": round(s.category_probability, 4),
                    "iforest_score": round(s.iforest_score, 4),
                    "service": s.features.get("service"),
                    "conn_flag": s.features.get("flag"),
                    "threshold": round(threshold, 4),
                },
            )
            canonical, new = self.aggregator.add(alert)
            self.aggregator.forget_flow(flow.flow_id)
            events.append(Event("alert", canonical.to_dict(), new))
        return events
