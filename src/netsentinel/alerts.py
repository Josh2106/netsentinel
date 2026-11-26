"""Alert model, severity fusion and deduplication.

Severity fuses two independent pieces of evidence with a noisy-OR:

    severity = 1 - (1 - w_rule) * (1 - w_anomaly)

where ``w_rule`` comes from the rule priority (1 = most severe) and
``w_anomaly`` is the model's attack probability for the flow that carried
the packet. A medium-priority signature on a flow the model also finds
anomalous is escalated; a lone low-priority hit on a benign-looking flow is
not. Either source alone still produces an alert.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

PRIORITY_WEIGHT: dict[int, float] = {1: 0.85, 2: 0.65, 3: 0.4}
DEFAULT_PRIORITY_WEIGHT = 0.25
LEVELS: tuple[tuple[float, str], ...] = (
    (0.9, "critical"),
    (0.7, "high"),
    (0.4, "medium"),
    (0.0, "low"),
)
LEVEL_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def priority_weight(priority: int | None) -> float:
    if priority is None:
        return 0.0
    return PRIORITY_WEIGHT.get(priority, DEFAULT_PRIORITY_WEIGHT)


def fuse(rule_priority: int | None, anomaly_score: float | None) -> float:
    w_r = priority_weight(rule_priority)
    w_a = min(max(anomaly_score or 0.0, 0.0), 1.0)
    return 1.0 - (1.0 - w_r) * (1.0 - w_a)


def level(score: float) -> str:
    for cutoff, name in LEVELS:
        if score >= cutoff:
            return name
    return "low"  # pragma: no cover - LEVELS ends at 0.0


@dataclass(slots=True)
class Alert:
    kind: Literal["rule", "anomaly"]
    signature: str
    ts: float
    proto: str
    src: str
    sport: int
    dst: str
    dport: int
    sid: int | None = None
    rev: int | None = None
    classtype: str | None = None
    priority: int | None = None
    action: str = "alert"
    anomaly_score: float | None = None
    flow_id: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    count: int = 1
    first_seen: float = 0.0
    last_seen: float = 0.0
    severity_score: float = 0.0
    severity: str = "low"
    id: str = ""

    def __post_init__(self) -> None:
        self.first_seen = self.first_seen or self.ts
        self.last_seen = self.last_seen or self.ts
        self.rescore()

    def rescore(self) -> None:
        self.severity_score = round(fuse(self.priority, self.anomaly_score), 4)
        self.severity = level(self.severity_score)

    def dedup_key(self) -> tuple[str, str, str, str]:
        # Rule alerts aggregate per (signature, src, dst). Anomaly alerts aggregate per
        # (category, src): a scanner touching 300 ports or 40 hosts is one incident.
        if self.kind == "rule":
            return (self.kind, str(self.sid), self.src, self.dst)
        return (self.kind, self.signature, self.src, "*")

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        if d["anomaly_score"] is not None:
            d["anomaly_score"] = round(d["anomaly_score"], 4)
        return d

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, default=str)


class AlertAggregator:
    """Collapses repeats of the same alert key within a sliding window.

    ``add`` returns ``(alert, is_new)``: the canonical alert (possibly an
    existing one whose count was bumped) and whether it is the first in its
    window. Downstream consumers upsert by ``alert.id``.
    """

    def __init__(self, window: float = 60.0, max_alerts: int = 100_000) -> None:
        self.window = window
        self.max_alerts = max_alerts
        self._open: dict[tuple[str, str, str, str], Alert] = {}
        self._all: list[Alert] = []
        self._by_flow: dict[str, list[Alert]] = {}

    def add(self, alert: Alert) -> tuple[Alert, bool]:
        key = alert.dedup_key()
        cur = self._open.get(key)
        if cur is not None and alert.ts - cur.last_seen <= self.window:
            cur.count += alert.count
            cur.last_seen = max(cur.last_seen, alert.ts)
            if (alert.anomaly_score or 0.0) > (cur.anomaly_score or 0.0):
                cur.anomaly_score = alert.anomaly_score
                cur.rescore()
            self._link(cur, alert.flow_id)
            return cur, False
        digest = hashlib.sha1(f"{key}|{alert.ts:.6f}".encode(), usedforsecurity=False)
        alert.id = digest.hexdigest()[:16]
        self._open[key] = alert
        self._all.append(alert)
        if len(self._all) > self.max_alerts:
            self._evict()
        self._link(alert, alert.flow_id)
        return alert, True

    def _link(self, alert: Alert, flow_id: str | None) -> None:
        if flow_id is None:
            return
        bucket = self._by_flow.setdefault(flow_id, [])
        if alert not in bucket:
            bucket.append(alert)

    def _evict(self) -> None:
        """Drop the oldest half of retained alerts (bounded memory for long live runs)."""
        dropped, self._all = self._all[: len(self._all) // 2], self._all[len(self._all) // 2 :]
        gone = {id(a) for a in dropped}
        self._open = {k: a for k, a in self._open.items() if id(a) not in gone}
        self._by_flow = {
            f: [a for a in lst if id(a) not in gone] for f, lst in self._by_flow.items()
        }

    def alerts_for_flow(self, flow_id: str) -> list[Alert]:
        return list(self._by_flow.get(flow_id, ()))

    def forget_flow(self, flow_id: str) -> None:
        self._by_flow.pop(flow_id, None)

    def alerts(self) -> list[Alert]:
        return sorted(self._all, key=lambda a: a.first_seen)

    def __len__(self) -> int:
        return len(self._all)
