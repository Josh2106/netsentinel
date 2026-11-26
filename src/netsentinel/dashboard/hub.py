"""In-memory aggregation of detector events for the dashboard.

Pure Python and synchronous, so it is unit-testable without a server; the
FastAPI layer only moves JSON in and out of it. All collections are bounded.
"""

from __future__ import annotations

import time
from collections import Counter, OrderedDict, deque
from collections.abc import Callable
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")


class EventHub:
    def __init__(
        self,
        max_alerts: int = 500,
        sparkline_seconds: int = 60,
        max_tracked: int = 50_000,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.max_alerts = max_alerts
        self.sparkline_seconds = sparkline_seconds
        self.max_tracked = max_tracked
        self._clock = clock
        self.alerts: OrderedDict[str, dict[str, Any]] = OrderedDict()
        # Per-alert state needed for incremental counters, kept even after the
        # alert falls out of the recent-alerts window.
        self._known: OrderedDict[str, tuple[str, int]] = OrderedDict()  # id -> (severity, count)
        self.severity_counts: Counter[str] = Counter(dict.fromkeys(SEVERITIES, 0))
        self.rule_hits: dict[int, dict[str, Any]] = {}
        self.talker_bytes: Counter[str] = Counter()
        self.talker_alerts: Counter[str] = Counter()
        self._flow_buckets: deque[list[int]] = deque()  # [second, count]
        self.total_flows = 0
        self.total_alert_events = 0
        self.started = clock()

    # ------------------------------------------------------------------ ingest

    def ingest(self, event: dict[str, Any]) -> dict[str, Any] | None:
        """Apply one event; returns the message to broadcast to clients (or None)."""
        etype = event.get("type")
        data = event.get("data")
        if not isinstance(data, dict):
            return None
        if etype == "alert":
            return self._ingest_alert(data)
        if etype == "flow":
            self._ingest_flow(data)
        return None

    def _ingest_alert(self, a: dict[str, Any]) -> dict[str, Any] | None:
        aid = str(a.get("id") or "")
        if not aid:
            return None
        self.total_alert_events += 1
        severity = str(a.get("severity", "low"))
        if severity not in SEVERITIES:
            severity = "low"
        count = int(a.get("count", 1) or 1)
        prev = self._known.get(aid)
        delta = count - (prev[1] if prev else 0)
        if prev is None:
            self.severity_counts[severity] += 1
            self.talker_alerts[str(a.get("src", "?"))] += 1
        elif prev[0] != severity:
            self.severity_counts[prev[0]] -= 1
            self.severity_counts[severity] += 1
        self._known[aid] = (severity, count)
        self._known.move_to_end(aid)
        while len(self._known) > self.max_tracked:
            self._known.popitem(last=False)

        sid = a.get("sid")
        if a.get("kind") == "rule" and isinstance(sid, int):
            row = self.rule_hits.setdefault(
                sid, {"sid": sid, "msg": a.get("signature", ""), "hits": 0, "severity": severity}
            )
            row["hits"] += max(delta, 0)
            row["severity"] = severity

        self.alerts[aid] = a
        self.alerts.move_to_end(aid)
        while len(self.alerts) > self.max_alerts:
            self.alerts.popitem(last=False)
        return {"type": "alert", "alert": a, "new": prev is None}

    def _ingest_flow(self, f: dict[str, Any]) -> None:
        self.total_flows += 1
        nbytes = int(f.get("bytes", 0) or 0)
        self.talker_bytes[str(f.get("src", "?"))] += nbytes
        if len(self.talker_bytes) > self.max_tracked:
            # Keep the heaviest half; small talkers are irrelevant to a top-N view.
            self.talker_bytes = Counter(dict(self.talker_bytes.most_common(self.max_tracked // 2)))
        sec = int(self._clock())
        if self._flow_buckets and self._flow_buckets[-1][0] == sec:
            self._flow_buckets[-1][1] += 1
        else:
            self._flow_buckets.append([sec, 1])
        self._trim_buckets(sec)

    def _trim_buckets(self, now: int) -> None:
        while self._flow_buckets and now - self._flow_buckets[0][0] >= self.sparkline_seconds:
            self._flow_buckets.popleft()

    # ------------------------------------------------------------------ views

    def flows_per_second(self) -> list[int]:
        now = int(self._clock())
        self._trim_buckets(now)
        by_sec = {b[0]: b[1] for b in self._flow_buckets}
        return [by_sec.get(s, 0) for s in range(now - self.sparkline_seconds + 1, now + 1)]

    def top_talkers(self, n: int = 8) -> list[dict[str, Any]]:
        ips = set(self.talker_bytes) | set(self.talker_alerts)
        rows = [
            {
                "ip": ip,
                "bytes": self.talker_bytes.get(ip, 0),
                "alerts": self.talker_alerts.get(ip, 0),
            }
            for ip in ips
        ]
        rows.sort(key=lambda r: (r["alerts"], r["bytes"]), reverse=True)
        return rows[:n]

    def stats(self) -> dict[str, Any]:
        top_rules = sorted(self.rule_hits.values(), key=lambda r: r["hits"], reverse=True)
        return {
            "type": "stats",
            "severity": {s: self.severity_counts.get(s, 0) for s in SEVERITIES},
            "flows_per_second": self.flows_per_second(),
            "top_talkers": self.top_talkers(),
            "rule_hits": top_rules[:25],
            "total_flows": self.total_flows,
            "total_alerts": len(self._known),
            "uptime": round(self._clock() - self.started, 1),
        }

    def snapshot(self) -> dict[str, Any]:
        return {
            "type": "snapshot",
            "stats": self.stats(),
            "alerts": list(reversed(self.alerts.values()))[:200],
        }
