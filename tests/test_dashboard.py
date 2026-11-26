from __future__ import annotations

import asyncio
import urllib.error
from typing import Any

import pytest
from fastapi.testclient import TestClient

from netsentinel.dashboard.hub import EventHub
from netsentinel.dashboard.publisher import HttpPublisher
from netsentinel.dashboard.server import Broadcaster, create_app
from netsentinel.detector import Event


class Clock:
    def __init__(self, t: float = 1000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


def alert(
    aid: str = "a1",
    severity: str = "high",
    count: int = 1,
    sid: int | None = 7,
    kind: str = "rule",
    src: str = "10.0.0.1",
) -> dict[str, Any]:
    return {
        "type": "alert",
        "data": {
            "id": aid,
            "severity": severity,
            "count": count,
            "sid": sid,
            "kind": kind,
            "signature": "msg",
            "src": src,
        },
    }


def flow(src: str = "10.0.0.1", nbytes: int = 100) -> dict[str, Any]:
    return {"type": "flow", "data": {"src": src, "bytes": nbytes}}


# ------------------------------------------------------------------ hub


def test_hub_counts_alert_upserts() -> None:
    hub = EventHub(clock=Clock())
    msg = hub.ingest(alert())
    assert msg is not None and msg["new"] is True
    hub.ingest(alert(count=4))  # same id, count bumped
    hub.ingest(alert(count=4, severity="critical"))  # severity escalated by fusion
    st = hub.stats()
    assert st["severity"] == {"critical": 1, "high": 0, "medium": 0, "low": 0}
    assert st["rule_hits"] == [{"sid": 7, "msg": "msg", "hits": 4, "severity": "critical"}]
    assert st["total_alerts"] == 1
    assert hub.snapshot()["alerts"][0]["count"] == 4


def test_hub_ignores_malformed_events() -> None:
    hub = EventHub()
    assert hub.ingest({"type": "alert", "data": "nope"}) is None
    assert hub.ingest({"type": "alert", "data": {}}) is None
    assert hub.ingest({"type": "other", "data": {}}) is None
    hub.ingest(alert(severity="bogus"))
    assert hub.stats()["severity"]["low"] == 1


def test_hub_flows_per_second_and_talkers() -> None:
    clock = Clock(1000.0)
    hub = EventHub(clock=clock, sparkline_seconds=5)
    for _ in range(3):
        hub.ingest(flow("10.0.0.1", 500))
    clock.t = 1002.0
    hub.ingest(flow("10.0.0.2", 50))
    hub.ingest(alert(src="10.0.0.2"))
    series = hub.flows_per_second()
    assert len(series) == 5 and sum(series) == 4 and series[-1] == 1
    top = hub.top_talkers()
    assert top[0]["ip"] == "10.0.0.2"  # ranked by alerts first
    assert {t["ip"]: t["bytes"] for t in top}["10.0.0.1"] == 1500
    clock.t = 1010.0
    assert sum(hub.flows_per_second()) == 0  # buckets age out


def test_hub_bounds_memory() -> None:
    hub = EventHub(max_alerts=3, max_tracked=10)
    for i in range(20):
        hub.ingest(alert(aid=f"id{i}", src=f"10.0.0.{i}"))
        hub.ingest(flow(src=f"10.0.1.{i}"))
    assert len(hub.alerts) == 3 and len(hub._known) == 10
    assert len(hub.talker_bytes) <= 10


def test_broadcaster_drops_for_slow_clients() -> None:
    async def run() -> None:
        b = Broadcaster(queue_size=1)
        q = b.subscribe()
        b.publish({"n": 1})
        b.publish({"n": 2})
        assert b.dropped == 1 and q.get_nowait() == {"n": 1}
        b.unsubscribe(q)
        assert len(b) == 0

    asyncio.run(run())


# ------------------------------------------------------------------ server


def test_server_ingest_state_and_websocket() -> None:
    app = create_app(token="", stats_interval=0.05)
    with TestClient(app) as client:
        assert client.get("/healthz").json() == {"status": "ok"}
        page = client.get("/")
        assert page.status_code == 200 and "netsentinel" in page.text
        with client.websocket_connect("/ws") as ws:
            snap = ws.receive_json()
            assert snap["type"] == "snapshot" and snap["alerts"] == []
            r = client.post("/api/events", json={"events": [alert(), flow()]})
            assert r.json() == {"accepted": 2}
            msgs = [ws.receive_json() for _ in range(2)]
            types = {m["type"] for m in msgs}
            assert "alert" in types
        state = client.get("/api/state").json()
        assert state["stats"]["total_flows"] == 1 and state["alerts"][0]["id"] == "a1"


def test_server_rejects_invalid_payloads() -> None:
    with TestClient(create_app(token="")) as client:
        assert (
            client.post("/api/events", json={"events": [{"type": "x", "data": {}}]}).status_code
            == 422
        )
        assert client.post("/api/events", json={"nope": 1}).status_code == 422


def test_server_token_auth() -> None:
    with TestClient(create_app(token="s3cret")) as client:
        body = {"events": [alert()]}
        assert client.post("/api/events", json=body).status_code == 401
        bad = client.post("/api/events", json=body, headers={"Authorization": "Bearer nope"})
        assert bad.status_code == 401
        ok = client.post("/api/events", json=body, headers={"Authorization": "Bearer s3cret"})
        assert ok.status_code == 200


def test_server_reads_token_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NETSENTINEL_INGEST_TOKEN", "envtok")
    with TestClient(create_app()) as client:
        assert client.post("/api/events", json={"events": []}).status_code == 401


# ------------------------------------------------------------------ publisher


def test_publisher_batches_and_authenticates() -> None:
    sent: list[tuple[str, bytes, dict[str, str]]] = []
    clock = Clock(0.0)
    pub = HttpPublisher(
        "http://127.0.0.1:8000/",
        token="t",
        batch_size=3,
        flush_interval=10,
        sender=lambda u, b, h: sent.append((u, b, h)),
        clock=clock,
    )
    pub.publish([Event("flow", {"i": i}) for i in range(2)])
    assert sent == []
    pub.publish([Event("flow", {"i": 2}), Event("flow", {"i": 3})])
    assert len(sent) == 2  # 4 buffered -> chunks of 3 + 1
    url, body, headers = sent[0]
    assert url == "http://127.0.0.1:8000/api/events"
    assert headers["Authorization"] == "Bearer t" and b'"i": 0' in body
    pub.publish([Event("flow", {"i": 4})])
    clock.t = 11.0
    pub.publish([])  # time-based flush
    assert len(sent) == 3 and pub.sent == 5


def test_publisher_survives_network_errors() -> None:
    def boom(*_: Any) -> None:
        raise urllib.error.URLError("connection refused")

    pub = HttpPublisher("http://127.0.0.1:9", sender=boom, batch_size=1)
    pub.publish([Event("flow", {})])
    assert pub.failed_batches == 1 and pub.sent == 0


def test_publisher_validates_url() -> None:
    with pytest.raises(ValueError, match="http"):
        HttpPublisher("file:///etc/passwd")
