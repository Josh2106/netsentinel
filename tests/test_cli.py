from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from netsentinel import cli
from netsentinel.dashboard import publisher
from netsentinel.packets import read_pcap

from conftest import RULES_DIR, SAMPLE_PCAP

runner = CliRunner()


def run(*args: str) -> Any:
    return runner.invoke(cli.app, list(args), catch_exceptions=False)


def flat(result: Any) -> str:
    """Output with rich's line wrapping undone, so assertions don't depend on width."""
    return " ".join(result.output.split())


def test_version() -> None:
    assert "netsentinel" in run("version").output


def test_rules_check_and_list(tmp_path: Path) -> None:
    ok = run("rules", "check", str(RULES_DIR))
    assert ok.exit_code == 0 and "0 errors" in flat(ok)
    (tmp_path / "bad.rules").write_text('alert tcp any any -> any 80 (msg:"x";)\n')
    bad = run("rules", "check", str(tmp_path))
    assert bad.exit_code == 1 and "missing required option" in flat(bad)
    listing = run("rules", "list", str(RULES_DIR))
    assert "1000001" in flat(listing)


def test_scan_rules_only_jsonl_stdout() -> None:
    res = run("scan", str(SAMPLE_PCAP), "--rules", str(RULES_DIR), "--no-ml", "--jsonl", "-")
    assert res.exit_code == 0
    alerts = [json.loads(line) for line in res.output.splitlines() if line.startswith("{")]
    sids = {a["sid"] for a in alerts}
    assert {1000001, 1000101, 1000202, 1000403} <= sids
    assert all(a["kind"] == "rule" for a in alerts)


def test_scan_table_with_model_and_jsonl_file(tmp_path: Path, flow_bundle_path: Path) -> None:
    out = tmp_path / "alerts.jsonl"
    res = run(
        "scan",
        str(SAMPLE_PCAP),
        "--rules",
        str(RULES_DIR),
        "--model",
        str(flow_bundle_path),
        "--jsonl",
        str(out),
        "--min-severity",
        "medium",
    )
    assert res.exit_code == 0
    assert "packets" in flat(res) and "flows" in flat(res)
    lines = out.read_text().splitlines()
    assert lines and all(json.loads(x)["severity"] != "low" for x in lines)


def test_scan_missing_model_falls_back_to_rules(tmp_path: Path) -> None:
    res = run(
        "scan",
        str(SAMPLE_PCAP),
        "--rules",
        str(RULES_DIR),
        "--model",
        str(tmp_path / "missing.joblib"),
    )
    assert res.exit_code == 0 and "rules only" in flat(res)


def test_scan_without_rules(tmp_path: Path) -> None:
    res = run("scan", str(SAMPLE_PCAP), "--rules", str(tmp_path / "none"), "--no-ml")
    assert res.exit_code == 0 and "signature detection disabled" in flat(res)


def test_scan_rejects_bad_severity() -> None:
    res = runner.invoke(cli.app, ["scan", str(SAMPLE_PCAP), "--min-severity", "huge"])
    assert res.exit_code != 0


def test_gen_sample_is_deterministic(tmp_path: Path) -> None:
    out = tmp_path / "s.pcap"
    assert run("gen-sample", str(out)).exit_code == 0
    a = [(p.ts, p.src, p.dst, p.payload) for p in read_pcap(out)]
    b = [(p.ts, p.src, p.dst, p.payload) for p in read_pcap(SAMPLE_PCAP)]
    assert a == b


def test_train_and_evaluate(kdd_files: Path, tmp_path: Path) -> None:
    models = tmp_path / "models"
    res = run(
        "train",
        "--data-dir",
        str(kdd_files),
        "--out",
        str(models),
        "--n-estimators",
        "8",
        "--limit",
        "800",
    )
    assert res.exit_code == 0, res.output
    assert (models / "nsl_flow.joblib").exists() and (models / "nsl_full.joblib").exists()
    reports = tmp_path / "reports"
    res = run(
        "evaluate",
        "--model",
        str(models / "nsl_flow.joblib"),
        "--model",
        str(models / "nsl_full.joblib"),
        "--test",
        str(kdd_files / "KDDTest+.txt"),
        "--report-dir",
        str(reports),
    )
    assert res.exit_code == 0, res.output
    data = json.loads((reports / "metrics.json").read_text())
    assert [d["feature_set"] for d in data] == ["flow", "full"]
    assert "RandomForest" in (reports / "metrics.md").read_text()


def test_train_without_data_fails_cleanly(tmp_path: Path) -> None:
    res = run("train", "--data-dir", str(tmp_path))
    assert res.exit_code == 1 and "not found" in flat(res)


def test_evaluate_without_models_fails_cleanly(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    res = run("evaluate")
    assert res.exit_code == 1 and "no models" in flat(res)


def test_replay_publishes_to_dashboard(monkeypatch: pytest.MonkeyPatch) -> None:
    posted: list[dict[str, Any]] = []
    monkeypatch.setattr(
        publisher, "_urllib_send", lambda url, body, headers: posted.append(json.loads(body))
    )
    res = run(
        "replay",
        str(SAMPLE_PCAP),
        "--speed",
        "100000",
        "--no-ml",
        "--rules",
        str(RULES_DIR),
        "--server",
        "http://127.0.0.1:8765",
    )
    assert res.exit_code == 0, res.output
    events = [e for batch in posted for e in batch["events"]]
    assert any(e["type"] == "alert" for e in events)
    assert sum(e["type"] == "flow" for e in events) > 400


def test_live_uses_capture_source(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    pkts = list(read_pcap(SAMPLE_PCAP))

    class FakeLive:
        def __init__(self, iface: str, **_: Any) -> None:
            assert iface == "test0"

        def __iter__(self):  # type: ignore[no-untyped-def]
            return iter(pkts)

    monkeypatch.setattr(cli, "LiveSource", FakeLive)
    out = tmp_path / "live.jsonl"
    res = run("live", "--iface", "test0", "--no-ml", "--rules", str(RULES_DIR), "--jsonl", str(out))
    assert res.exit_code == 0, res.output
    assert out.read_text().count("\n") >= 20


def test_live_reports_capture_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    class Broken:
        def __init__(self, *_: Any, **__: Any) -> None:
            pass

        def __iter__(self):  # type: ignore[no-untyped-def]
            raise RuntimeError("capture failed on 'x': no permission")

    monkeypatch.setattr(cli, "LiveSource", Broken)
    res = runner.invoke(cli.app, ["live", "--iface", "x", "--no-ml", "--rules", str(RULES_DIR)])
    assert res.exit_code == 1 and "no permission" in flat(res)
