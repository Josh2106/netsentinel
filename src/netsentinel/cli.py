"""Command-line interface (``netsentinel --help``)."""

from __future__ import annotations

import json
import logging
import math
import sys
import threading
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Annotated, Any, TextIO

import typer
from rich.console import Console
from rich.table import Table

from netsentinel import __version__
from netsentinel.alerts import LEVEL_ORDER, Alert
from netsentinel.capture import LiveSource, PcapSource
from netsentinel.detector import Detector, Event
from netsentinel.packets import Packet
from netsentinel.rules.engine import RuleEngine
from netsentinel.rules.parser import load_rules

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="netsentinel - signature + ML network intrusion detection.",
)
rules_app = typer.Typer(no_args_is_help=True, help="Inspect and validate rule files.")
app.add_typer(rules_app, name="rules")

console = Console()
err = Console(stderr=True)
log = logging.getLogger("netsentinel")

DEFAULT_RULES = Path("rules")
DEFAULT_MODEL = Path("models/nsl_flow.joblib")
DEFAULT_DATA = Path("data/nsl-kdd")
SEV_STYLE = {"critical": "bold red", "high": "dark_orange", "medium": "yellow", "low": "green"}

RulesOpt = Annotated[list[Path], typer.Option("--rules", "-r", help="Rule file or directory.")]
ModelOpt = Annotated[Path, typer.Option("--model", "-m", help="Model bundle (flow feature set).")]
NoMlOpt = Annotated[bool, typer.Option("--no-ml", help="Rules only; skip anomaly scoring.")]
ThresholdOpt = Annotated[
    float | None,
    typer.Option("--threshold", help="Override the model's tuned attack-probability threshold."),
]


@app.callback()
def _main(verbose: Annotated[bool, typer.Option("--verbose", "-v")] = False) -> None:
    logging.basicConfig(
        level=logging.INFO if verbose else logging.WARNING,
        format="%(levelname)s %(name)s: %(message)s",
    )


@app.command()
def version() -> None:
    """Print the version."""
    console.print(f"netsentinel {__version__}")


# --------------------------------------------------------------------------- helpers


def build_detector(
    rules: list[Path] | None,
    model: Path | None,
    no_ml: bool = False,
    threshold: float | None = None,
    quiet: bool = False,
    offline: bool = False,
) -> Detector:
    """Build a detector. ``offline`` trades alert latency for throughput: flows are scored
    in large batches (each model call has ~25 ms fixed overhead) instead of every second."""
    engine = None
    rule_paths = rules if rules else [DEFAULT_RULES]
    existing = [p for p in rule_paths if p.exists()]
    if existing:
        rs = load_rules(existing)
        for e in rs.errors:
            err.print(f"[yellow]rule error:[/] {e}")
        engine = RuleEngine(rs.rules)
        if not quiet:
            err.print(f"[dim]loaded {len(rs.rules)} rules from {', '.join(map(str, existing))}[/]")
    elif not quiet:
        err.print("[yellow]no rule files found; signature detection disabled[/]")

    scorer = None
    if not no_ml and model is not None:
        if model.exists():
            from netsentinel.ml.scorer import AnomalyScorer  # noqa: PLC0415 - slow import

            scorer = AnomalyScorer.from_path(model, threshold)
            if not quiet:
                err.print(f"[dim]loaded model {model} (threshold {scorer.threshold:.3f})[/]")
        elif not quiet:
            err.print(
                f"[yellow]model {model} not found; run `netsentinel train` - "
                "continuing with rules only[/]"
            )
    if offline:
        return Detector(engine=engine, scorer=scorer, score_batch=4096, score_latency=math.inf)
    return Detector(engine=engine, scorer=scorer)


def alerts_table(alerts: Iterable[Alert], title: str = "Alerts") -> Table:
    t = Table(title=title, header_style="bold", expand=False)
    for col, kw in (
        ("severity", {}),
        ("type", {}),
        ("signature", {"overflow": "fold"}),
        ("source", {}),
        ("destination", {}),
        ("count", {"justify": "right"}),
        ("ml", {"justify": "right"}),
        ("first seen", {}),
    ):
        t.add_column(col, **kw)  # type: ignore[arg-type]
    for a in alerts:
        sev = f"[{SEV_STYLE[a.severity]}]{a.severity}[/]"
        kind = f"rule {a.sid}" if a.kind == "rule" else "ml"
        src = a.src if a.proto == "icmp" else f"{a.src}:{a.sport}"
        dst = a.dst if a.proto == "icmp" else f"{a.dst}:{a.dport}"
        ml = "-" if a.anomaly_score is None else f"{a.anomaly_score:.2f}"
        t.add_row(
            sev,
            kind,
            a.signature,
            src,
            dst,
            str(a.count),
            ml,
            time.strftime("%H:%M:%S", time.gmtime(a.first_seen)),
        )
    return t


def _filter(alerts: list[Alert], min_severity: str) -> list[Alert]:
    floor = LEVEL_ORDER[min_severity]
    return [a for a in alerts if LEVEL_ORDER[a.severity] >= floor]


def _check_severity(value: str) -> str:
    if value not in LEVEL_ORDER:
        raise typer.BadParameter(f"choose from {', '.join(LEVEL_ORDER)}")
    return value


# --------------------------------------------------------------------------- scan


@app.command()
def scan(
    pcap: Annotated[Path, typer.Argument(exists=True, dir_okay=False, help="pcap/pcapng file")],
    rules: RulesOpt = [],  # noqa: B006 - typer needs a literal default
    model: ModelOpt = DEFAULT_MODEL,
    no_ml: NoMlOpt = False,
    threshold: ThresholdOpt = None,
    jsonl: Annotated[
        Path | None,
        typer.Option("--jsonl", help="Write alerts as JSON lines to this file ('-' for stdout)."),
    ] = None,
    min_severity: Annotated[
        str,
        typer.Option("--min-severity", callback=_check_severity, help="low|medium|high|critical"),
    ] = "low",
) -> None:
    """Analyse a capture file and report fused, de-duplicated alerts."""
    det = build_detector(rules, model, no_ml, threshold, quiet=jsonl == Path("-"), offline=True)
    source = PcapSource(pcap)
    started = time.perf_counter()
    for _ in det.run(source):
        pass
    elapsed = time.perf_counter() - started
    alerts = _filter(det.alerts(), min_severity)

    if jsonl is not None:
        out: TextIO = sys.stdout if str(jsonl) == "-" else jsonl.open("w", encoding="utf-8")
        try:
            for a in alerts:
                out.write(a.to_json() + "\n")
        finally:
            if out is not sys.stdout:
                out.close()
        if str(jsonl) == "-":
            return

    st = det.stats
    console.print(alerts_table(alerts, title=f"netsentinel scan: {pcap.name}"))
    by_sev = {s: sum(a.severity == s for a in alerts) for s in LEVEL_ORDER}
    console.print(
        f"[bold]{st.packets}[/] packets, [bold]{st.flows}[/] flows, "
        f"[bold]{st.rule_hits}[/] rule hits, [bold]{st.anomalous_flows}[/] anomalous flows "
        f"-> [bold]{len(alerts)}[/] alerts "
        f"({', '.join(f'{v} {k}' for k, v in by_sev.items() if v)}) in {elapsed:.2f}s "
        f"[dim](skipped {source.stats.skipped} non-IP frames)[/]"
    )


# --------------------------------------------------------------------------- streaming


def _stream(
    packets: Iterable[Packet],
    det: Detector,
    server: str | None,
    token: str | None,
    jsonl: TextIO | None,
    show: bool,
) -> None:
    from netsentinel.dashboard.publisher import HttpPublisher  # noqa: PLC0415

    pub = HttpPublisher(server, token=token) if server else None

    def emit(events: list[Event]) -> None:
        if not events:
            return
        if pub is not None:
            pub.publish(events)
        for e in events:
            if e.type != "alert":
                continue
            if jsonl is not None:
                jsonl.write(json.dumps(e.data, default=str) + "\n")
                jsonl.flush()
            if show and e.new:
                a = e.data
                console.print(
                    f"[{SEV_STYLE.get(a['severity'], 'white')}]{a['severity']:>8}[/] "
                    f"{a['signature']}  {a['src']} -> {a['dst']}:{a['dport']}"
                )

    try:
        for pkt in packets:
            emit(det.process(pkt))
            if pub is not None:
                pub.publish([])  # time-based flush even when there are no new events
    except KeyboardInterrupt:
        err.print("[dim]interrupted[/]")
    finally:
        emit(det.flush())
        if pub is not None:
            pub.flush()
    st = det.stats
    err.print(f"[dim]{st.packets} packets, {st.flows} flows, {len(det.alerts())} alerts[/]")


@app.command()
def replay(
    pcap: Annotated[Path, typer.Argument(exists=True, dir_okay=False)],
    speed: Annotated[float, typer.Option(help="Playback speed multiplier.")] = 10.0,
    server: Annotated[str, typer.Option(help="Dashboard URL.")] = "http://127.0.0.1:8000",
    token: Annotated[str | None, typer.Option(envvar="NETSENTINEL_INGEST_TOKEN")] = None,
    loop: Annotated[bool, typer.Option(help="Replay forever.")] = False,
    rules: RulesOpt = [],  # noqa: B006
    model: ModelOpt = DEFAULT_MODEL,
    no_ml: NoMlOpt = False,
    threshold: ThresholdOpt = None,
) -> None:
    """Replay a capture in (scaled) real time and feed the dashboard - demo without capture."""
    det = build_detector(rules, model, no_ml, threshold)
    err.print(f"[dim]replaying {pcap} at {speed}x -> {server}[/]")
    _stream(PcapSource(pcap, speed=speed, loop=loop), det, server, token, None, show=True)


@app.command()
def live(
    iface: Annotated[str, typer.Option("--iface", "-i", help="Interface to sniff.")],
    bpf: Annotated[str | None, typer.Option(help="BPF capture filter, e.g. 'tcp or udp'.")] = None,
    server: Annotated[str | None, typer.Option(help="Dashboard URL to publish to.")] = None,
    token: Annotated[str | None, typer.Option(envvar="NETSENTINEL_INGEST_TOKEN")] = None,
    jsonl: Annotated[Path | None, typer.Option(help="Append alerts as JSON lines.")] = None,
    count: Annotated[int, typer.Option(help="Stop after N packets (0 = forever).")] = 0,
    rules: RulesOpt = [],  # noqa: B006
    model: ModelOpt = DEFAULT_MODEL,
    no_ml: NoMlOpt = False,
    threshold: ThresholdOpt = None,
) -> None:
    """Sniff a live interface. Needs scapy + Npcap (Windows) or root/CAP_NET_RAW (Linux).

    Only monitor networks you own or are explicitly authorised to monitor.
    """
    det = build_detector(rules, model, no_ml, threshold)
    out = jsonl.open("a", encoding="utf-8") if jsonl else None
    try:
        _stream(LiveSource(iface, bpf=bpf, count=count), det, server, token, out, show=True)
    except RuntimeError as exc:
        err.print(f"[red]{exc}[/]")
        raise typer.Exit(1) from exc
    finally:
        if out is not None:
            out.close()


@app.command()
def serve(
    host: Annotated[
        str, typer.Option(help="Bind address (keep 127.0.0.1 unless you set a token).")
    ] = "127.0.0.1",
    port: Annotated[int, typer.Option()] = 8000,
) -> None:
    """Run the dashboard (FastAPI + WebSocket)."""
    import uvicorn  # noqa: PLC0415

    from netsentinel.dashboard.server import create_app  # noqa: PLC0415

    console.print(f"dashboard on http://{host}:{port}")
    uvicorn.run(create_app(), host=host, port=port, log_level="warning")


@app.command()
def demo(
    pcap: Annotated[Path, typer.Argument(exists=True, dir_okay=False)] = Path(
        "tests/data/sample.pcap"
    ),
    port: Annotated[int, typer.Option()] = 8000,
    speed: Annotated[float, typer.Option()] = 10.0,
    rules: RulesOpt = [],  # noqa: B006
    model: ModelOpt = DEFAULT_MODEL,
    no_ml: NoMlOpt = False,
) -> None:
    """Start the dashboard and loop a capture into it (one command demo)."""
    import uvicorn  # noqa: PLC0415

    from netsentinel.dashboard.server import create_app  # noqa: PLC0415

    config = uvicorn.Config(create_app(), host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        time.sleep(0.05)
    console.print(f"dashboard on http://127.0.0.1:{port} - Ctrl+C to stop")
    det = build_detector(rules, model, no_ml)
    try:
        _stream(
            PcapSource(pcap, speed=speed, loop=True),
            det,
            f"http://127.0.0.1:{port}",
            None,
            None,
            show=False,
        )
    finally:
        server.should_exit = True
        thread.join(timeout=5)


# --------------------------------------------------------------------------- ML


@app.command("download-data")
def download_data(dest: Annotated[Path, typer.Option()] = DEFAULT_DATA) -> None:
    """Download NSL-KDD (KDDTrain+, KDDTest+) and verify SHA-256 checksums."""
    from netsentinel.ml import nslkdd  # noqa: PLC0415

    for p in nslkdd.download(dest):
        console.print(f"ok {p}")


@app.command()
def train(
    data_dir: Annotated[Path, typer.Option(help="Directory with KDDTrain+.txt")] = DEFAULT_DATA,
    out: Annotated[Path, typer.Option(help="Output directory for model bundles.")] = Path("models"),
    feature_set: Annotated[str, typer.Option(help="flow | full | both")] = "both",
    n_estimators: Annotated[int, typer.Option()] = 200,
    limit: Annotated[
        int | None, typer.Option(help="Stratified subsample size (smoke tests).")
    ] = None,
    seed: Annotated[int, typer.Option()] = 42,
    download: Annotated[bool, typer.Option(help="Download the dataset if missing.")] = False,
) -> None:
    """Train the RandomForest + IsolationForest models on NSL-KDD."""
    from netsentinel.ml import model as ml_model  # noqa: PLC0415
    from netsentinel.ml import nslkdd  # noqa: PLC0415

    train_file = data_dir / "KDDTrain+.txt"
    if not train_file.exists():
        if not download:
            err.print(
                f"[red]{train_file} not found[/] - run `netsentinel download-data` "
                "or pass --download"
            )
            raise typer.Exit(1)
        nslkdd.download(data_dir)
    sets = ["flow", "full"] if feature_set == "both" else [feature_set]
    df = nslkdd.load(train_file, limit=limit, seed=seed)
    console.print(f"loaded {len(df)} training rows from {train_file}")
    for fs in sets:
        bundle = ml_model.train(df, feature_set=fs, n_estimators=n_estimators, seed=seed)
        path = bundle.save(out / f"nsl_{fs}.joblib")
        th = ", ".join(f"{k}={v:.3f}" for k, v in bundle.thresholds.items())
        console.print(
            f"[green]saved[/] {path}  ({len(bundle.features)} features; val-tuned thresholds: {th})"
        )


@app.command()
def evaluate(
    models: Annotated[
        list[Path] | None,
        typer.Option("--model", "-m", help="Model bundle(s); default: models/nsl_flow + nsl_full"),
    ] = None,
    test_file: Annotated[Path, typer.Option("--test")] = DEFAULT_DATA / "KDDTest+.txt",
    report_dir: Annotated[Path, typer.Option(help="Where to write metrics.json/.md")] = Path(
        "reports"
    ),
    limit: Annotated[int | None, typer.Option()] = None,
) -> None:
    """Evaluate trained models on the held-out KDDTest+ set and write a report."""
    from netsentinel.ml import evaluate as ml_eval  # noqa: PLC0415
    from netsentinel.ml import nslkdd  # noqa: PLC0415
    from netsentinel.ml.model import ModelBundle  # noqa: PLC0415

    paths = models or [
        p for p in (Path("models/nsl_flow.joblib"), Path("models/nsl_full.joblib")) if p.exists()
    ]
    if not paths:
        err.print("[red]no models found[/] - run `netsentinel train` first")
        raise typer.Exit(1)
    test_df = nslkdd.load(test_file, limit=limit)
    results: list[dict[str, Any]] = []
    for p in paths:
        bundle = ModelBundle.load(p)
        r = ml_eval.evaluate(bundle, test_df)
        r["model_path"] = str(p)
        results.append(r)
        t = Table(title=f"{p.name} on {test_file.name} ({len(test_df)} rows)")
        for col in ("model", "threshold", "precision", "recall", "F1", "FPR", "ROC-AUC"):
            t.add_column(col, justify="right" if col != "model" else "left")
        for name, m in r["classifier"]["thresholds"].items():
            t.add_row(
                "RandomForest",
                f"{name}={m['threshold']:.3f}",
                f"{m['precision']:.3f}",
                f"{m['recall']:.3f}",
                f"{m['f1']:.3f}",
                f"{m['fpr']:.3f}",
                f"{r['classifier']['roc_auc']:.3f}",
            )
        for name, m in r["iforest"]["thresholds"].items():
            t.add_row(
                "IsolationForest",
                f"{name}={m['threshold']:.3f}",
                f"{m['precision']:.3f}",
                f"{m['recall']:.3f}",
                f"{m['f1']:.3f}",
                f"{m['fpr']:.3f}",
                f"{r['iforest']['roc_auc']:.3f}",
            )
        console.print(t)
    report_dir.mkdir(parents=True, exist_ok=True)
    (report_dir / "metrics.json").write_text(json.dumps(results, indent=2), encoding="utf-8")
    (report_dir / "metrics.md").write_text(ml_eval.render_markdown(results), encoding="utf-8")
    console.print(f"wrote {report_dir / 'metrics.json'} and {report_dir / 'metrics.md'}")


# --------------------------------------------------------------------------- misc


@rules_app.command("check")
def rules_check(paths: Annotated[list[Path], typer.Argument()] = [DEFAULT_RULES]) -> None:  # noqa: B006
    """Parse rule files and report errors (non-zero exit on any error)."""
    rs = load_rules(paths)
    for e in rs.errors:
        err.print(f"[red]error[/] {e}")
    console.print(f"{len(rs.rules)} rules OK, {len(rs.errors)} errors")
    if rs.errors:
        raise typer.Exit(1)


@rules_app.command("list")
def rules_list(paths: Annotated[list[Path], typer.Argument()] = [DEFAULT_RULES]) -> None:  # noqa: B006
    """Tabulate loaded rules."""
    rs = load_rules(paths)
    t = Table(header_style="bold")
    for col in ("sid", "proto", "prio", "classtype", "msg"):
        t.add_column(col)
    for r in sorted(rs.rules, key=lambda r: r.sid):
        t.add_row(str(r.sid), r.proto, str(r.priority), r.classtype or "-", r.msg)
    console.print(t)


@app.command("gen-sample")
def gen_sample(
    out: Annotated[Path, typer.Argument()] = Path("tests/data/sample.pcap"),
    seed: Annotated[int, typer.Option()] = 7,
) -> None:
    """Generate the synthetic demo capture (built in memory; nothing is transmitted)."""
    from netsentinel.synth import write_sample  # noqa: PLC0415

    out.parent.mkdir(parents=True, exist_ok=True)
    n = write_sample(out, seed=seed)
    console.print(f"wrote {n} frames to {out}")


if __name__ == "__main__":  # pragma: no cover
    app()
