from __future__ import annotations

from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from netsentinel.ml.nslkdd import COLUMNS, FEATURE_COLUMNS
from netsentinel.packets import Packet

DATA = Path(__file__).parent / "data"
ROOT = Path(__file__).parent.parent
SAMPLE_PCAP = DATA / "sample.pcap"
RULES_DIR = ROOT / "rules"


def make_packet(
    ts: float = 0.0,
    src: str = "10.0.0.1",
    dst: str = "10.0.0.2",
    proto: str = "tcp",
    sport: int = 40000,
    dport: int = 80,
    flags: int = 0,
    payload: bytes = b"",
    length: int | None = None,
    icmp_type: int | None = None,
) -> Packet:
    if length is None:
        header = {"tcp": 40, "udp": 28, "icmp": 28}.get(proto, 20)
        length = header + len(payload)
    return Packet(
        ts=ts,
        src=src,
        dst=dst,
        proto=proto,
        sport=sport,
        dport=dport,
        length=length,
        payload=payload,
        tcp_flags=flags,
        icmp_type=icmp_type,
    )


@pytest.fixture
def packet_factory():  # type: ignore[no-untyped-def]
    return make_packet


def make_kdd_frame(n: int = 1200, seed: int = 0) -> pd.DataFrame:
    """A synthetic, schema-correct NSL-KDD-like frame with learnable structure.

    Used only to exercise the ML plumbing in tests; it says nothing about real
    detection performance.
    """
    rng = np.random.default_rng(seed)
    labels = rng.choice(
        ["normal", "neptune", "portsweep", "guess_passwd", "rootkit"],
        size=n,
        p=[0.5, 0.25, 0.15, 0.07, 0.03],
    )
    df = pd.DataFrame(0.0, index=range(n), columns=list(FEATURE_COLUMNS))
    df["protocol_type"] = rng.choice(["tcp", "udp", "icmp"], size=n, p=[0.8, 0.15, 0.05])
    df["service"] = rng.choice(["http", "private", "domain_u", "ftp", "smtp"], size=n)
    df["flag"] = "SF"
    attack = labels != "normal"
    df.loc[labels == "neptune", "flag"] = "S0"
    df.loc[labels == "portsweep", "flag"] = "REJ"
    df["src_bytes"] = np.where(attack, rng.integers(0, 50, n), rng.integers(100, 5000, n))
    df["dst_bytes"] = np.where(attack, 0, rng.integers(100, 20000, n))
    df["count"] = np.where(labels == "neptune", rng.integers(100, 500, n), rng.integers(1, 20, n))
    df["serror_rate"] = np.where(labels == "neptune", 1.0, 0.0)
    df["rerror_rate"] = np.where(labels == "portsweep", 1.0, 0.0)
    df["num_failed_logins"] = np.where(labels == "guess_passwd", 1, 0)
    df["root_shell"] = np.where(labels == "rootkit", 1, 0)
    df["same_srv_rate"] = rng.uniform(0, 1, n).round(2)
    df["dst_host_count"] = rng.integers(1, 255, n)
    df["label"] = labels
    df["difficulty"] = rng.integers(1, 21, n)
    return df[list(COLUMNS)]


@pytest.fixture(scope="session")
def kdd_files(tmp_path_factory: pytest.TempPathFactory) -> Path:
    d = tmp_path_factory.mktemp("nsl")
    make_kdd_frame(1500, seed=1).to_csv(d / "KDDTrain+.txt", header=False, index=False)
    test = make_kdd_frame(600, seed=2)
    # A label unseen in training, to exercise the "novel attack" accounting.
    test.loc[test.index[:10], "label"] = "mscan"
    test.to_csv(d / "KDDTest+.txt", header=False, index=False)
    return d


@pytest.fixture(scope="session")
def flow_bundle_path(tmp_path_factory: pytest.TempPathFactory, kdd_files: Path) -> Path:
    from netsentinel.ml import model, nslkdd

    df = nslkdd.load(kdd_files / "KDDTrain+.txt")
    bundle = model.train(df, feature_set="flow", n_estimators=15, seed=0)
    return bundle.save(tmp_path_factory.mktemp("models") / "nsl_flow.joblib")
