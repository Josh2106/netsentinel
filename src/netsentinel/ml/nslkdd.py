"""NSL-KDD dataset schema, loading and download.

Dataset: Tavallaee, M., Bagheri, E., Lu, W., Ghorbani, A. A. "A Detailed
Analysis of the KDD CUP 99 Data Set." IEEE CISDA 2009. Canonical home:
https://www.unb.ca/cic/datasets/nsl.html (Canadian Institute for
Cybersecurity, University of New Brunswick).

The UNB site distributes the files behind a registration form, so
:func:`download` fetches the widely used, byte-identical GitHub mirror
``defcom17/NSL_KDD`` and verifies SHA-256 checksums before use.
"""

from __future__ import annotations

import hashlib
import logging
import urllib.parse
import urllib.request
from pathlib import Path

import pandas as pd

from netsentinel.kdd_features import FLOW_KDD_CATEGORICAL, FLOW_KDD_NUMERIC

log = logging.getLogger(__name__)

MIRROR = "https://raw.githubusercontent.com/defcom17/NSL_KDD/master/"
FILES: dict[str, str] = {
    "KDDTrain+.txt": "1b86d2f957b33082081bba410fe129b475efebcc13c9014c3f447c8271aadf95",
    "KDDTest+.txt": "15fa46b0935342616aa83b7c2578db355b6a7aaabbc492248172c7a1e8b7ab8f84",
    "KDDTrain+_20Percent.txt": "7ea86479faab5ca2190b7f18b4982fb058ce5bf2b46e0e1017d0d9ef90f9c16e",
}

FEATURE_COLUMNS: tuple[str, ...] = (
    "duration",
    "protocol_type",
    "service",
    "flag",
    "src_bytes",
    "dst_bytes",
    "land",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "logged_in",
    "num_compromised",
    "root_shell",
    "su_attempted",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "num_outbound_cmds",
    "is_host_login",
    "is_guest_login",
    "count",
    "srv_count",
    "serror_rate",
    "srv_serror_rate",
    "rerror_rate",
    "srv_rerror_rate",
    "same_srv_rate",
    "diff_srv_rate",
    "srv_diff_host_rate",
    "dst_host_count",
    "dst_host_srv_count",
    "dst_host_same_srv_rate",
    "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate",
    "dst_host_serror_rate",
    "dst_host_srv_serror_rate",
    "dst_host_rerror_rate",
    "dst_host_srv_rerror_rate",
)
COLUMNS: tuple[str, ...] = (*FEATURE_COLUMNS, "label", "difficulty")
CATEGORICAL: tuple[str, ...] = ("protocol_type", "service", "flag")

#: Feature sets. "flow" is the subset netsentinel can compute from a pcap.
FEATURE_SETS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "full": (CATEGORICAL, tuple(c for c in FEATURE_COLUMNS if c not in CATEGORICAL)),
    "flow": (FLOW_KDD_CATEGORICAL, FLOW_KDD_NUMERIC),
}

#: Attack name -> category, covering every label in KDDTrain+ and KDDTest+.
ATTACK_CATEGORIES: dict[str, str] = {
    "normal": "normal",
    # Denial of service
    "back": "dos",
    "land": "dos",
    "neptune": "dos",
    "pod": "dos",
    "smurf": "dos",
    "teardrop": "dos",
    "apache2": "dos",
    "mailbomb": "dos",
    "processtable": "dos",
    "udpstorm": "dos",
    # Probing
    "ipsweep": "probe",
    "nmap": "probe",
    "portsweep": "probe",
    "satan": "probe",
    "mscan": "probe",
    "saint": "probe",
    # Remote to local
    "ftp_write": "r2l",
    "guess_passwd": "r2l",
    "imap": "r2l",
    "multihop": "r2l",
    "phf": "r2l",
    "spy": "r2l",
    "warezclient": "r2l",
    "warezmaster": "r2l",
    "httptunnel": "r2l",
    "named": "r2l",
    "sendmail": "r2l",
    "snmpgetattack": "r2l",
    "snmpguess": "r2l",
    "worm": "r2l",
    "xlock": "r2l",
    "xsnoop": "r2l",
    # User to root
    "buffer_overflow": "u2r",
    "loadmodule": "u2r",
    "perl": "u2r",
    "rootkit": "u2r",
    "ps": "u2r",
    "sqlattack": "u2r",
    "xterm": "u2r",
}
CATEGORY_ORDER: tuple[str, ...] = ("normal", "dos", "probe", "r2l", "u2r")


def load(path: str | Path, limit: int | None = None, seed: int = 0) -> pd.DataFrame:
    """Load an NSL-KDD file; adds ``category`` and binary ``is_attack`` columns.

    ``limit`` takes a stratified-by-category random sample (for smoke tests).
    """
    df = pd.read_csv(path, header=None, names=list(COLUMNS))
    df["label"] = df["label"].astype(str).str.strip()
    unknown = sorted(set(df["label"]) - ATTACK_CATEGORIES.keys())
    if unknown:
        raise ValueError(f"unknown NSL-KDD labels: {unknown}")
    df["category"] = df["label"].map(ATTACK_CATEGORIES)
    df["is_attack"] = (df["category"] != "normal").astype(int)
    if limit is not None and limit < len(df):
        frac = limit / len(df)
        parts = [
            g.sample(max(1, round(len(g) * frac)), random_state=seed)
            for _, g in df.groupby("category")
        ]
        df = pd.concat(parts).sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def download(
    dest: str | Path,
    files: tuple[str, ...] = ("KDDTrain+.txt", "KDDTest+.txt"),
    mirror: str = MIRROR,
) -> list[Path]:
    """Download NSL-KDD files (skipping ones already present) and verify checksums."""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    out: list[Path] = []
    for name in files:
        target = dest / name
        if not target.exists():
            url = mirror + urllib.parse.quote(name)
            log.info("downloading %s", url)
            tmp = target.with_suffix(".part")
            with urllib.request.urlopen(url, timeout=60) as resp, tmp.open("wb") as fh:  # noqa: S310
                fh.write(resp.read())
            tmp.replace(target)
        digest = sha256(target)
        if digest != FILES[name]:
            raise ValueError(f"checksum mismatch for {target}: {digest}")
        out.append(target)
    return out
