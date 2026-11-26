"""Derive NSL-KDD-compatible connection features from assembled flows.

NSL-KDD's 41 features fall into three groups:

* **basic** features of a single connection (duration, protocol, service,
  status flag, bytes in each direction, ...);
* **content** features computed from application payload by domain-specific
  Bro scripts (``num_failed_logins``, ``root_shell``, ...);
* **traffic** features over a time window (last 2 s) or connection window
  (last N connections to the same destination host).

The basic and traffic features can be reconstructed from flows we assemble
ourselves; the content features cannot be reproduced faithfully. The model
used at runtime is therefore trained on the *derivable* subset
(:data:`FLOW_KDD_FEATURES`), and the full-feature model is reported separately
as a benchmark only. Our definitions follow the original KDD-99 task
description; they are an approximation, and the README discusses the
resulting train/serve skew.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass

from netsentinel.flows import Flow

SYN_ERROR_FLAGS = frozenset({"S0", "S1", "S2", "S3"})
REJ_ERROR_FLAGS = frozenset({"REJ"})

FLOW_KDD_CATEGORICAL: tuple[str, ...] = ("protocol_type", "service", "flag")
FLOW_KDD_NUMERIC: tuple[str, ...] = (
    "duration",
    "src_bytes",
    "dst_bytes",
    "land",
    "urgent",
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
FLOW_KDD_FEATURES: tuple[str, ...] = FLOW_KDD_CATEGORICAL + FLOW_KDD_NUMERIC

# A subset of the KDD service vocabulary keyed by (transport, destination port).
_TCP_SERVICES: dict[int, str] = {
    7: "echo",
    9: "discard",
    11: "systat",
    13: "daytime",
    15: "netstat",
    20: "ftp_data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    37: "time",
    42: "name",
    43: "whois",
    53: "domain",
    57: "mtp",
    70: "gopher",
    77: "rje",
    79: "finger",
    80: "http",
    84: "ctf",
    95: "supdup",
    101: "hostnames",
    102: "iso_tsap",
    105: "csnet_ns",
    109: "pop_2",
    110: "pop_3",
    111: "sunrpc",
    113: "auth",
    117: "uucp_path",
    119: "nntp",
    137: "netbios_ns",
    138: "netbios_dgm",
    139: "netbios_ssn",
    143: "imap4",
    150: "sql_net",
    175: "vmnet",
    179: "bgp",
    194: "IRC",
    210: "Z39_50",
    245: "link",
    389: "ldap",
    443: "http_443",
    512: "exec",
    513: "login",
    514: "shell",
    515: "printer",
    520: "efs",
    530: "courier",
    540: "uucp",
    543: "klogin",
    544: "kshell",
    2784: "http_2784",
    5190: "aol",
    6667: "IRC",
    8001: "http_8001",
}
_UDP_SERVICES: dict[int, str] = {53: "domain_u", 69: "tftp_u", 123: "ntp_u"}
_ICMP_SERVICES: dict[int, str] = {
    0: "ecr_i",
    8: "eco_i",
    3: "urp_i",
    13: "tim_i",
    14: "tim_i",
    5: "red_i",
}


def service_of(flow: Flow) -> str:
    if flow.proto == "tcp":
        if 6000 <= flow.dport <= 6063:
            return "X11"
        return _TCP_SERVICES.get(flow.dport, "private" if flow.dport else "other")
    if flow.proto == "udp":
        return _UDP_SERVICES.get(flow.dport, "private")
    if flow.proto == "icmp":
        return _ICMP_SERVICES.get(flow.icmp_type if flow.icmp_type is not None else -1, "oth_i")
    return "other"


def protocol_type_of(flow: Flow) -> str:
    return flow.proto if flow.proto in ("tcp", "udp", "icmp") else "tcp"


def connection_flag(flow: Flow) -> str:
    """Map observed TCP handshake/teardown state to a Bro/KDD connection status."""
    if flow.proto != "tcp":
        return "SF"
    if not flow.orig_syn:
        return "OTH"
    if not flow.resp_synack:
        if flow.resp_rst:
            return "REJ"
        if flow.orig_rst:
            return "RSTOS0"
        if flow.orig_fin:
            return "SH"
        return "S0"
    # Connection was established.
    if flow.orig_rst:
        return "RSTO"
    if flow.resp_rst:
        return "RSTR"
    if flow.orig_fin and flow.resp_fin:
        return "SF"
    if flow.orig_fin:
        return "S2"
    if flow.resp_fin:
        return "S3"
    return "S1"


@dataclass(frozen=True, slots=True)
class _ConnRecord:
    ts: float
    dst: str
    service: str
    flag: str
    sport: int


def _rate(n: int, d: int) -> float:
    return round(n / d, 2) if d else 0.0


class KDDFeatureExtractor:
    """Stateful extractor: feed flows in (approximately) completion order.

    ``time_window`` is the 2-second traffic window of KDD-99;
    ``host_window`` is the connection-count window for the ``dst_host_*``
    features (NSL-KDD values saturate at 255, so we use 255 connections).
    """

    def __init__(self, time_window: float = 2.0, host_window: int = 255) -> None:
        self.time_window = time_window
        self._recent: deque[_ConnRecord] = deque()
        self._history: deque[_ConnRecord] = deque(maxlen=host_window)

    def transform(self, flow: Flow) -> dict[str, float | str]:
        service = service_of(flow)
        flag = connection_flag(flow)
        rec = _ConnRecord(ts=flow.last, dst=flow.dst, service=service, flag=flag, sport=flow.sport)

        while self._recent and rec.ts - self._recent[0].ts > self.time_window:
            self._recent.popleft()
        self._recent.append(rec)
        self._history.append(rec)

        same_host = [r for r in self._recent if r.dst == rec.dst]
        same_srv = [r for r in self._recent if r.service == rec.service]
        count, srv_count = len(same_host), len(same_srv)

        hist_host = [r for r in self._history if r.dst == rec.dst]
        hist_srv = [r for r in self._history if r.service == rec.service]
        dh_count, dh_srv_count = len(hist_host), len(hist_srv)

        return {
            "protocol_type": protocol_type_of(flow),
            "service": service,
            "flag": flag,
            "duration": float(int(flow.duration)),
            "src_bytes": float(flow.fwd_payload_bytes),
            "dst_bytes": float(flow.bwd_payload_bytes),
            "land": float(flow.src == flow.dst and flow.sport == flow.dport),
            "urgent": float(flow.flag_counts["urg"]),
            "count": float(count),
            "srv_count": float(srv_count),
            "serror_rate": _rate(sum(r.flag in SYN_ERROR_FLAGS for r in same_host), count),
            "srv_serror_rate": _rate(sum(r.flag in SYN_ERROR_FLAGS for r in same_srv), srv_count),
            "rerror_rate": _rate(sum(r.flag in REJ_ERROR_FLAGS for r in same_host), count),
            "srv_rerror_rate": _rate(sum(r.flag in REJ_ERROR_FLAGS for r in same_srv), srv_count),
            "same_srv_rate": _rate(sum(r.service == service for r in same_host), count),
            "diff_srv_rate": _rate(sum(r.service != service for r in same_host), count),
            "srv_diff_host_rate": _rate(sum(r.dst != rec.dst for r in same_srv), srv_count),
            "dst_host_count": float(dh_count),
            "dst_host_srv_count": float(dh_srv_count),
            "dst_host_same_srv_rate": _rate(sum(r.service == service for r in hist_host), dh_count),
            "dst_host_diff_srv_rate": _rate(sum(r.service != service for r in hist_host), dh_count),
            "dst_host_same_src_port_rate": _rate(
                sum(r.sport == rec.sport for r in hist_srv), dh_srv_count
            ),
            "dst_host_srv_diff_host_rate": _rate(
                sum(r.dst != rec.dst for r in hist_srv), dh_srv_count
            ),
            "dst_host_serror_rate": _rate(
                sum(r.flag in SYN_ERROR_FLAGS for r in hist_host), dh_count
            ),
            "dst_host_srv_serror_rate": _rate(
                sum(r.flag in SYN_ERROR_FLAGS for r in hist_srv), dh_srv_count
            ),
            "dst_host_rerror_rate": _rate(
                sum(r.flag in REJ_ERROR_FLAGS for r in hist_host), dh_count
            ),
            "dst_host_srv_rerror_rate": _rate(
                sum(r.flag in REJ_ERROR_FLAGS for r in hist_srv), dh_srv_count
            ),
        }
