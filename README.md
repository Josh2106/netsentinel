# netsentinel

[![CI](https://github.com/Josh2106/netsentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/Josh2106/netsentinel/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)
![License](https://img.shields.io/badge/license-MIT-green)

**A network intrusion detection system that combines a Suricata-style signature engine with
machine-learning anomaly detection on network flows, and streams fused alerts to a live
web dashboard.**

Signatures are precise but only catch what someone wrote a rule for; ML anomaly scores generalise
but are noisy and hard to explain. netsentinel runs both on the same packet stream, correlates
them per flow, and fuses them into a single severity, so a medium-priority signature that fires
on a flow the model also finds anomalous is escalated, while either source on its own still
raises an alert.

![netsentinel dashboard replaying the sample capture](docs/dashboard.png)

*The dashboard while `netsentinel replay` loops the bundled sample capture. This is a real
screenshot from a local run, not a mock-up.*

---

## Contents

- [Features](#features)
- [Quick start](#quick-start)
- [Architecture](#architecture)
- [Detection pipeline](#detection-pipeline)
- [Rule language](#rule-language)
- [Machine learning](#machine-learning)
- [Dashboard](#dashboard)
- [Development](#development)
- [Limitations](#limitations)
- [Ethics and legal use](#ethics-and-legal-use)

## Features

- **Packet and flow layer**: pcap and pcapng parsing with `dpkt` (Ethernet, Linux SLL, raw IP and
  BSD loopback link types; IPv4 and IPv6). Bidirectional flow assembly keyed by a canonical 5-tuple, with
  idle and active timeouts, TCP FIN/RST teardown, absorption of trailing ACKs after a close, and a
  hard cap on tracked flows so a SYN flood cannot exhaust memory. 34 CICFlowMeter-style features per
  flow: duration, packets and bytes per direction, inter-arrival-time mean, std, min and max,
  payload statistics, flag counts and rates.
- **Rule engine**: a parser for a Suricata/Snort rule subset (CIDR, lists, negation, variables,
  port ranges, `->` / `<>`, `content` with `nocase` and hex, `pcre`, `flags`, `itype`,
  `threshold`, `classtype`, `priority`, `reference`). Rules compile into a port index plus an
  **Aho-Corasick fast-pattern prefilter** (written from scratch), so each packet is checked against a
  handful of candidate rules instead of the whole ruleset. 38 original rules ship in `rules/`.
- **ML anomaly detection**: scikit-learn `ColumnTransformer` pipelines, a supervised
  **RandomForest** (5 NSL-KDD categories) and an unsupervised **IsolationForest** (trained on normal
  traffic only). Thresholds are tuned on a validation split, and evaluation uses the held-out
  KDDTest+ set. A feature extractor rebuilds the NSL-KDD *traffic* features (`count`, `serror_rate`,
  `dst_host_*`, ...) from live flows, so the model scores real pcaps.
- **Fusion and dedup**: noisy-OR severity fusion of rule priority and anomaly score, plus
  windowed alert aggregation (one port scan becomes one alert with `count: 258`, not 258 alerts).
- **Interfaces**: `scan` (pcap in, JSON lines and a rich table out), `live` (scapy/Npcap behind a
  `PacketSource` interface), `replay` (scaled real-time playback into the dashboard), `serve`
  and `demo`.
- **Dashboard**: FastAPI with a WebSocket stream, and a single-page vanilla JS UI with no build
  step: live alert feed, severity counters, top talkers, a flows/sec sparkline drawn as inline SVG,
  and a rule-hit table.
- **Quality**: 229 tests (unit, Hypothesis property tests, API and CLI) at 97% branch
  coverage. `ruff` and `mypy --strict` are clean on both `src` and `tests`, and CI runs a
  model-training smoke test on real NSL-KDD data.

## Quick start

```bash
git clone https://github.com/Josh2106/netsentinel && cd netsentinel
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"            # add ",live" for live capture (scapy)

# 1. Signatures only, no training needed
netsentinel scan tests/data/sample.pcap --no-ml

# 2. Get NSL-KDD (checksum-verified), train both models (~30 s on a laptop) and evaluate
netsentinel download-data
netsentinel train
netsentinel evaluate               # writes reports/metrics.{json,md}

# 3. Signatures + ML on the sample capture, as a table or as JSON lines
netsentinel scan tests/data/sample.pcap
netsentinel scan tests/data/sample.pcap --jsonl alerts.jsonl --min-severity high

# 4. Live dashboard demo, no capture privileges needed
netsentinel serve --port 8000 &                         # http://127.0.0.1:8000
netsentinel replay tests/data/sample.pcap --speed 10 --loop
# or both in one process:
netsentinel demo --speed 10
```

Example `scan` output on the bundled sample (trained models, real run):

```text
1585 packets, 513 flows, 39 rule hits, 352 anomalous flows -> 26 alerts (8 medium, 13 high, 5 critical) in 0.32s
```

Each JSON-lines alert looks like this (abridged):

```json
{"kind": "rule", "sid": 1000001, "signature": "SCAN TCP SYN sweep (many connection attempts from one source)",
 "src": "203.0.113.66", "dst": "192.168.10.20", "dport": 40, "priority": 2, "anomaly_score": 0.765,
 "severity_score": 0.9178, "severity": "critical", "count": 1, "classtype": "attempted-recon", ...}
```

### The sample capture

`tests/data/sample.pcap` (1,585 frames, about 2 minutes) is **generated in memory** by
`netsentinel gen-sample` ([`synth.py`](src/netsentinel/synth.py)), deterministically from a seed.
Nothing is ever sent on a network. It uses RFC 1918 and RFC 5737 documentation addresses and
contains:

| Benign | Attack-shaped (inert) |
|---|---|
| 30 HTTP sessions (internal and external) | ICMP echo sweep of a /24 |
| ~100 DNS lookups | SYN scan of ports 1-300, plus NULL and XMAS probes |
| | 20 rapid SSH connections (brute-force rhythm) |
| | FTP login with 6 failures and cleartext `USER`/`PASS` |
| | HTTP Basic auth over cleartext |
| | Web requests carrying traversal / SQLi / `${jndi:` / Shellshock *strings* and scanner user-agents |
| | DNS: long base32 labels with TXT queries (tunnel-like), `.onion`, `ANY`, dynamic-DNS lookups |

## Architecture

```mermaid
flowchart LR
    subgraph Sources["PacketSource"]
        F[PcapSource<br/>pcap / pcapng]
        R[PcapSource<br/>speed and loop<br/>replay]
        L[LiveSource<br/>scapy sniff<br/>Npcap / libpcap]
    end

    subgraph Core["Detector (synchronous, transport-agnostic)"]
        D[dpkt decoder<br/>Packet]
        A[FlowAssembler<br/>5-tuple, timeouts]
        E[RuleEngine<br/>port index + Aho-Corasick]
        K[KDD feature extractor<br/>2 s and 255-conn windows]
        M[ModelBundle<br/>RandomForest + IsolationForest]
        G[AlertAggregator<br/>dedup and noisy-OR fusion]
    end

    subgraph Sinks
        J[JSON lines]
        T[rich table]
        P[HttpPublisher] --> S[FastAPI<br/>POST /api/events]
        S --> H[EventHub] --> W[WebSocket /ws] --> B[Browser dashboard]
    end

    F & R & L --> D --> A
    D --> E --> G
    A -- finished flows --> K --> M -- scores --> G
    G --> J & T & P
```

| Module | Responsibility |
|---|---|
| [`packets.py`](src/netsentinel/packets.py) | Frame decoding (dpkt), pcap/pcapng I/O, library-independent `Packet` |
| [`flows.py`](src/netsentinel/flows.py) | Bidirectional flow assembly, timeouts, Welford running stats, flow features |
| [`kdd_features.py`](src/netsentinel/kdd_features.py) | NSL-KDD connection status flags, service map, time/host window features |
| [`rules/`](src/netsentinel/rules) | Rule model, parser, Aho-Corasick, compiled engine with thresholds |
| [`ml/`](src/netsentinel/ml) | Dataset loader and download, pipelines and training, evaluation, runtime scorer |
| [`detector.py`](src/netsentinel/detector.py) | Wires everything into `process(packet) -> events` |
| [`alerts.py`](src/netsentinel/alerts.py) | Alert model, severity fusion, windowed aggregation |
| [`capture.py`](src/netsentinel/capture.py) | Packet sources: files, paced replay, live sniffing (with an injectable sniffer for tests) |
| [`dashboard/`](src/netsentinel/dashboard) | FastAPI server, in-memory hub, HTTP publisher, static SPA |

**Why dpkt and not scapy for parsing?** dpkt decodes lazily and is far lighter, which makes it
roughly an order of magnitude faster than scapy's layered dissectors on large captures. It also reads
pcap and pcapng with no extra dependencies. Scapy is used only where it earns its weight: live
capture, through its cross-platform `sniff()` wrapper over libpcap and Npcap. Captured bytes are
re-decoded by the same dpkt path, so live and offline analysis produce identical `Packet` objects.

## Detection pipeline

```mermaid
sequenceDiagram
    participant S as PacketSource
    participant D as Detector
    participant E as RuleEngine
    participant A as FlowAssembler
    participant M as Model
    participant G as Aggregator

    S->>D: Packet
    D->>A: add(packet)
    A-->>D: current flow + flows finished (FIN/RST/idle/active/evicted)
    D->>E: match(packet)
    E->>E: candidates = port index + generic bucket
    E->>E: Aho-Corasick over lowercased payload (prefilter)
    E->>E: exact check: addresses, ports, flags, contents, pcre
    E->>E: threshold (limit / threshold / both, by_src / by_dst)
    E-->>D: RuleMatch*
    D->>G: rule alert (linked to flow id)
    Note over D,M: finished flows are featurised in completion order,<br/>then scored in batches (256 flows or 1 s of packet time)
    D->>M: predict_proba(batch), iforest_score(batch)
    M-->>D: P(attack), category, IF score
    D->>G: escalate rule alerts on that flow (fusion)
    D->>G: anomaly alert if P(attack) >= tuned threshold
    G-->>D: (alert, is_new) upserts
```

**Severity fusion.** Rule priority maps to a weight (1 to 0.85, 2 to 0.65, 3 to 0.40, other to 0.25),
and the flow's attack probability `a` is the second weight. These combine as a noisy-OR:

```
severity = 1 - (1 - w_rule) * (1 - a)
critical >= 0.9 > high >= 0.7 > medium >= 0.4 > low
```

**Aggregation.** Rule alerts are keyed by `(sid, src, dst)` and anomaly alerts by
`(category, src)`, each within a 60 s sliding window. A repeat bumps `count` and `last_seen` and
keeps the maximum anomaly score. Downstream consumers upsert by the alert `id`.

## Rule language

netsentinel parses a practical subset of the Suricata/Snort grammar and **rejects anything it
does not understand** instead of silently ignoring it, because a rule that quietly loses a
constraint matches far more than intended.

```
action proto src_addr src_port direction dst_addr dst_port (option; option:value; ...)
```

| Part | Supported syntax | Examples |
|---|---|---|
| action | `alert`, `log`, `pass` (suppresses other matches on the packet), `drop` (alert only: passive IDS) | `alert` |
| proto | `tcp`, `udp`, `icmp`, `ip` (any) | `tcp` |
| address | `any`, IPv4/IPv6, CIDR, `$VAR`, lists, negation, nested lists | `$HOME_NET`, `!10.0.0.0/8`, `[10.0.0.0/8,!10.1.0.0/16]` |
| port | `any`, `N`, `lo:hi`, `lo:`, `:hi`, `$VAR`, lists, negation | `[80,443,8000:8080]`, `![53,123]`, `1024:` |
| direction | `->`, `<>` (either way) | `<>` |

| Option | Meaning |
|---|---|
| `msg:"..."` | Alert text (required). `\"`, `\;`, `\\` escapes. |
| `sid:N; rev:N;` | Signature id (required, unique across files) and revision. |
| `content:"..."; [nocase;]` | Byte match anywhere in the payload. `\|0d 0a\|` hex blocks, `content:!"x"` negation. Several contents are ANDed. |
| `pcre:"/re/ismx";` | Python `re` on the payload bytes, with `!` negation and `i s m x` modifiers. |
| `flags:[+*!]FSRPAUEC[,mask];` | TCP flags: exact (default), `+` all of, `*` any of, `!` none of. `0` means no flags. The `,CE` mask ignores those bits. |
| `itype:N;` | ICMP type (ICMP rules only). |
| `threshold: type limit\|threshold\|both, track by_src\|by_dst, count N, seconds M;` | Suricata threshold semantics, evaluated on packet timestamps. |
| `classtype:name;` | Category. It also sets the default priority (Suricata `classification.config` values). |
| `priority:N;` | 1 (most severe) to 255. Overrides the classtype default. |
| `reference:type,id;` | Stored and shown, for example `reference:cve,2021-44228;`. |

Default variables: `HOME_NET = [10.0.0.0/8,172.16.0.0/12,192.168.0.0/16]`, `EXTERNAL_NET = any`,
`HTTP_PORTS = [80,8000,8008,8080,8888]`. Long rules may be continued with a trailing `\`.

```text
# rules/bruteforce.rules
alert tcp any any -> $HOME_NET 22 (msg:"BRUTEFORCE repeated SSH connection attempts"; flags:S,CE; \
    threshold: type both, track by_src, count 10, seconds 60; classtype:attempted-admin; sid:1000101; rev:1;)
```

The 38 shipped rules are split into `scan`, `bruteforce`, `credentials`, `dns` and `web` files.
Use `netsentinel rules check rules/` to validate rules (non-zero exit on error) and
`netsentinel rules list` to list them.

**Parser guarantees** (enforced by tests): every shipped rule satisfies
`parse(render(rule)) == rule`. The same round-trip property holds for 400 random
rules per run generated by Hypothesis, and arbitrary garbage input raises `RuleParseError` and never
another exception. The test suite has 50+ malformed-rule cases, each asserting a specific error message.

## Machine learning

### Dataset

**NSL-KDD**: M. Tavallaee, E. Bagheri, W. Lu and A. A. Ghorbani, "A Detailed Analysis of the
KDD CUP 99 Data Set", *IEEE Symposium on Computational Intelligence for Security and Defense
Applications (CISDA)*, 2009. Canonical source: the Canadian Institute for Cybersecurity at UNB,
<https://www.unb.ca/cic/datasets/nsl.html>. The UNB download sits behind a form, so
`netsentinel download-data` fetches the widely used byte-identical mirror
[`defcom17/NSL_KDD`](https://github.com/defcom17/NSL_KDD) and **verifies SHA-256 checksums**
pinned in [`nslkdd.py`](src/netsentinel/ml/nslkdd.py). KDDTrain+ has 125,973 records and
KDDTest+ has 22,544. The data is not redistributed in this repo.

### Two feature sets

NSL-KDD's 41 features include *content* features (`num_failed_logins`, `root_shell`, ...)
derived from application payloads by the original Bro scripts, which cannot be reproduced
faithfully from a pcap. So two models are trained:

- **`full` (41 features)**: the standard benchmark setting, reported for comparability only.
- **`flow` (27 features)**: only the basic and traffic features that
  [`kdd_features.py`](src/netsentinel/kdd_features.py) can recompute from flows: `duration`,
  `protocol_type`, `service`, the connection-status `flag` (S0, REJ, SF, RSTO, ...), byte counts,
  the 2-second window rates and the 255-connection `dst_host_*` rates. **This is the model
  that runs at scan time.**

Preprocessing is a `ColumnTransformer`: one-hot for `protocol_type`, `service` and `flag` (rare
levels are grouped and unknown levels ignored), then `log1p` and standardisation for numerics.
The RandomForest (200 trees, `class_weight=balanced_subsample`) predicts the 5 categories, and
`P(attack) = 1 - P(normal)`. The IsolationForest (200 trees) is fitted on **normal training
traffic only**.

### Protocol

1. Stratified 80/20 split of KDDTrain+ into fit and validation sets (seed 42).
2. Fit both models on the fit split.
3. **Tune thresholds on validation only**: `max_f1` (maximises F1) and `fpr_1pct` (lowest
   threshold with validation FPR ≤ 1%). The IsolationForest score is squashed through a logistic
   centred on its max-F1 threshold, so 0.5 is its operating point.
4. Report on **KDDTest+, which is never used for any decision**.

### Results (KDDTest+, 22,544 records, 56.9% attacks)

These are produced by `netsentinel train && netsentinel evaluate` on the full dataset.
They are copied verbatim from [`reports/metrics.md`](reports/metrics.md), and the full numbers,
including per-attack detection rates, are in `reports/metrics.json`.

| Feature set | Model | Threshold (tuned on val) | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |
|---|---|---|---|---|---|---|---|---|
| flow (27) | RandomForest | default = 0.500 | 0.969 | 0.614 | 0.752 | 0.026 | 0.959 | 0.961 |
| flow (27) | RandomForest | **max_f1 = 0.420** (runtime) | 0.970 | 0.658 | 0.784 | 0.027 | 0.959 | 0.961 |
| flow (27) | RandomForest | fpr_1pct = 0.080 | 0.920 | 0.870 | 0.894 | 0.100 | 0.959 | 0.961 |
| flow (27) | IsolationForest | max_f1 = 0.500 | 0.973 | 0.633 | 0.767 | 0.023 | 0.941 | 0.954 |
| flow (27) | IsolationForest | fpr_1pct = 0.577 | 0.984 | 0.578 | 0.728 | 0.013 | 0.941 | 0.954 |
| full (41) | RandomForest | default = 0.500 | 0.967 | 0.580 | 0.725 | 0.026 | 0.960 | 0.962 |
| full (41) | RandomForest | max_f1 = 0.421 | 0.969 | 0.633 | 0.765 | 0.027 | 0.960 | 0.962 |
| full (41) | RandomForest | fpr_1pct = 0.075 | 0.922 | 0.898 | 0.910 | 0.101 | 0.960 | 0.962 |
| full (41) | IsolationForest | max_f1 = 0.500 | 0.971 | 0.720 | 0.827 | 0.029 | 0.951 | 0.961 |
| full (41) | IsolationForest | fpr_1pct = 0.618 | 0.984 | 0.564 | 0.717 | 0.012 | 0.951 | 0.961 |

Per-category results for the runtime model (RandomForest, `flow` features, argmax over 5 classes,
macro F1 0.516):

| Category | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| normal | 0.643 | 0.974 | 0.774 | 9711 |
| dos | 0.961 | 0.765 | 0.852 | 7458 |
| probe | 0.862 | 0.590 | 0.701 | 2421 |
| r2l | 0.987 | 0.078 | 0.144 | 2887 |
| u2r | 0.500 | 0.060 | 0.107 | 67 |

```
confusion (rows = true, cols = predicted)
          normal    dos  probe    r2l    u2r
 normal     9457     66    185      1      2
    dos     1711   5706     41      0      0
  probe      829    163   1429      0      0
    r2l     2657      0      3    225      2
    u2r       61      0      0      2      4
```

### Threshold tuning: what the numbers say

- **Thresholds tuned on validation do not transfer to the test set.** The `fpr_1pct` threshold
  gives exactly 1% FPR on the validation split but **10.0% FPR on KDDTest+**. KDDTest+ was
  deliberately built from a different distribution, including 17 attack types that never appear
  in training. This is the most important lesson in the table: an IDS threshold has to be
  re-tuned on the network it actually runs on.
- **Lowering the threshold buys recall at a steep FPR cost.** Going from `max_f1` to `fpr_1pct`
  raises recall from 0.66 to 0.87, but FPR rises from 2.7% to 10%. At real traffic volumes
  that is an unusable alert rate, which is why the runtime model uses `max_f1` and why the rule
  engine, not the model, carries the high-confidence detections.
- **ROC-AUC (≈0.96) looks far better than the operating points.** The ranking is good, and the
  calibration across the distribution shift is what fails.
- **Novel attacks are the real weakness.** At the runtime threshold the model detects 78.4% of
  attack records whose type was seen in training, but only **35.4%** of the 3,750 records of
  unseen types (`mscan`, `apache2`, `processtable`, `snmpguess`, ...).
- **R2L and U2R are mostly missed**, by both feature sets, which is the classic NSL-KDD result.
  These attacks look like normal connections at the traffic level. `guess_passwd` (1,231 test
  records) is detected 0% of the time even by the full model. This is exactly where signatures
  help: netsentinel's FTP-530 and SSH-connection-rate rules catch the sample's brute-force traffic
  that the model scores as benign.
- **The 27-feature flow model matches the 41-feature model** (ROC-AUC 0.959 vs 0.960, and a
  slightly higher F1 at the max-F1 point). On this test set the content features add almost nothing.

### Known NSL-KDD caveats, stated plainly

- It derives from DARPA 1998 simulated traffic. It is **25+ years old** and does not reflect
  modern protocols, encryption or attack tooling. It is a benchmark for comparing methods, not
  evidence that a model will work on a real network.
- Its traffic features were computed by Bro scripts that netsentinel can only approximate. The
  `flow` model therefore has **train/serve skew**: scores on real pcaps are indicative, not
  calibrated probabilities.
- Some test labels are hard to separate by design. For example, `snmpgetattack` records are
  statistically indistinguishable from normal SNMP traffic, and the 0% detection rate for it is
  expected, not a bug.
- Class imbalance is severe: there are 52 U2R records in KDDTrain+, so U2R metrics have very high variance.
- No public CIC-IDS2017 slice small enough to bundle was used. Results on CIC-IDS2017 or UNSW-NB15
  would be the next step.

## Dashboard

`netsentinel serve` starts FastAPI on `127.0.0.1:8000`:

| Endpoint | Purpose |
|---|---|
| `GET /` | Single-page dashboard: static HTML, CSS and JS with no build step |
| `GET /api/state` | Snapshot: stats plus the 200 most recent alerts |
| `POST /api/events` | Batch ingest of detector events (validated with Pydantic, up to 2,000 events per batch) |
| `WS /ws` | Snapshot on connect, then `alert` upserts and `stats` once per second |
| `GET /healthz` | Liveness |

`replay`, `live --server ...` and `demo` publish to `/api/events` through a batching
`HttpPublisher` that never blocks detection: if the dashboard is down, batches are dropped and
logged. The UI writes every string with `textContent`, never `innerHTML`, so a signature or IP that
originated on the wire cannot inject markup. Slow WebSocket clients drop messages instead of
back-pressuring the server, and every server-side collection is bounded.

**Security note:** the server binds to localhost by default. If you expose it (`--host 0.0.0.0`,
or the Docker image), set `NETSENTINEL_INGEST_TOKEN` so that only clients with the bearer token
can inject events. The token comparison is constant-time.

## Live capture

```bash
pip install -e ".[live]"
# Linux: needs root or CAP_NET_RAW.  Windows: install Npcap (https://npcap.com) and run elevated.
sudo netsentinel live --iface eth0 --bpf "tcp or udp or icmp" --server http://127.0.0.1:8000
```

`LiveSource` runs scapy's `sniff()` in a background thread and feeds a bounded queue. If the
detector falls behind, packets are dropped and counted rather than letting memory grow. Capture
errors such as missing permissions are surfaced to the CLI. The sniffer is injectable, so the
threading and queue logic is tested with a fake capture device. **Live capture was not exercised on
real hardware during development** (no admin rights or Npcap on the dev machine). It is covered
only by those fake-sniffer tests.

## Development

```bash
pip install -e ".[dev]"
ruff check src tests && ruff format --check src tests
mypy src tests                      # strict mode
pytest --cov=netsentinel            # 229 tests, 97% branch coverage
netsentinel gen-sample              # regenerate tests/data/sample.pcap (deterministic)
```

| Check | Status (local run) |
|---|---|
| pytest | 229 passed |
| coverage (branch) | 97% (`src/netsentinel`) |
| ruff (`E,F,W,I,B,UP,N,SIM,RUF,S,PTH,C4,PL`) | clean |
| ruff format | clean |
| mypy `--strict` (src + tests) | clean (third-party libs without stubs are `ignore_missing_imports`) |

Property tests (Hypothesis) cover the following:

- the rule render/parse round-trip and the "never crashes on garbage" guarantee;
- Aho-Corasick against naive substring search;
- flow feature invariants on random packet sequences: packet conservation, non-negative
  durations and IATs, `min ≤ mean ≤ max`, `iat_max ≤ duration`, and no NaN or inf values.

A `Dockerfile` is included, with a non-root user, a healthcheck and the `live` extra. It was
**not built or run during development** (Docker was not available), so treat it as a syntax-checked
starting point.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow and for how to add a rule.

## Limitations

- **No TCP stream reassembly**: content matching is per packet, so a pattern split across
  segments is missed, and an attacker who controls segmentation can evade content rules. Suricata
  reassembles streams. netsentinel does not, yet.
- **No application-layer parsers**: there are no `http.uri` / `dns.query` style sticky buffers.
  DNS rules match wire-format label bytes.
- The rule subset has no `offset/depth/distance/within`, `flow:established`, `dsize`,
  `byte_test`, `flowbits` or `detection_filter` support. Unsupported options are rejected.
- `pcre` uses Python's backtracking `re`. Payload scanning is capped at 64 KiB per packet, but a
  pathological user-supplied regex can still be slow. Only load rules you trust.
- Pure Python is not fast. On the sample traffic mix (the capture repeated 20 times: 31,700
  packets, 10,260 flows) on a laptop, `scan` processes about **23k packets/s with rules only**
  and about **10k packets/s (3.4k flows/s) with rules + ML**. Scan scores flows in large batches;
  live and replay score every second of packet time for lower latency, which costs throughput.
  That is fine for pcap triage and lab networks, not for a 10 Gb/s link.
- Model bundles are joblib pickles: **only load model files you trust**. They are not committed,
  so you reproduce them with `netsentinel train`.
- The flow-based KDD features approximate the original Bro definitions. See the train/serve-skew
  caveat above. The ML component has not been validated on real-world traffic.

## Ethics and legal use

netsentinel is a **defensive** tool. Only capture or analyse traffic on networks **you own or
are explicitly authorised to monitor**. Intercepting other people's communications without
authorisation is illegal in most jurisdictions (for example, the Wiretap Act and CFAA in the US,
the Computer Misuse Act in the UK, and the IT Act 2000 in India) and may breach privacy law such
as the GDPR or the DPDP Act. Packet captures can contain credentials and personal data. Store them
securely and delete them when you no longer need them.

The repository contains no attack or exploit code. The "malicious" traffic in the sample capture
is synthesised in memory, uses documentation address ranges, and carries only inert marker strings.

## License

[MIT](LICENSE) © 2026 Joshua Kumar
