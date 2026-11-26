# Contributing to netsentinel

Thanks for your interest! Bug reports, rules, tests and docs improvements are all welcome.

## Ground rules

- netsentinel is a **defensive** project. Contributions containing exploit code, attack
  tooling, or anything that transmits packets to hosts are out of scope and will be declined.
  Test traffic must be synthesised in memory (see `src/netsentinel/synth.py`) using RFC 1918 or
  RFC 5737 documentation addresses.
- Never commit real packet captures from networks you do not own, or captures containing
  personal data or credentials.

## Setup

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Before opening a pull request

```bash
ruff check src tests
ruff format src tests
mypy src tests
pytest --cov=netsentinel --cov-fail-under=85
netsentinel rules check rules
```

CI runs the same commands plus a model-training smoke test on a subset of NSL-KDD.

## Adding a rule

1. Pick the right file in `rules/` (`scan`, `bruteforce`, `credentials`, `dns`, `web`) and the
   next free `sid` in that file's range (1000001+ scan, 1000101+ brute force, 1000201+
   credentials, 1000301+ DNS, 1000401+ web).
2. Always set `msg`, `sid`, `rev` and `classtype`; add `threshold` for anything volumetric.
3. Run `netsentinel rules check rules`.
4. Add a test in `tests/test_engine.py` showing one packet that matches and one benign packet
   that does not. If the rule targets something in the sample capture, extend
   `test_shipped_rules_on_sample_capture`.

The parser deliberately rejects unknown options. If you need one (e.g. `dsize`), add it to
`rules/model.py` (data + `render`), `rules/parser.py` and `rules/engine.py`, and extend the
Hypothesis strategy in `tests/test_rules_property.py` so the round-trip property covers it.

## Commit messages

Use [Conventional Commits](https://www.conventionalcommits.org/): `feat:`, `fix:`, `docs:`,
`test:`, `refactor:`, `ci:`, `chore:`, optionally scoped, e.g. `feat(rules): add dsize option`.

## Reporting security issues

Please do not open a public issue for vulnerabilities in netsentinel itself (e.g. a crafted
pcap that crashes the parser). Use GitHub's private vulnerability reporting on the repository
instead.
