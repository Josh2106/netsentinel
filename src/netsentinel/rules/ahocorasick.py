"""A small Aho-Corasick automaton over bytes.

Used as a multi-pattern prefilter: one pass over the payload tells us which
rules' "fast pattern" content occurs, so only those rules are fully evaluated.
Matching is O(len(payload) + matches) regardless of the number of patterns.

The automaton is built over *lowercased* patterns and run over the lowercased
payload, which makes it a superset filter for both case-sensitive and
``nocase`` contents; the exact check happens afterwards in the engine.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Iterable


class AhoCorasick:
    def __init__(self, patterns: Iterable[bytes]) -> None:
        self._goto: list[dict[int, int]] = [{}]
        self._fail: list[int] = [0]
        self._out: list[frozenset[int]] = [frozenset()]
        self.patterns: list[bytes] = []
        outputs: list[set[int]] = [set()]
        for pid, pat in enumerate(patterns):
            if not pat:
                raise ValueError("empty pattern")
            self.patterns.append(pat)
            node = 0
            for byte in pat:
                nxt = self._goto[node].get(byte)
                if nxt is None:
                    nxt = len(self._goto)
                    self._goto[node][byte] = nxt
                    self._goto.append({})
                    self._fail.append(0)
                    outputs.append(set())
                node = nxt
            outputs[node].add(pid)
        self._build_failure_links(outputs)
        self._out = [frozenset(o) for o in outputs]

    def _build_failure_links(self, outputs: list[set[int]]) -> None:
        queue: deque[int] = deque()
        for child in self._goto[0].values():
            self._fail[child] = 0
            queue.append(child)
        while queue:
            node = queue.popleft()
            for byte, child in self._goto[node].items():
                queue.append(child)
                f = self._fail[node]
                while f and byte not in self._goto[f]:
                    f = self._fail[f]
                cand = self._goto[f].get(byte, 0)
                self._fail[child] = cand if cand != child else 0
                outputs[child] |= outputs[self._fail[child]]

    def __len__(self) -> int:
        return len(self.patterns)

    def search(self, data: bytes) -> set[int]:
        """Return the ids of all patterns that occur anywhere in ``data``."""
        found: set[int] = set()
        goto, fail, out = self._goto, self._fail, self._out
        node = 0
        for byte in data:
            while node and byte not in goto[node]:
                node = fail[node]
            node = goto[node].get(byte, 0)
            if out[node]:
                found |= out[node]
        return found
