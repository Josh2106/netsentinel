"""Ship detector events to a running dashboard over HTTP (stdlib only)."""

from __future__ import annotations

import json
import logging
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterable
from typing import Any
from urllib.parse import urlparse

from netsentinel.detector import Event

log = logging.getLogger(__name__)

Sender = Callable[[str, bytes, dict[str, str]], None]


def _urllib_send(url: str, body: bytes, headers: dict[str, str]) -> None:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")  # noqa: S310
    with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310 - scheme checked below
        resp.read()


class HttpPublisher:
    """Buffers events and POSTs them in batches to ``<server>/api/events``.

    Network failures are logged and the batch is dropped: the detector must
    keep running even when the dashboard is down.
    """

    def __init__(
        self,
        server: str,
        token: str | None = None,
        batch_size: int = 200,
        flush_interval: float = 0.25,
        sender: Sender | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        parsed = urlparse(server)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"server must be an http(s) URL, got {server!r}")
        self.url = server.rstrip("/") + "/api/events"
        self.token = token
        self.batch_size = batch_size
        self.flush_interval = flush_interval
        self._send = sender or _urllib_send
        self._clock = clock
        self._buffer: list[dict[str, Any]] = []
        self._last_flush = clock()
        self.sent = 0
        self.failed_batches = 0

    def publish(self, events: Iterable[Event]) -> None:
        self._buffer.extend(e.to_dict() for e in events)
        if len(self._buffer) >= self.batch_size or (
            self._buffer and self._clock() - self._last_flush >= self.flush_interval
        ):
            self.flush()

    def flush(self) -> None:
        self._last_flush = self._clock()
        while self._buffer:
            chunk, self._buffer = self._buffer[: self.batch_size], self._buffer[self.batch_size :]
            headers = {"Content-Type": "application/json"}
            if self.token:
                headers["Authorization"] = f"Bearer {self.token}"
            try:
                self._send(self.url, json.dumps({"events": chunk}, default=str).encode(), headers)
                self.sent += len(chunk)
            except (urllib.error.URLError, OSError, ValueError) as exc:
                self.failed_batches += 1
                log.warning("dashboard publish failed (%s); dropped %d events", exc, len(chunk))
