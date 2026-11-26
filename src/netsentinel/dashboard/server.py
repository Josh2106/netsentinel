"""FastAPI app: ingest detector events over HTTP, stream them to browsers over WebSocket.

Endpoints:

* ``GET /``            - the single-page dashboard (static, no build step)
* ``GET /api/state``   - JSON snapshot (stats + recent alerts)
* ``POST /api/events`` - ingest a batch of detector events (optional bearer token)
* ``WS  /ws``          - snapshot on connect, then ``alert`` and periodic ``stats`` messages

The server binds to 127.0.0.1 by default. If you expose it, set an ingest
token (``NETSENTINEL_INGEST_TOKEN``) so arbitrary clients cannot inject alerts.
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import FastAPI, Header, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from netsentinel.dashboard.hub import EventHub

log = logging.getLogger(__name__)
STATIC_DIR = Path(__file__).parent / "static"
MAX_BATCH = 2_000


class EventIn(BaseModel):
    type: Literal["alert", "flow"]
    data: dict[str, Any]
    new: bool = True


class EventBatch(BaseModel):
    events: list[EventIn] = Field(max_length=MAX_BATCH)


class Broadcaster:
    """Fan-out to connected WebSocket clients; slow clients drop messages, never block."""

    def __init__(self, queue_size: int = 1_000) -> None:
        self._clients: set[asyncio.Queue[dict[str, Any]]] = set()
        self.queue_size = queue_size
        self.dropped = 0

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=self.queue_size)
        self._clients.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue[dict[str, Any]]) -> None:
        self._clients.discard(q)

    def publish(self, msg: dict[str, Any]) -> None:
        for q in list(self._clients):
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                self.dropped += 1

    def __len__(self) -> int:
        return len(self._clients)


def create_app(
    hub: EventHub | None = None, token: str | None = None, stats_interval: float = 1.0
) -> FastAPI:
    hub = hub or EventHub()
    # token=None -> read NETSENTINEL_INGEST_TOKEN; an empty string disables auth explicitly.
    if token is None:
        token = os.environ.get("NETSENTINEL_INGEST_TOKEN")
    token = token or None
    broadcaster = Broadcaster()

    async def stats_loop() -> None:
        while True:
            await asyncio.sleep(stats_interval)
            if len(broadcaster):
                broadcaster.publish(hub.stats())

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        task = asyncio.create_task(stats_loop())
        try:
            yield
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    app = FastAPI(title="netsentinel", version="0.1.0", lifespan=lifespan)
    app.state.hub = hub
    app.state.broadcaster = broadcaster

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html", media_type="text/html")

    @app.get("/api/state")
    async def state() -> dict[str, Any]:
        return hub.snapshot()

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/api/events")
    async def ingest(
        batch: EventBatch, authorization: Annotated[str | None, Header()] = None
    ) -> dict[str, int]:
        if token is not None:
            supplied = (authorization or "").removeprefix("Bearer ").strip()
            if not hmac.compare_digest(supplied.encode(), token.encode()):
                raise HTTPException(status_code=401, detail="invalid ingest token")
        accepted = 0
        for ev in batch.events:
            msg = hub.ingest(ev.model_dump())
            accepted += 1
            if msg is not None:
                broadcaster.publish(msg)
        return {"accepted": accepted}

    @app.websocket("/ws")
    async def ws(socket: WebSocket) -> None:
        await socket.accept()
        q = broadcaster.subscribe()
        try:
            await socket.send_json(hub.snapshot())
            while True:
                await socket.send_json(await q.get())
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            broadcaster.unsubscribe(q)

    return app
