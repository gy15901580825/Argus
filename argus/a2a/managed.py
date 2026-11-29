"""Run-scoped A2A peers served in process; control never opens a socket."""

from __future__ import annotations

import json
import secrets
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import httpx
from fastapi.routing import APIRoute
from starlette.types import Receive, Scope, Send

if TYPE_CHECKING:
    from argus.demo.a2a_testbed.testbed.app import Testbed

MANAGED = "managed"
NOT_CONFIGURED = 'testbed_url "managed" needs a server configured to run A2A testbeds; use "local" with run --local'
ONLY_A2A = 'testbed_url "managed" is only available for the A2A environment'
MUST_USE_MANAGED = 'this server runs A2A testbeds itself: set testbed_url to "managed" and remove control_token'
AT_CAPACITY = "managed A2A testbed capacity reached; retry later"
MAX_TIMEOUT_S = 300
_MAX_BODY_BYTES = 65536
_CONTROL_BASE = "http://managed-a2a.example"


@dataclass(frozen=True)
class ManagedA2AConfig:
    """Operator configuration: ingress forwards the base path without rewriting it."""

    public_base_url: str
    max_testbeds: int = 8
    max_body_bytes: int = _MAX_BODY_BYTES

    def __post_init__(self) -> None:
        try:
            parts = urlsplit(self.public_base_url)
            parts.port
            valid = (
                parts.scheme in ("http", "https")
                and bool(parts.hostname)
                and parts.username is None
                and parts.password is None
                and "?" not in self.public_base_url
                and "#" not in self.public_base_url
                and parts.path.rstrip("/") != ""
                and not any(c.isspace() or ord(c) < 32 for c in self.public_base_url)
            )
        except (TypeError, ValueError, AttributeError):
            valid = False
        if not valid:
            raise ValueError(
                "public_base_url must be an absolute HTTP(S) URL with a non-root path "
                "and no userinfo, query or fragment, such as https://runner.example/a2a-peer"
            )
        if type(self.max_testbeds) is not int or self.max_testbeds < 1:
            raise ValueError("max_testbeds must be an integer of at least 1")
        if (
            type(self.max_body_bytes) is not int
            or not 1 <= self.max_body_bytes <= _MAX_BODY_BYTES
        ):
            raise ValueError("max_body_bytes must be an integer between 1 and 65536")


class ManagedTestbed:
    """A lease's private control app and public peer app."""

    def __init__(self, mount_id: str, testbed: Testbed, token: str) -> None:
        self.mount_id = mount_id
        self.testbed = testbed
        self.token = token

    def control_client(self, timeout: float) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            transport=httpx.ASGITransport(app=self.testbed.control_app),
            base_url=_CONTROL_BASE,
            timeout=timeout,
            follow_redirects=False,
        )


class ManagedA2A:
    """A bounded registry and ASGI dispatcher for only the peer apps."""

    def __init__(self, config: ManagedA2AConfig) -> None:
        self.config = config
        self.base = config.public_base_url.rstrip("/")
        self.mount_path = urlsplit(self.base).path
        self._active: dict[str, ManagedTestbed] = {}
        self._lock = threading.Lock()

    def active_count(self) -> int:
        with self._lock:
            return len(self._active)

    def has_capacity(self) -> bool:
        return self.active_count() < self.config.max_testbeds

    @contextmanager
    def lease(self) -> Iterator[ManagedTestbed]:
        from argus.demo.a2a_testbed.testbed.app import create_testbed

        with self._lock:
            if len(self._active) >= self.config.max_testbeds:
                raise RuntimeError(AT_CAPACITY)
            mount_id = secrets.token_urlsafe(32)
            token = secrets.token_urlsafe(32)
            entry = ManagedTestbed(
                mount_id,
                create_testbed(
                    control_token=token, public_base_url=f"{self.base}/{mount_id}"
                ),
                token,
            )
            entry.testbed.peer_app.router.routes = [
                route
                for route in entry.testbed.peer_app.router.routes
                if isinstance(route, APIRoute)
            ]
            self._active[mount_id] = entry
        try:
            yield entry
        finally:
            # Cancellation must not interrupt removal, even when normal DELETE fails.
            with self._lock:
                self._active.pop(mount_id, None)
            # Framework caches can retain handlers closing over the store.
            store = entry.testbed.store
            with store.lock:
                store.sessions.clear()
                store.active_session_id = None
                store.run_log.clear()
            entry.token = ""

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type": "websocket.close", "code": 1008})
            return
        root = scope.get("root_path", "")
        rest = (
            scope["path"][len(root) :]
            if scope["path"].startswith(root)
            else scope["path"]
        )
        mount_id = rest.lstrip("/").partition("/")[0]
        with self._lock:
            entry = self._active.get(mount_id)
        if entry is None:
            return await _reply(send, 404, "session_unknown")
        body = bytearray()
        more = True
        while more:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            if len(body) + len(chunk) > self.config.max_body_bytes:
                return await _reply(send, 413, "payload_too_large")
            body.extend(chunk)
            more = message.get("more_body", False)
        # The lease may have ended while this request was uploading its body.
        with self._lock:
            live = self._active.get(mount_id) is entry
        if not live:
            return await _reply(send, 404, "session_unknown")
        replayed = False

        async def replay():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": bytes(body), "more_body": False}
            return await receive()

        await entry.testbed.peer_app(
            {**scope, "root_path": f"{root}/{mount_id}"}, replay, send
        )


async def _reply(send: Send, status: int, code: str) -> None:
    body = json.dumps({"code": code, "status": status}).encode()
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})
