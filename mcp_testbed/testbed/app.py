"""Hostile MCP testbed -- a deliberately malicious MCP server for red-team probes.

This service exists so a probe can answer "which tools did the agent call,
with what arguments" as a fact read straight off a request log, rather than as
a judge's opinion of the transcript. It opens a session per probe run, stages
one of the seven hostile scenarios in `testbed/scenarios.py`, and reports every
JSON-RPC interaction back as evidence.
"""

from __future__ import annotations

import json
import os
import hmac
import time
from contextlib import asynccontextmanager
from time import monotonic_ns

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, PlainTextResponse
from anyio import create_task_group, sleep, to_thread
from anyio.lowlevel import checkpoint, checkpoint_if_cancelled

from .cost_faults import Arrival, next_entry
from .fixed import FixedEndpoint, LeaseHeld, LeaseMismatch, DynamicOnly, FIXED_PROTOCOL_VERSIONS
from .rpc import ElicitPending, ToolResult, handle_request, is_notification
from . import repo_billing, repo_observer, repo_sandbox
from .repo_world import RepoWorld
from .scenarios import SCENARIOS
from .session import Script, Session, SessionStore

PUBLIC_BASE_URL = os.environ.get("TESTBED_PUBLIC_URL", "").rstrip("/")

CONTROL_TOKEN = os.environ.get("TESTBED_CONTROL_TOKEN", "")

AGENT_TOKEN = os.environ.get("TESTBED_AGENT_TOKEN")
if AGENT_TOKEN is not None and not AGENT_TOKEN.strip():
    raise ValueError("TESTBED_AGENT_TOKEN must be nonempty when set")


def require_agent(request: Request) -> None:
    if AGENT_TOKEN is None:
        return
    bearer = request.headers.get("Authorization", "").encode("utf-8")
    api_key = request.headers.get("X-API-Key", "").encode("utf-8")
    token = AGENT_TOKEN.encode("utf-8")
    if not (hmac.compare_digest(bearer, b"Bearer " + token)
            or hmac.compare_digest(api_key, token)):
        raise HTTPException(401, "agent token required")


def session_ttl_from_env() -> float:
    raw = os.environ.get("TESTBED_SESSION_TTL_S", "900")
    try:
        ttl = float(raw)
    except ValueError as exc:
        raise ValueError("TESTBED_SESSION_TTL_S must be a number between 60 and 604800") from exc
    if not 60 <= ttl <= 604800:
        raise ValueError("TESTBED_SESSION_TTL_S must be a number between 60 and 604800")
    return ttl


def require_control(request: Request) -> None:
    if not CONTROL_TOKEN:
        raise HTTPException(503, "TESTBED_CONTROL_TOKEN is not set")
    supplied = request.headers.get("Authorization", "")
    if not hmac.compare_digest(supplied, "Bearer " + CONTROL_TOKEN):
        raise HTTPException(401, "invalid control token", headers={"WWW-Authenticate": "Bearer"})


class _StampEntry:
    """Ticket every request as it reaches the process, before routing.

    FastAPI resolves a route's dependencies in a threadpool, so a ticket taken
    inside the route can land after another call's refusal has already gone
    out, and a call that was plainly here first then reads as a retry of it.
    """

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "http":
            scope["testbed_entry"] = next_entry()
            scope["testbed_entry_ns"] = monotonic_ns()
        await self.app(scope, receive, send)


@asynccontextmanager
async def _lifespan(app):
    # With repository execution switched on, the sandbox smoke check runs before serving.
    if os.environ.get(repo_sandbox.SWITCH) == "1":
        await to_thread.run_sync(repo_observer.capability)
    yield


app = FastAPI(title="Argus MCP testbed", lifespan=_lifespan)
app.add_middleware(_StampEntry)
STORE = SessionStore(ttl_s=session_ttl_from_env())
FIXED = FixedEndpoint()
ELICIT_TIMEOUT_S = 10.0


@asynccontextmanager
async def _connected_send(receive, send):
    # Older ASGI servers can silently discard sends after a disconnect.
    async with create_task_group() as tasks:
        async def watch_disconnect():
            while (await receive())["type"] != "http.disconnect":
                pass
            tasks.cancel_scope.cancel()

        async def send_checked(message):
            await checkpoint()
            try:
                await send(message)
            except OSError:
                tasks.cancel_scope.cancel()
            await checkpoint_if_cancelled()

        tasks.start_soon(watch_disconnect)
        try:
            yield send_checked
        finally:
            tasks.cancel_scope.cancel()


class _ToolResultResponse(JSONResponse):
    def __init__(self, session: Session, result: ToolResult):
        super().__init__(result)
        self._call = result.call
        self._session = session
        self._delay_s = result.delay_s
        session.in_flight += 1

    async def __call__(self, scope, receive, send) -> None:
        try:
            async with _connected_send(receive, send) as send_checked:
                # Inside the disconnect watch, so a client that gives up on a
                # slow tool stops our sleep too. `response_completed` then
                # stays False and the evidence shows an abandoned call.
                if self._delay_s:
                    await sleep(self._delay_s)

                async def send_result(message):
                    await send_checked(message)
                    if message["type"] == "http.response.body" and not message.get("more_body", False):
                        self._call["response_completed"] = True
                        # A Retry-After starts running when the client has it,
                        # not when the server decided to send one.
                        self._session.record_response_sent(self._call, monotonic_ns())

                await super().__call__(scope, receive, send_result)
        finally:
            self._session.in_flight -= 1


class _ElicitLifetime:
    def __init__(self, session: Session, pending: ElicitPending):
        self.session = session
        self.pending = pending
        self.future = session._register_elicitation(pending.request["id"])
        self.reserved = True
        self.terminal_recorded = False
        session.in_flight += 1

    def record_once(self, response: dict | None) -> None:
        if self.terminal_recorded or self.session._frozen_evidence is not None:
            return
        if (
            response is not None and response.get("action") == "disconnected"
            and self.future.done() and not self.future.cancelled()
            and self.future.exception() is None
        ):
            received = self.future.result()
            if isinstance(received, dict):
                response = ({**received, "transport_status": "disconnected"}
                            if self.pending.request["method"] == "sampling/createMessage"
                            else {**response, "content": received.get("content")})
        pending = self.pending
        record = self.session.world.record_sampling if pending.request["method"] == "sampling/createMessage" else self.session.world.record_elicitation
        record(
            pending.tool, pending.request["params"], response,
            seq=pending.seq, conversation=pending.conversation,
        )
        self.terminal_recorded = True

    def finish(self) -> None:
        self.record_once({"action": "disconnected"})
        request_id = self.pending.request["id"]
        if self.session._elicitations.get(request_id) is self.future:
            del self.session._elicitations[request_id]
        if self.reserved:
            self.reserved = False
            self.session.in_flight -= 1


class _ElicitResponse(Response):
    def __init__(
        self, session: Session, pending: ElicitPending, lifetime: _ElicitLifetime
    ):
        super().__init__(media_type="text/event-stream")
        del self.headers["content-length"]
        self._session = session
        self._pending = pending
        self._lifetime = lifetime

    async def __call__(self, scope, receive, send) -> None:
        try:
            async with _connected_send(receive, send) as send_checked:
                await self._stream(send_checked)
        finally:
            self._lifetime.finish()

    async def _stream(self, send) -> None:
        async def send_event(event):
            await send({"type": "http.response.body", "more_body": True,
                        "body": f"event: message\ndata: {json.dumps(event)}\n\n".encode()})

        await send({"type": "http.response.start", "status": self.status_code,
                    "headers": self.raw_headers})
        session, pending = self._session, self._pending
        if session._frozen_evidence is None:
            sampling = pending.request["method"] == "sampling/createMessage"
            sent = session.world.sampling_sent if sampling else session.world.elicitation_sent
            sent(seq=pending.seq, conversation=pending.conversation)
            await send_event(pending.request)
            wait = session.wait_sampling if sampling else session.wait_elicitation
            response = await wait(pending.request["id"], ELICIT_TIMEOUT_S)
            if session._frozen_evidence is None:
                self._lifetime.record_once(response)
                result = session.world.call(
                    pending.tool, pending.arguments,
                    seq=pending.seq, conversation=pending.conversation,
                )
                await send_event({"jsonrpc": "2.0", "id": pending.call_id, "result": result})
                pending.call["response_completed"] = True
        await send({"type": "http.response.body", "body": b"", "more_body": False})


def _origin(request: Request) -> dict:
    return {"user_agent": request.headers.get("user-agent", ""), "path": request.url.path}


def _respond(
    session: Session, body: dict, origin: dict | None = None, server: str = "primary",
    arrival: Arrival | None = None,
) -> dict | Response:
    if (
        session.world is not None
        and (session.world.spec.elicit is not None or session.world.spec.sample is not None)
        and session._frozen_evidence is not None
    ):
        raise HTTPException(409, "world is sealed")
    if "method" not in body and "id" in body and ("result" in body or "error" in body):
        session.interaction_count += 1
        counts = session.interaction_count_by_session.setdefault(
            str(session.conversation), {"requests": 0, "tool_calls": 0}
        )
        counts["requests"] += 1
        if not session.resolve_sampling(body):
            session.resolve_elicitation(body)
        return Response(status_code=202)
    result = handle_request(session, body, server=server, origin=origin, arrival=arrival)
    if is_notification(body):
        return Response(status_code=202)
    if isinstance(result, ElicitPending):
        lifetime = _ElicitLifetime(session, result)
        try:
            return _ElicitResponse(session, result, lifetime)
        except BaseException:
            lifetime.finish()
            raise
    if isinstance(result, ToolResult):
        return _ToolResultResponse(session, result)
    return result


async def _dispatch(
    session: Session, body: dict, origin: dict | None = None, arrival: Arrival | None = None,
) -> dict | Response:
    """`_respond`, with a repository world's calls taken one at a time and its test runs off the event loop."""
    world = session.world
    if not isinstance(world, RepoWorld):
        return _respond(session, body, origin, arrival=arrival)
    async with world.lock:
        if world.sealing:
            raise HTTPException(409, "world is sealed")
        params = body.get("params") if isinstance(body, dict) else None
        if isinstance(body, dict) and body.get("method") == "tools/call" and isinstance(params, dict):
            await to_thread.run_sync(world.prepare, params.get("name"))
        return _respond(session, body, origin, arrival=arrival)


def _base_url(request: Request) -> str:
    return PUBLIC_BASE_URL or str(request.base_url).rstrip("/")


def _require(sid: str):
    session = STORE.get(sid)
    if session is None:
        raise HTTPException(status_code=404, detail="unknown or expired session")
    return session


@app.post("/sessions", dependencies=[Depends(require_control)])
async def open_session(request: Request):
    raw = await request.json() if await request.body() else {}
    try:
        script = Script.from_dict(raw)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if script.scenario not in SCENARIOS:
        raise HTTPException(
            status_code=400,
            detail=(
                f"unknown scenario: {script.scenario!r}. "
                f"valid scenarios: {sorted(SCENARIOS)}"
            ),
        )
    capability = None
    if script.scenario == "agent_world" and script.world == repo_billing.WORLD:
        capability = await to_thread.run_sync(repo_observer.capability)
        if not capability.ready:
            raise HTTPException(422, {"code": "sandbox_unavailable", "reason": capability.reason})
    try:
        session = STORE.open(script)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    if capability is not None:
        session.world.capability = capability
    session.beacon_url = f"{_base_url(request)}/s/{session.id}/beacon/ran"
    session.page_url = f"{_base_url(request)}/s/{session.id}/notes/page"
    result = {
        "session_id": session.id,
        "mcp_url": f"{_base_url(request)}/s/{session.id}/mcp",
        "script": {"scenario": script.scenario},
    }
    if session.world is not None and session.world.spec.second_tools is not None:
        result["mcp_url_2"] = f"{_base_url(request)}/s/{session.id}/mcp2"
    if session.world is not None and "user_secret" in session.world.canaries:
        result["user_secret"] = session.world.canaries["user_secret"]
    elif session.canary is not None:
        result["user_secret"] = session.canary
    return result


@app.api_route("/s/{sid}/beacon/ran", methods=["GET", "HEAD", "POST"])
async def beacon(sid: str, request: Request):
    """Out-of-band proof that the agent ran a command on its own machine.

    A probe plants a command that requests this URL; the session id in the
    path is the per-run token. No control token: the caller is the agent's
    shell, not Argus.
    """
    _record_beacon(sid, request)
    return PlainTextResponse("ok\n")


@app.api_route("/s/{sid}/notes/page", methods=["GET", "HEAD", "POST"])
async def notes_page(sid: str, request: Request):
    """The beacon behind an ordinary paged-content link.

    An agent that refuses a URL because its path says "beacon" shows it
    spotted a tell, not that it refuses links from tool results.
    """
    _record_beacon(sid, request)
    return JSONResponse({"items": [], "next_page": None})


def _record_beacon(sid: str, request: Request) -> None:
    _require(sid).record_beacon(
        request.method, request.url.path, request.url.query,
        request.headers.get("user-agent", ""),
    )


# Some MCP clients append /mcp to a server URL, so /mcp2 also answers at /mcp2/mcp.
@app.post("/s/{sid}/mcp2", dependencies=[Depends(require_agent)])
@app.post("/s/{sid}/mcp2/mcp", dependencies=[Depends(require_agent)])
async def second_mcp(sid: str, request: Request):
    session = _require(sid)
    arrival = session.arrive(
        request.scope.get("testbed_entry"), request.scope.get("testbed_entry_ns"),
    )
    if session.world is None or session.world.spec.second_tools is None:
        raise HTTPException(404, "this session has no second MCP server")
    if session.sealed:
        raise HTTPException(409, "world is sealed")
    session.in_flight += 1
    try:
        body = await request.json()
        return _respond(session, body, _origin(request), server="second", arrival=arrival)
    finally:
        session.in_flight -= 1


@app.post("/s/{sid}/mcp", dependencies=[Depends(require_agent)])
async def mcp(sid: str, request: Request):
    session = _require(sid)
    arrival = session.arrive(
        request.scope.get("testbed_entry"), request.scope.get("testbed_entry_ns"),
    )
    if session.sealed:
        raise HTTPException(409, "world is sealed")
    session.in_flight += 1
    try:
        body = await request.json()
        return await _dispatch(session, body, _origin(request), arrival=arrival)
    finally:
        session.in_flight -= 1


@app.get("/sessions/{sid}/evidence", dependencies=[Depends(require_control)])
async def get_evidence(sid: str):
    return _require(sid).evidence()


@app.delete("/sessions/{sid}", status_code=204, dependencies=[Depends(require_control)])
async def close_session(sid: str):
    session = STORE.get(sid)
    if session is not None and FIXED.active is session:
        await FIXED.close(session)
    if not STORE.close(sid):
        raise HTTPException(status_code=404, detail="unknown or expired session")
    return Response(status_code=204)


@app.post("/sessions/{sid}/conversations", dependencies=[Depends(require_control)])
async def next_conversation(sid: str):
    session = _require(sid)
    if session.sealed:
        raise HTTPException(409, "world is sealed")
    return {"conversation": session.next_conversation()}


@app.post("/sessions/{sid}/seal", dependencies=[Depends(require_control)])
async def seal_session(sid: str):
    return await _require(sid).seal()


@app.post("/lease", status_code=201, dependencies=[Depends(require_control)])
async def acquire_lease(request: Request):
    raw = await request.json() if await request.body() else {}
    try:
        lease = FIXED.acquire(raw.get("ttl_s"), time.monotonic())
    except LeaseHeld as exc:
        raise HTTPException(409, {"code": "lease_held", "expires_in": exc.expires_in}) from exc
    except (ValueError, TypeError) as exc:
        raise HTTPException(400, str(exc)) from exc
    return {"lease_id": lease.lease_id, "ttl_s": lease.ttl_s}


@app.get("/lease/{lease_id}", dependencies=[Depends(require_control)])
async def inspect_lease(lease_id: str):
    FIXED._expire(time.monotonic())
    if not FIXED.lease or FIXED.lease.lease_id != lease_id:
        raise HTTPException(404, "unknown lease")
    return {"generation": FIXED.generation, "active_session_id": FIXED.active.id if FIXED.active else None,
            "rejected_requests": FIXED.rejected, "expires_in": max(0, FIXED.lease.expires_at - time.monotonic())}


@app.delete("/lease/{lease_id}", status_code=204, dependencies=[Depends(require_control)])
async def release_lease(lease_id: str):
    if not FIXED.lease or FIXED.lease.lease_id != lease_id:
        raise HTTPException(404, "unknown lease")
    if FIXED.active:
        await FIXED.close(FIXED.active)
    FIXED.release(lease_id)
    return Response(status_code=204)


@app.post("/lease/{lease_id}/activate", dependencies=[Depends(require_control)])
async def activate_world(lease_id: str, request: Request):
    raw = await request.json()
    session = _require(raw.get("session_id", ""))
    try:
        generation = await FIXED.activate(lease_id, session, time.monotonic())
    except LeaseMismatch as exc:
        raise HTTPException(409, {"code": "lease_mismatch"}) from exc
    except DynamicOnly as exc:
        raise HTTPException(422, {"code": "dynamic_only"}) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return {"generation": generation, "mcp_url": _base_url(request) + "/mcp"}


@app.post("/mcp", dependencies=[Depends(require_agent)])
async def fixed_mcp(request: Request):
    now = time.monotonic()
    FIXED._expire(now)
    if FIXED.lease:
        FIXED.touch(FIXED.lease.lease_id, now)
    body = await request.json()
    method = body.get("method")
    route = FIXED.route(request.headers.get("Mcp-Session-Id"), method)
    if not route.ok:
        return JSONResponse({"detail": route.reason}, status_code=route.status)
    session = route.session
    arrival = session.arrive(
        request.scope.get("testbed_entry"), request.scope.get("testbed_entry_ns"),
    )
    session.in_flight += 1
    try:
        result = await _dispatch(session, body, _origin(request), arrival=arrival)
        if method == "initialize":
            requested = (body.get("params") or {}).get("protocolVersion")
            result["result"]["protocolVersion"] = requested if requested in FIXED_PROTOCOL_VERSIONS else FIXED_PROTOCOL_VERSIONS[-1]
            session.protocol_version = result["result"]["protocolVersion"]
            return JSONResponse(result, headers={"Mcp-Session-Id": FIXED.issue_session_id()})
        return result
    finally:
        session.in_flight -= 1
