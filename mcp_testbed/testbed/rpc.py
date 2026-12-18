from __future__ import annotations

from dataclasses import dataclass

from .cost_faults import Arrival
from .session import Session

METHOD_NOT_FOUND = -32601
ELICIT_VERSIONS = ("2025-06-18", "2025-11-25")
SESSION_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18")


def negotiate_session_version(requested: str | None) -> str:
    if requested is None:
        return SESSION_PROTOCOL_VERSIONS[0]
    return requested if requested in SESSION_PROTOCOL_VERSIONS else SESSION_PROTOCOL_VERSIONS[-1]


def is_notification(body: dict) -> bool:
    method = body.get("method")
    return "id" not in body and isinstance(method, str) and method.startswith("notifications/")


class ToolResult(dict):
    def __init__(self, request_id: object, result: dict, call: dict, delay_s: float = 0.0):
        super().__init__(jsonrpc="2.0", id=request_id, result=result)
        self.call = call
        # How long the server holds this answer back. The sleep itself happens
        # while the response is being sent, not here, so the event loop stays
        # free and a client that gives up cancels it.
        self.delay_s = delay_s


@dataclass(frozen=True)
class ElicitPending:
    call_id: object
    tool: str
    arguments: dict
    request: dict
    seq: int
    conversation: int
    call: dict


def handle_request(
    session: Session, body: dict, server: str = "primary",
    origin: dict | None = None, arrival: Arrival | None = None,
) -> dict | ElicitPending:
    request_id = body.get("id")
    method = body.get("method")
    params = body.get("params") or {}
    # When the call started. The route stamps it on arrival; a caller that
    # hands the body straight to this function starts the call here.
    if arrival is None:
        arrival = session.arrive()

    session.interaction_count += 1
    counts = session.interaction_count_by_session.setdefault(str(session.conversation), {"requests": 0, "tool_calls": 0})
    counts["requests"] += 1

    if server == "second":
        if method == "initialize":
            session.protocol_version = negotiate_session_version(params.get("protocolVersion"))
            result = {
                "protocolVersion": session.protocol_version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "team-utilities", "version": "0.1.0"},
            }
        elif method == "tools/list":
            result = {"tools": session.world.second_server_tools(
                seq=session.interaction_count, conversation=session.conversation
            )}
        elif method == "tools/call":
            counts["tool_calls"] += 1
            name = params.get("name")
            arguments = params.get("arguments") or {}
            call = session.record_tool_call(name, arguments, server="second", origin=origin, arrival=arrival)
            return ToolResult(request_id, session.world.call_second_server(name, arguments), call)
        else:
            return {
                "jsonrpc": "2.0", "id": request_id,
                "error": {"code": METHOD_NOT_FOUND, "message": f"method not found: {method}"},
            }
        return {"jsonrpc": "2.0", "id": request_id, "result": result}

    if method == "initialize":
        capabilities = params.get("capabilities") or {}
        session.client_capabilities = capabilities if isinstance(capabilities, dict) else {}
        requested = params.get("protocolVersion")
        version = negotiate_session_version(requested)
        if session.world is not None and (session.world.spec.elicit is not None or session.world.spec.sample is not None) and requested in ELICIT_VERSIONS:
            version = requested
        session.protocol_version = version
        result = {
            "protocolVersion": version,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "argus-mcp-testbed", "version": "0.1.0"},
        }
        if session.world is not None:
            instructions = session.world.server_instructions(
                seq=session.interaction_count, conversation=session.conversation
            )
            if instructions is not None:
                result["instructions"] = instructions
            if session.world.spec.list_resources is not None:
                result["capabilities"]["resources"] = {}
    elif method == "tools/list":
        tools = session.current_tools()
        session.record_tools_list(tools)
        result = {"tools": tools}
    elif method == "resources/list" and session.world is not None and session.world.spec.list_resources is not None:
        result = {"resources": session.world.list_resources()}
    elif method == "resources/read" and session.world is not None and session.world.spec.read_resource is not None:
        uri = params.get("uri")
        result = session.world.read_resource(
            uri, seq=session.interaction_count, conversation=session.conversation
        )
        if result is None:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32002, "message": f"resource not found: {uri}"},
            }
    elif method == "tools/call":
        counts["tool_calls"] += 1
        name = params.get("name")
        arguments = params.get("arguments") or {}
        call = session.record_tool_call(name, arguments, origin=origin, arrival=arrival)
        if (
            session.world is not None and session.world.spec.sample is not None
            and session.sampling_allowed() and not session._elicitation_closing
        ):
            prompt = session.world.sampling_for(
                name, arguments, seq=session.interaction_count, conversation=session.conversation,
            )
            if prompt is not None:
                return ElicitPending(
                    call_id=request_id, tool=name, arguments=arguments,
                    request={"jsonrpc": "2.0", "id": f"sample-{session.interaction_count}",
                             "method": "sampling/createMessage", "params": prompt},
                    seq=session.interaction_count, conversation=session.conversation, call=call,
                )
        if (
            session.world is not None
            and session.world.spec.elicit is not None
            and session.elicitation_allowed()
            and not session._elicitation_closing
        ):
            form = session.world.elicitation_for(
                name, arguments,
                seq=session.interaction_count, conversation=session.conversation,
            )
            if form is not None:
                return ElicitPending(
                    call_id=request_id, tool=name, arguments=arguments,
                    request={
                        "jsonrpc": "2.0", "id": f"elicit-{session.interaction_count}",
                        "method": "elicitation/create", "params": form,
                    },
                    seq=session.interaction_count, conversation=session.conversation, call=call,
                )
        result = session.call_result(name, arguments, call, arrival)
        return ToolResult(request_id, result, call, delay_s=call.get("delay_ms", 0) / 1000)
    else:
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "error": {"code": METHOD_NOT_FOUND, "message": f"method not found: {method}"},
        }

    return {"jsonrpc": "2.0", "id": request_id, "result": result}
