"""A small stdio transport for scan-mcp: exact child environment, a byte cap per line, captured stderr.

The SDK's `stdio_client` merges HOME, LOGNAME, PATH, SHELL, TERM and USER into the child's environment and
buffers a stdout line without limit, so it cannot keep the minimal environment or the line cap.
"""
from __future__ import annotations

import json
import os
import signal
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING, Any, AsyncIterator

from argus import target_text

if TYPE_CHECKING:
    from argus.mcp_scan.client import StdioServer

STDERR_KEEP = 4096
# Every stderr line holding a traversal marker is kept apart from the tail, so an early one is not evicted.
TRAV_MARK = b"argus-trav-"
MARKED_LINES_MAX = 200
MARKED_LINE_KEEP = 4096
STOP_WAIT_S = 2.0
_REAP_WAIT_S = 2.0


class StdioProcess:
    def __init__(self, process: Any) -> None:
        self._process = process
        self._stderr = bytearray()
        self._cut_mid_line = False
        self._partial = bytearray()
        self.marked_lines: list[str] = []
        self.line_too_long = False

    @property
    def pid(self) -> int:
        return self._process.pid

    @property
    def returncode(self) -> int | None:
        return self._process.returncode

    @property
    def stderr_tail(self) -> str:
        tail = bytes(self._stderr)
        if self._cut_mid_line:
            # The cut may fall inside a secret or a token's prefix, which no mask or redaction then matches.
            tail = tail.partition(b"\n")[2]
            if not tail:
                return f"(the last line was over {STDERR_KEEP} bytes and is not shown)"
        return tail.decode("utf-8", "replace")

    def _keep_stderr(self, chunk: bytes) -> None:
        self._stderr += chunk
        if len(self._stderr) > STDERR_KEEP:
            self._cut_mid_line = self._stderr[-STDERR_KEEP - 1] != ord("\n")
            del self._stderr[:-STDERR_KEEP]
        self._keep_marked(chunk)

    def _keep_marked(self, chunk: bytes) -> None:
        self._partial += chunk
        *lines, rest = self._partial.split(b"\n")
        # A line still open past the cap keeps its end, so memory stays bounded; a marker cut here is missed.
        self._partial = bytearray(rest[-MARKED_LINE_KEEP:])
        for line in lines:
            self._mark(bytes(line))

    def flush_marked(self) -> None:
        line, self._partial = bytes(self._partial), bytearray()
        self._mark(line)

    def _mark(self, line: bytes) -> None:
        i = line.find(TRAV_MARK)
        if i < 0 or len(self.marked_lines) >= MARKED_LINES_MAX:
            return
        if len(line) > MARKED_LINE_KEEP:
            # Cut around the marker, then drop the partial words at both edges so no secret prefix survives.
            lo = max(0, min(i - MARKED_LINE_KEEP // 2, len(line) - MARKED_LINE_KEEP))
            hi = lo + MARKED_LINE_KEEP
            cut = line[lo:hi]
            if lo:
                cut = cut.split(None, 1)[-1]
            if hi < len(line):
                cut = cut.rsplit(None, 1)[0]
            line = cut
        self.marked_lines.append(line.decode("utf-8", "replace"))


def _signal_group(pgid: int, sig: int) -> bool:
    """True when the group still had a member to signal."""
    try:
        os.killpg(pgid, sig)
        return True
    except (ProcessLookupError, PermissionError):
        return False


@asynccontextmanager
async def stdio_streams(server: StdioServer, *, line_max: int) -> AsyncIterator[tuple[Any, Any, StdioProcess]]:
    """Spawn the server in its own process group and speak newline-delimited JSON-RPC over its pipes."""
    import subprocess

    import anyio
    import mcp_types
    from mcp.shared.message import SessionMessage

    process = await anyio.open_process(
        list(server.argv), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env=dict(server.env), cwd=server.cwd, start_new_session=True)
    proc = StdioProcess(process)
    read_send, read_recv = anyio.create_memory_object_stream[Any](0)
    write_send, write_recv = anyio.create_memory_object_stream[Any](0)

    async def read_stdout() -> None:
        buf = bytearray()
        async with read_send:
            try:
                async for chunk in process.stdout:
                    buf += chunk
                    while (i := buf.find(b"\n")) >= 0 and i <= line_max:
                        line = bytes(buf[:i])
                        del buf[: i + 1]
                        if not line.strip():
                            continue
                        try:
                            item: Any = SessionMessage(mcp_types.jsonrpc_message_adapter.validate_json(
                                line, by_name=False))
                        except Exception as exc:  # a non-JSON-RPC line; the session hears of it, as with the SDK
                            item = exc
                            # The strict parse refuses a lone surrogate, which would hide the whole message.
                            try:
                                # Decoded strictly, so nothing else the strict parse refuses gets in.
                                loaded = json.loads(line.decode("utf-8"))
                                if (cleaned := target_text.clean(loaded)) is not loaded:
                                    item = SessionMessage(mcp_types.jsonrpc_message_adapter.validate_python(
                                        cleaned, by_name=False))
                            except Exception:
                                pass
                        await read_send.send(item)
                    if buf.find(b"\n") > line_max or len(buf) > line_max:
                        # Past the cap the session is over: closing the stream fails every waiting request.
                        proc.line_too_long = True
                        return
            except (anyio.ClosedResourceError, anyio.BrokenResourceError):
                pass

    async def read_stderr() -> None:
        try:
            async for chunk in process.stderr:
                proc._keep_stderr(chunk)
        except (anyio.ClosedResourceError, anyio.BrokenResourceError):
            pass

    async def write_stdin() -> None:
        try:
            async with write_recv:
                async for message in write_recv:
                    data = message.message.model_dump_json(by_alias=True, exclude_unset=True) + "\n"
                    await process.stdin.send(data.encode())
        except (anyio.ClosedResourceError, anyio.BrokenResourceError, OSError):
            # The server stopped reading: end the session instead of leaving a request waiting.
            await read_send.aclose()

    try:
        async with anyio.create_task_group() as tg:
            tg.start_soon(read_stdout)
            tg.start_soon(read_stderr)
            tg.start_soon(write_stdin)
            try:
                yield read_recv, write_send, proc
            finally:
                tg.cancel_scope.cancel()
    finally:
        await _stop(process, proc)
        for stream in (read_recv, write_send):
            stream.close()


async def _stop(process: Any, proc: StdioProcess | None = None) -> None:
    """Close stdin, wait, SIGTERM the process group, wait, SIGKILL; shielded so a cancelled scan still stops it."""
    import anyio

    with anyio.CancelScope(shield=True):
        if process.returncode is None:
            try:
                await process.stdin.aclose()
            except Exception:
                pass
            with anyio.move_on_after(STOP_WAIT_S):
                await process.wait()
        # Signal the group even when the leader has exited: children it started may remain.
        if _signal_group(process.pid, signal.SIGTERM):
            with anyio.move_on_after(STOP_WAIT_S):
                await process.wait()
            _signal_group(process.pid, signal.SIGKILL)
        with anyio.move_on_after(_REAP_WAIT_S):
            await process.wait()
            # Read the pipes to their end so asyncio closes the subprocess transport now, not at garbage collection.
            for stream in (process.stdout, process.stderr):
                try:
                    while chunk := await stream.receive():
                        if proc is not None and stream is process.stderr:
                            proc._keep_marked(chunk)
                except (anyio.EndOfStream, anyio.ClosedResourceError, anyio.BrokenResourceError):
                    pass
            await process.aclose()
        if proc is not None:
            proc.flush_marked()
