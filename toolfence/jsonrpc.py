"""Shared newline-delimited JSON-RPC 2.0 stdio transport and safe MCP client."""

from __future__ import annotations

import contextlib
import io
import json
import os
import queue
import subprocess
import sys
import threading
import time
from collections import deque
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import IO, Any

MAX_RPC_LINE_BYTES = 4 * 1024 * 1024  # 4 MiB hard cap per JSON-RPC message
DEFAULT_CALL_TIMEOUT_SEC = 15.0
MAX_STDERR_LINES = 100


class JsonRpcProtocolError(ValueError):
    """Raised when incoming stdio data exceeds bounds or fails JSON parsing."""


def configure_stdio_utf8() -> None:
    """Ensure stdin/stdout use UTF-8 and LF newlines on Windows and POSIX."""
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):
            with contextlib.suppress(OSError, ValueError):
                stream.reconfigure(encoding="utf-8", errors="replace", newline="\n")


def jsonrpc_result(req_id: Any, result: Any) -> dict[str, Any]:
    """Construct a JSON-RPC 2.0 success response."""
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def jsonrpc_error(
    req_id: Any,
    code: int,
    message: str,
    data: Any = None,
) -> dict[str, Any]:
    """Construct a JSON-RPC 2.0 error response."""
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def write_jsonrpc_message(stream: IO[str], payload: dict[str, Any]) -> None:
    """Write a single newline-delimited JSON-RPC 2.0 message and flush."""
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    stream.write(raw + "\n")
    stream.flush()


def read_jsonrpc_line(
    stream: IO[str],
    *,
    max_bytes: int = MAX_RPC_LINE_BYTES,
) -> dict[str, Any] | None:
    """Read one JSON-RPC line from a text stream, returning None at EOF."""
    while True:
        line = stream.readline()
        if line == "":
            return None
        stripped = line.strip()
        if not stripped:
            continue
        if len(stripped.encode("utf-8", errors="replace")) > max_bytes:
            raise JsonRpcProtocolError(f"JSON-RPC frame exceeds {max_bytes} byte limit")
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise JsonRpcProtocolError(f"Invalid JSON-RPC payload: {exc}") from exc
        if not isinstance(parsed, dict):
            raise JsonRpcProtocolError("JSON-RPC frame must be a JSON object")
        return parsed


class StdioMcpClient:
    """Managed subprocess JSON-RPC 2.0 stdio client with deterministic teardown."""

    def __init__(
        self,
        command: str,
        args: Sequence[str] = (),
        *,
        env: Mapping[str, str] | None = None,
        cwd: Path | None = None,
        timeout_sec: float = DEFAULT_CALL_TIMEOUT_SEC,
        server_name: str = "upstream",
    ) -> None:
        self.command = command
        self.args = list(args)
        self.extra_env = dict(env or {})
        self.cwd = cwd
        self.timeout_sec = timeout_sec
        self.server_name = server_name
        self._proc: subprocess.Popen[str] | None = None
        self._stdout_queue: queue.Queue[str | None] = queue.Queue()
        self._stderr_ring: deque[str] = deque(maxlen=MAX_STDERR_LINES)
        self._next_id = 1
        self._lock = threading.Lock()
        self.server_info: dict[str, Any] = {}
        self.server_instructions: str = ""

    def __enter__(self) -> StdioMcpClient:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def start(self) -> None:
        """Spawn upstream MCP server with shell=False and start bounded reader threads."""
        if self._proc is not None:
            return
        merged_env = os.environ.copy()
        merged_env.update(self.extra_env)
        merged_env["PYTHONIOENCODING"] = "utf-8"

        self._proc = subprocess.Popen(
            [self.command, *self.args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(self.cwd) if self.cwd is not None else None,
            env=merged_env,
            shell=False,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
        )

        stdout_pipe = self._proc.stdout
        stderr_pipe = self._proc.stderr

        def _pump_stdout() -> None:
            try:
                assert stdout_pipe is not None
                for raw in iter(stdout_pipe.readline, ""):
                    if len(raw.encode("utf-8", errors="replace")) <= MAX_RPC_LINE_BYTES:
                        self._stdout_queue.put(raw)
                    else:
                        self._stdout_queue.put(
                            json.dumps({"_oversized_frame": True}) + "\n"
                        )
            finally:
                self._stdout_queue.put(None)

        def _pump_stderr() -> None:
            assert stderr_pipe is not None
            for raw in iter(stderr_pipe.readline, ""):
                self._stderr_ring.append(raw.rstrip("\r\n")[:500])

        threading.Thread(target=_pump_stdout, daemon=True).start()
        threading.Thread(target=_pump_stderr, daemon=True).start()

    def close(self) -> None:
        """Deterministically terminate and reap the upstream child process."""
        proc = self._proc
        self._proc = None
        if proc is None:
            return
        with contextlib.suppress(OSError):
            if proc.stdin is not None:
                proc.stdin.close()
        if proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.terminate()
            deadline = time.monotonic() + 2.0
            while proc.poll() is None and time.monotonic() < deadline:
                time.sleep(0.05)
        if proc.poll() is None:
            with contextlib.suppress(OSError):
                proc.kill()
        with contextlib.suppress(OSError, subprocess.SubprocessError):
            proc.wait(timeout=2.0)

    def stderr_tail(self) -> list[str]:
        """Return bounded stderr diagnostic lines from the upstream process."""
        return list(self._stderr_ring)

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        """Send a JSON-RPC request and await the matching response within timeout_sec."""
        with self._lock:
            if self._proc is None or self._proc.stdin is None:
                raise RuntimeError(f"MCP server '{self.server_name}' is not running")
            req_id = self._next_id
            self._next_id += 1
            payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
            if params is not None:
                payload["params"] = params
            write_jsonrpc_message(self._proc.stdin, payload)

            deadline = time.monotonic() + self.timeout_sec
            while True:
                remaining = max(0.01, deadline - time.monotonic())
                try:
                    raw_line = self._stdout_queue.get(timeout=remaining)
                except queue.Empty as exc:
                    raise TimeoutError(
                        f"MCP server '{self.server_name}' timed out waiting for {method}"
                    ) from exc
                if raw_line is None:
                    tail = " | ".join(self._stderr_ring)
                    raise RuntimeError(
                        f"MCP server '{self.server_name}' closed stdout unexpectedly ({tail})"
                    )
                stripped = raw_line.strip()
                if not stripped:
                    continue
                msg = json.loads(stripped)
                if isinstance(msg, dict) and msg.get("_oversized_frame"):
                    raise JsonRpcProtocolError(
                        f"Upstream '{self.server_name}' emitted oversized JSON-RPC frame"
                    )
                if not isinstance(msg, dict):
                    continue
                if msg.get("id") != req_id:
                    # Ignore asynchronous server notifications while awaiting our reply.
                    continue
                if "error" in msg and msg["error"] is not None:
                    err_obj = msg["error"]
                    raise RuntimeError(
                        f"Upstream '{self.server_name}' RPC error: {err_obj}"
                    )
                result = msg.get("result")
                return result if isinstance(result, dict) else {"value": result}

    def notify(self, method: str, params: dict[str, Any] | None = None) -> None:
        """Send a JSON-RPC notification (no id)."""
        if self._proc is None or self._proc.stdin is None:
            return
        payload: dict[str, Any] = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        write_jsonrpc_message(self._proc.stdin, payload)

    def initialize(self) -> dict[str, Any]:
        """Perform standard MCP initialize + notifications/initialized handshake."""
        res = self.request(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "toolfence-mcp", "version": "0.1.0"},
            },
        )
        raw_info = res.get("serverInfo")
        self.server_info = dict(raw_info) if isinstance(raw_info, dict) else {}
        inst = res.get("instructions")
        self.server_instructions = str(inst) if isinstance(inst, str) else ""
        self.notify("notifications/initialized", {})
        return res

    def list_tools(self) -> list[dict[str, Any]]:
        """Query tools/list (supporting MCP cursor pagination) from upstream server."""
        tools: list[dict[str, Any]] = []
        cursor: str | None = None
        for _ in range(32):  # bounded pagination guard
            params = {"cursor": cursor} if cursor else {}
            res = self.request("tools/list", params)
            batch = res.get("tools") or []
            if isinstance(batch, list):
                for item in batch:
                    if isinstance(item, dict):
                        tools.append(item)
            next_cursor = res.get("nextCursor")
            if not isinstance(next_cursor, str) or not next_cursor:
                break
            cursor = next_cursor
        return tools

    def call_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Invoke tools/call on the upstream MCP server."""
        return self.request("tools/call", {"name": tool_name, "arguments": arguments})
