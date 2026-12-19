"""Loopback-only HTTP UI & diagnostic API server for ToolFence Studio."""

from __future__ import annotations

import contextlib
import json
import mimetypes
from collections.abc import Mapping
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from toolfence import __version__
from toolfence.config_auditor import audit_config_payload
from toolfence.ledger import AuditLedger
from toolfence.lockfile import build_lockfile, verify_against_lock
from toolfence.poisoning import scan_tool_collection
from toolfence.policy_firewall import (
    DEFAULT_POLICY,
    evaluate_tool_call,
    resolve_rule_output_limits,
    scrub_and_compact_output,
)
from toolfence.proxy_server import (
    LAZY_META_TOOLS,
    compute_token_savings,
    search_tool_catalog,
)

MAX_POST_BYTES = 2 * 1024 * 1024  # 2 MiB hard request body limit
LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})
RUNTIME_CONFIG_JS = "window.__TOOLFENCE_LIVE__ = true;\n"

_MIME_OVERRIDES: dict[str, str] = {
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
}

mimetypes.add_type("application/javascript; charset=utf-8", ".js")
mimetypes.add_type("application/javascript; charset=utf-8", ".mjs")


def _default_web_ui_dir() -> Path:
    return Path(__file__).resolve().parent / "web_ui"


def _to_plain(item: Any) -> Any:
    if hasattr(item, "to_dict") and callable(item.to_dict):
        return item.to_dict()
    if isinstance(item, list):
        return [_to_plain(x) for x in item]
    if isinstance(item, Mapping):
        return {str(k): _to_plain(v) for k, v in item.items()}
    return item


def _content_type_for(file_path: Path) -> str:
    ext = file_path.suffix.lower()
    if ext in _MIME_OVERRIDES:
        return _MIME_OVERRIDES[ext]
    guessed, _ = mimetypes.guess_type(str(file_path))
    return guessed or "application/octet-stream"


def _normalize_servers_tools(body: Mapping[str, Any]) -> dict[str, list[dict[str, Any]]]:
    raw = body.get("servers_tools")
    if not isinstance(raw, Mapping):
        raw = body.get("servers")
    if not isinstance(raw, Mapping):
        tools_list = body.get("tools")
        raw = {"default": tools_list} if isinstance(tools_list, list) else {}

    out: dict[str, list[dict[str, Any]]] = {}
    for srv_name, tools in raw.items():
        if isinstance(tools, list):
            out[str(srv_name)] = [dict(t) for t in tools if isinstance(t, Mapping)]
    return out


def _normalize_instructions(body: Mapping[str, Any]) -> dict[str, str] | None:
    raw = body.get("instructions_by_server")
    if not isinstance(raw, Mapping):
        return None
    return {str(k): str(v) for k, v in raw.items() if isinstance(v, str)}


class ToolFenceHttpServer(ThreadingHTTPServer):
    """ThreadingHTTPServer holding ToolFence UI directory and ledger/workspace paths."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        web_ui_dir: Path,
        ledger_path: Path | None = None,
        workspace_root: Path | None = None,
    ) -> None:
        self.web_ui_dir = web_ui_dir.resolve()
        self.ledger_path = ledger_path
        self.workspace_root = workspace_root
        super().__init__(server_address, ToolFenceRequestHandler)


class ToolFenceRequestHandler(BaseHTTPRequestHandler):
    """Static asset and local JSON API handler for ToolFence Studio."""

    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:
        # Keep stdout/stderr quiet during automated checks unless subclassed.
        return

    def _send_bytes(
        self,
        status: HTTPStatus,
        body: bytes,
        content_type: str,
        *,
        no_store: bool = False,
    ) -> None:
        self.send_response(status.value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if no_store:
            self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_json(self, status: HTTPStatus, payload: Any) -> None:
        encoded = json.dumps(_to_plain(payload), ensure_ascii=False).encode("utf-8")
        self._send_bytes(
            status,
            encoded,
            "application/json; charset=utf-8",
            no_store=True,
        )

    def _read_json_body(self) -> dict[str, Any] | None:
        raw_len = self.headers.get("Content-Length")
        if raw_len is None:
            self._send_json(
                HTTPStatus.LENGTH_REQUIRED,
                {"error": "Content-Length header is required."},
            )
            return None
        try:
            length = int(raw_len.strip())
        except ValueError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid Content-Length header."})
            return None
        if length < 0:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Negative Content-Length header."})
            return None
        if length > MAX_POST_BYTES:
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": f"Request body exceeds {MAX_POST_BYTES} byte limit."},
            )
            return None

        raw_bytes = self.rfile.read(length)
        if len(raw_bytes) > MAX_POST_BYTES:
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": f"Request body exceeds {MAX_POST_BYTES} byte limit."},
            )
            return None

        if not raw_bytes.strip():
            return {}
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": f"Invalid JSON body: {exc}"})
            return None
        if not isinstance(parsed, Mapping):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "JSON body must be an object."})
            return None
        return {str(k): v for k, v in parsed.items()}

    def _server_cfg(self) -> ToolFenceHttpServer:
        if not isinstance(self.server, ToolFenceHttpServer):
            raise TypeError("Unexpected HTTP server type")
        return self.server

    def do_GET(self) -> None:
        split = urlsplit(self.path)
        req_path = unquote(split.path)

        if req_path == "/runtime-config.js":
            self._send_bytes(
                HTTPStatus.OK,
                RUNTIME_CONFIG_JS.encode("utf-8"),
                "application/javascript; charset=utf-8",
                no_store=True,
            )
            return

        if req_path == "/api/health":
            self._send_json(
                HTTPStatus.OK,
                {
                    "status": "ok",
                    "service": "toolfence-mcp",
                    "version": __version__,
                    "live": True,
                },
            )
            return

        if req_path == "/api/ledger":
            self._handle_get_ledger(split.query)
            return

        if req_path.startswith("/api/"):
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown API endpoint: {req_path}"})
            return

        self._serve_static(req_path)

    def _serve_static(self, req_path: str) -> None:
        srv = self._server_cfg()
        rel = "index.html" if req_path in {"", "/"} else req_path.lstrip("/")
        if "\x00" in rel or ".." in Path(rel).parts:
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden path."})
            return

        target = (srv.web_ui_dir / rel).resolve(strict=False)
        if not target.is_relative_to(srv.web_ui_dir):
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Path escapes web_ui directory."})
            return
        if target.is_dir():
            target = (target / "index.html").resolve(strict=False)
        if not target.exists() or not target.is_file():
            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Asset not found: {req_path}"})
            return

        content = target.read_bytes()
        self._send_bytes(HTTPStatus.OK, content, _content_type_for(target))

    def _handle_get_ledger(self, query_string: str) -> None:
        srv = self._server_cfg()
        params = parse_qs(query_string)
        raw_limit = params.get("limit", ["50"])[0]
        try:
            limit = max(1, min(int(raw_limit), 500))
        except ValueError:
            limit = 50
        server_filter = params.get("server_name", [""])[0] or None
        decision_filter = params.get("decision", [""])[0] or None

        db_path = srv.ledger_path
        if db_path is None or not db_path.exists():
            self._send_json(
                HTTPStatus.OK,
                {
                    "configured": db_path is not None,
                    "exists": False,
                    "chain": {"valid": True, "count": 0},
                    "events": [],
                },
            )
            return

        ledger = AuditLedger(db_path)
        try:
            chain = ledger.verify_chain()
            events = ledger.list_events(
                limit=limit,
                server_name=server_filter,
                decision=decision_filter,
            )
        finally:
            if hasattr(ledger, "close"):
                ledger.close()

        self._send_json(
            HTTPStatus.OK,
            {
                "configured": True,
                "exists": True,
                "chain": _to_plain(chain),
                "events": _to_plain(events),
            },
        )

    def do_POST(self) -> None:
        req_path = unquote(urlsplit(self.path).path)
        body = self._read_json_body()
        if body is None:
            return

        try:
            if req_path == "/api/audit-config":
                payload = body.get("payload", body)
                source = str(body.get("source") or "<inline>")
                fmt = body.get("format_hint")
                fmt_hint = str(fmt) if isinstance(fmt, str) and fmt else None
                res = audit_config_payload(payload, source=source, format_hint=fmt_hint)
                self._send_json(HTTPStatus.OK, _to_plain(res))
                return

            if req_path == "/api/scan-tools":
                servers_tools = _normalize_servers_tools(body)
                inst_map = _normalize_instructions(body)
                raw_findings = scan_tool_collection(
                    servers_tools,
                    instructions_by_server=inst_map,
                )
                findings_list = _to_plain(raw_findings) if isinstance(raw_findings, list) else []
                by_severity: dict[str, int] = {}
                for item in findings_list:
                    if isinstance(item, Mapping):
                        sev = str(item.get("severity", "INFO")).upper()
                        by_severity[sev] = by_severity.get(sev, 0) + 1
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "findings": findings_list,
                        "count": len(findings_list),
                        "by_severity": by_severity,
                    },
                )
                return

            if req_path == "/api/lock-diff":
                servers_tools = _normalize_servers_tools(body)
                inst_map = _normalize_instructions(body)
                lock_obj = body.get("lock_data")
                if not isinstance(lock_obj, Mapping):
                    lock_obj = body.get("lock")
                if isinstance(lock_obj, Mapping) and body.get("mode") != "build":
                    verify_res = verify_against_lock(
                        dict(lock_obj),
                        servers_tools,
                        instructions_by_server=inst_map,
                    )
                    self._send_json(HTTPStatus.OK, _to_plain(verify_res))
                    return

                built = build_lockfile(servers_tools, instructions_by_server=inst_map)
                built_plain = _to_plain(built)
                out: dict[str, Any] = {"mode": "build", "lock_data": built_plain}
                if isinstance(built_plain, Mapping):
                    for k, v in built_plain.items():
                        out.setdefault(str(k), v)
                self._send_json(HTTPStatus.OK, out)
                return

            if req_path == "/api/simulate-proxy":
                servers_tools = _normalize_servers_tools(body)
                query = str(body.get("query") or "")
                srv_val = body.get("server")
                srv_filter = str(srv_val) if isinstance(srv_val, str) and srv_val else None
                raw_limit = body.get("limit", 15)
                limit = int(raw_limit) if isinstance(raw_limit, int) else 15

                savings = compute_token_savings(servers_tools)
                search = search_tool_catalog(
                    servers_tools,
                    query=query,
                    server=srv_filter,
                    limit=limit,
                )
                self._send_json(
                    HTTPStatus.OK,
                    {
                        **savings,
                        "search": search,
                        "meta_tools": [t["name"] for t in LAZY_META_TOOLS],
                    },
                )
                return

            if req_path == "/api/eval-firewall":
                srv_name = str(body.get("server_name") or body.get("server") or "default")
                tool_name = str(body.get("tool_name") or body.get("tool") or "")
                if not tool_name:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"error": "eval-firewall requires 'tool_name'."},
                    )
                    return
                raw_args = body.get("arguments")
                arg_map = dict(raw_args) if isinstance(raw_args, Mapping) else {}
                raw_policy = body.get("policy")
                policy_map: dict[str, Any] = (
                    {**DEFAULT_POLICY, **dict(raw_policy)}
                    if isinstance(raw_policy, Mapping)
                    else dict(DEFAULT_POLICY)
                )
                confirmed = bool(body.get("confirmed", False))
                eval_res = evaluate_tool_call(
                    srv_name,
                    tool_name,
                    arg_map,
                    policy=policy_map,
                    workspace_root=self._server_cfg().workspace_root,
                    confirmed=confirmed,
                )
                resp: dict[str, Any] = {"evaluation": eval_res.to_dict()}
                if "sample_output" in body:
                    max_chars, do_redact = resolve_rule_output_limits(
                        srv_name,
                        tool_name,
                        policy_map,
                    )
                    scrubbed, redactions, compacted = scrub_and_compact_output(
                        body["sample_output"],
                        max_output_chars=max_chars,
                        redact_output=do_redact,
                    )
                    resp["scrubbed_output"] = scrubbed
                    resp["redactions"] = redactions
                    resp["compacted"] = compacted
                self._send_json(HTTPStatus.OK, resp)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": f"Unknown API endpoint: {req_path}"})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": str(exc)})


def create_ui_server(
    host: str = "127.0.0.1",
    port: int = 0,
    *,
    web_ui_dir: Path | None = None,
    ledger_path: Path | None = None,
    workspace_root: Path | None = None,
) -> ToolFenceHttpServer:
    """Create a loopback-bound ThreadingHTTPServer for ToolFence Studio."""
    if host not in LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing non-loopback host '{host}'; only 127.0.0.1/localhost permitted."
        )
    resolved_ui = (web_ui_dir or _default_web_ui_dir()).resolve()
    return ToolFenceHttpServer(
        (host, port),
        web_ui_dir=resolved_ui,
        ledger_path=ledger_path,
        workspace_root=workspace_root,
    )


def serve_ui(
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    web_ui_dir: Path | None = None,
    ledger_path: Path | None = None,
    workspace_root: Path | None = None,
) -> int:
    """Run the local ToolFence Studio HTTP server until interrupted."""
    server = create_ui_server(
        host=host,
        port=port,
        web_ui_dir=web_ui_dir,
        ledger_path=ledger_path,
        workspace_root=workspace_root,
    )
    raw_host, bound_port = server.server_address[:2]
    bound_host = (
        raw_host.decode("ascii", "replace")
        if isinstance(raw_host, bytes)
        else str(raw_host)
    )
    print(f"ToolFence Studio listening at http://{bound_host}:{bound_port}", flush=True)
    try:
        with contextlib.suppress(KeyboardInterrupt):
            server.serve_forever()
    finally:
        server.shutdown()
        server.server_close()
    return 0
