"""Built-in 5-tool MCP diagnostics stdio server for Claude Code and MCP clients."""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, TextIO

from toolfence.config_auditor import (
    audit_config_file,
    audit_config_payload,
    audit_directory,
)
from toolfence.jsonrpc import (
    JsonRpcProtocolError,
    configure_stdio_utf8,
    jsonrpc_error,
    jsonrpc_result,
    read_jsonrpc_line,
    write_jsonrpc_message,
)
from toolfence.ledger import AuditLedger
from toolfence.lockfile import load_lockfile, verify_against_lock
from toolfence.poisoning import scan_text_poisoning, scan_tool_collection, scan_tool_schema
from toolfence.policy_firewall import (
    DEFAULT_POLICY,
    evaluate_tool_call,
    load_policy,
    resolve_rule_output_limits,
    scrub_and_compact_output,
)
from toolfence.proxy_server import compute_token_savings

FACADE_TOOLS: list[dict[str, Any]] = [
    {
        "name": "audit_mcp_config",
        "description": (
            "Statically audit an MCP/Claude/VS Code config file, directory, or inline payload "
            "for shell wrappers, credential exposure, unsafe permission flags, and SSRF endpoints."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Config file or directory path."},
                "payload": {
                    "description": "Inline JSON object or raw config string to audit.",
                },
                "source": {"type": "string", "default": "<inline>"},
                "format_hint": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_mcp_lock",
        "description": (
            "Verify candidate server tool schemas and instructions against mcp-lock.json "
            "to detect post-approval rug-pull diffs and estimate lazy-proxy token savings."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "lock_path": {"type": "string", "default": "mcp-lock.json"},
                "lock_data": {"type": "object"},
                "servers_tools": {
                    "type": "object",
                    "description": "Mapping of server_name -> list of tool schema definitions.",
                },
                "instructions_by_server": {
                    "type": "object",
                    "description": "Optional mapping of server_name -> server instructions string.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "inspect_tool_poisoning",
        "description": (
            "Scan tool schemas, server instructions, or raw text for OWASP MCP03 poisoning, "
            "invisible Unicode tags, covert exfiltration directives, and cross-server shadowing."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "servers_tools": {"type": "object"},
                "instructions_by_server": {"type": "object"},
                "server_name": {"type": "string"},
                "tool": {"type": "object"},
                "server_instructions": {"type": "string"},
                "text": {"type": "string"},
                "source": {"type": "string"},
                "path": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_audit_ledger",
        "description": (
            "Verify cryptographic SHA-256 hash chain integrity of the ToolFence SQLite WAL "
            "audit ledger and inspect recent security events."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "ledger_path": {"type": "string", "default": ".toolfence/audit.db"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 200, "default": 25},
                "server_name": {"type": "string"},
                "decision": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "test_firewall_rule",
        "description": (
            "Dry-run a tool call and optional sample output against declarative ToolFence "
            "firewall rules, workspace path confinement, SSRF guards, and secret scrubbing."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["server_name", "tool_name"],
            "properties": {
                "server_name": {"type": "string"},
                "tool_name": {"type": "string"},
                "arguments": {"type": "object", "default": {}},
                "policy": {"type": "object"},
                "policy_path": {"type": "string"},
                "confirmed": {"type": "boolean", "default": False},
                "sample_output": {},
            },
            "additionalProperties": False,
        },
    },
]


def _to_plain_dict(obj: Any) -> dict[str, Any]:
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        res = obj.to_dict()
        if isinstance(res, dict):
            return res
    if isinstance(obj, Mapping):
        return {str(k): v for k, v in obj.items()}
    return {"value": obj}


def _resolve_safe_path(raw_path: str, workspace_root: Path | None) -> Path:
    if "\x00" in raw_path:
        raise ValueError("Null byte not allowed in path.")
    candidate = Path(raw_path)
    if workspace_root is not None:
        ws_resolved = workspace_root.resolve(strict=False)
        joined = candidate if candidate.is_absolute() else (ws_resolved / candidate)
        resolved = joined.resolve(strict=False)
        if not resolved.is_relative_to(ws_resolved):
            raise ValueError(f"Path '{raw_path}' escapes configured workspace root.")
        return resolved
    base = candidate if candidate.is_absolute() else (Path.cwd() / candidate)
    return base.resolve(strict=False)


def call_facade_tool(
    name: str,
    arguments: Mapping[str, Any] | None = None,
    *,
    workspace_root: Path | None = None,
) -> dict[str, Any]:
    """Execute one of the 5 ToolFence diagnostic MCP facade tools deterministically."""
    args = dict(arguments) if isinstance(arguments, Mapping) else {}

    if name == "audit_mcp_config":
        if "payload" in args and args["payload"] is not None:
            source = str(args.get("source", "<inline>"))
            fmt = args.get("format_hint")
            fmt_hint = str(fmt) if isinstance(fmt, str) and fmt else None
            raw_res = audit_config_payload(args["payload"], source=source, format_hint=fmt_hint)
            return _to_plain_dict(raw_res)

        raw_path = str(args.get("path") or ".")
        target = _resolve_safe_path(raw_path, workspace_root)
        if not target.exists():
            return {"ok": False, "error": f"Path not found: {target}", "findings": []}
        if target.is_dir():
            return _to_plain_dict(audit_directory(target))
        return _to_plain_dict(audit_config_file(target, workspace_root=workspace_root))

    if name == "verify_mcp_lock":
        raw_lock = args.get("lock_data")
        if isinstance(raw_lock, Mapping):
            lock_data: dict[str, Any] = dict(raw_lock)
        else:
            lock_file = _resolve_safe_path(
                str(args.get("lock_path") or "mcp-lock.json"),
                workspace_root,
            )
            if not lock_file.exists():
                return {
                    "verified": False,
                    "error": f"Lockfile not found: {lock_file}",
                    "changes": [],
                }
            loaded_lock = load_lockfile(lock_file)
            lock_data = dict(loaded_lock) if isinstance(loaded_lock, Mapping) else {}

        servers_tools = args.get("servers_tools")
        if not isinstance(servers_tools, Mapping):
            return {
                "verified": False,
                "error": "verify_mcp_lock requires 'servers_tools' mapping.",
                "changes": [],
            }

        raw_inst = args.get("instructions_by_server")
        inst_map = (
            {str(k): str(v) for k, v in raw_inst.items()}
            if isinstance(raw_inst, Mapping)
            else None
        )
        raw_verify = verify_against_lock(
            lock_data,
            servers_tools,
            instructions_by_server=inst_map,
        )
        out = _to_plain_dict(raw_verify)
        out["token_savings"] = compute_token_savings(servers_tools)
        return out

    if name == "inspect_tool_poisoning":
        findings_raw: Any
        if isinstance(args.get("servers_tools"), Mapping):
            raw_inst = args.get("instructions_by_server")
            inst_map = (
                {str(k): str(v) for k, v in raw_inst.items()}
                if isinstance(raw_inst, Mapping)
                else None
            )
            findings_raw = scan_tool_collection(
                args["servers_tools"],
                instructions_by_server=inst_map,
            )
        elif isinstance(args.get("tool"), Mapping):
            srv = str(args.get("server_name") or "default")
            inst = str(args.get("server_instructions") or "")
            findings_raw = scan_tool_schema(srv, args["tool"], server_instructions=inst)
        elif isinstance(args.get("text"), str):
            src = str(args.get("source") or "inline")
            pth = str(args.get("path") or "<inline>")
            findings_raw = scan_text_poisoning(args["text"], source=src, path=pth)
        else:
            return {
                "error": "Provide 'servers_tools', 'tool', or 'text' to inspect_tool_poisoning.",
                "findings": [],
                "count": 0,
            }

        findings = (
            [_to_plain_dict(item) for item in findings_raw]
            if isinstance(findings_raw, list)
            else []
        )
        return {"findings": findings, "count": len(findings)}

    if name == "verify_audit_ledger":
        raw_db = str(args.get("ledger_path") or ".toolfence/audit.db")
        db_path = _resolve_safe_path(raw_db, workspace_root)
        if not db_path.exists():
            return {
                "exists": False,
                "ledger_path": str(db_path),
                "chain": {"valid": True, "count": 0},
                "events": [],
            }
        raw_limit = args.get("limit", 25)
        limit = max(1, min(int(raw_limit) if isinstance(raw_limit, int) else 25, 200))
        srv_filter = args.get("server_name")
        dec_filter = args.get("decision")

        ledger = AuditLedger(db_path)
        try:
            chain_raw = ledger.verify_chain()
            events_raw = ledger.list_events(
                limit=limit,
                server_name=str(srv_filter) if isinstance(srv_filter, str) and srv_filter else None,
                decision=str(dec_filter) if isinstance(dec_filter, str) and dec_filter else None,
            )
        finally:
            if hasattr(ledger, "close"):
                ledger.close()

        events = [_to_plain_dict(ev) for ev in events_raw] if isinstance(events_raw, list) else []
        return {
            "exists": True,
            "ledger_path": str(db_path),
            "chain": _to_plain_dict(chain_raw),
            "events": events,
        }

    if name == "test_firewall_rule":
        srv_name = str(args.get("server_name", ""))
        tool_name = str(args.get("tool_name", ""))
        if not srv_name or not tool_name:
            raise ValueError("test_firewall_rule requires 'server_name' and 'tool_name'.")
        call_args = args.get("arguments")
        arg_map = dict(call_args) if isinstance(call_args, Mapping) else {}
        confirmed = bool(args.get("confirmed", False))

        raw_policy = args.get("policy")
        if isinstance(raw_policy, Mapping):
            policy_dict: dict[str, Any] = {**DEFAULT_POLICY, **dict(raw_policy)}
        elif isinstance(args.get("policy_path"), str) and args["policy_path"]:
            p_path = _resolve_safe_path(str(args["policy_path"]), workspace_root)
            policy_dict = load_policy(p_path)
        else:
            policy_dict = load_policy(None)

        evaluation = evaluate_tool_call(
            srv_name,
            tool_name,
            arg_map,
            policy=policy_dict,
            workspace_root=workspace_root,
            confirmed=confirmed,
        )
        result: dict[str, Any] = {"evaluation": evaluation.to_dict()}
        if "sample_output" in args:
            max_chars, do_redact = resolve_rule_output_limits(srv_name, tool_name, policy_dict)
            scrubbed, redactions, compacted = scrub_and_compact_output(
                args["sample_output"],
                max_output_chars=max_chars,
                redact_output=do_redact,
            )
            result["scrubbed_output"] = scrubbed
            result["redactions"] = redactions
            result["compacted"] = compacted
        return result

    raise ValueError(f"Unknown facade tool: {name}")


def serve_mcp_stdio(
    workspace_root: Path | None = None,
    *,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    """Serve the 5 deterministic ToolFence diagnostic tools over stdio JSON-RPC 2.0."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    if stdin is None and stdout is None:
        configure_stdio_utf8()

    while True:
        try:
            msg = read_jsonrpc_line(in_stream)
        except JsonRpcProtocolError as exc:
            write_jsonrpc_message(out_stream, jsonrpc_error(None, -32700, str(exc)))
            continue

        if msg is None:
            break

        method = msg.get("method")
        req_id = msg.get("id")
        is_notification = "id" not in msg or req_id is None

        if method == "notifications/initialized" or (is_notification and isinstance(method, str)):
            continue
        if not isinstance(method, str):
            write_jsonrpc_message(
                out_stream,
                jsonrpc_error(req_id, -32600, "Invalid Request: missing method"),
            )
            continue

        if method == "initialize":
            write_jsonrpc_message(
                out_stream,
                jsonrpc_result(
                    req_id,
                    {
                        "protocolVersion": "2024-11-05",
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "toolfence-mcp", "version": "0.1.0"},
                        "instructions": (
                            "ToolFence diagnostic MCP server for config auditing, lockfile "
                            "verification, poisoning inspection, ledger verification, "
                            "and firewall tests."
                        ),
                    },
                ),
            )
        elif method == "ping":
            write_jsonrpc_message(out_stream, jsonrpc_result(req_id, {}))
        elif method == "tools/list":
            write_jsonrpc_message(out_stream, jsonrpc_result(req_id, {"tools": FACADE_TOOLS}))
        elif method == "tools/call":
            params = msg.get("params")
            if not isinstance(params, Mapping):
                write_jsonrpc_message(
                    out_stream,
                    jsonrpc_error(req_id, -32602, "Invalid params for tools/call"),
                )
                continue
            tool_name = params.get("name")
            raw_args = params.get("arguments")
            if not isinstance(tool_name, str) or not tool_name:
                write_jsonrpc_message(
                    out_stream,
                    jsonrpc_error(req_id, -32602, "Missing tool name"),
                )
                continue
            known_names = {t["name"] for t in FACADE_TOOLS}
            if tool_name not in known_names:
                write_jsonrpc_message(
                    out_stream,
                    jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}"),
                )
                continue
            try:
                payload = call_facade_tool(
                    tool_name,
                    raw_args if isinstance(raw_args, Mapping) else {},
                    workspace_root=workspace_root,
                )
                result = {
                    "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                    "structuredContent": payload,
                    "isError": False,
                }
            except Exception as exc:
                err_payload = {"error": str(exc)}
                result = {
                    "content": [
                        {"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}
                    ],
                    "structuredContent": err_payload,
                    "isError": True,
                }
            write_jsonrpc_message(out_stream, jsonrpc_result(req_id, result))
        else:
            write_jsonrpc_message(
                out_stream,
                jsonrpc_error(req_id, -32601, f"Method not found: {method}"),
            )

    return 0
