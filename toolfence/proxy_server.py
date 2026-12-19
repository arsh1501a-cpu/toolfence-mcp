"""Progressive-disclosure lazy MCP stdio meta-proxy with schema pinning & firewall."""

from __future__ import annotations

import contextlib
import json
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, TextIO

from toolfence.jsonrpc import (
    DEFAULT_CALL_TIMEOUT_SEC,
    JsonRpcProtocolError,
    StdioMcpClient,
    configure_stdio_utf8,
    jsonrpc_error,
    jsonrpc_result,
    read_jsonrpc_line,
    write_jsonrpc_message,
)
from toolfence.ledger import AuditLedger
from toolfence.lockfile import load_lockfile, verify_against_lock
from toolfence.models import estimate_tokens
from toolfence.poisoning import scan_text_poisoning, scan_tool_collection, scan_tool_schema
from toolfence.policy_firewall import (
    DEFAULT_POLICY,
    evaluate_tool_call,
    load_policy,
    resolve_rule_output_limits,
    scrub_and_compact_output,
)

LAZY_META_TOOLS: list[dict[str, Any]] = [
    {
        "name": "search_tools",
        "description": (
            "Search verified upstream MCP tools by keyword or server name "
            "without loading all tool schemas upfront."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "description": "Keywords matching tool names, descriptions, or parameters.",
                    "default": "",
                },
                "server": {
                    "type": "string",
                    "description": "Optional upstream server name filter.",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 50,
                    "default": 15,
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "describe_tool",
        "description": "Retrieve the full pinned input schema and metadata for one verified tool.",
        "inputSchema": {
            "type": "object",
            "required": ["server", "tool"],
            "properties": {
                "server": {"type": "string", "description": "Upstream server name."},
                "tool": {"type": "string", "description": "Exact tool name."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "invoke_tool",
        "description": (
            "Execute a verified upstream MCP tool through the ToolFence argument firewall "
            "and response scrubber."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["server", "tool"],
            "properties": {
                "server": {"type": "string", "description": "Upstream server name."},
                "tool": {"type": "string", "description": "Exact tool name."},
                "arguments": {
                    "type": "object",
                    "description": "Tool invocation arguments.",
                    "default": {},
                },
                "confirmed": {
                    "type": "boolean",
                    "description": "Explicit user confirmation when policy requires confirm.",
                    "default": False,
                },
            },
            "additionalProperties": False,
        },
    },
]


def _as_dict(item: Any) -> dict[str, Any]:
    if hasattr(item, "to_dict") and callable(item.to_dict):
        raw = item.to_dict()
        if isinstance(raw, dict):
            return raw
    if isinstance(item, Mapping):
        return {str(k): v for k, v in item.items()}
    return {}


def _extract_servers_map(
    servers_config: Mapping[str, Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    inner = servers_config.get("mcpServers")
    source_map: Mapping[str, Any]
    if isinstance(inner, Mapping) and all(isinstance(v, Mapping) for v in inner.values()):
        source_map = inner
    else:
        source_map = servers_config
    out: dict[str, dict[str, Any]] = {}
    for name, cfg in source_map.items():
        if isinstance(cfg, Mapping):
            out[str(name)] = {str(k): v for k, v in cfg.items()}
    return out


def compute_token_savings(
    servers_tools: Mapping[str, Sequence[Mapping[str, Any]]],
) -> dict[str, Any]:
    """Compare upfront schema token footprint against the 3-tool lazy meta-proxy."""
    upfront_tokens = 0
    tool_count = 0
    per_server: dict[str, dict[str, int]] = {}
    for server_name, tools in servers_tools.items():
        srv_tokens = 0
        srv_count = 0
        for tool in tools:
            if not isinstance(tool, Mapping):
                continue
            srv_tokens += estimate_tokens(dict(tool))
            srv_count += 1
        per_server[str(server_name)] = {"tool_count": srv_count, "tokens": srv_tokens}
        upfront_tokens += srv_tokens
        tool_count += srv_count

    lazy_meta_tokens = estimate_tokens(LAZY_META_TOOLS)
    savings_tokens = max(0, upfront_tokens - lazy_meta_tokens)
    savings_percent = (
        round((savings_tokens / upfront_tokens) * 100.0, 1) if upfront_tokens > 0 else 0.0
    )
    return {
        "tool_count": tool_count,
        "server_count": len(per_server),
        "upfront_tokens": upfront_tokens,
        "lazy_meta_tokens": lazy_meta_tokens,
        "savings_tokens": savings_tokens,
        "savings_percent": savings_percent,
        "per_server": per_server,
    }


def search_tool_catalog(
    servers_tools: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    query: str = "",
    server: str | None = None,
    limit: int = 15,
    quarantined_tools: Mapping[tuple[str, str], tuple[str, str]] | None = None,
) -> dict[str, Any]:
    """Rank and filter MCP tool records without exposing quarantined tool descriptions."""
    bounded_limit = max(1, min(int(limit), 50))
    tokens = [tok for tok in re.split(r"[\s_\-.:/]+", query.strip().lower()) if tok]
    q_map = quarantined_tools or {}

    scored: list[tuple[int, str, str, dict[str, Any]]] = []
    total_registered = 0
    total_verified = 0
    quarantined_count = 0

    for srv_name, tools in sorted(servers_tools.items()):
        for tool in tools:
            if not isinstance(tool, Mapping):
                continue
            total_registered += 1
            t_name = str(tool.get("name", ""))
            if not t_name:
                continue
            if (srv_name, t_name) in q_map:
                quarantined_count += 1
                continue
            total_verified += 1

            if server and srv_name != server:
                continue

            desc = str(tool.get("description", ""))
            schema = tool.get("inputSchema")
            props_keys = ""
            required_args: list[str] = []
            if isinstance(schema, Mapping):
                props = schema.get("properties")
                if isinstance(props, Mapping):
                    props_keys = " ".join(str(k) for k in props)
                req = schema.get("required")
                if isinstance(req, list):
                    required_args = [str(r) for r in req]

            score = 0
            if tokens:
                name_l = t_name.lower()
                srv_l = srv_name.lower()
                desc_l = desc.lower()
                props_l = props_keys.lower()
                matched_all = True
                for tok in tokens:
                    tok_score = 0
                    if tok == name_l:
                        tok_score += 20
                    elif tok in name_l:
                        tok_score += 10
                    if tok in srv_l:
                        tok_score += 6
                    if tok in props_l:
                        tok_score += 4
                    if tok in desc_l:
                        tok_score += 3
                    if tok_score == 0:
                        matched_all = False
                        break
                    score += tok_score
                if not matched_all:
                    continue
            else:
                score = 1

            short_desc = desc if len(desc) <= 220 else desc[:217] + "..."
            entry = {
                "server": srv_name,
                "tool": t_name,
                "description": short_desc,
                "required_args": required_args,
                "status": "verified",
            }
            scored.append((score, srv_name, t_name, entry))

    scored.sort(key=lambda item: (-item[0], item[1], item[2]))
    matches = [item[3] for item in scored[:bounded_limit]]
    return {
        "tools": matches,
        "returned_count": len(matches),
        "total_registered": total_registered,
        "total_verified": total_verified,
        "quarantined_count": quarantined_count,
    }


class LazyProxyEngine:
    """Progressive-disclosure lazy MCP proxy with lockfile verification & firewall."""

    def __init__(
        self,
        servers_config: Mapping[str, Mapping[str, Any]],
        *,
        lock_data: Mapping[str, Any] | None = None,
        lock_path: Path | None = None,
        policy: Mapping[str, Any] | None = None,
        policy_path: Path | None = None,
        ledger: Any | None = None,
        ledger_path: Path | None = None,
        workspace_root: Path | None = None,
        strict_pinning: bool = True,
        timeout_sec: float = DEFAULT_CALL_TIMEOUT_SEC,
    ) -> None:
        self.servers_config = _extract_servers_map(servers_config)
        self.lock_path = lock_path
        if lock_data is not None:
            self.lock_data: dict[str, Any] | None = dict(lock_data)
        elif lock_path is not None and lock_path.exists():
            loaded_lock = load_lockfile(lock_path)
            self.lock_data = dict(loaded_lock) if isinstance(loaded_lock, Mapping) else None
        else:
            self.lock_data = None

        if policy is not None:
            self.policy: dict[str, Any] = {**DEFAULT_POLICY, **dict(policy)}
        else:
            self.policy = load_policy(policy_path)

        self._owns_ledger = False
        if ledger is not None:
            self.ledger: Any | None = ledger
        elif ledger_path is not None:
            self.ledger = AuditLedger(ledger_path)
            self._owns_ledger = True
        else:
            self.ledger = None

        self.workspace_root = workspace_root
        self.strict_pinning = strict_pinning
        self.timeout_sec = timeout_sec

        self._started = False
        self._clients: dict[str, StdioMcpClient] = {}
        self._servers_tools: dict[str, list[dict[str, Any]]] = {}
        self._instructions_by_server: dict[str, str] = {}
        self._tool_index: dict[tuple[str, str], dict[str, Any]] = {}
        self._quarantined_tools: dict[tuple[str, str], tuple[str, str]] = {}
        self._server_errors: dict[str, str] = {}
        self._lock_verification: dict[str, Any] = {}
        self._poisoning_findings: list[dict[str, Any]] = []

    def __enter__(self) -> LazyProxyEngine:
        self.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.close()

    def _record_audit(
        self,
        *,
        event_type: str,
        server_name: str,
        tool_name: str,
        decision: str,
        reason_code: str,
        payload: Any = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        if self.ledger is None:
            return
        self.ledger.record(
            event_type=event_type,
            server_name=server_name,
            tool_name=tool_name,
            decision=decision,
            reason_code=reason_code,
            payload=payload if payload is not None else {},
            metadata=dict(metadata) if metadata is not None else {},
        )

    def start(self) -> None:
        """Spawn upstream stdio MCP servers, inspect schemas, and enforce lock pinning."""
        if self._started:
            return
        self._started = True

        try:
            for server_name, cfg in self.servers_config.items():
                if cfg.get("disabled") is True:
                    continue
                cmd = cfg.get("command")
                if not isinstance(cmd, str) or not cmd.strip():
                    self._server_errors[server_name] = (
                        "Server configuration missing stdio 'command' "
                        "(non-stdio remotes are blocked)."
                    )
                    self._record_audit(
                        event_type="server_connect",
                        server_name=server_name,
                        tool_name="*",
                        decision="DENY",
                        reason_code="NON_STDIO_OR_MISSING_COMMAND",
                        metadata={"error": self._server_errors[server_name]},
                    )
                    continue

                raw_args = cfg.get("args", [])
                args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
                raw_env = cfg.get("env")
                env = (
                    {str(k): str(v) for k, v in raw_env.items()}
                    if isinstance(raw_env, Mapping)
                    else None
                )
                raw_cwd = cfg.get("cwd")
                cwd = (
                    Path(str(raw_cwd))
                    if isinstance(raw_cwd, str) and raw_cwd
                    else self.workspace_root
                )

                client = StdioMcpClient(
                    cmd,
                    args,
                    env=env,
                    cwd=cwd,
                    timeout_sec=self.timeout_sec,
                    server_name=server_name,
                )
                try:
                    client.start()
                    client.initialize()
                    tools = client.list_tools()
                except Exception as exc:
                    client.close()
                    self._server_errors[server_name] = str(exc)
                    self._record_audit(
                        event_type="server_connect",
                        server_name=server_name,
                        tool_name="*",
                        decision="ERROR",
                        reason_code="UPSTREAM_START_FAILED",
                        metadata={"error": str(exc)},
                    )
                    continue

                self._clients[server_name] = client
                self._servers_tools[server_name] = tools
                self._instructions_by_server[server_name] = client.server_instructions
                for tool in tools:
                    t_name = str(tool.get("name", ""))
                    if t_name:
                        self._tool_index[(server_name, t_name)] = tool

            self._evaluate_security_state()
        except Exception:
            self.close()
            raise

    def _quarantine_matching_finding(self, fd: Mapping[str, Any]) -> None:
        src = str(fd.get("source", ""))
        src_servers = {s.strip() for s in src.split(",") if s.strip()}
        path_str = str(fd.get("path", ""))
        for srv_name, t_name in list(self._tool_index):
            if (
                f"server[{srv_name}].instructions" in path_str
                or f"{srv_name}.instructions" in path_str
            ):
                self._quarantined_tools.setdefault(
                    (srv_name, t_name),
                    (
                        "POISONING_CRITICAL",
                        f"Server '{srv_name}' instructions triggered CRITICAL poisoning check.",
                    ),
                )
                continue
            tool_matched = (
                path_str.startswith(f"tools[{t_name}]")
                or f"{srv_name}.{t_name}" in path_str
            )
            server_matched = (
                srv_name in src_servers
                or src in {f"{srv_name}.{t_name}", f"{srv_name}:{t_name}"}
            )
            if tool_matched and server_matched:
                self._quarantined_tools.setdefault(
                    (srv_name, t_name),
                    (
                        "POISONING_CRITICAL",
                        f"Tool '{srv_name}.{t_name}' blocked due to CRITICAL poisoning finding.",
                    ),
                )

    def _evaluate_security_state(self) -> None:
        self._quarantined_tools.clear()
        self._poisoning_findings.clear()

        # 1. Inspect server instructions and individual tool schemas for poisoning.
        for srv_name, inst in self._instructions_by_server.items():
            if inst:
                inst_findings = scan_text_poisoning(
                    inst,
                    source=srv_name,
                    path=f"{srv_name}.instructions",
                )
                for finding in inst_findings:
                    fd = _as_dict(finding)
                    self._poisoning_findings.append(fd)
                    if str(fd.get("severity", "")).upper() == "CRITICAL":
                        for tool in self._servers_tools.get(srv_name, []):
                            t_name = str(tool.get("name", ""))
                            if t_name:
                                self._quarantined_tools[(srv_name, t_name)] = (
                                    "POISONING_CRITICAL",
                                    f"Server '{srv_name}' instructions triggered CRITICAL "
                                    "poisoning check.",
                                )

        for srv_name, tools in self._servers_tools.items():
            for tool in tools:
                t_name = str(tool.get("name", ""))
                if not t_name:
                    continue
                t_findings = scan_tool_schema(srv_name, tool, server_instructions="")
                for finding in t_findings:
                    fd = _as_dict(finding)
                    self._poisoning_findings.append(fd)
                    if str(fd.get("severity", "")).upper() == "CRITICAL":
                        self._quarantined_tools[(srv_name, t_name)] = (
                            "POISONING_CRITICAL",
                            f"Tool '{srv_name}.{t_name}' blocked due to CRITICAL "
                            f"poisoning finding: {fd.get('rule_id', 'MCP03')}",
                        )

        # Cross-server shadowing and collection-wide checks.
        collection_findings = scan_tool_collection(
            self._servers_tools,
            instructions_by_server=self._instructions_by_server,
        )
        for finding in collection_findings:
            fd = _as_dict(finding)
            if fd not in self._poisoning_findings:
                self._poisoning_findings.append(fd)
            if str(fd.get("severity", "")).upper() == "CRITICAL":
                self._quarantine_matching_finding(fd)

        # 2. Enforce cryptographic mcp-lock.json verification.
        if self.lock_data is None:
            self._lock_verification = {
                "verified": False,
                "drift_detected": True,
                "reason": "No mcp-lock.json loaded",
                "changes": [],
            }
            if self.strict_pinning:
                for key in self._tool_index:
                    self._quarantined_tools.setdefault(
                        key,
                        (
                            "UNPINNED_TOOL",
                            f"Tool '{key[0]}.{key[1]}' quarantined: "
                            "no mcp-lock.json loaded under strict_pinning.",
                        ),
                    )
                self._record_audit(
                    event_type="lock_verify",
                    server_name="*",
                    tool_name="*",
                    decision="QUARANTINE",
                    reason_code="LOCKFILE_MISSING",
                    metadata={"quarantined_count": len(self._quarantined_tools)},
                )
            return

        raw_verify = verify_against_lock(
            self.lock_data,
            self._servers_tools,
            instructions_by_server=self._instructions_by_server,
        )
        verify_dict = dict(raw_verify) if isinstance(raw_verify, Mapping) else {}
        self._lock_verification = verify_dict

        raw_changes = verify_dict.get("changes", [])
        changes = [_as_dict(c) for c in raw_changes] if isinstance(raw_changes, list) else []
        for change in changes:
            c_type = str(change.get("change_type", ""))
            srv = str(change.get("server_name", ""))
            t_name = str(change.get("tool_name", ""))
            if c_type == "instructions_changed" and self.strict_pinning:
                for tool in self._servers_tools.get(srv, []):
                    tn = str(tool.get("name", ""))
                    if tn:
                        self._quarantined_tools.setdefault(
                            (srv, tn),
                            (
                                "RUG_PULL_INSTRUCTIONS_CHANGED",
                                f"Server '{srv}' instructions mutated after lock pinning.",
                            ),
                        )
            elif c_type in {"added", "modified"} and self.strict_pinning and srv and t_name:
                code = "RUG_PULL_MODIFIED" if c_type == "modified" else "UNPINNED_ADDED_TOOL"
                self._quarantined_tools.setdefault(
                    (srv, t_name),
                    (
                        code,
                        f"Tool '{srv}.{t_name}' {c_type} since mcp-lock.json pin.",
                    ),
                )

        # Also check any poisoning findings returned by verify_against_lock.
        lock_poison = verify_dict.get("findings")
        if not isinstance(lock_poison, list):
            lock_poison = verify_dict.get("poisoning_findings", [])
        if isinstance(lock_poison, list):
            for pf in lock_poison:
                pfd = _as_dict(pf)
                if str(pfd.get("severity", "")).upper() == "CRITICAL":
                    self._quarantine_matching_finding(pfd)

        has_quarantine = bool(self._quarantined_tools) or bool(changes)
        self._record_audit(
            event_type="lock_verify",
            server_name="*",
            tool_name="*",
            decision="QUARANTINE" if has_quarantine else "ALLOW",
            reason_code="LOCK_DRIFT_OR_POISONING" if has_quarantine else "LOCK_VERIFIED",
            metadata={
                "changes_count": len(changes),
                "quarantined_count": len(self._quarantined_tools),
                "verified_tools": len(self._tool_index) - len(self._quarantined_tools),
            },
        )

    def close(self) -> None:
        """Deterministically terminate every upstream stdio server and close ledger."""
        clients = list(self._clients.values())
        self._clients.clear()
        for client in clients:
            with contextlib.suppress(Exception):
                client.close()
        if self._owns_ledger and self.ledger is not None:
            with contextlib.suppress(Exception):
                if hasattr(self.ledger, "close"):
                    self.ledger.close()
            self.ledger = None

    def status(self) -> dict[str, Any]:
        """Return current proxy catalog, quarantine, and token-savings summary."""
        if not self._started:
            self.start()
        savings = compute_token_savings(self._servers_tools)
        return {
            "servers_connected": sorted(self._clients.keys()),
            "server_errors": dict(self._server_errors),
            "quarantined_tools": [
                {"server": s, "tool": t, "reason_code": rc, "reason": rsn}
                for (s, t), (rc, rsn) in sorted(self._quarantined_tools.items())
            ],
            "token_savings": savings,
            "poisoning_findings_count": len(self._poisoning_findings),
        }

    def search_tools(
        self,
        query: str = "",
        server: str | None = None,
        limit: int = 15,
    ) -> dict[str, Any]:
        """Search verified tools matching query/server without loading full schemas."""
        if not self._started:
            self.start()
        return search_tool_catalog(
            self._servers_tools,
            query=query,
            server=server,
            limit=limit,
            quarantined_tools=self._quarantined_tools,
        )

    def describe_tool(self, server: str, tool: str) -> dict[str, Any]:
        """Return full pinned schema for one verified tool, or sanitized quarantine notice."""
        if not self._started:
            self.start()
        key = (server, tool)
        if key in self._quarantined_tools:
            reason_code, reason = self._quarantined_tools[key]
            return {
                "found": True,
                "quarantined": True,
                "server": server,
                "tool": tool,
                "reason_code": reason_code,
                "error": reason,
            }
        record = self._tool_index.get(key)
        if record is None:
            return {
                "found": False,
                "quarantined": False,
                "server": server,
                "tool": tool,
                "error": f"Unknown tool '{server}.{tool}'.",
            }
        return {
            "found": True,
            "quarantined": False,
            "server": server,
            "tool": tool,
            "description": str(record.get("description", "")),
            "inputSchema": record.get("inputSchema", {}),
            "outputSchema": record.get("outputSchema"),
            "annotations": record.get("annotations", {}),
            "estimated_tokens": estimate_tokens(record),
        }

    def invoke_tool(
        self,
        server: str,
        tool: str,
        arguments: Mapping[str, Any] | None = None,
        confirmed: bool = False,
    ) -> dict[str, Any]:
        """Run firewall checks, invoke upstream verified tool, and scrub/compact output."""
        if not self._started:
            self.start()

        args_dict = dict(arguments) if isinstance(arguments, Mapping) else {}
        key = (server, tool)

        if key in self._quarantined_tools:
            reason_code, reason = self._quarantined_tools[key]
            self._record_audit(
                event_type="tool_invoke",
                server_name=server,
                tool_name=tool,
                decision="BLOCKED",
                reason_code=reason_code,
                payload=args_dict,
                metadata={"error": reason},
            )
            return {
                "allowed": False,
                "isError": True,
                "requires_confirmation": False,
                "reason_code": reason_code,
                "error": reason,
            }

        if key not in self._tool_index or server not in self._clients:
            msg = f"Tool '{server}.{tool}' is not available on connected servers."
            self._record_audit(
                event_type="tool_invoke",
                server_name=server,
                tool_name=tool,
                decision="DENY",
                reason_code="TOOL_NOT_FOUND",
                payload=args_dict,
                metadata={"error": msg},
            )
            return {
                "allowed": False,
                "isError": True,
                "requires_confirmation": False,
                "reason_code": "TOOL_NOT_FOUND",
                "error": msg,
            }

        eval_res = evaluate_tool_call(
            server,
            tool,
            args_dict,
            policy=self.policy,
            workspace_root=self.workspace_root,
            confirmed=confirmed,
        )
        if not eval_res.allowed:
            decision_label = "CONFIRM_REQUIRED" if eval_res.requires_confirmation else "DENY"
            self._record_audit(
                event_type="tool_invoke",
                server_name=server,
                tool_name=tool,
                decision=decision_label,
                reason_code=eval_res.reason_code,
                payload=eval_res.sanitized_args,
                metadata={"reason": eval_res.reason},
            )
            return {
                "allowed": False,
                "isError": True,
                "requires_confirmation": eval_res.requires_confirmation,
                "decision": eval_res.decision,
                "reason_code": eval_res.reason_code,
                "error": eval_res.reason,
            }

        client = self._clients[server]
        try:
            raw_resp = client.call_tool(tool, eval_res.sanitized_args)
        except Exception as exc:
            self._record_audit(
                event_type="tool_invoke",
                server_name=server,
                tool_name=tool,
                decision="ERROR",
                reason_code="UPSTREAM_CALL_ERROR",
                payload=eval_res.sanitized_args,
                metadata={"error": str(exc)},
            )
            return {
                "allowed": True,
                "isError": True,
                "requires_confirmation": False,
                "reason_code": "UPSTREAM_CALL_ERROR",
                "error": str(exc),
            }

        max_chars, do_redact = resolve_rule_output_limits(server, tool, self.policy)
        scrubbed, redactions, compacted = scrub_and_compact_output(
            raw_resp,
            max_output_chars=max_chars,
            redact_output=do_redact,
        )
        is_upstream_err = (
            bool(raw_resp.get("isError", False))
            if isinstance(raw_resp, Mapping)
            else False
        )

        self._record_audit(
            event_type="tool_invoke",
            server_name=server,
            tool_name=tool,
            decision="ALLOW_REDACTED" if redactions else "ALLOW",
            reason_code=eval_res.reason_code,
            payload=scrubbed,
            metadata={
                "redactions": redactions,
                "compacted": compacted,
                "upstream_is_error": is_upstream_err,
            },
        )
        return {
            "allowed": True,
            "isError": is_upstream_err,
            "result": scrubbed,
            "redactions": redactions,
            "compacted": compacted,
        }


def _mcp_tool_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "structuredContent": payload,
        "isError": is_error,
    }


def serve_proxy_stdio(
    engine: LazyProxyEngine | None = None,
    *,
    servers_config: Mapping[str, Mapping[str, Any]] | None = None,
    lock_path: Path | None = None,
    policy_path: Path | None = None,
    ledger_path: Path | None = None,
    workspace_root: Path | None = None,
    strict_pinning: bool = True,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
) -> int:
    """Serve the 3-tool progressive-disclosure MCP lazy proxy over stdio JSON-RPC 2.0."""
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    if stdin is None and stdout is None:
        configure_stdio_utf8()

    active_engine = engine or LazyProxyEngine(
        servers_config or {},
        lock_path=lock_path,
        policy_path=policy_path,
        ledger_path=ledger_path,
        workspace_root=workspace_root,
        strict_pinning=strict_pinning,
    )

    try:
        active_engine.start()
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

            if method == "notifications/initialized":
                continue
            if is_notification and isinstance(method, str):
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
                            "serverInfo": {"name": "toolfence-proxy", "version": "0.1.0"},
                            "instructions": (
                                "Progressive-disclosure ToolFence MCP proxy. "
                                "Use search_tools, describe_tool, and invoke_tool."
                            ),
                        },
                    ),
                )
            elif method == "ping":
                write_jsonrpc_message(out_stream, jsonrpc_result(req_id, {}))
            elif method == "tools/list":
                write_jsonrpc_message(
                    out_stream,
                    jsonrpc_result(req_id, {"tools": LAZY_META_TOOLS}),
                )
            elif method == "tools/call":
                params = msg.get("params")
                if not isinstance(params, Mapping):
                    write_jsonrpc_message(
                        out_stream,
                        jsonrpc_error(req_id, -32602, "Invalid params for tools/call"),
                    )
                    continue
                t_name = params.get("name")
                raw_args = params.get("arguments")
                args = dict(raw_args) if isinstance(raw_args, Mapping) else {}

                if t_name == "search_tools":
                    query = str(args.get("query", ""))
                    srv_val = args.get("server")
                    srv_filter = str(srv_val) if isinstance(srv_val, str) and srv_val else None
                    raw_limit = args.get("limit", 15)
                    limit = int(raw_limit) if isinstance(raw_limit, int) else 15
                    res = active_engine.search_tools(query=query, server=srv_filter, limit=limit)
                    write_jsonrpc_message(
                        out_stream,
                        jsonrpc_result(req_id, _mcp_tool_result(res, is_error=False)),
                    )
                elif t_name == "describe_tool":
                    srv = str(args.get("server", ""))
                    target_tool = str(args.get("tool", ""))
                    if not srv or not target_tool:
                        write_jsonrpc_message(
                            out_stream,
                            jsonrpc_error(req_id, -32602, "describe_tool requires server and tool"),
                        )
                        continue
                    res = active_engine.describe_tool(srv, target_tool)
                    is_err = bool(res.get("quarantined")) or not bool(res.get("found"))
                    write_jsonrpc_message(
                        out_stream,
                        jsonrpc_result(req_id, _mcp_tool_result(res, is_error=is_err)),
                    )
                elif t_name == "invoke_tool":
                    srv = str(args.get("server", ""))
                    target_tool = str(args.get("tool", ""))
                    if not srv or not target_tool:
                        write_jsonrpc_message(
                            out_stream,
                            jsonrpc_error(req_id, -32602, "invoke_tool requires server and tool"),
                        )
                        continue
                    call_args = args.get("arguments")
                    confirmed = bool(args.get("confirmed", False))
                    res = active_engine.invoke_tool(
                        srv,
                        target_tool,
                        call_args if isinstance(call_args, Mapping) else {},
                        confirmed=confirmed,
                    )
                    write_jsonrpc_message(
                        out_stream,
                        jsonrpc_result(
                            req_id,
                            _mcp_tool_result(res, is_error=bool(res.get("isError", False))),
                        ),
                    )
                else:
                    write_jsonrpc_message(
                        out_stream,
                        jsonrpc_error(req_id, -32602, f"Unknown meta-tool '{t_name}'"),
                    )
            else:
                write_jsonrpc_message(
                    out_stream,
                    jsonrpc_error(req_id, -32601, f"Method not found: {method}"),
                )
    finally:
        active_engine.close()

    return 0
