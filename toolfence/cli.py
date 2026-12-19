"""Unified CLI for ToolFence MCP auditing, pinning, proxy, hooks, ledger, and UI."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from toolfence import __version__
from toolfence.config_auditor import audit_config_file, audit_directory
from toolfence.hook_guard import main as hook_guard_main
from toolfence.jsonrpc import DEFAULT_CALL_TIMEOUT_SEC, StdioMcpClient, configure_stdio_utf8
from toolfence.ledger import (
    AuditLedger,
    export_findings_json,
    export_findings_markdown,
    export_findings_sarif,
)
from toolfence.lockfile import (
    approve_lock_changes,
    build_lockfile,
    load_lockfile,
    save_lockfile,
    verify_against_lock,
)
from toolfence.mcp_facade import serve_mcp_stdio
from toolfence.models import SEVERITY_RANK
from toolfence.proxy_server import compute_token_savings, serve_proxy_stdio
from toolfence.ui_server import serve_ui

DEFAULT_CONFIG_CANDIDATES: tuple[str, ...] = (
    ".mcp.json",
    "claude_desktop_config.json",
    ".vscode/mcp.json",
)


def _to_plain(item: Any) -> Any:
    if hasattr(item, "to_dict") and callable(item.to_dict):
        return item.to_dict()
    if isinstance(item, list):
        return [_to_plain(x) for x in item]
    if isinstance(item, Mapping):
        return {str(k): _to_plain(v) for k, v in item.items()}
    return item


def _extract_findings(report: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw = report.get("findings")
    if not isinstance(raw, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw:
        plain = _to_plain(item)
        if isinstance(plain, dict):
            out.append(plain)
    return out


def _max_severity_exceeds(findings: Sequence[Mapping[str, Any]], fail_on: str) -> bool:
    threshold = SEVERITY_RANK.get(fail_on.upper(), SEVERITY_RANK["HIGH"])
    for item in findings:
        sev = str(item.get("severity", "INFO")).upper()
        if SEVERITY_RANK.get(sev, 0) >= threshold:
            return True
    return False


def _load_json_file(path: Path) -> dict[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, Mapping):
        raise ValueError(f"Expected JSON object in '{path}'")
    return {str(k): v for k, v in raw.items()}


def _discover_config_path(explicit: Path | None) -> Path:
    if explicit is not None:
        if not explicit.exists():
            raise FileNotFoundError(f"Config file not found: {explicit}")
        return explicit
    for cand in DEFAULT_CONFIG_CANDIDATES:
        p = Path(cand)
        if p.exists():
            return p
    raise FileNotFoundError(
        "No MCP config file found (.mcp.json, claude_desktop_config.json, .vscode/mcp.json)."
    )


def _extract_stdio_servers(config_path: Path) -> dict[str, dict[str, Any]]:
    data = _load_json_file(config_path)
    raw_servers = data.get("mcpServers")
    if not isinstance(raw_servers, Mapping):
        raw_servers = data.get("servers")
    if not isinstance(raw_servers, Mapping):
        return {}
    out: dict[str, dict[str, Any]] = {}
    for name, cfg in raw_servers.items():
        if isinstance(cfg, Mapping):
            out[str(name)] = {str(k): v for k, v in cfg.items()}
    return out


def _collect_tools(
    *,
    config_path: Path | None,
    tools_json_path: Path | None,
    timeout_sec: float = DEFAULT_CALL_TIMEOUT_SEC,
) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
    if tools_json_path is not None:
        if not tools_json_path.exists():
            raise FileNotFoundError(f"Tools snapshot file not found: {tools_json_path}")
        raw = _load_json_file(tools_json_path)
        raw_srv = raw.get("servers_tools") if isinstance(raw.get("servers_tools"), Mapping) else raw
        raw_inst = raw.get("instructions_by_server")
        servers_tools: dict[str, list[dict[str, Any]]] = {}
        if isinstance(raw_srv, Mapping):
            for srv_name, items in raw_srv.items():
                if isinstance(items, list):
                    servers_tools[str(srv_name)] = [
                        dict(t) for t in items if isinstance(t, Mapping)
                    ]
        instructions = (
            {str(k): str(v) for k, v in raw_inst.items() if isinstance(v, str)}
            if isinstance(raw_inst, Mapping)
            else {}
        )
        return servers_tools, instructions

    resolved_cfg = _discover_config_path(config_path)
    servers_cfg = _extract_stdio_servers(resolved_cfg)
    servers_tools = {}
    instructions = {}
    stdio_count = 0

    for srv_name, cfg in servers_cfg.items():
        if cfg.get("disabled") is True:
            continue
        cmd = cfg.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            continue
        stdio_count += 1
        raw_args = cfg.get("args", [])
        args = [str(a) for a in raw_args] if isinstance(raw_args, list) else []
        raw_env = cfg.get("env")
        env = (
            {str(k): str(v) for k, v in raw_env.items()}
            if isinstance(raw_env, Mapping)
            else None
        )
        raw_cwd = cfg.get("cwd")
        cwd = Path(str(raw_cwd)) if isinstance(raw_cwd, str) and raw_cwd else None
        with StdioMcpClient(
            cmd,
            args,
            env=env,
            cwd=cwd,
            timeout_sec=timeout_sec,
            server_name=srv_name,
        ) as client:
            client.initialize()
            servers_tools[srv_name] = client.list_tools()
            if client.server_instructions:
                instructions[srv_name] = client.server_instructions

    if stdio_count == 0:
        raise ValueError(f"No enabled stdio MCP servers found in '{resolved_cfg}'")

    return servers_tools, instructions


def _format_exported(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(_to_plain(value), indent=2, ensure_ascii=False)


def _render_report(
    report: Mapping[str, Any],
    *,
    use_json: bool,
    use_sarif: bool,
    use_markdown: bool,
    out_path: Path | None,
    human_summary: str,
) -> None:
    plain_report = _to_plain(report)
    findings = _extract_findings(plain_report)

    if use_sarif:
        rendered = _format_exported(export_findings_sarif(findings))
    elif use_markdown:
        rendered = _format_exported(export_findings_markdown(plain_report))
    elif use_json:
        rendered = _format_exported(export_findings_json(plain_report))
    else:
        rendered = human_summary

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + ("" if rendered.endswith("\n") else "\n"), encoding="utf-8")
    else:
        sys.stdout.write(rendered + ("" if rendered.endswith("\n") else "\n"))
        sys.stdout.flush()


def _summarize_audit(report: Mapping[str, Any]) -> str:
    findings = _extract_findings(report)
    if not findings:
        return "ToolFence audit: 0 security findings."
    lines = [f"ToolFence audit: {len(findings)} finding(s):"]
    for f in findings:
        lines.append(
            f"- [{f.get('severity', 'INFO')}] {f.get('rule_id', '')} "
            f"({f.get('path', '')}): {f.get('message', '')}"
        )
    return "\n".join(lines)


def _summarize_verify(verify_res: Mapping[str, Any]) -> tuple[str, bool]:
    plain = _to_plain(verify_res)
    raw_changes = plain.get("changes", [])
    changes = raw_changes if isinstance(raw_changes, list) else []
    raw_poison = plain.get("findings") or plain.get("poisoning_findings") or []
    poison = raw_poison if isinstance(raw_poison, list) else []
    verified_flag = plain.get("verified")
    ok_flag = plain.get("ok")
    drift_flag = plain.get("drift_detected")
    has_drift = (
        bool(changes)
        or verified_flag is False
        or ok_flag is False
        or drift_flag is True
    )
    if not has_drift and not poison:
        return "ToolFence lock verification: CLEAN (no schema drift or poisoning).", False

    lines = [
        f"ToolFence lock verification: DRIFT/ALERTS "
        f"(changes={len(changes)}, poisoning_findings={len(poison)}):"
    ]
    for ch in changes:
        if isinstance(ch, Mapping):
            lines.append(
                f"- [{ch.get('severity', 'HIGH')}] {ch.get('change_type', '')}: "
                f"{ch.get('server_name', '')}.{ch.get('tool_name', '')} "
                f"fields={ch.get('field_diffs', [])}"
            )
    for pf in poison:
        if isinstance(pf, Mapping):
            lines.append(
                f"- [{pf.get('severity', 'HIGH')}] {pf.get('rule_id', '')}: {pf.get('message', '')}"
            )
    return "\n".join(lines), has_drift


def _cmd_audit(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.exists():
        sys.stderr.write(f"Audit target does not exist: {target}\n")
        return 1
    ws = Path(args.workspace) if args.workspace else None
    report_raw = (
        audit_directory(target)
        if target.is_dir()
        else audit_config_file(target, workspace_root=ws)
    )
    report = dict(report_raw) if isinstance(report_raw, Mapping) else {"findings": []}
    findings = _extract_findings(report)
    _render_report(
        report,
        use_json=bool(args.json),
        use_sarif=bool(args.sarif),
        use_markdown=bool(args.markdown),
        out_path=args.out,
        human_summary=_summarize_audit(report),
    )
    return 2 if _max_severity_exceeds(findings, str(args.fail_on)) else 0


def _cmd_pin(args: argparse.Namespace) -> int:
    servers_tools, instructions = _collect_tools(
        config_path=args.config,
        tools_json_path=args.tools_json,
        timeout_sec=float(args.timeout),
    )
    lock_raw = build_lockfile(servers_tools, instructions_by_server=instructions)
    lock_data = _to_plain(lock_raw)
    saved_path = save_lockfile(lock_data, args.lock)
    savings = compute_token_savings(servers_tools)
    payload = {
        "lock_path": str(saved_path),
        "servers": sorted(servers_tools.keys()),
        "token_savings": savings,
    }
    if args.json:
        text = json.dumps(payload, indent=2, ensure_ascii=False)
    else:
        text = (
            f"Pinned {savings['tool_count']} tool(s) across {savings['server_count']} server(s) "
            f"to '{saved_path}' (lazy-proxy saves ~{savings['savings_percent']}% upfront tokens)."
        )
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8")
    else:
        sys.stdout.write(text + "\n")
    return 0


def _cmd_verify_or_diff(args: argparse.Namespace) -> int:
    if not args.lock.exists():
        sys.stderr.write(f"Lockfile not found: {args.lock}\n")
        return 1
    lock_data = _to_plain(load_lockfile(args.lock))
    servers_tools, instructions = _collect_tools(
        config_path=args.config,
        tools_json_path=args.tools_json,
        timeout_sec=float(args.timeout),
    )
    verify_raw = verify_against_lock(
        lock_data,
        servers_tools,
        instructions_by_server=instructions,
    )
    verify_res = dict(verify_raw) if isinstance(verify_raw, Mapping) else {}
    summary_text, has_drift = _summarize_verify(verify_res)

    raw_poison = verify_res.get("findings") or verify_res.get("poisoning_findings") or []
    poison_dicts = (
        [_to_plain(p) for p in raw_poison if isinstance(_to_plain(p), Mapping)]
        if isinstance(raw_poison, list)
        else []
    )
    report_for_export: dict[str, Any] = {
        **verify_res,
        "findings": poison_dicts,
        "token_savings": compute_token_savings(servers_tools),
    }

    if args.sarif:
        rendered = _format_exported(export_findings_sarif(poison_dicts))
    elif args.markdown:
        rendered = _format_exported(export_findings_markdown(report_for_export))
    elif args.json:
        rendered = json.dumps(_to_plain(report_for_export), indent=2, ensure_ascii=False)
    else:
        rendered = summary_text

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered + ("" if rendered.endswith("\n") else "\n"), encoding="utf-8")
    else:
        sys.stdout.write(rendered + ("" if rendered.endswith("\n") else "\n"))

    if has_drift or _max_severity_exceeds(poison_dicts, str(args.fail_on)):
        return 2
    return 0


def _cmd_approve(args: argparse.Namespace) -> int:
    if not args.lock.exists():
        sys.stderr.write(f"Lockfile not found: {args.lock}\n")
        return 1
    lock_data = _to_plain(load_lockfile(args.lock))
    servers_tools, instructions = _collect_tools(
        config_path=args.config,
        tools_json_path=args.tools_json,
        timeout_sec=float(args.timeout),
    )
    updated_raw = approve_lock_changes(
        lock_data,
        servers_tools,
        server_name=args.server,
        tool_name=args.tool,
        instructions_by_server=instructions,
    )
    updated_lock = _to_plain(updated_raw)
    saved_path = save_lockfile(updated_lock, args.lock)
    payload = {
        "approved": True,
        "lock_path": str(saved_path),
        "server": args.server,
        "tool": args.tool,
    }
    if args.json:
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write(f"Approved schema changes and updated '{saved_path}'.\n")
    return 0


def _cmd_serve_proxy(args: argparse.Namespace) -> int:
    cfg_path = _discover_config_path(args.config)
    servers_cfg = _extract_stdio_servers(cfg_path)
    return serve_proxy_stdio(
        servers_config=servers_cfg,
        lock_path=args.lock,
        policy_path=args.policy,
        ledger_path=args.ledger,
        workspace_root=args.workspace,
        strict_pinning=not bool(args.no_strict_pinning),
    )


def _cmd_mcp_serve(args: argparse.Namespace) -> int:
    return serve_mcp_stdio(workspace_root=args.workspace)


def _cmd_hook_check(args: argparse.Namespace) -> int:
    forwarded: list[str] = []
    if args.workspace is not None:
        forwarded.extend(["--workspace", str(args.workspace)])
    if args.lock is not None:
        forwarded.extend(["--lock", str(args.lock)])
    if args.policy is not None:
        forwarded.extend(["--policy", str(args.policy)])
    if args.ledger is not None:
        forwarded.extend(["--ledger", str(args.ledger)])
    return hook_guard_main(forwarded)


def _cmd_ledger_verify(args: argparse.Namespace) -> int:
    db_path = Path(args.ledger)
    if not db_path.exists():
        sys.stderr.write(f"Audit ledger database not found: {db_path}\n")
        return 1
    ledger = AuditLedger(db_path)
    try:
        chain_raw = ledger.verify_chain()
        events_raw = ledger.list_events(limit=int(args.limit))
    finally:
        if hasattr(ledger, "close"):
            ledger.close()

    chain = _to_plain(chain_raw)
    events = _to_plain(events_raw)
    is_valid = not (
        isinstance(chain, Mapping)
        and (chain.get("valid") is False or chain.get("ok") is False)
    )
    payload = {"ledger_path": str(db_path), "chain": chain, "events": events}

    if args.json:
        text = json.dumps(payload, indent=2, ensure_ascii=False)
    else:
        status = "VALID" if is_valid else "TAMPERED"
        text = f"Audit ledger '{db_path}': {status} ({len(events)} recent event(s))."
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8")
    else:
        sys.stdout.write(text + "\n")
    return 0 if is_valid else 2


def _cmd_export(args: argparse.Namespace) -> int:
    target = Path(args.target)
    if not target.exists():
        sys.stderr.write(f"Export target does not exist: {target}\n")
        return 1

    if args.from_report:
        report = _load_json_file(target)
    elif target.is_dir():
        raw = audit_directory(target)
        report = dict(raw) if isinstance(raw, Mapping) else {"findings": []}
    else:
        raw = audit_config_file(target)
        report = dict(raw) if isinstance(raw, Mapping) else {"findings": []}

    fmt = args.format
    use_sarif = bool(args.sarif) or fmt == "sarif"
    use_markdown = bool(args.markdown) or fmt == "markdown"
    use_json = bool(args.json) or fmt == "json" or (not use_sarif and not use_markdown)

    _render_report(
        report,
        use_json=use_json,
        use_sarif=use_sarif,
        use_markdown=use_markdown,
        out_path=args.out,
        human_summary=_summarize_audit(report),
    )
    findings = _extract_findings(report)
    return 2 if _max_severity_exceeds(findings, str(args.fail_on)) else 0


def _cmd_ui(args: argparse.Namespace) -> int:
    return serve_ui(
        host=str(args.host),
        port=int(args.port),
        ledger_path=args.ledger,
        workspace_root=args.workspace,
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the ToolFence CLI argument parser."""
    fmt_parent = argparse.ArgumentParser(add_help=False)
    fmt_parent.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit JSON output.",
    )
    fmt_parent.add_argument(
        "--sarif",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit SARIF 2.1.0 output.",
    )
    fmt_parent.add_argument(
        "--markdown",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Emit Markdown report output.",
    )
    fmt_parent.add_argument(
        "--out",
        type=Path,
        default=argparse.SUPPRESS,
        help="Write output to a file path.",
    )
    fmt_parent.add_argument(
        "--fail-on",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        default=argparse.SUPPRESS,
        help="Exit with status 2 when findings meet or exceed this severity.",
    )

    parser = argparse.ArgumentParser(
        prog="toolfence",
        description="ToolFence MCP — Schema-pinning firewall, rug-pull guard, and lazy proxy.",
        parents=[fmt_parent],
    )
    parser.set_defaults(
        json=False,
        sarif=False,
        markdown=False,
        out=None,
        fail_on="HIGH",
    )
    parser.add_argument("--version", action="version", version=f"toolfence-mcp {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", parents=[fmt_parent], help="Audit MCP/Claude config files.")
    p_audit.add_argument("target", nargs="?", default=".", help="Config file or directory to scan.")
    p_audit.add_argument("--workspace", type=Path, default=None, help="Workspace root override.")
    p_audit.set_defaults(func=_cmd_audit)

    p_pin = sub.add_parser(
        "pin",
        parents=[fmt_parent],
        help="Pin upstream schemas into mcp-lock.json.",
    )
    p_pin.add_argument("--config", type=Path, default=None, help="MCP config file path.")
    p_pin.add_argument(
        "--tools-json",
        type=Path,
        default=None,
        help="Offline tools snapshot JSON.",
    )
    p_pin.add_argument(
        "--lock",
        type=Path,
        default=Path("mcp-lock.json"),
        help="Output lockfile path.",
    )
    p_pin.add_argument("--timeout", type=float, default=DEFAULT_CALL_TIMEOUT_SEC)
    p_pin.set_defaults(func=_cmd_pin)

    p_verify = sub.add_parser(
        "verify",
        parents=[fmt_parent],
        help="Verify schemas against mcp-lock.json.",
    )
    p_verify.add_argument("--config", type=Path, default=None, help="MCP config file path.")
    p_verify.add_argument(
        "--tools-json",
        type=Path,
        default=None,
        help="Offline tools snapshot JSON.",
    )
    p_verify.add_argument("--lock", type=Path, default=Path("mcp-lock.json"), help="Lockfile path.")
    p_verify.add_argument("--timeout", type=float, default=DEFAULT_CALL_TIMEOUT_SEC)
    p_verify.set_defaults(func=_cmd_verify_or_diff)

    p_diff = sub.add_parser(
        "diff",
        parents=[fmt_parent],
        help="Show field-level diff vs mcp-lock.json.",
    )
    p_diff.add_argument("--config", type=Path, default=None, help="MCP config file path.")
    p_diff.add_argument(
        "--tools-json",
        type=Path,
        default=None,
        help="Offline tools snapshot JSON.",
    )
    p_diff.add_argument("--lock", type=Path, default=Path("mcp-lock.json"), help="Lockfile path.")
    p_diff.add_argument("--timeout", type=float, default=DEFAULT_CALL_TIMEOUT_SEC)
    p_diff.set_defaults(func=_cmd_verify_or_diff)

    p_approve = sub.add_parser(
        "approve",
        parents=[fmt_parent],
        help="Approve drift and update lockfile.",
    )
    p_approve.add_argument("--config", type=Path, default=None, help="MCP config file path.")
    p_approve.add_argument(
        "--tools-json",
        type=Path,
        default=None,
        help="Offline tools snapshot JSON.",
    )
    p_approve.add_argument(
        "--lock",
        type=Path,
        default=Path("mcp-lock.json"),
        help="Lockfile path.",
    )
    p_approve.add_argument("--server", default=None, help="Optional server name scope.")
    p_approve.add_argument("--tool", default=None, help="Optional tool name scope.")
    p_approve.add_argument("--timeout", type=float, default=DEFAULT_CALL_TIMEOUT_SEC)
    p_approve.set_defaults(func=_cmd_approve)

    p_proxy = sub.add_parser(
        "serve-proxy",
        parents=[fmt_parent],
        help="Run 3-tool lazy MCP stdio proxy.",
    )
    p_proxy.add_argument("--config", type=Path, default=None, help="MCP config file path.")
    p_proxy.add_argument("--lock", type=Path, default=Path("mcp-lock.json"), help="Lockfile path.")
    p_proxy.add_argument("--policy", type=Path, default=None, help="Firewall policy JSON path.")
    p_proxy.add_argument("--ledger", type=Path, default=None, help="Audit ledger SQLite DB path.")
    p_proxy.add_argument("--workspace", type=Path, default=None, help="Workspace confinement root.")
    p_proxy.add_argument(
        "--no-strict-pinning",
        action="store_true",
        help="Allow unpinned/changed tools instead of quarantining them.",
    )
    p_proxy.set_defaults(func=_cmd_serve_proxy)

    p_mcp = sub.add_parser(
        "mcp-serve",
        parents=[fmt_parent],
        help="Run 5-tool ToolFence MCP server.",
    )
    p_mcp.add_argument("--workspace", type=Path, default=None, help="Workspace root directory.")
    p_mcp.set_defaults(func=_cmd_mcp_serve)

    p_hook = sub.add_parser(
        "hook-check",
        parents=[fmt_parent],
        help="Evaluate Claude Code hook JSON.",
    )
    p_hook.add_argument("--workspace", type=Path, default=None, help="Workspace root directory.")
    p_hook.add_argument("--lock", type=Path, default=None, help="Optional mcp-lock.json path.")
    p_hook.add_argument("--policy", type=Path, default=None, help="Optional firewall policy path.")
    p_hook.add_argument("--ledger", type=Path, default=None, help="Optional audit ledger DB path.")
    p_hook.set_defaults(func=_cmd_hook_check)

    p_ledger = sub.add_parser(
        "ledger-verify",
        parents=[fmt_parent],
        help="Verify hash-chained SQLite WAL audit ledger.",
    )
    p_ledger.add_argument(
        "--ledger",
        type=Path,
        default=Path(".toolfence/audit.db"),
        help="Audit ledger SQLite DB path.",
    )
    p_ledger.add_argument("--limit", type=int, default=25, help="Max events to include.")
    p_ledger.set_defaults(func=_cmd_ledger_verify)

    p_export = sub.add_parser(
        "export",
        parents=[fmt_parent],
        help="Export audit report as JSON, SARIF 2.1.0, or Markdown.",
    )
    p_export.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Config path, directory, or report.",
    )
    p_export.add_argument(
        "--format",
        choices=["json", "sarif", "markdown"],
        default=None,
        help="Explicit export format.",
    )
    p_export.add_argument(
        "--from-report",
        action="store_true",
        help="Treat target as a pre-computed JSON report file.",
    )
    p_export.set_defaults(func=_cmd_export)

    p_ui = sub.add_parser(
        "ui",
        parents=[fmt_parent],
        help="Launch local loopback ToolFence Studio UI.",
    )
    p_ui.add_argument("--host", default="127.0.0.1", help="Loopback bind host (127.0.0.1).")
    p_ui.add_argument("--port", type=int, default=0, help="Port number (0 = ephemeral).")
    p_ui.add_argument("--ledger", type=Path, default=None, help="Optional audit ledger DB path.")
    p_ui.add_argument("--workspace", type=Path, default=None, help="Optional workspace root.")
    p_ui.set_defaults(func=_cmd_ui)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run ToolFence CLI entrypoint with clean exit codes (0=ok, 2=security/drift, 1=error)."""
    configure_stdio_utf8()
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        handler = args.func
        code = handler(args)
        return int(code)
    except (FileNotFoundError, ValueError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"Error: {exc}\n")
        return 1
    except Exception as exc:
        sys.stderr.write(f"Unexpected error: {exc}\n")
        return 1
