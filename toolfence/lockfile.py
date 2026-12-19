"""Cryptographic schema-pinning lockfile (mcp-lock.json) and rug-pull diff verifier."""

from __future__ import annotations

import copy
import json
import os
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .models import (
    SEVERITY_RANK,
    DiffChange,
    Finding,
    LockEntry,
    Severity,
    ToolSchemaRecord,
    canonical_json,
    estimate_tokens,
    sha256_text,
    utc_now_iso,
)
from .poisoning import scan_text_poisoning, scan_tool_collection, scan_tool_schema

LOCKFILE_VERSION = 1

_LAZY_PROXY_BASE_SCHEMA: dict[str, Any] = {
    "proxy": ["discover_tools", "describe_tool", "invoke_tool"],
}


def _entry_key(server_name: str, tool_name: str) -> str:
    return f"{server_name}::{tool_name}"


def canonical_tool_record(
    server_name: str,
    tool: Mapping[str, Any],
    *,
    server_instructions: str = "",
) -> ToolSchemaRecord:
    """Normalize an MCP tool schema, compute canonical SHA-256 digest, and scan for poisoning."""
    tool_name = str(tool.get("name") or "")
    description = str(tool.get("description") or "")

    raw_in = tool.get("inputSchema") if "inputSchema" in tool else tool.get("input_schema")
    input_schema: dict[str, Any] = (
        copy.deepcopy(dict(raw_in)) if isinstance(raw_in, Mapping) else {}
    )

    raw_out = tool.get("outputSchema") if "outputSchema" in tool else tool.get("output_schema")
    output_schema: dict[str, Any] | None = (
        copy.deepcopy(dict(raw_out)) if isinstance(raw_out, Mapping) else None
    )

    raw_ann = tool.get("annotations")
    annotations: dict[str, Any] = (
        copy.deepcopy(dict(raw_ann)) if isinstance(raw_ann, Mapping) else {}
    )

    canonical_payload: dict[str, Any] = {
        "name": tool_name,
        "description": description,
        "inputSchema": input_schema,
        "outputSchema": output_schema,
        "annotations": annotations,
    }
    digest = sha256_text(canonical_json(canonical_payload))
    tok_count = estimate_tokens(canonical_payload)
    findings = scan_tool_schema(
        server_name,
        canonical_payload,
        server_instructions=server_instructions,
    )
    return ToolSchemaRecord(
        server_name=server_name,
        tool_name=tool_name,
        description=description,
        input_schema=input_schema,
        output_schema=output_schema,
        annotations=annotations,
        schema_sha256=digest,
        estimated_tokens=tok_count,
        poisoning_findings=findings,
    )


def _compute_token_metrics(
    records: Sequence[ToolSchemaRecord] | Sequence[LockEntry],
    instructions_by_server: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Compute upfront vs progressive-disclosure lazy proxy token footprint."""
    tool_tokens = sum(int(rec.estimated_tokens) for rec in records)
    inst_tokens = sum(
        estimate_tokens(text)
        for text in (instructions_by_server or {}).values()
        if isinstance(text, str) and text
    )
    upfront_tokens = tool_tokens + inst_tokens

    if upfront_tokens == 0 or not records:
        return {
            "upfront_tokens": 0,
            "lazy_proxy_tokens": 0,
            "tokens_saved": 0,
            "savings_pct": 0.0,
        }

    compact_index = [f"{rec.server_name}:{rec.tool_name}" for rec in records]
    lazy_proxy_tokens = estimate_tokens(
        {**_LAZY_PROXY_BASE_SCHEMA, "index": sorted(compact_index)}
    )
    tokens_saved = max(0, upfront_tokens - lazy_proxy_tokens)
    savings_pct = round((tokens_saved / upfront_tokens) * 100.0, 2) if upfront_tokens > 0 else 0.0
    return {
        "upfront_tokens": upfront_tokens,
        "lazy_proxy_tokens": lazy_proxy_tokens,
        "tokens_saved": tokens_saved,
        "savings_pct": savings_pct,
    }


def _record_to_lock_entry(
    rec: ToolSchemaRecord,
    *,
    instructions_sha256: str,
    pinned_utc: str,
) -> LockEntry:
    return LockEntry(
        server_name=rec.server_name,
        tool_name=rec.tool_name,
        schema_sha256=rec.schema_sha256,
        description=rec.description,
        input_schema=copy.deepcopy(rec.input_schema),
        output_schema=copy.deepcopy(rec.output_schema),
        annotations=copy.deepcopy(rec.annotations),
        server_instructions_sha256=instructions_sha256,
        estimated_tokens=rec.estimated_tokens,
        pinned_utc=pinned_utc,
    )


def build_lockfile(
    servers_tools: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    instructions_by_server: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Build a deterministic mcp-lock.json snapshot from server tool catalogs."""
    now = utc_now_iso()
    inst_map = dict(instructions_by_server or {})
    servers_meta: dict[str, dict[str, Any]] = {}
    entries_dict: dict[str, dict[str, Any]] = {}
    records: list[ToolSchemaRecord] = []

    all_servers = sorted(set(servers_tools.keys()) | set(inst_map.keys()))
    for srv in all_servers:
        instr = str(inst_map.get(srv) or "")
        instr_sha = sha256_text(instr)
        tools = servers_tools.get(srv, ())
        servers_meta[srv] = {
            "instructions_sha256": instr_sha,
            "tool_count": len(tools),
        }
        for tool in tools:
            rec = canonical_tool_record(srv, tool, server_instructions=instr)
            records.append(rec)
            entry = _record_to_lock_entry(rec, instructions_sha256=instr_sha, pinned_utc=now)
            entries_dict[_entry_key(srv, rec.tool_name)] = entry.to_dict()

    return {
        "version": LOCKFILE_VERSION,
        "generated_utc": now,
        "servers": servers_meta,
        "entries": entries_dict,
        "token_metrics": _compute_token_metrics(records, inst_map),
    }


def save_lockfile(lock_data: Mapping[str, Any], path: Path) -> Path:
    """Atomically write lockfile JSON to disk and return the destination path."""
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(dict(lock_data), indent=2, sort_keys=True, ensure_ascii=False) + "\n"

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=dest.parent,
            prefix=f".{dest.name}.",
            suffix=".tmp",
            delete=False,
            newline="\n",
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, dest)
    except Exception:
        if tmp_path is not None and tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    return dest


def load_lockfile(path: Path) -> dict[str, Any]:
    """Load and validate an mcp-lock.json file from disk."""
    raw_text = Path(path).read_text(encoding="utf-8")
    parsed = json.loads(raw_text)
    if not isinstance(parsed, dict):
        raise ValueError(f"Lockfile '{path}' must contain a JSON object.")
    version = parsed.get("version")
    if version is not None and version != LOCKFILE_VERSION:
        raise ValueError(
            f"Unsupported lockfile version {version!r}; expected {LOCKFILE_VERSION}."
        )
    return parsed


def _extract_pinned_entries(lock_data: Mapping[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    raw_entries = lock_data.get("entries")
    pinned: dict[tuple[str, str], dict[str, Any]] = {}
    if isinstance(raw_entries, Mapping):
        for raw_val in raw_entries.values():
            if isinstance(raw_val, Mapping):
                srv = str(raw_val.get("server_name") or "")
                tname = str(raw_val.get("tool_name") or "")
                pinned[(srv, tname)] = dict(raw_val)
    elif isinstance(raw_entries, Sequence) and not isinstance(raw_entries, (str, bytes)):
        for raw_val in raw_entries:
            if isinstance(raw_val, Mapping):
                srv = str(raw_val.get("server_name") or "")
                tname = str(raw_val.get("tool_name") or "")
                pinned[(srv, tname)] = dict(raw_val)
    return pinned


def _extract_pinned_servers(
    lock_data: Mapping[str, Any],
    pinned_entries: Mapping[tuple[str, str], dict[str, Any]],
) -> dict[str, str]:
    pinned_inst: dict[str, str] = {}
    raw_servers = lock_data.get("servers")
    if isinstance(raw_servers, Mapping):
        for srv_name, meta in raw_servers.items():
            if isinstance(meta, Mapping):
                pinned_inst[str(srv_name)] = str(
                    meta.get("instructions_sha256") or sha256_text("")
                )
    for (srv_name, _), entry in pinned_entries.items():
        if srv_name not in pinned_inst:
            pinned_inst[srv_name] = str(
                entry.get("server_instructions_sha256") or sha256_text("")
            )
    return pinned_inst


def _pinned_canonical_sha(entry: Mapping[str, Any]) -> str:
    raw_in = entry.get("input_schema")
    raw_out = entry.get("output_schema")
    raw_ann = entry.get("annotations")
    payload: dict[str, Any] = {
        "name": str(entry.get("tool_name") or ""),
        "description": str(entry.get("description") or ""),
        "inputSchema": dict(raw_in) if isinstance(raw_in, Mapping) else {},
        "outputSchema": dict(raw_out) if isinstance(raw_out, Mapping) else None,
        "annotations": dict(raw_ann) if isinstance(raw_ann, Mapping) else {},
    }
    return sha256_text(canonical_json(payload))


def _compute_field_diffs(pinned: Mapping[str, Any], live: ToolSchemaRecord) -> list[str]:
    diffs: list[str] = []
    if str(pinned.get("description") or "") != live.description:
        diffs.append("description")
    raw_in = pinned.get("input_schema")
    pinned_in = dict(raw_in) if isinstance(raw_in, Mapping) else {}
    if canonical_json(pinned_in) != canonical_json(live.input_schema):
        diffs.append("inputSchema")
    raw_out = pinned.get("output_schema")
    pinned_out = dict(raw_out) if isinstance(raw_out, Mapping) else None
    if canonical_json(pinned_out) != canonical_json(live.output_schema):
        diffs.append("outputSchema")
    raw_ann = pinned.get("annotations")
    pinned_ann = dict(raw_ann) if isinstance(raw_ann, Mapping) else {}
    if canonical_json(pinned_ann) != canonical_json(live.annotations):
        diffs.append("annotations")
    if not diffs:
        diffs.append("schema_sha256")
    return diffs


def _max_severity_from_findings(findings: Sequence[Finding], default: Severity) -> Severity:
    best = default
    best_rank = SEVERITY_RANK.get(default, 0)
    for item in findings:
        rank = SEVERITY_RANK.get(item.severity, 0)
        if rank > best_rank:
            best_rank = rank
            best = item.severity
    return best


def verify_against_lock(
    lock_data: Mapping[str, Any],
    servers_tools: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    instructions_by_server: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Compare live tool schemas against pinned lockfile, detecting rug pulls & poisoning."""
    inst_map = dict(instructions_by_server or {})
    pinned_entries = _extract_pinned_entries(lock_data)
    pinned_servers = _extract_pinned_servers(lock_data, pinned_entries)

    live_records: dict[tuple[str, str], ToolSchemaRecord] = {}
    for srv in sorted(servers_tools):
        instr = str(inst_map.get(srv) or "")
        for tool in servers_tools[srv]:
            rec = canonical_tool_record(srv, tool, server_instructions=instr)
            live_records[(srv, rec.tool_name)] = rec

    changes: list[DiffChange] = []

    all_tool_keys = sorted(set(pinned_entries.keys()) | set(live_records.keys()))
    for key in all_tool_keys:
        srv, tname = key
        pinned = pinned_entries.get(key)
        live = live_records.get(key)

        if pinned is None and live is not None:
            sev = _max_severity_from_findings(live.poisoning_findings, "MEDIUM")
            changes.append(
                DiffChange(
                    server_name=srv,
                    tool_name=tname,
                    change_type="added",
                    severity=sev,
                    field_diffs=["tool"],
                    old_sha256="",
                    new_sha256=live.schema_sha256,
                    poisoning_findings=list(live.poisoning_findings),
                )
            )
        elif pinned is not None and live is None:
            changes.append(
                DiffChange(
                    server_name=srv,
                    tool_name=tname,
                    change_type="removed",
                    severity="MEDIUM",
                    field_diffs=["tool"],
                    old_sha256=str(pinned.get("schema_sha256") or ""),
                    new_sha256="",
                    poisoning_findings=[],
                )
            )
        elif pinned is not None and live is not None:
            stored_sha = str(pinned.get("schema_sha256") or "")
            canonical_pinned_sha = _pinned_canonical_sha(pinned)
            if stored_sha != live.schema_sha256 or canonical_pinned_sha != live.schema_sha256:
                diffs = _compute_field_diffs(pinned, live)
                sev = _max_severity_from_findings(live.poisoning_findings, "HIGH")
                changes.append(
                    DiffChange(
                        server_name=srv,
                        tool_name=tname,
                        change_type="modified",
                        severity=sev,
                        field_diffs=diffs,
                        old_sha256=stored_sha or canonical_pinned_sha,
                        new_sha256=live.schema_sha256,
                        poisoning_findings=list(live.poisoning_findings),
                    )
                )

    all_servers = sorted(
        set(pinned_servers.keys()) | set(servers_tools.keys()) | set(inst_map.keys())
    )
    for srv in all_servers:
        old_inst_sha = pinned_servers.get(srv, sha256_text(""))
        live_inst = str(inst_map.get(srv) or "")
        new_inst_sha = sha256_text(live_inst)
        if (srv in pinned_servers and old_inst_sha != new_inst_sha) or (
            srv not in pinned_servers and bool(live_inst)
        ):
            inst_findings = scan_text_poisoning(
                live_inst,
                source=srv,
                path=f"server[{srv}].instructions",
            )
            sev = _max_severity_from_findings(inst_findings, "HIGH")
            changes.append(
                DiffChange(
                    server_name=srv,
                    tool_name="*",
                    change_type="instructions_changed",
                    severity=sev,
                    field_diffs=["instructions"],
                    old_sha256=old_inst_sha,
                    new_sha256=new_inst_sha,
                    poisoning_findings=inst_findings,
                )
            )

    all_findings = scan_tool_collection(servers_tools, instructions_by_server=inst_map)
    token_metrics = _compute_token_metrics(list(live_records.values()), inst_map)

    return {
        "verified": len(changes) == 0,
        "changes": [c.to_dict() for c in changes],
        "findings": [f.to_dict() for f in all_findings],
        "token_metrics": token_metrics,
    }


def approve_lock_changes(
    lock_data: Mapping[str, Any],
    servers_tools: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    server_name: str | None = None,
    tool_name: str | None = None,
    instructions_by_server: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Selectively (or globally) approve live schema/instruction changes into a new lockfile."""
    now = utc_now_iso()
    inst_map = dict(instructions_by_server or {})

    if server_name is None and tool_name is None:
        return build_lockfile(servers_tools, instructions_by_server=inst_map)

    pinned_entries = _extract_pinned_entries(lock_data)
    pinned_servers = _extract_pinned_servers(lock_data, pinned_entries)

    live_records: dict[tuple[str, str], ToolSchemaRecord] = {}
    for srv, tools in servers_tools.items():
        instr = str(inst_map.get(srv) or "")
        for tool in tools:
            rec = canonical_tool_record(srv, tool, server_instructions=instr)
            live_records[(srv, rec.tool_name)] = rec

    updated_entries: dict[tuple[str, str], dict[str, Any]] = {
        k: copy.deepcopy(v) for k, v in pinned_entries.items()
    }
    updated_inst_hashes: dict[str, str] = dict(pinned_servers)

    def _in_server_scope(srv: str) -> bool:
        return server_name is None or srv == server_name

    # Approve instructions when tool_name is None or explicit "*"
    if tool_name is None or tool_name == "*":
        target_servers = sorted(
            s
            for s in (set(pinned_servers) | set(servers_tools) | set(inst_map))
            if _in_server_scope(s)
        )
        for srv in target_servers:
            if srv in servers_tools or srv in inst_map:
                updated_inst_hashes[srv] = sha256_text(str(inst_map.get(srv) or ""))
            elif tool_name is None:
                updated_inst_hashes.pop(srv, None)

    if tool_name != "*":
        candidate_keys = sorted(set(pinned_entries.keys()) | set(live_records.keys()))
        for key in candidate_keys:
            srv, tname = key
            if not _in_server_scope(srv):
                continue
            if tool_name is not None and tname != tool_name:
                continue

            live = live_records.get(key)
            if live is not None:
                srv_inst_sha = updated_inst_hashes.get(
                    srv, sha256_text(str(inst_map.get(srv) or ""))
                )
                updated_inst_hashes.setdefault(srv, srv_inst_sha)
                updated_entries[key] = _record_to_lock_entry(
                    live,
                    instructions_sha256=srv_inst_sha,
                    pinned_utc=now,
                ).to_dict()
            else:
                updated_entries.pop(key, None)

    # Keep server_instructions_sha256 synchronized on entries when instructions were approved
    if tool_name is None or tool_name == "*":
        for (srv, _), entry_dict in updated_entries.items():
            if _in_server_scope(srv) and srv in updated_inst_hashes:
                entry_dict["server_instructions_sha256"] = updated_inst_hashes[srv]

    # Rebuild ordered lockfile output
    ordered_entries: dict[str, dict[str, Any]] = {}
    lock_entry_objs: list[LockEntry] = []
    server_tool_counts: dict[str, int] = {}

    for srv, tname in sorted(updated_entries):
        raw_entry = updated_entries[(srv, tname)]
        ordered_entries[_entry_key(srv, tname)] = raw_entry
        server_tool_counts[srv] = server_tool_counts.get(srv, 0) + 1
        lock_entry_objs.append(
            LockEntry(
                server_name=str(raw_entry.get("server_name") or srv),
                tool_name=str(raw_entry.get("tool_name") or tname),
                schema_sha256=str(raw_entry.get("schema_sha256") or ""),
                description=str(raw_entry.get("description") or ""),
                input_schema=dict(raw_entry.get("input_schema") or {}),
                output_schema=(
                    dict(raw_entry["output_schema"])
                    if isinstance(raw_entry.get("output_schema"), Mapping)
                    else None
                ),
                annotations=dict(raw_entry.get("annotations") or {}),
                server_instructions_sha256=str(
                    raw_entry.get("server_instructions_sha256") or ""
                ),
                estimated_tokens=int(raw_entry.get("estimated_tokens") or 0),
                pinned_utc=str(raw_entry.get("pinned_utc") or now),
            )
        )

    servers_meta: dict[str, dict[str, Any]] = {}
    for srv in sorted(set(updated_inst_hashes) | set(server_tool_counts)):
        if server_tool_counts.get(srv, 0) == 0 and srv not in updated_inst_hashes:
            continue
        servers_meta[srv] = {
            "instructions_sha256": updated_inst_hashes.get(srv, sha256_text("")),
            "tool_count": server_tool_counts.get(srv, 0),
        }

    # Include instructions tokens only for servers whose instructions are still active/present
    active_inst_for_tokens = {
        srv: str(inst_map.get(srv) or "")
        for srv in servers_meta
        if srv in inst_map and inst_map.get(srv)
    }

    return {
        "version": LOCKFILE_VERSION,
        "generated_utc": now,
        "servers": servers_meta,
        "entries": ordered_entries,
        "token_metrics": _compute_token_metrics(lock_entry_objs, active_inst_for_tokens),
    }
