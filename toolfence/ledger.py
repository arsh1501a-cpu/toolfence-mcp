"""Tamper-evident SQLite WAL audit ledger and JSON/SARIF/Markdown report exporters."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from . import __version__
from .models import AuditEvent, Finding, canonical_json, sha256_text, utc_now_iso

GENESIS_HASH = "0" * 64

_SARIF_SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/"
    "sarif-2.1/schema/sarif-schema-2.1.0.json"
)

_SARIF_LEVEL_MAP: dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
}

_CREATE_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS audit_events (
    seq INTEGER PRIMARY KEY,
    timestamp_utc TEXT NOT NULL,
    event_type TEXT NOT NULL,
    server_name TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason_code TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    metadata_json TEXT NOT NULL
);
"""

_SELECT_LATEST_SQL = """
SELECT seq, entry_hash
FROM audit_events
ORDER BY seq DESC
LIMIT 1;
"""

_INSERT_EVENT_SQL = """
INSERT INTO audit_events (
    seq,
    timestamp_utc,
    event_type,
    server_name,
    tool_name,
    decision,
    reason_code,
    payload_sha256,
    prev_hash,
    entry_hash,
    metadata_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?);
"""

_LIST_EVENTS_SQL = """
SELECT
    seq,
    timestamp_utc,
    event_type,
    server_name,
    tool_name,
    decision,
    reason_code,
    payload_sha256,
    prev_hash,
    entry_hash,
    metadata_json
FROM audit_events
WHERE (? IS NULL OR server_name = ?)
  AND (? IS NULL OR decision = ?)
ORDER BY seq DESC
LIMIT ?;
"""

_VERIFY_ALL_SQL = """
SELECT
    seq,
    timestamp_utc,
    event_type,
    server_name,
    tool_name,
    decision,
    reason_code,
    payload_sha256,
    prev_hash,
    entry_hash,
    metadata_json
FROM audit_events
ORDER BY seq ASC;
"""


def _compute_entry_hash(
    *,
    seq: int,
    timestamp_utc: str,
    event_type: str,
    server_name: str,
    tool_name: str,
    decision: str,
    reason_code: str,
    payload_sha256: str,
    prev_hash: str,
    metadata: Mapping[str, Any],
) -> str:
    body = {
        "seq": seq,
        "timestamp_utc": timestamp_utc,
        "event_type": event_type,
        "server_name": server_name,
        "tool_name": tool_name,
        "decision": decision,
        "reason_code": reason_code,
        "payload_sha256": payload_sha256,
        "prev_hash": prev_hash,
        "metadata": dict(metadata),
    }
    return sha256_text(canonical_json(body))


def _row_to_event(row: sqlite3.Row) -> AuditEvent:
    raw_meta = row["metadata_json"]
    parsed_meta = json.loads(raw_meta) if isinstance(raw_meta, str) and raw_meta else {}
    meta_dict = parsed_meta if isinstance(parsed_meta, dict) else {"value": parsed_meta}
    return AuditEvent(
        seq=int(row["seq"]),
        timestamp_utc=str(row["timestamp_utc"]),
        event_type=str(row["event_type"]),
        server_name=str(row["server_name"]),
        tool_name=str(row["tool_name"]),
        decision=str(row["decision"]),
        reason_code=str(row["reason_code"]),
        payload_sha256=str(row["payload_sha256"]),
        prev_hash=str(row["prev_hash"]),
        entry_hash=str(row["entry_hash"]),
        metadata=meta_dict,
    )


class AuditLedger:
    """Append-only SQLite WAL audit ledger with SHA-256 hash chaining."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.closing(self._connect()) as conn:
            conn.execute(_CREATE_TABLE_SQL)
            conn.commit()
            conn.close()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def record(
        self,
        *,
        event_type: str,
        server_name: str,
        tool_name: str,
        decision: str,
        reason_code: str,
        payload: Any = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> AuditEvent:
        """Append a single hash-chained audit event and return it."""
        timestamp_utc = utc_now_iso()
        payload_sha256 = sha256_text(canonical_json(payload))
        meta_dict: dict[str, Any] = dict(metadata) if metadata is not None else {}
        metadata_json = canonical_json(meta_dict)

        with contextlib.closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE;")
            latest = conn.execute(_SELECT_LATEST_SQL).fetchone()
            if latest is None:
                seq = 1
                prev_hash = GENESIS_HASH
            else:
                seq = int(latest["seq"]) + 1
                prev_hash = str(latest["entry_hash"])

            entry_hash = _compute_entry_hash(
                seq=seq,
                timestamp_utc=timestamp_utc,
                event_type=event_type,
                server_name=server_name,
                tool_name=tool_name,
                decision=decision,
                reason_code=reason_code,
                payload_sha256=payload_sha256,
                prev_hash=prev_hash,
                metadata=meta_dict,
            )

            conn.execute(
                _INSERT_EVENT_SQL,
                (
                    seq,
                    timestamp_utc,
                    event_type,
                    server_name,
                    tool_name,
                    decision,
                    reason_code,
                    payload_sha256,
                    prev_hash,
                    entry_hash,
                    metadata_json,
                ),
            )
            conn.commit()
            conn.close()

        return AuditEvent(
            seq=seq,
            timestamp_utc=timestamp_utc,
            event_type=event_type,
            server_name=server_name,
            tool_name=tool_name,
            decision=decision,
            reason_code=reason_code,
            payload_sha256=payload_sha256,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
            metadata=meta_dict,
        )

    def list_events(
        self,
        *,
        limit: int = 200,
        server_name: str | None = None,
        decision: str | None = None,
    ) -> list[AuditEvent]:
        """Return audit events ordered most-recent first (descending seq)."""
        bounded_limit = max(1, int(limit))
        with contextlib.closing(self._connect()) as conn:
            rows = conn.execute(
                _LIST_EVENTS_SQL,
                (server_name, server_name, decision, decision, bounded_limit),
            ).fetchall()
            conn.commit()
            conn.close()
        return [_row_to_event(row) for row in rows]

    def verify_chain(self) -> dict[str, Any]:
        """Verify sequential ordering and cryptographic SHA-256 chain integrity."""
        try:
            with contextlib.closing(self._connect()) as conn:
                rows = conn.execute(_VERIFY_ALL_SQL).fetchall()
                conn.commit()
                conn.close()
        except sqlite3.Error as exc:
            return {
                "valid": False,
                "count": 0,
                "head_hash": GENESIS_HASH,
                "broken_seq": None,
                "error": f"SQLite error: {exc}",
            }

        total_count = len(rows)
        if total_count == 0:
            return {
                "valid": True,
                "count": 0,
                "head_hash": GENESIS_HASH,
                "broken_seq": None,
                "error": None,
            }

        expected_seq = 1
        expected_prev = GENESIS_HASH
        head_hash = GENESIS_HASH

        for row in rows:
            seq = int(row["seq"])
            if seq != expected_seq:
                return {
                    "valid": False,
                    "count": total_count,
                    "head_hash": head_hash,
                    "broken_seq": seq,
                    "error": f"Sequence gap or tamper: expected seq {expected_seq}, got {seq}",
                }

            prev_hash = str(row["prev_hash"])
            if prev_hash != expected_prev:
                return {
                    "valid": False,
                    "count": total_count,
                    "head_hash": head_hash,
                    "broken_seq": seq,
                    "error": f"Previous hash mismatch at seq {seq}",
                }

            try:
                parsed_meta = json.loads(str(row["metadata_json"]))
            except json.JSONDecodeError as exc:
                return {
                    "valid": False,
                    "count": total_count,
                    "head_hash": head_hash,
                    "broken_seq": seq,
                    "error": f"Corrupt metadata JSON at seq {seq}: {exc}",
                }
            if not isinstance(parsed_meta, dict):
                return {
                    "valid": False,
                    "count": total_count,
                    "head_hash": head_hash,
                    "broken_seq": seq,
                    "error": f"Metadata at seq {seq} must decode to a JSON object",
                }

            recomputed = _compute_entry_hash(
                seq=seq,
                timestamp_utc=str(row["timestamp_utc"]),
                event_type=str(row["event_type"]),
                server_name=str(row["server_name"]),
                tool_name=str(row["tool_name"]),
                decision=str(row["decision"]),
                reason_code=str(row["reason_code"]),
                payload_sha256=str(row["payload_sha256"]),
                prev_hash=prev_hash,
                metadata=parsed_meta,
            )
            stored_hash = str(row["entry_hash"])
            if recomputed != stored_hash:
                return {
                    "valid": False,
                    "count": total_count,
                    "head_hash": head_hash,
                    "broken_seq": seq,
                    "error": f"Entry hash mismatch at seq {seq}",
                }

            head_hash = stored_hash
            expected_prev = stored_hash
            expected_seq += 1

        return {
            "valid": True,
            "count": total_count,
            "head_hash": head_hash,
            "broken_seq": None,
            "error": None,
        }


def _to_plain_json_value(value: Any) -> Any:
    if isinstance(value, Finding):
        return value.to_dict()
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return value.to_dict()
    if isinstance(value, Mapping):
        return {str(k): _to_plain_json_value(v) for k, v in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [_to_plain_json_value(item) for item in value]
    return value


def _normalize_finding_dict(item: Finding | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(item, Finding):
        return item.to_dict()
    return {
        "rule_id": str(item.get("rule_id") or "TF-UNKNOWN"),
        "category": str(item.get("category") or "security"),
        "severity": str(item.get("severity") or "MEDIUM"),
        "source": str(item.get("source") or "<unknown>"),
        "path": str(item.get("path") or "$"),
        "message": str(item.get("message") or ""),
        "remediation": str(item.get("remediation") or ""),
        "evidence": str(item.get("evidence") or ""),
    }


def export_findings_json(report: Mapping[str, Any]) -> str:
    """Serialize an audit or verification report to deterministic formatted JSON."""
    plain = _to_plain_json_value(report)
    return json.dumps(plain, indent=2, sort_keys=True, ensure_ascii=False)


def export_findings_sarif(
    findings: Sequence[Finding | Mapping[str, Any]],
    *,
    tool_name: str = "ToolFence MCP",
) -> str:
    """Export findings in SARIF 2.1.0 format for CI/code-scanning ingestion."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for raw_item in findings:
        fdict = _normalize_finding_dict(raw_item)
        rule_id = fdict["rule_id"]
        severity = fdict["severity"].upper()
        level = _SARIF_LEVEL_MAP.get(severity, "warning")

        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": fdict["category"] or rule_id},
                "help": {"text": fdict["remediation"] or fdict["message"]},
                "defaultConfiguration": {"level": level},
                "properties": {"category": fdict["category"]},
            }

        artifact_uri = fdict["source"] or fdict["path"] or "mcp-config"
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": fdict["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                        },
                        "logicalLocations": [
                            {
                                "fullyQualifiedName": f"{fdict['source']}:{fdict['path']}",
                            }
                        ],
                    }
                ],
                "properties": {
                    "severity": severity,
                    "category": fdict["category"],
                    "source": fdict["source"],
                    "path": fdict["path"],
                    "remediation": fdict["remediation"],
                    "evidence": fdict["evidence"],
                },
            }
        )

    sarif_doc = {
        "$schema": _SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool_name,
                        "version": __version__,
                        "informationUri": "https://github.com/arsh1501a-cpu/toolfence-mcp",
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)


def _md_cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def export_findings_markdown(report: Mapping[str, Any]) -> str:
    """Render an audit or lockfile verification report as Markdown."""
    lines: list[str] = ["# ToolFence MCP Security Report", ""]

    if "format" in report:
        lines.append(f"- **Format:** `{report.get('format', 'unknown')}`")
    if "source" in report:
        lines.append(f"- **Source:** `{report.get('source', '<unknown>')}`")
    if "verified" in report:
        status = "VERIFIED" if report.get("verified") else "DRIFT DETECTED"
        lines.append(f"- **Lockfile Status:** `{status}`")

    servers = report.get("servers")
    if isinstance(servers, Sequence) and not isinstance(servers, (str, bytes)) and servers:
        lines.append(f"- **Servers:** {', '.join(f'`{s}`' for s in servers)}")

    summary = report.get("summary")
    if isinstance(summary, Mapping):
        by_sev = summary.get("by_severity")
        lines.append(
            f"- **Total Findings:** {summary.get('total', 0)} "
            f"(Max Severity: `{summary.get('max_severity', 'NONE')}`)"
        )
        if isinstance(by_sev, Mapping):
            counts_str = ", ".join(
                f"{sev}: {by_sev.get(sev, 0)}"
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
            )
            lines.append(f"- **Severity Breakdown:** {counts_str}")

    token_metrics = report.get("token_metrics")
    if isinstance(token_metrics, Mapping):
        lines.append(
            f"- **Token Budget:** upfront={token_metrics.get('upfront_tokens', 0)}, "
            f"lazy_proxy={token_metrics.get('lazy_proxy_tokens', 0)}, "
            f"saved={token_metrics.get('tokens_saved', 0)} "
            f"({token_metrics.get('savings_pct', 0.0)}%)"
        )

    raw_changes = report.get("changes")
    if (
        isinstance(raw_changes, Sequence)
        and not isinstance(raw_changes, (str, bytes))
        and raw_changes
    ):
        lines.extend(
            [
                "",
                "## Schema Changes",
                "",
                "| Server | Tool | Change | Severity | Fields |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for ch in raw_changes:
            if isinstance(ch, Mapping):
                fields = ", ".join(str(x) for x in (ch.get("field_diffs") or []))
                lines.append(
                    f"| {_md_cell(ch.get('server_name', ''))} "
                    f"| {_md_cell(ch.get('tool_name', ''))} "
                    f"| {_md_cell(ch.get('change_type', ''))} "
                    f"| {_md_cell(ch.get('severity', ''))} "
                    f"| {_md_cell(fields)} |"
                )

    raw_findings = report.get("findings")
    findings_list = (
        [_normalize_finding_dict(item) for item in raw_findings]
        if isinstance(raw_findings, Sequence) and not isinstance(raw_findings, (str, bytes))
        else []
    )

    lines.extend(["", "## Findings", ""])
    if not findings_list:
        lines.append("No security or configuration hygiene findings detected.")
    else:
        lines.extend(
            [
                "| Severity | Rule ID | Category | Source | Path | Message | Remediation |",
                "| --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for fdict in findings_list:
            lines.append(
                f"| {_md_cell(fdict['severity'])} "
                f"| {_md_cell(fdict['rule_id'])} "
                f"| {_md_cell(fdict['category'])} "
                f"| {_md_cell(fdict['source'])} "
                f"| {_md_cell(fdict['path'])} "
                f"| {_md_cell(fdict['message'])} "
                f"| {_md_cell(fdict['remediation'])} |"
            )

    return "\n".join(lines) + "\n"
