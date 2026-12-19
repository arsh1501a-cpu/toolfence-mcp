"""Typed domain models and deterministic canonical serialization for ToolFence MCP."""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
PolicyDecision = Literal["allow", "deny", "read_only", "confirm"]
DiffChangeType = Literal["added", "removed", "modified", "instructions_changed"]

SEVERITY_RANK: dict[str, int] = {
    "CRITICAL": 5,
    "HIGH": 4,
    "MEDIUM": 3,
    "LOW": 2,
    "INFO": 1,
}


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with second precision."""
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def canonical_json(data: Any) -> str:
    """Serialize arbitrary JSON-compatible data deterministically with sorted keys."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(text: str) -> str:
    """Return lowercase hexadecimal SHA-256 digest of UTF-8 text."""
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def estimate_tokens(value: Any) -> int:
    """Approximate LLM token count (~4 UTF-8 chars per token) deterministically."""
    raw = value if isinstance(value, str) else canonical_json(value)
    if not raw:
        return 0
    return max(1, math.ceil(len(raw) / 4))


@dataclass(slots=True)
class Finding:
    """A single security, poisoning, or configuration hygiene finding."""

    rule_id: str
    category: str
    severity: Severity
    source: str
    path: str
    message: str
    remediation: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class ToolSchemaRecord:
    """Normalized MCP tool definition with canonical digest and poisoning scan."""

    server_name: str
    tool_name: str
    description: str
    input_schema: dict[str, Any] = field(default_factory=dict)
    output_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] = field(default_factory=dict)
    schema_sha256: str = ""
    estimated_tokens: int = 0
    poisoning_findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["poisoning_findings"] = [f.to_dict() for f in self.poisoning_findings]
        return payload


@dataclass(slots=True)
class LockEntry:
    """Cryptographically pinned schema snapshot entry in mcp-lock.json."""

    server_name: str
    tool_name: str
    schema_sha256: str
    description: str
    input_schema: dict[str, Any] = field(default_factory=dict)
    output_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] = field(default_factory=dict)
    server_instructions_sha256: str = ""
    estimated_tokens: int = 0
    pinned_utc: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class DiffChange:
    """Field-level difference detected between mcp-lock.json and live/candidate schemas."""

    server_name: str
    tool_name: str
    change_type: DiffChangeType
    severity: Severity
    field_diffs: list[str] = field(default_factory=list)
    old_sha256: str = ""
    new_sha256: str = ""
    poisoning_findings: list[Finding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        payload = asdict(self)
        payload["poisoning_findings"] = [f.to_dict() for f in self.poisoning_findings]
        return payload


@dataclass(slots=True)
class PolicyRule:
    """Declarative argument firewall and response scrubbing rule for a tool or wildcard."""

    server_name: str
    tool_name: str
    decision: PolicyDecision = "allow"
    allowed_roots: list[str] = field(default_factory=list)
    deny_arg_patterns: list[str] = field(default_factory=list)
    allow_arg_patterns: dict[str, str] = field(default_factory=dict)
    allowed_hosts: list[str] = field(default_factory=list)
    max_output_chars: int = 8000
    redact_output: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class FirewallEvaluation:
    """Result of evaluating a single tool invocation against firewall policy."""

    allowed: bool
    decision: PolicyDecision
    requires_confirmation: bool
    reason_code: str
    reason: str
    sanitized_args: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class AuditEvent:
    """Tamper-evident hash-chained event stored in the SQLite WAL audit ledger."""

    seq: int
    timestamp_utc: str
    event_type: str
    server_name: str
    tool_name: str
    decision: str
    reason_code: str
    payload_sha256: str
    prev_hash: str
    entry_hash: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
