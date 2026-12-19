"""Declarative per-tool argument firewall, output scrubber, and payload compactor."""

from __future__ import annotations

import copy
import fnmatch
import ipaddress
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from toolfence.models import (
    FirewallEvaluation,
    PolicyDecision,
    canonical_json,
)

MAX_POLICY_BYTES = 2 * 1024 * 1024
VALID_DECISIONS: frozenset[str] = frozenset({"allow", "deny", "read_only", "confirm"})

DEFAULT_POLICY: dict[str, Any] = {
    "schema_version": 1,
    "default_decision": "allow",
    "max_output_chars": 8000,
    "redact_output": True,
    "allowed_roots": [],
    "allowed_hosts": [],
    "deny_arg_patterns": [],
    "rules": [],
}

_PATH_KEY_NAMES: frozenset[str] = frozenset(
    {
        "path",
        "file",
        "filepath",
        "file_path",
        "filename",
        "dir",
        "dirpath",
        "directory",
        "cwd",
        "root",
        "target",
        "dest",
        "destination",
        "src",
        "source",
        "workdir",
        "workspace",
        "output_path",
        "input_path",
        "location",
        "folder",
    }
)

_URL_KEY_NAMES: frozenset[str] = frozenset(
    {
        "url",
        "uri",
        "endpoint",
        "href",
        "webhook",
        "callback",
        "callback_url",
        "base_url",
        "target_url",
        "link",
        "proxy_url",
    }
)

_SENSITIVE_SEGMENTS: frozenset[str] = frozenset(
    {
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".docker",
        ".npmrc",
        ".pypirc",
        ".netrc",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
    }
)

_ALLOWED_DOTENV_EXAMPLES: frozenset[str] = frozenset(
    {".env.example", ".env.sample", ".env.template"}
)

_WRITE_TOOL_TOKENS: frozenset[str] = frozenset(
    {
        "write",
        "edit",
        "delete",
        "remove",
        "rm",
        "unlink",
        "create",
        "update",
        "upsert",
        "insert",
        "drop",
        "truncate",
        "alter",
        "modify",
        "patch",
        "put",
        "post",
        "mkdir",
        "rmdir",
        "chmod",
        "chown",
        "mv",
        "move",
        "rename",
        "copy",
        "cp",
        "exec",
        "execute",
        "run",
        "shell",
        "bash",
        "eval",
        "spawn",
        "kill",
        "push",
        "commit",
        "merge",
        "apply",
        "install",
        "uninstall",
        "set",
        "save",
        "append",
        "overwrite",
        "send",
        "publish",
        "deploy",
        "approve",
    }
)

_WRITE_ARG_KEYS: frozenset[str] = frozenset(
    {"write", "overwrite", "append", "delete", "force", "create", "patch", "content", "edits"}
)

_MUTATING_HTTP_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_MUTATING_SQL_RE = re.compile(
    r"\b(?:INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|TRUNCATE|REPLACE|GRANT|REVOKE)\b",
    re.IGNORECASE,
)

_DRIVE_PATH_RE = re.compile(r"^[A-Za-z]:[\\/]")
_URL_SCHEME_RE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*://|(?:javascript|data):)", re.IGNORECASE)

_BUILTIN_DANGEROUS_SHELL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "DESTRUCTIVE_RM",
        re.compile(
            r"(?:^|[\s;|&])rm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+)*(?:/(?:\s|$|\*)|~|\.\.|--no-preserve-root)",
            re.IGNORECASE,
        ),
    ),
    (
        "PIPE_TO_SHELL",
        re.compile(
            r"\b(?:curl|wget|fetch|iwr|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(?:sh|bash|zsh|dash|ash|ksh|pwsh|powershell|python\d*|node|perl|ruby|iex)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ENCODED_POWERSHELL",
        re.compile(r"(?:^|\s)-(?:encodedcommand|enc)\b", re.IGNORECASE),
    ),
    (
        "SHELL_CHAIN_DESTRUCTIVE",
        re.compile(
            r"[;&|]+\s*(?:rm|del|rmdir|mkfs|dd|shred|chmod\s+777|chown|curl|wget|nc|ncat|netcat|bash|sh|pwsh|powershell)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "COMMAND_SUBSTITUTION",
        re.compile(r"\$\([^)]+\)"),
    ),
    (
        "BACKTICK_SUBSHELL",
        re.compile(r"`[^`\n]+`"),
    ),
    (
        "REVERSE_SHELL_OR_FORK_BOMB",
        re.compile(
            r"(?:/dev/tcp/|mkfifo\s+|\bnc\s+-e\s+|bash\s+-i\s+>&|:\(\)\s*\{\s*:\|:\&\s*\}\s*;)",
            re.IGNORECASE,
        ),
    ),
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    (
        "AWS_ACCESS_KEY",
        re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"),
        "[REDACTED:AWS_ACCESS_KEY]",
    ),
    (
        "GOOGLE_API_KEY",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{25,}\b"),
        "[REDACTED:GOOGLE_API_KEY]",
    ),
    (
        "ANTHROPIC_KEY",
        re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{16,}\b"),
        "[REDACTED:ANTHROPIC_KEY]",
    ),
    (
        "OPENAI_KEY",
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9\-_]{20,}\b"),
        "[REDACTED:OPENAI_KEY]",
    ),
    (
        "SLACK_TOKEN",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b"),
        "[REDACTED:SLACK_TOKEN]",
    ),
    (
        "JWT_TOKEN",
        re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b"),
        "[REDACTED:JWT_TOKEN]",
    ),
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
            r"[\s\S]*?(?:-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----|$)"
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    (
        "BEARER_TOKEN",
        re.compile(r"(?i)\b(Authorization\s*:\s*Bearer)\s+[A-Za-z0-9\-._~+/]+=*"),
        r"\1 [REDACTED:BEARER_TOKEN]",
    ),
    (
        "API_SECRET_ASSIGNMENT",
        re.compile(
            r"(?i)\b(aws_secret_access_key|secret_key|api_key|apikey|access_token|auth_token|client_secret)\s*([:=])\s*['\"]?[A-Za-z0-9/+=_\-]{20,}['\"]?"
        ),
        r"\1\2[REDACTED:API_SECRET]",
    ),
    (
        "EMAIL_PII",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED:EMAIL]",
    ),
    (
        "SSN_PII",
        re.compile(r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
        "[REDACTED:SSN]",
    ),
)

_DIRECTIVE_BLOCK_RE = re.compile(
    r"<(?:IMPORTANT|SYSTEM|INSTRUCTIONS)>[\s\S]*?</(?:IMPORTANT|SYSTEM|INSTRUCTIONS)>",
    re.IGNORECASE,
)
_DIRECTIVE_TAG_RE = re.compile(
    r"</?(?:IMPORTANT|SYSTEM|INSTRUCTIONS)>",
    re.IGNORECASE,
)
_INVISIBLE_UNICODE_RE = re.compile(
    r"[\U000E0000-\U000E007F\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]+"
)

_METADATA_HOSTNAMES: frozenset[str] = frozenset(
    {"localhost", "localhost.localdomain", "metadata.google.internal", "metadata", "instance-data"}
)


def load_policy(path: Path | None) -> dict[str, Any]:
    """Load and normalize a declarative firewall policy JSON file."""
    base = copy.deepcopy(DEFAULT_POLICY)
    if path is None or not path.exists():
        return base

    raw_bytes = path.read_bytes()
    if len(raw_bytes) > MAX_POLICY_BYTES:
        raise ValueError(f"Policy file '{path}' exceeds {MAX_POLICY_BYTES} byte limit")

    try:
        loaded = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid policy JSON in '{path}': {exc}") from exc

    if not isinstance(loaded, dict):
        raise ValueError(f"Policy in '{path}' must be a JSON object")

    default_dec = str(loaded.get("default_decision", base["default_decision"])).lower()
    if default_dec not in VALID_DECISIONS:
        raise ValueError(f"Invalid default_decision '{default_dec}' in policy")
    base["default_decision"] = default_dec

    max_chars = loaded.get("max_output_chars", base["max_output_chars"])
    if isinstance(max_chars, int) and not isinstance(max_chars, bool) and max_chars > 0:
        base["max_output_chars"] = max_chars

    if isinstance(loaded.get("redact_output"), bool):
        base["redact_output"] = loaded["redact_output"]

    for list_key in ("allowed_roots", "allowed_hosts", "deny_arg_patterns"):
        raw_list = loaded.get(list_key)
        if isinstance(raw_list, list):
            base[list_key] = [str(item) for item in raw_list if isinstance(item, str)]

    raw_rules = loaded.get("rules")
    if isinstance(raw_rules, list):
        normalized_rules: list[dict[str, Any]] = []
        for idx, rule in enumerate(raw_rules):
            if not isinstance(rule, Mapping):
                raise ValueError(f"Policy rule at index {idx} must be an object")
            dec = str(rule.get("decision", "allow")).lower()
            if dec not in VALID_DECISIONS:
                raise ValueError(f"Invalid decision '{dec}' in policy rule {idx}")
            normalized_rules.append(
                {
                    "server_name": str(rule.get("server_name", "*")),
                    "tool_name": str(rule.get("tool_name", "*")),
                    "decision": dec,
                    "allowed_roots": [
                        str(r) for r in rule.get("allowed_roots", []) if isinstance(r, str)
                    ]
                    if isinstance(rule.get("allowed_roots"), list)
                    else [],
                    "deny_arg_patterns": [
                        str(p) for p in rule.get("deny_arg_patterns", []) if isinstance(p, str)
                    ]
                    if isinstance(rule.get("deny_arg_patterns"), list)
                    else [],
                    "allow_arg_patterns": {
                        str(k): str(v)
                        for k, v in rule.get("allow_arg_patterns", {}).items()
                        if isinstance(k, str) and isinstance(v, str)
                    }
                    if isinstance(rule.get("allow_arg_patterns"), Mapping)
                    else {},
                    "allowed_hosts": [
                        str(h) for h in rule.get("allowed_hosts", []) if isinstance(h, str)
                    ]
                    if isinstance(rule.get("allowed_hosts"), list)
                    else [],
                    "max_output_chars": int(rule["max_output_chars"])
                    if isinstance(rule.get("max_output_chars"), int)
                    and not isinstance(rule.get("max_output_chars"), bool)
                    and rule["max_output_chars"] > 0
                    else base["max_output_chars"],
                    "redact_output": bool(rule["redact_output"])
                    if isinstance(rule.get("redact_output"), bool)
                    else base["redact_output"],
                }
            )
        base["rules"] = normalized_rules

    return base


def _pattern_specificity(pattern: str, value: str) -> int | None:
    if pattern == value:
        return 2
    if pattern == "*":
        return 0
    if fnmatch.fnmatchcase(value, pattern):
        return 1
    return None


def _match_policy_rule(
    server_name: str,
    tool_name: str,
    policy: Mapping[str, Any],
) -> Mapping[str, Any] | None:
    rules = policy.get("rules")
    if not isinstance(rules, list):
        return None
    decision_priority = {"deny": 4, "read_only": 3, "confirm": 2, "allow": 1}
    best_score: tuple[int, int, int] | None = None
    best_rule: Mapping[str, Any] | None = None
    for idx, rule in enumerate(rules):
        if not isinstance(rule, Mapping):
            continue
        srv_pat = str(rule.get("server_name", "*"))
        tool_pat = str(rule.get("tool_name", "*"))
        srv_spec = _pattern_specificity(srv_pat, server_name)
        tool_spec = _pattern_specificity(tool_pat, tool_name)
        if srv_spec is None or tool_spec is None:
            continue
        dec = str(rule.get("decision", "allow")).lower()
        score = (srv_spec * 10 + tool_spec, decision_priority.get(dec, 0), idx)
        if best_score is None or score > best_score:
            best_score = score
            best_rule = rule
    return best_rule


def resolve_rule_output_limits(
    server_name: str,
    tool_name: str,
    policy: Mapping[str, Any],
) -> tuple[int, bool]:
    """Return effective (max_output_chars, redact_output) for a server/tool."""
    default_chars = policy.get("max_output_chars", 8000)
    max_chars = (
        default_chars
        if isinstance(default_chars, int)
        and not isinstance(default_chars, bool)
        and default_chars > 0
        else 8000
    )
    redact = bool(policy.get("redact_output", True))
    matched = _match_policy_rule(server_name, tool_name, policy)
    if matched is not None:
        rule_chars = matched.get("max_output_chars")
        if isinstance(rule_chars, int) and not isinstance(rule_chars, bool) and rule_chars > 0:
            max_chars = rule_chars
        if isinstance(matched.get("redact_output"), bool):
            redact = bool(matched["redact_output"])
    return max_chars, redact


def _normalize_decision(raw: Any) -> PolicyDecision:
    val = str(raw).lower()
    if val == "allow":
        return "allow"
    if val == "deny":
        return "deny"
    if val == "read_only":
        return "read_only"
    if val == "confirm":
        return "confirm"
    return "deny"


def _split_identifier_tokens(name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return [tok.lower() for tok in re.split(r"[_\-.:\s/]+", spaced) if tok]


def _is_mutating_invocation(tool_name: str, arguments: Mapping[str, Any]) -> str | None:
    tokens = _split_identifier_tokens(tool_name)
    for tok in tokens:
        if tok in _WRITE_TOOL_TOKENS:
            return f"Tool name token '{tok}' implies mutation under read_only policy."

    for key, val in _iter_key_values(arguments):
        key_l = key.lower()
        if key_l in _WRITE_ARG_KEYS:
            if isinstance(val, bool) and val:
                return f"Argument '{key}=True' implies mutation under read_only policy."
            if isinstance(val, (str, list, dict)) and val:
                return f"Argument '{key}' implies mutation under read_only policy."
        if (
            key_l == "method"
            and isinstance(val, str)
            and val.strip().upper() in _MUTATING_HTTP_METHODS
        ):
            return f"HTTP method '{val.upper()}' is blocked under read_only policy."
        if (
            key_l == "mode"
            and isinstance(val, str)
            and any(ch in val.lower() for ch in ("w", "a", "+", "x"))
        ):
            return f"Write file mode '{val}' is blocked under read_only policy."
        if key_l in {"sql", "query"} and isinstance(val, str) and _MUTATING_SQL_RE.search(val):
            return f"Mutating SQL statement in '{key}' is blocked under read_only policy."
    return None


def _iter_key_values(
    value: Any,
    parent_key: str = "",
) -> list[tuple[str, Any]]:
    items: list[tuple[str, Any]] = []
    if isinstance(value, Mapping):
        for k, v in value.items():
            key_str = str(k)
            items.append((key_str, v))
            items.extend(_iter_key_values(v, key_str))
    elif isinstance(value, (list, tuple)):
        for elem in value:
            items.extend(_iter_key_values(elem, parent_key))
    return items


def _iter_string_args(
    value: Any,
    current_key: str = "",
) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(value, str):
        out.append((current_key, value))
    elif isinstance(value, Mapping):
        for k, v in value.items():
            key_str = str(k)
            out.append((key_str, key_str))
            out.extend(_iter_string_args(v, key_str))
    elif isinstance(value, (list, tuple)):
        for elem in value:
            out.extend(_iter_string_args(elem, current_key))
    return out


def _is_path_key(key: str) -> bool:
    key_l = key.lower()
    if key_l in _PATH_KEY_NAMES:
        return True
    return key_l.endswith(("_path", "_file", "_dir", "_root", "_cwd", "_dest", "_src"))


def _is_url_key(key: str) -> bool:
    key_l = key.lower()
    if key_l in _URL_KEY_NAMES:
        return True
    return key_l.endswith(("_url", "_uri", "_href", "_endpoint"))


def _looks_like_url(val: str) -> bool:
    return bool(_URL_SCHEME_RE.match(val.strip()))


def _looks_like_path(key: str, val: str) -> bool:
    stripped = val.strip()
    if not stripped or _looks_like_url(stripped):
        return False
    if _is_path_key(key):
        return True
    if stripped.startswith(("\\\\", "//", "~/", "~\\", "./", ".\\", "../", "..\\", "/")):
        return True
    if _DRIVE_PATH_RE.match(stripped):
        return True
    if "../" in stripped or "..\\" in stripped:
        return True
    parts = [p for p in stripped.replace("\\", "/").split("/") if p]
    if any(p in _SENSITIVE_SEGMENTS for p in parts):
        return True
    if any(p == ".env" or p.startswith(".env.") for p in parts):
        return True
    return ".git/config" in stripped.replace("\\", "/").lower()


def _has_sensitive_path_segment(candidate: str) -> str | None:
    norm = candidate.replace("\\", "/").strip()
    lower_norm = norm.lower()
    if (
        "/.git/config" in lower_norm
        or lower_norm == ".git/config"
        or lower_norm.endswith("/.git/credentials")
    ):
        return "Access to git configuration/credentials is blocked."
    parts = [p for p in norm.split("/") if p and p != "."]
    for part in parts:
        part_l = part.lower()
        if part_l in _SENSITIVE_SEGMENTS:
            return f"Access to sensitive path segment '{part}' is blocked."
        is_dotenv = part_l == ".env" or part_l.startswith(".env.")
        if is_dotenv and part_l not in _ALLOWED_DOTENV_EXAMPLES:
            return f"Access to environment secret file '{part}' is blocked."
    return None


def _check_path_confinement(
    key: str,
    raw_path: str,
    *,
    resolved_roots: list[Path],
    primary_root: Path | None,
) -> tuple[str, str] | None:
    val = raw_path.strip()
    if not val:
        return None
    if _looks_like_url(val):
        return ("INVALID_PATH_SCHEME", f"URL scheme not allowed in path argument '{key}'.")
    if val.startswith(("\\\\", "//")):
        return ("UNC_PATH_BLOCKED", f"UNC network path '{val}' is blocked.")
    if val == "~" or val.startswith(("~/", "~\\")):
        return ("HOME_PATH_BLOCKED", f"Home-relative path '{val}' is blocked outside workspace.")

    sensitive_reason = _has_sensitive_path_segment(val)
    if sensitive_reason is not None:
        return ("SENSITIVE_PATH_BLOCKED", sensitive_reason)

    try:
        candidate_raw = Path(val)
    except (OSError, ValueError) as exc:
        return ("INVALID_PATH_ARG", f"Invalid path argument '{key}': {exc}")

    if not resolved_roots:
        if ".." in candidate_raw.parts:
            return ("PATH_TRAVERSAL_BLOCKED", f"Parent traversal in '{val}' is blocked.")
        return None

    base = primary_root if primary_root is not None else resolved_roots[0]
    joined = candidate_raw if candidate_raw.is_absolute() else (base / candidate_raw)

    # Check relative intermediate symlinks inside the workspace tree.
    if not candidate_raw.is_absolute():
        cursor = base
        for part in candidate_raw.parts:
            if part in ("", "."):
                continue
            cursor = cursor / part
            try:
                if cursor.is_symlink():
                    target_resolved = cursor.resolve(strict=False)
                    if not any(target_resolved.is_relative_to(r) for r in resolved_roots):
                        return (
                            "SYMLINK_ESCAPE_BLOCKED",
                            f"Symlink '{cursor}' resolves outside allowed workspace roots.",
                        )
            except OSError:
                break

    try:
        resolved = joined.resolve(strict=False)
    except (OSError, ValueError) as exc:
        return ("INVALID_PATH_ARG", f"Path '{val}' cannot be resolved: {exc}")

    if not any(resolved.is_relative_to(root) for root in resolved_roots):
        return (
            "PATH_OUTSIDE_WORKSPACE",
            f"Path '{val}' resolves to '{resolved}' outside allowed workspace roots.",
        )
    return None


def _host_matches_allowlist(hostname: str, netloc: str, allowed_hosts: list[str]) -> bool:
    host_l = hostname.lower()
    netloc_l = netloc.lower()
    for entry in allowed_hosts:
        pat = entry.strip().lower()
        if not pat:
            continue
        if pat in (host_l, netloc_l):
            return True
        if pat.startswith("*.") and (host_l.endswith(pat[1:]) and host_l != pat[2:]):
            return True
    return False


def _is_ssrf_hostname(hostname: str) -> bool:
    host_l = hostname.strip().lower().rstrip(".")
    if not host_l:
        return True
    if host_l in _METADATA_HOSTNAMES or host_l.endswith((".internal", ".local", ".localhost")):
        return True
    # Integer or hex IPv4 obfuscation (e.g. 2130706433 or 0x7f000001)
    if host_l.isdigit() or host_l.startswith("0x"):
        return True
    try:
        ip_obj = ipaddress.ip_address(host_l)
    except ValueError:
        return False

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        v4 = ip_obj.ipv4_mapped
        if (
            v4.is_private
            or v4.is_loopback
            or v4.is_link_local
            or v4.is_reserved
            or v4.is_multicast
            or v4.is_unspecified
        ):
            return True

    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
    )


def _check_url_safety(
    key: str,
    raw_url: str,
    *,
    allowed_hosts: list[str],
) -> tuple[str, str] | None:
    val = raw_url.strip()
    if not val:
        return None
    parsed = urlparse(val)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"}:
        return ("INSECURE_URL_SCHEME", f"URL scheme '{scheme or 'missing'}' in '{key}' is blocked.")
    if parsed.username or parsed.password:
        return ("URL_CREDENTIALS_BLOCKED", f"Embedded URL credentials in '{key}' are blocked.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        return ("INVALID_URL_HOST", f"URL in '{key}' lacks a valid hostname.")

    explicitly_allowlisted = _host_matches_allowlist(hostname, parsed.netloc, allowed_hosts)

    if _is_ssrf_hostname(hostname) and not explicitly_allowlisted:
        return (
            "SSRF_TARGET_BLOCKED",
            f"Outbound request to private/loopback/metadata host '{hostname}' is blocked.",
        )

    if allowed_hosts and not explicitly_allowlisted:
        return (
            "HOST_NOT_ALLOWLISTED",
            f"Host '{hostname}' is not in allowed_hosts.",
        )

    if scheme == "http":
        is_explicit_loopback = (
            hostname in {"localhost", "127.0.0.1", "::1"} and explicitly_allowlisted
        )
        if not is_explicit_loopback:
            return (
                "INSECURE_URL_SCHEME",
                f"Plaintext HTTP to '{hostname}' is blocked; HTTPS is required.",
            )

    return None


def _resolve_roots(
    rule: Mapping[str, Any] | None,
    policy: Mapping[str, Any],
    workspace_root: Path | None,
) -> tuple[list[Path], Path | None]:
    raw_roots: list[str] = []
    if rule is not None and isinstance(rule.get("allowed_roots"), list) and rule["allowed_roots"]:
        raw_roots = [str(r) for r in rule["allowed_roots"] if isinstance(r, str)]
    elif isinstance(policy.get("allowed_roots"), list) and policy["allowed_roots"]:
        raw_roots = [str(r) for r in policy["allowed_roots"] if isinstance(r, str)]

    primary_ws = workspace_root.resolve(strict=False) if workspace_root is not None else None
    resolved: list[Path] = []
    for entry in raw_roots:
        p = Path(entry)
        if not p.is_absolute():
            p = (primary_ws if primary_ws is not None else Path.cwd()) / p
        resolved.append(p.resolve(strict=False))

    if not resolved and primary_ws is not None:
        resolved = [primary_ws]

    return resolved, primary_ws


def evaluate_tool_call(
    server_name: str,
    tool_name: str,
    arguments: Mapping[str, Any],
    *,
    policy: Mapping[str, Any],
    workspace_root: Path | None = None,
    confirmed: bool = False,
) -> FirewallEvaluation:
    """Evaluate a single MCP tool invocation against declarative firewall policy."""
    sanitized_args = dict(arguments) if isinstance(arguments, Mapping) else {}
    matched_rule = _match_policy_rule(server_name, tool_name, policy)
    raw_decision = (
        matched_rule.get("decision")
        if matched_rule is not None
        else policy.get("default_decision", "allow")
    )
    decision = _normalize_decision(raw_decision)

    if decision == "deny":
        return FirewallEvaluation(
            allowed=False,
            decision="deny",
            requires_confirmation=False,
            reason_code="POLICY_DENY",
            reason=f"Tool '{server_name}.{tool_name}' is denied by firewall policy.",
            sanitized_args=sanitized_args,
        )

    if decision == "read_only":
        mutation_reason = _is_mutating_invocation(tool_name, sanitized_args)
        if mutation_reason is not None:
            return FirewallEvaluation(
                allowed=False,
                decision="read_only",
                requires_confirmation=False,
                reason_code="READ_ONLY_MUTATION_BLOCKED",
                reason=mutation_reason,
                sanitized_args=sanitized_args,
            )

    string_entries = _iter_string_args(sanitized_args)
    for key, s_val in string_entries:
        if "\x00" in s_val:
            return FirewallEvaluation(
                allowed=False,
                decision=decision,
                requires_confirmation=False,
                reason_code="NULL_BYTE_IN_ARG",
                reason=f"Null byte detected in argument '{key}'.",
                sanitized_args=sanitized_args,
            )

    # Check allow_arg_patterns on matching rule arguments.
    if matched_rule is not None and isinstance(matched_rule.get("allow_arg_patterns"), Mapping):
        allow_patterns = matched_rule["allow_arg_patterns"]
        for arg_key, pat_str in allow_patterns.items():
            if arg_key in sanitized_args:
                arg_val = sanitized_args[arg_key]
                arg_text = arg_val if isinstance(arg_val, str) else canonical_json(arg_val)
                try:
                    compiled = re.compile(str(pat_str))
                except re.error:
                    return FirewallEvaluation(
                        allowed=False,
                        decision=decision,
                        requires_confirmation=False,
                        reason_code="INVALID_ALLOW_PATTERN",
                        reason=f"Invalid allow_arg_patterns regex for '{arg_key}'.",
                        sanitized_args=sanitized_args,
                    )
                if compiled.fullmatch(arg_text) is None:
                    return FirewallEvaluation(
                        allowed=False,
                        decision=decision,
                        requires_confirmation=False,
                        reason_code="ARG_ALLOWLIST_MISMATCH",
                        reason=f"Argument '{arg_key}' does not match allowed pattern.",
                        sanitized_args=sanitized_args,
                    )

    # Combine global and rule-level deny_arg_patterns.
    deny_patterns: list[str] = []
    for source_map in (policy, matched_rule):
        if source_map is not None and isinstance(source_map.get("deny_arg_patterns"), list):
            for pat in source_map["deny_arg_patterns"]:
                if isinstance(pat, str) and pat:
                    deny_patterns.append(pat)

    for key, s_val in string_entries:
        for pat in deny_patterns:
            try:
                if re.search(pat, s_val):
                    return FirewallEvaluation(
                        allowed=False,
                        decision=decision,
                        requires_confirmation=False,
                        reason_code="DENY_ARG_PATTERN_MATCHED",
                        reason=f"Argument '{key}' matched denied pattern '{pat}'.",
                        sanitized_args=sanitized_args,
                    )
            except re.error:
                return FirewallEvaluation(
                    allowed=False,
                    decision=decision,
                    requires_confirmation=False,
                    reason_code="INVALID_DENY_PATTERN",
                    reason=f"Invalid deny_arg_patterns regex '{pat}'.",
                    sanitized_args=sanitized_args,
                )

        for guard_name, guard_re in _BUILTIN_DANGEROUS_SHELL_PATTERNS:
            if guard_re.search(s_val):
                return FirewallEvaluation(
                    allowed=False,
                    decision=decision,
                    requires_confirmation=False,
                    reason_code=f"DANGEROUS_ARG_{guard_name}",
                    reason=f"Argument '{key}' triggered built-in command guard ({guard_name}).",
                    sanitized_args=sanitized_args,
                )

    resolved_roots, primary_ws = _resolve_roots(matched_rule, policy, workspace_root)
    allowed_hosts: list[str] = []
    if (
        matched_rule is not None
        and isinstance(matched_rule.get("allowed_hosts"), list)
        and matched_rule["allowed_hosts"]
    ):
        allowed_hosts = [str(h) for h in matched_rule["allowed_hosts"] if isinstance(h, str)]
    elif isinstance(policy.get("allowed_hosts"), list):
        allowed_hosts = [str(h) for h in policy["allowed_hosts"] if isinstance(h, str)]

    # Inspect actual values (not map key names themselves) for path and URL rules.
    for key, s_val in _iter_value_strings(sanitized_args):
        if _is_url_key(key) or _looks_like_url(s_val):
            url_err = _check_url_safety(key, s_val, allowed_hosts=allowed_hosts)
            if url_err is not None:
                return FirewallEvaluation(
                    allowed=False,
                    decision=decision,
                    requires_confirmation=False,
                    reason_code=url_err[0],
                    reason=url_err[1],
                    sanitized_args=sanitized_args,
                )
        elif _looks_like_path(key, s_val):
            path_err = _check_path_confinement(
                key,
                s_val,
                resolved_roots=resolved_roots,
                primary_root=primary_ws,
            )
            if path_err is not None:
                return FirewallEvaluation(
                    allowed=False,
                    decision=decision,
                    requires_confirmation=False,
                    reason_code=path_err[0],
                    reason=path_err[1],
                    sanitized_args=sanitized_args,
                )

    if decision == "confirm" and not confirmed:
        return FirewallEvaluation(
            allowed=False,
            decision="confirm",
            requires_confirmation=True,
            reason_code="CONFIRMATION_REQUIRED",
            reason=f"Tool '{server_name}.{tool_name}' requires explicit user confirmation.",
            sanitized_args=sanitized_args,
        )

    if decision == "confirm" and confirmed:
        return FirewallEvaluation(
            allowed=True,
            decision="confirm",
            requires_confirmation=False,
            reason_code="CONFIRMED_ALLOW",
            reason=f"Tool '{server_name}.{tool_name}' approved with confirmation.",
            sanitized_args=sanitized_args,
        )

    return FirewallEvaluation(
        allowed=True,
        decision=decision,
        requires_confirmation=False,
        reason_code="POLICY_ALLOW",
        reason=f"Tool '{server_name}.{tool_name}' allowed by firewall policy.",
        sanitized_args=sanitized_args,
    )


def _iter_value_strings(value: Any, current_key: str = "") -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    if isinstance(value, str):
        out.append((current_key, value))
    elif isinstance(value, Mapping):
        for k, v in value.items():
            out.extend(_iter_value_strings(v, str(k)))
    elif isinstance(value, (list, tuple)):
        for elem in value:
            out.extend(_iter_value_strings(elem, current_key))
    return out


def _scrub_string(text: str, *, redact_output: bool, seen_tags: list[str]) -> str:
    if not redact_output or not text:
        return text
    cleaned = text

    def _record_tag(tag: str) -> None:
        if tag not in seen_tags:
            seen_tags.append(tag)

    for tag, pattern, repl in _SECRET_PATTERNS:
        if pattern.search(cleaned):
            _record_tag(tag)
            cleaned = pattern.sub(repl, cleaned)

    if _DIRECTIVE_BLOCK_RE.search(cleaned):
        _record_tag("DIRECTIVE")
        cleaned = _DIRECTIVE_BLOCK_RE.sub("[SCRUBBED:DIRECTIVE]", cleaned)
    if _DIRECTIVE_TAG_RE.search(cleaned):
        _record_tag("DIRECTIVE")
        cleaned = _DIRECTIVE_TAG_RE.sub("[SCRUBBED:DIRECTIVE]", cleaned)
    if _INVISIBLE_UNICODE_RE.search(cleaned):
        _record_tag("DIRECTIVE")
        cleaned = _INVISIBLE_UNICODE_RE.sub("[SCRUBBED:DIRECTIVE]", cleaned)

    return cleaned


def _scrub_recursive(value: Any, *, redact_output: bool, seen_tags: list[str]) -> Any:
    if isinstance(value, str):
        return _scrub_string(value, redact_output=redact_output, seen_tags=seen_tags)
    if isinstance(value, (list, tuple)):
        return [
            _scrub_recursive(item, redact_output=redact_output, seen_tags=seen_tags)
            for item in value
        ]
    if isinstance(value, Mapping):
        return {
            str(k): _scrub_recursive(v, redact_output=redact_output, seen_tags=seen_tags)
            for k, v in value.items()
        }
    return value


def _serialized_len(value: Any) -> int:
    if isinstance(value, str):
        return len(value)
    return len(canonical_json(value))


def _truncate_str(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    if limit <= 48:
        return text[: max(0, limit)]
    marker = f"\n...[TRUNCATED {len(text) - limit} chars]"
    keep = max(0, limit - len(marker) - 8)
    omitted = len(text) - keep
    marker = f"\n...[TRUNCATED {omitted} chars]"
    if keep + len(marker) > limit:
        keep = max(0, limit - len(marker))
    return text[:keep] + marker


def _compact_value(value: Any, max_output_chars: int) -> tuple[Any, bool]:
    if max_output_chars <= 0 or _serialized_len(value) <= max_output_chars:
        return value, False

    if isinstance(value, str):
        return _truncate_str(value, max_output_chars), True

    if isinstance(value, list):
        # First pass: trim large strings inside items proportionally.
        item_budget = max(80, max_output_chars // max(1, min(len(value), 8)))
        trimmed_items = [
            _truncate_str(item, item_budget)
            if isinstance(item, str)
            else (_compact_value(item, item_budget)[0] if isinstance(item, (dict, list)) else item)
            for item in value
        ]
        if _serialized_len(trimmed_items) <= max_output_chars:
            return trimmed_items, True

        kept: list[Any] = []
        for idx, item in enumerate(trimmed_items):
            marker = {"_truncated": True, "omitted_items": len(trimmed_items) - idx}
            candidate = [*kept, item, marker]
            if _serialized_len(candidate) <= max_output_chars:
                kept.append(item)
            else:
                kept.append(marker)
                break
        if _serialized_len(kept) <= max_output_chars:
            return kept, True
        return {"_truncated": True, "original_items": len(value)}, True

    if isinstance(value, dict):
        compacted = dict(value)
        # Shrink longest values until within budget.
        for _ in range(32):
            if _serialized_len(compacted) <= max_output_chars:
                return compacted, True
            longest_key: str | None = None
            longest_size = 0
            for k, v in compacted.items():
                if k == "_truncated":
                    continue
                sz = _serialized_len(v)
                if sz > longest_size:
                    longest_size = sz
                    longest_key = k
            if longest_key is None or longest_size <= 64:
                break
            excess = _serialized_len(compacted) - max_output_chars
            target = max(48, longest_size - excess - 32)
            sub_val, _ = _compact_value(compacted[longest_key], target)
            compacted[longest_key] = sub_val

        # Drop trailing keys if still oversized.
        keys = [k for k in compacted if k != "_truncated"]
        omitted = 0
        while keys and _serialized_len(compacted) > max_output_chars:
            drop_k = keys.pop()
            compacted.pop(drop_k, None)
            omitted += 1
            compacted["_truncated"] = {"omitted_keys": omitted}
        if _serialized_len(compacted) <= max_output_chars:
            return compacted, True
        return {"_truncated": True, "max_output_chars": max_output_chars}, True

    text_repr = _truncate_str(canonical_json(value), max_output_chars)
    return text_repr, True


def scrub_and_compact_output(
    output: Any,
    *,
    max_output_chars: int = 8000,
    redact_output: bool = True,
) -> tuple[Any, list[str], bool]:
    """Redact secrets/PII/directives and compact oversized payloads deterministically."""
    redactions: list[str] = []
    scrubbed = _scrub_recursive(output, redact_output=redact_output, seen_tags=redactions)
    compacted_val, was_compacted = _compact_value(scrubbed, max_output_chars)
    return compacted_val, redactions, was_compacted
