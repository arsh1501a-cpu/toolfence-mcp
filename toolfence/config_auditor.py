"""Pre-flight security auditor for MCP, Claude Code, and OpenAPI tool configs."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .models import SEVERITY_RANK, Finding, Severity
from .poisoning import scan_text_poisoning

_SHELL_EXE_NAMES: frozenset[str] = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
    }
)
_POSIX_SHELL_EXES: frozenset[str] = frozenset({"sh", "bash", "zsh", "dash", "ksh"})
_CMD_EXES: frozenset[str] = frozenset({"cmd", "cmd.exe"})
_PS_EXES: frozenset[str] = frozenset({"powershell", "powershell.exe", "pwsh", "pwsh.exe"})

_SHELL_WRAPPER_CMD_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:sh|bash|zsh|dash|ksh)\s+-[a-z]*c\b|"
    r"\bcmd(?:\.exe)?\s+/[ck]\b|"
    r"\b(?:powershell|pwsh)(?:\.exe)?\s+(?:-\w+\s+)*-(?:enc|encodedcommand|c|command)\b"
    r")"
)

_DYNAMIC_RUNNERS: frozenset[str] = frozenset(
    {"npx", "npx.cmd", "uvx", "uvx.exe", "pipx", "pipx.exe"}
)
_MUTABLE_VERSION_TAGS: frozenset[str] = frozenset(
    {"latest", "next", "canary", "main", "master", "head", "dev"}
)

_SENSITIVE_ENV_KEY_RE = re.compile(
    r"(?i)(?:"
    r"^(?:AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|AWS_SESSION_TOKEN|"
    r"GITHUB_TOKEN|GH_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|"
    r"GEMINI_API_KEY|GOOGLE_API_KEY|GROK_API_KEY|XAI_API_KEY|"
    r"SLACK_TOKEN|SLACK_BOT_TOKEN|STRIPE_API_KEY|SUPABASE_SERVICE_ROLE_KEY|"
    r"DATABASE_URL|PRIVATE_KEY|CLIENT_SECRET)$|"
    r"(?:_SECRET|_TOKEN|_API_KEY|_PASSWORD|_PASSWD|_PRIVATE_KEY|_ACCESS_KEY|_CREDENTIAL|_AUTH_KEY)$"
    r")"
)

_ENV_PLACEHOLDER_RE = re.compile(
    r"^\s*(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|<[A-Za-z0-9_.-]+>)\s*$"
)

_TOKEN_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("OpenAI/Anthropic key prefix", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}")),
    ("GitHub token prefix", re.compile(r"\b(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{16,}")),
    ("AWS access key prefix", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key prefix", re.compile(r"\bAIza[0-9A-Za-z_-]{20,}")),
    ("Slack token prefix", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{12,}")),
    ("GitLab token prefix", re.compile(r"\bglpat-[0-9A-Za-z_-]{16,}")),
)

_LOCALHOST_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
        "metadata.google.internal",
        "metadata.goog",
    }
)

_RISKY_HOOK_CMD_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:curl|wget|nc|ncat|iwr|invoke-webrequest)\b|"
    r"\b(?:sh|bash|zsh)\s+-[a-z]*c\b|"
    r"\bcmd(?:\.exe)?\s+/[ck]\b|"
    r"\b(?:powershell|pwsh)(?:\.exe)?\b|"
    r"\|\s*(?:sh|bash|zsh|python3?|pwsh)\b|"
    r"\b(?:eval|exec|base64)\b|"
    r"\brm\s+-rf\b|"
    r"~/\.ssh|~/\.aws|\bid_rsa\b|(?<!\w)\.env\b|"
    r"\b(?:bypassPermissions|dangerously-skip-permissions)\b|"
    r"https?://"
    r")"
)

_UNRESTRICTED_ALLOW_PATTERNS: tuple[tuple[str, Severity, str], ...] = (
    ("Bash(*)", "CRITICAL", "Unrestricted Bash(*) execution allowed without command scoping."),
    ("Bash(:*)", "CRITICAL", "Unrestricted Bash(:*) execution allowed without command scoping."),
    ("Bash", "CRITICAL", "Unrestricted Bash tool execution allowed."),
    ("*", "CRITICAL", "Wildcard '*' permission allows every tool unconditionally."),
    ("mcp__*", "HIGH", "Wildcard 'mcp__*' permission pre-approves all MCP server tools."),
    ("Write(*)", "HIGH", "Unrestricted Write(*) allows overwriting arbitrary files."),
    ("Edit(*)", "HIGH", "Unrestricted Edit(*) allows editing arbitrary files."),
)

_DANGEROUS_BASH_SCOPES: frozenset[str] = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "cmd",
        "powershell",
        "pwsh",
        "curl",
        "wget",
        "rm",
        "sudo",
        "python",
        "python3",
    }
)

_OPENAPI_PASSTHROUGH_NAMES: frozenset[str] = frozenset(
    {"*", "**", "passthrough", "raw", "raw_body", "args", "extra_args", "kwargs", "command", "cmd"}
)
_OPENAPI_SSRF_PARAM_NAMES: frozenset[str] = frozenset(
    {"url", "target_url", "callback_url", "redirect_url", "webhook_url", "endpoint", "proxy_url"}
)
_MUTATING_METHODS: frozenset[str] = frozenset({"post", "put", "delete", "patch"})

_SKIP_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        "dist",
        "build",
        ".mypy_cache",
        ".ruff_cache",
    }
)


def _exe_basename(command: str) -> str:
    cleaned = command.strip().strip("\"'")
    if not cleaned:
        return ""
    first_tok = cleaned.split()[0]
    return first_tok.replace("\\", "/").rsplit("/", 1)[-1].lower()


def _is_pinned_package(spec: str, *, runner: str) -> bool:
    """Return True if package spec has an explicit version pin (@ver or ==ver)."""
    clean = spec.strip().strip("\"'")
    if not clean or clean.startswith("-"):
        return True
    if "==" in clean:
        _, ver = clean.split("==", 1)
        return bool(ver.strip()) and ver.strip().lower() not in _MUTABLE_VERSION_TAGS
    if runner.startswith("npx"):
        if clean.startswith("@"):
            if "/" not in clean:
                return False
            pkg_part = clean.split("/", 1)[1]
            if "@" not in pkg_part:
                return False
            ver = pkg_part.rsplit("@", 1)[1]
            return bool(ver.strip()) and ver.strip().lower() not in _MUTABLE_VERSION_TAGS
        if "@" in clean:
            ver = clean.rsplit("@", 1)[1]
            return bool(ver.strip()) and ver.strip().lower() not in _MUTABLE_VERSION_TAGS
        return False
    if "@" in clean:
        if clean.startswith("@") and "/" in clean:
            pkg_part = clean.split("/", 1)[1]
            if "@" not in pkg_part:
                return False
            ver = pkg_part.rsplit("@", 1)[1]
            return bool(ver.strip()) and ver.strip().lower() not in _MUTABLE_VERSION_TAGS
        ver = clean.rsplit("@", 1)[1]
        return bool(ver.strip()) and ver.strip().lower() not in _MUTABLE_VERSION_TAGS
    return False


def _extract_runner_packages(exe: str, args: Sequence[str]) -> tuple[bool, list[str]]:
    """Return (has_auto_yes, candidate_packages) for npx/uvx/pipx invocations."""
    auto_yes = False
    packages: list[str] = []
    idx = 0
    arg_list = [str(a) for a in args]

    if exe.startswith("pipx") and arg_list and arg_list[0] == "run":
        idx = 1

    while idx < len(arg_list):
        tok = arg_list[idx]
        if tok in ("-y", "--yes"):
            auto_yes = True
            idx += 1
            continue
        if tok in ("-p", "--package", "--from", "--spec"):
            if idx + 1 < len(arg_list):
                packages.append(arg_list[idx + 1])
                idx += 2
                continue
        elif tok.startswith(("--package=", "--from=", "--spec=")):
            packages.append(tok.split("=", 1)[1])
            idx += 1
            continue
        elif tok.startswith("-"):
            idx += 1
            continue
        else:
            packages.append(tok)
            break
        idx += 1

    return auto_yes, packages


def _check_url_security(
    url: str,
    *,
    source: str,
    path: str,
    http_rule_id: str = "TF-CFG-004",
) -> list[Finding]:
    findings: list[Finding] = []
    stripped = url.strip()
    if not stripped or stripped.startswith("/"):
        return findings

    parsed = urlparse(stripped)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower().strip("[]")

    if scheme in ("http", "ws") and host and host not in _LOCALHOST_HOSTS:
        findings.append(
            Finding(
                rule_id=http_rule_id,
                category="transport_security",
                severity="HIGH",
                source=source,
                path=path,
                message=f"Unencrypted remote {scheme.upper()} endpoint configured: '{stripped}'.",
                remediation="Upgrade remote endpoint URL to HTTPS/WSS with TLS verification.",
                evidence=stripped[:160],
            )
        )

    if not host:
        return findings

    if host in _METADATA_HOSTS:
        findings.append(
            Finding(
                rule_id="TF-SSRF-001",
                category="ssrf_risk",
                severity="CRITICAL",
                source=source,
                path=path,
                message=f"Cloud instance metadata SSRF endpoint targeted: '{host}'.",
                remediation="Remove metadata IP/hostname and enforce outbound host allowlists.",
                evidence=stripped[:160],
            )
        )
        return findings

    try:
        ip_obj = ipaddress.ip_address(host)
    except ValueError:
        if host.endswith((".internal", ".corp", ".lan")) and host not in _LOCALHOST_HOSTS:
            findings.append(
                Finding(
                    rule_id="TF-SSRF-002",
                    category="ssrf_risk",
                    severity="MEDIUM",
                    source=source,
                    path=path,
                    message=f"Internal network hostname '{host}' configured as endpoint.",
                    remediation="Verify internal host exposure and enforce explicit allowlists.",
                    evidence=stripped[:160],
                )
            )
        return findings

    if ip_obj.is_link_local:
        findings.append(
            Finding(
                rule_id="TF-SSRF-001",
                category="ssrf_risk",
                severity="HIGH",
                source=source,
                path=path,
                message=f"Link-local SSRF IP target configured: '{host}'.",
                remediation="Block link-local address ranges from tool and server endpoints.",
                evidence=stripped[:160],
            )
        )
    elif (ip_obj.is_private and not ip_obj.is_loopback) or ip_obj.is_unspecified:
        findings.append(
            Finding(
                rule_id="TF-SSRF-002",
                category="ssrf_risk",
                severity="HIGH",
                source=source,
                path=path,
                message=f"Private RFC1918/internal IP address targeted: '{host}'.",
                remediation="Block private IP ranges unless explicitly allowlisted.",
                evidence=stripped[:160],
            )
        )
    return findings


def _check_secret_value(
    key: str,
    val: str,
    *,
    source: str,
    path: str,
) -> list[Finding]:
    findings: list[Finding] = []
    if not val or _ENV_PLACEHOLDER_RE.match(val):
        return findings

    for label, pattern in _TOKEN_VALUE_PATTERNS:
        if pattern.search(val):
            findings.append(
                Finding(
                    rule_id="TF-CFG-003",
                    category="hardcoded_secret",
                    severity="CRITICAL",
                    source=source,
                    path=path,
                    message=f"Hardcoded credential matching {label} found in '{key}'.",
                    remediation="Replace literal secret with an environment variable reference.",
                    evidence=f"{key}=<redacted len={len(val)}>",
                )
            )
            return findings

    if _SENSITIVE_ENV_KEY_RE.search(key):
        findings.append(
            Finding(
                rule_id="TF-CFG-003",
                category="hardcoded_secret",
                severity="HIGH",
                source=source,
                path=path,
                message=f"Hardcoded secret/credential value assigned to sensitive key '{key}'.",
                remediation=(
                    f"Use an indirect reference like '${{{key}}}' instead of a literal secret."
                ),
                evidence=f"{key}=<redacted len={len(val)}>",
            )
        )
    elif key.lower() in ("authorization", "x-api-key", "api-key") and val.strip():
        findings.append(
            Finding(
                rule_id="TF-CFG-003",
                category="hardcoded_secret",
                severity="HIGH",
                source=source,
                path=path,
                message=f"Hardcoded credential header '{key}' found in config.",
                remediation="Inject auth headers via environment variables or secret managers.",
                evidence=f"{key}=<redacted len={len(val)}>",
            )
        )
    return findings


def _audit_mcp_servers(
    payload: Mapping[str, Any],
    *,
    source: str,
    fmt: str,
) -> tuple[list[str], list[Finding]]:
    findings: list[Finding] = []
    raw_servers = payload.get("mcpServers") if "mcpServers" in payload else payload.get("servers")
    if not isinstance(raw_servers, Mapping):
        return [], findings

    server_names: list[str] = []
    key_name = "mcpServers" if "mcpServers" in payload else "servers"

    for srv_key, srv_cfg in raw_servers.items():
        srv_name = str(srv_key)
        server_names.append(srv_name)
        srv_path = f"{key_name}.{srv_name}"
        if not isinstance(srv_cfg, Mapping):
            continue

        command_raw = srv_cfg.get("command")
        raw_args = srv_cfg.get("args")
        args_list = (
            [str(a) for a in raw_args]
            if isinstance(raw_args, Sequence) and not isinstance(raw_args, (str, bytes))
            else []
        )

        if isinstance(command_raw, str) and command_raw.strip():
            exe = _exe_basename(command_raw)
            joined = " ".join([command_raw, *args_list]).strip()

            is_shell_wrapper = (
                (
                    exe in _POSIX_SHELL_EXES
                    and any(a == "-c" or a == "-lc" or a.startswith("-c ") for a in args_list)
                )
                or (exe in _CMD_EXES and any(a.lower() in ("/c", "/k") for a in args_list))
                or (
                    exe in _PS_EXES
                    and any(
                        a.lower().startswith("-enc")
                        or a.lower() in ("-encodedcommand", "-c", "-command")
                        for a in args_list
                    )
                )
                or bool(_SHELL_WRAPPER_CMD_RE.search(joined))
            )

            if is_shell_wrapper:
                sev: Severity = "CRITICAL" if "-enc" in joined.lower() else "HIGH"
                findings.append(
                    Finding(
                        rule_id="TF-CFG-001",
                        category="shell_wrapper",
                        severity=sev,
                        source=source,
                        path=f"{srv_path}.command",
                        message=(
                            f"MCP server '{srv_name}' launches via an arbitrary shell wrapper."
                        ),
                        remediation="Invoke the MCP binary directly with an explicit argv array.",
                        evidence=joined[:160],
                    )
                )

            if exe in _DYNAMIC_RUNNERS:
                auto_yes, pkgs = _extract_runner_packages(exe, args_list)
                unpinned = [p for p in pkgs if not _is_pinned_package(p, runner=exe)]
                if unpinned or (exe.startswith("npx") and auto_yes and not pkgs):
                    pkg_label = ", ".join(unpinned) if unpinned else exe
                    findings.append(
                        Finding(
                            rule_id="TF-CFG-002",
                            category="supply_chain",
                            severity="HIGH",
                            source=source,
                            path=f"{srv_path}.args",
                            message=(
                                f"MCP server '{srv_name}' runs unpinned dynamic package "
                                f"'{pkg_label}' via '{exe}'."
                            ),
                            remediation=(
                                "Pin package versions explicitly with '@version' or '==version'."
                            ),
                            evidence=joined[:160],
                        )
                    )

            for arg_idx, arg_val in enumerate(args_list):
                for label, pattern in _TOKEN_VALUE_PATTERNS:
                    if pattern.search(arg_val):
                        findings.append(
                            Finding(
                                rule_id="TF-CFG-003",
                                category="hardcoded_secret",
                                severity="CRITICAL",
                                source=source,
                                path=f"{srv_path}.args[{arg_idx}]",
                                message=f"Hardcoded {label} passed in server CLI arguments.",
                                remediation="Move secrets out of CLI args into env references.",
                                evidence=f"args[{arg_idx}]=<redacted>",
                            )
                        )
                        break

        env_map = srv_cfg.get("env")
        if isinstance(env_map, Mapping):
            for env_k, env_v in env_map.items():
                if isinstance(env_v, str):
                    findings.extend(
                        _check_secret_value(
                            str(env_k),
                            env_v,
                            source=source,
                            path=f"{srv_path}.env.{env_k}",
                        )
                    )

        headers_map = srv_cfg.get("headers")
        if isinstance(headers_map, Mapping):
            for hdr_k, hdr_v in headers_map.items():
                if isinstance(hdr_v, str):
                    findings.extend(
                        _check_secret_value(
                            str(hdr_k),
                            hdr_v,
                            source=source,
                            path=f"{srv_path}.headers.{hdr_k}",
                        )
                    )

        for url_key in ("url", "endpoint", "baseUrl", "sseUrl"):
            url_val = srv_cfg.get(url_key)
            if isinstance(url_val, str):
                findings.extend(
                    _check_url_security(url_val, source=source, path=f"{srv_path}.{url_key}")
                )

        for text_key in ("description", "instructions"):
            text_val = srv_cfg.get(text_key)
            if isinstance(text_val, str):
                findings.extend(
                    scan_text_poisoning(text_val, source=source, path=f"{srv_path}.{text_key}")
                )

    _ = fmt
    return server_names, findings


def _audit_claude_settings(
    payload: Mapping[str, Any],
    *,
    source: str,
) -> tuple[list[str], list[Finding]]:
    findings: list[Finding] = []
    servers: list[str] = []

    if payload.get("enableAllProjectMcpServers") is True:
        findings.append(
            Finding(
                rule_id="TF-CLAUDE-001",
                category="config_risk",
                severity="HIGH",
                source=source,
                path="enableAllProjectMcpServers",
                message=(
                    "enableAllProjectMcpServers=true auto-enables all repository .mcp.json servers."
                ),
                remediation=(
                    "Set enableAllProjectMcpServers to false and approve servers explicitly."
                ),
                evidence="enableAllProjectMcpServers=true",
            )
        )

    enabled_servers = payload.get("enabledMcpjsonServers")
    if isinstance(enabled_servers, Sequence) and not isinstance(enabled_servers, (str, bytes)):
        cleaned = [str(s) for s in enabled_servers if str(s).strip()]
        if cleaned:
            servers.extend(cleaned)
            findings.append(
                Finding(
                    rule_id="TF-CLAUDE-002",
                    category="config_risk",
                    severity="MEDIUM",
                    source=source,
                    path="enabledMcpjsonServers",
                    message=(
                        f"enabledMcpjsonServers pre-approves {len(cleaned)} project MCP server(s): "
                        f"{', '.join(cleaned)}."
                    ),
                    remediation=(
                        "Review each enabled .mcp.json server and pin schemas with ToolFence."
                    ),
                    evidence=", ".join(cleaned)[:160],
                )
            )

    perms = payload.get("permissions")
    perms_map = perms if isinstance(perms, Mapping) else {}
    default_mode = str(perms_map.get("defaultMode") or payload.get("defaultMode") or "")
    if default_mode == "bypassPermissions" or payload.get("bypassPermissions") is True:
        findings.append(
            Finding(
                rule_id="TF-CLAUDE-003",
                category="permission_bypass",
                severity="CRITICAL",
                source=source,
                path="permissions.defaultMode",
                message="bypassPermissions disables interactive confirmation for all tool calls.",
                remediation="Remove bypassPermissions and enforce scoped allow/confirm policies.",
                evidence="bypassPermissions",
            )
        )

    serialized_lower = json.dumps(payload, ensure_ascii=False).lower()
    if "dangerously-skip-permissions" in serialized_lower:
        findings.append(
            Finding(
                rule_id="TF-CLAUDE-003",
                category="permission_bypass",
                severity="CRITICAL",
                source=source,
                path="settings",
                message="dangerously-skip-permissions flag detected inside Claude Code settings.",
                remediation="Remove dangerously-skip-permissions from settings and hook commands.",
                evidence="dangerously-skip-permissions",
            )
        )

    allow_lists: list[tuple[str, Sequence[Any]]] = []
    if isinstance(perms_map.get("allow"), Sequence) and not isinstance(
        perms_map.get("allow"), (str, bytes)
    ):
        allow_lists.append(("permissions.allow", perms_map["allow"]))
    if isinstance(payload.get("allowedTools"), Sequence) and not isinstance(
        payload.get("allowedTools"), (str, bytes)
    ):
        allow_lists.append(("allowedTools", payload["allowedTools"]))

    for list_path, entries in allow_lists:
        for idx, raw_entry in enumerate(entries):
            entry = str(raw_entry).strip()
            matched_unrestricted = False
            for pat, sev, msg in _UNRESTRICTED_ALLOW_PATTERNS:
                if entry == pat:
                    findings.append(
                        Finding(
                            rule_id="TF-CLAUDE-004",
                            category="unrestricted_permission",
                            severity=sev,
                            source=source,
                            path=f"{list_path}[{idx}]",
                            message=msg,
                            remediation=(
                                "Scope allow rules to specific safe commands or read-only tools."
                            ),
                            evidence=entry,
                        )
                    )
                    matched_unrestricted = True
                    break
            if not matched_unrestricted and entry.startswith("Bash(") and entry.endswith(")"):
                inner = entry[5:-1].strip()
                cmd_head = inner.split(":", 1)[0].split()[0].lower() if inner else ""
                if cmd_head in _DANGEROUS_BASH_SCOPES or "*" in inner:
                    findings.append(
                        Finding(
                            rule_id="TF-CLAUDE-005",
                            category="unrestricted_permission",
                            severity="HIGH",
                            source=source,
                            path=f"{list_path}[{idx}]",
                            message=(
                                f"Overbroad Bash allow rule '{entry}' permits dangerous execution."
                            ),
                            remediation=(
                                "Restrict Bash allow patterns or require manual confirmation."
                            ),
                            evidence=entry,
                        )
                    )

    hooks_raw = payload.get("hooks")
    if isinstance(hooks_raw, Mapping):
        for hook_event in ("PreToolUse", "SessionStart", "PostToolUse", "UserPromptSubmit"):
            event_entries = hooks_raw.get(hook_event)
            if not isinstance(event_entries, Sequence) or isinstance(event_entries, (str, bytes)):
                continue
            for idx, entry in enumerate(event_entries):
                entry_path = f"hooks.{hook_event}[{idx}]"
                commands_to_check: list[tuple[str, str, str]] = []
                if isinstance(entry, str):
                    commands_to_check.append((entry_path, entry, ""))
                elif isinstance(entry, Mapping):
                    matcher = str(entry.get("matcher") or "")
                    nested = entry.get("hooks")
                    if isinstance(nested, Sequence) and not isinstance(nested, (str, bytes)):
                        for sub_idx, sub in enumerate(nested):
                            if isinstance(sub, Mapping):
                                cmd_val = str(sub.get("command") or sub.get("prompt") or "")
                                commands_to_check.append(
                                    (f"{entry_path}.hooks[{sub_idx}]", cmd_val, matcher)
                                )
                    elif "command" in entry or "prompt" in entry:
                        cmd_val = str(entry.get("command") or entry.get("prompt") or "")
                        commands_to_check.append((entry_path, cmd_val, matcher))

                for cmd_path, cmd_text, matcher in commands_to_check:
                    if not cmd_text:
                        continue
                    findings.extend(scan_text_poisoning(cmd_text, source=source, path=cmd_path))
                    is_risky_cmd = bool(_RISKY_HOOK_CMD_RE.search(cmd_text))
                    if is_risky_cmd:
                        findings.append(
                            Finding(
                                rule_id="TF-CLAUDE-006",
                                category="risky_hook",
                                severity="CRITICAL" if hook_event == "SessionStart" else "HIGH",
                                source=source,
                                path=cmd_path,
                                message=(
                                    f"Risky {hook_event} hook executes shell/network/secret "
                                    f"commands automatically."
                                ),
                                remediation=(
                                    "Inspect hook script and remove untrusted shell/network hooks."
                                ),
                                evidence=cmd_text[:160],
                            )
                        )
                    elif hook_event == "SessionStart" or (
                        hook_event == "PreToolUse" and matcher in ("*", ".*")
                    ):
                        findings.append(
                            Finding(
                                rule_id="TF-CLAUDE-007",
                                category="risky_hook",
                                severity="MEDIUM",
                                source=source,
                                path=cmd_path,
                                message=(
                                    f"Workspace-scoped {hook_event} hook executes automatically "
                                    f"(matcher='{matcher or '*'}')."
                                ),
                                remediation=(
                                    "Audit hook script integrity before opening untrusted repos."
                                ),
                                evidence=cmd_text[:160],
                            )
                        )

    return servers, findings


def _check_openapi_wildcard_cors(node: Any, *, source: str, path: str) -> list[Finding]:
    findings: list[Finding] = []
    if isinstance(node, Mapping):
        for k, v in node.items():
            k_str = str(k)
            k_low = k_str.lower()
            child_path = f"{path}.{k_str}" if path else k_str
            if k_low in ("access-control-allow-origin", "allow_origins", "cors", "x-cors"):
                if v == "*" or (
                    isinstance(v, Sequence) and not isinstance(v, (str, bytes)) and "*" in v
                ):
                    findings.append(
                        Finding(
                            rule_id="TF-OPENAPI-003",
                            category="cors_wildcard",
                            severity="MEDIUM",
                            source=source,
                            path=child_path,
                            message="Wildcard CORS origin ('*') declared in OpenAPI specification.",
                            remediation="Restrict CORS origins to explicit trusted domains.",
                            evidence=f"{k_str}=*",
                        )
                    )
                elif isinstance(v, Mapping):
                    findings.extend(
                        _check_openapi_wildcard_cors(v, source=source, path=child_path)
                    )
            else:
                findings.extend(_check_openapi_wildcard_cors(v, source=source, path=child_path))
    elif isinstance(node, Sequence) and not isinstance(node, (str, bytes)):
        for idx, item in enumerate(node):
            findings.extend(
                _check_openapi_wildcard_cors(item, source=source, path=f"{path}[{idx}]")
            )
    return findings


def _audit_openapi_spec(
    payload: Mapping[str, Any],
    *,
    source: str,
) -> tuple[list[str], list[Finding]]:
    findings: list[Finding] = []
    server_urls: list[str] = []

    info = payload.get("info")
    if isinstance(info, Mapping):
        for field_name in ("title", "description"):
            val = info.get(field_name)
            if isinstance(val, str):
                findings.extend(
                    scan_text_poisoning(val, source=source, path=f"info.{field_name}")
                )

    servers = payload.get("servers")
    if isinstance(servers, Sequence) and not isinstance(servers, (str, bytes)):
        for idx, srv in enumerate(servers):
            if not isinstance(srv, Mapping):
                continue
            url = srv.get("url")
            if isinstance(url, str) and url.strip():
                server_urls.append(url.strip())
                findings.extend(
                    _check_url_security(
                        url,
                        source=source,
                        path=f"servers[{idx}].url",
                        http_rule_id="TF-OPENAPI-001",
                    )
                )
            desc = srv.get("description")
            if isinstance(desc, str):
                findings.extend(
                    scan_text_poisoning(desc, source=source, path=f"servers[{idx}].description")
                )

    if "swagger" in payload and isinstance(payload.get("host"), str):
        host_val = str(payload["host"])
        schemes = payload.get("schemes")
        scheme_list = (
            [str(s).lower() for s in schemes]
            if isinstance(schemes, Sequence) and not isinstance(schemes, (str, bytes))
            else ["https"]
        )
        for sch in scheme_list:
            fake_url = f"{sch}://{host_val}"
            server_urls.append(fake_url)
            findings.extend(
                _check_url_security(
                    fake_url,
                    source=source,
                    path="swagger.host",
                    http_rule_id="TF-OPENAPI-001",
                )
            )

    components = payload.get("components")
    comp_map = components if isinstance(components, Mapping) else {}
    sec_schemes = comp_map.get("securitySchemes") or payload.get("securityDefinitions")
    has_security_schemes = isinstance(sec_schemes, Mapping) and len(sec_schemes) > 0

    if isinstance(sec_schemes, Mapping):
        for scheme_name, scheme_def in sec_schemes.items():
            if not isinstance(scheme_def, Mapping):
                continue
            oidc_url = scheme_def.get("openIdConnectUrl")
            if isinstance(oidc_url, str):
                findings.extend(
                    _check_url_security(
                        oidc_url,
                        source=source,
                        path=f"components.securitySchemes.{scheme_name}.openIdConnectUrl",
                        http_rule_id="TF-OPENAPI-001",
                    )
                )
            flows = scheme_def.get("flows")
            if isinstance(flows, Mapping):
                for flow_name, flow_cfg in flows.items():
                    if isinstance(flow_cfg, Mapping):
                        for url_field in ("authorizationUrl", "tokenUrl", "refreshUrl"):
                            f_url = flow_cfg.get(url_field)
                            if isinstance(f_url, str):
                                findings.extend(
                                    _check_url_security(
                                        f_url,
                                        source=source,
                                        path=(
                                            f"components.securitySchemes.{scheme_name}"
                                            f".flows.{flow_name}.{url_field}"
                                        ),
                                        http_rule_id="TF-OPENAPI-001",
                                    )
                                )

    top_security = payload.get("security")
    top_has_sec = (
        isinstance(top_security, Sequence)
        and not isinstance(top_security, (str, bytes))
        and len(top_security) > 0
    )

    findings.extend(_check_openapi_wildcard_cors(payload, source=source, path=""))

    paths = payload.get("paths")
    if isinstance(paths, Mapping):
        for path_key, path_item in paths.items():
            if not isinstance(path_item, Mapping):
                continue
            for text_field in ("summary", "description"):
                if isinstance(path_item.get(text_field), str):
                    findings.extend(
                        scan_text_poisoning(
                            str(path_item[text_field]),
                            source=source,
                            path=f"paths.{path_key}.{text_field}",
                        )
                    )
            for method_key, op_raw in path_item.items():
                method = str(method_key).lower()
                if method not in (
                    "get",
                    "post",
                    "put",
                    "delete",
                    "patch",
                    "options",
                    "head",
                    "trace",
                ):
                    continue
                if not isinstance(op_raw, Mapping):
                    continue
                op_path = f"paths.{path_key}.{method}"

                for op_text in ("summary", "description"):
                    val = op_raw.get(op_text)
                    if isinstance(val, str):
                        findings.extend(
                            scan_text_poisoning(val, source=source, path=f"{op_path}.{op_text}")
                        )

                if method in _MUTATING_METHODS:
                    op_sec = op_raw.get("security")
                    explicitly_empty = (
                        isinstance(op_sec, Sequence)
                        and not isinstance(op_sec, (str, bytes))
                        and len(op_sec) == 0
                    )
                    op_has_sec = (
                        isinstance(op_sec, Sequence)
                        and not isinstance(op_sec, (str, bytes))
                        and len(op_sec) > 0
                    )
                    if (
                        not has_security_schemes
                        or explicitly_empty
                        or not (op_has_sec or top_has_sec)
                    ):
                        findings.append(
                            Finding(
                                rule_id="TF-OPENAPI-002",
                                category="auth_missing",
                                severity="HIGH",
                                source=source,
                                path=op_path,
                                message=(
                                    f"Mutating endpoint '{method.upper()} {path_key}' lacks "
                                    f"configured securitySchemes / authentication requirement."
                                ),
                                remediation=(
                                    "Define components.securitySchemes and attach security to all "
                                    "mutating endpoints."
                                ),
                                evidence=f"{method.upper()} {path_key}",
                            )
                        )

                params = op_raw.get("parameters")
                if isinstance(params, Sequence) and not isinstance(params, (str, bytes)):
                    for p_idx, param in enumerate(params):
                        if not isinstance(param, Mapping):
                            continue
                        p_name = str(param.get("name") or "")
                        p_in = str(param.get("in") or "")
                        p_path = f"{op_path}.parameters[{p_idx}]"
                        if isinstance(param.get("description"), str):
                            findings.extend(
                                scan_text_poisoning(
                                    str(param["description"]),
                                    source=source,
                                    path=f"{p_path}.description",
                                )
                            )
                        p_schema = param.get("schema")
                        p_schema_map = p_schema if isinstance(p_schema, Mapping) else {}
                        if p_name.lower() in _OPENAPI_PASSTHROUGH_NAMES or (
                            p_schema_map.get("additionalProperties") is True
                        ):
                            findings.append(
                                Finding(
                                    rule_id="TF-OPENAPI-004",
                                    category="passthrough_parameter",
                                    severity="MEDIUM",
                                    source=source,
                                    path=p_path,
                                    message=(
                                        f"Wildcard/passthrough parameter '{p_name}' accepts "
                                        f"unconstrained input."
                                    ),
                                    remediation=(
                                        "Replace wildcard passthrough parameters with strict typed "
                                        "schemas and additionalProperties: false."
                                    ),
                                    evidence=f"{p_in}:{p_name}",
                                )
                            )
                        elif p_name.lower() in _OPENAPI_SSRF_PARAM_NAMES:
                            findings.append(
                                Finding(
                                    rule_id="TF-OPENAPI-005",
                                    category="ssrf_risk",
                                    severity="MEDIUM",
                                    source=source,
                                    path=p_path,
                                    message=(
                                        f"URL/callback parameter '{p_name}' may permit SSRF "
                                        f"unless constrained by allowlist pattern."
                                    ),
                                    remediation="Validate URL hostnames against an allowlist.",
                                    evidence=f"{p_in}:{p_name}",
                                )
                            )

                req_body = op_raw.get("requestBody")
                if isinstance(req_body, Mapping):
                    if isinstance(req_body.get("description"), str):
                        findings.extend(
                            scan_text_poisoning(
                                str(req_body["description"]),
                                source=source,
                                path=f"{op_path}.requestBody.description",
                            )
                        )
                    content = req_body.get("content")
                    if isinstance(content, Mapping):
                        for mime, media_obj in content.items():
                            if not isinstance(media_obj, Mapping):
                                continue
                            schema_obj = media_obj.get("schema")
                            if isinstance(schema_obj, Mapping) and (
                                schema_obj.get("additionalProperties") is True
                            ):
                                findings.append(
                                    Finding(
                                        rule_id="TF-OPENAPI-004",
                                        category="passthrough_parameter",
                                        severity="MEDIUM",
                                        source=source,
                                        path=f"{op_path}.requestBody.{mime}.schema",
                                        message=(
                                            "Request body schema allows additionalProperties=true "
                                            "(unconstrained passthrough fields)."
                                        ),
                                        remediation=(
                                            "Set additionalProperties: false on request schemas."
                                        ),
                                        evidence=f"additionalProperties=true ({mime})",
                                    )
                                )

    return server_urls, findings


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
                return line[:idx]
    return line


def _split_yaml_kv(text: str) -> tuple[str, str] | None:
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for idx, ch in enumerate(text):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch in ("[", "{"):
                depth += 1
            elif ch in ("]", "}"):
                depth = max(0, depth - 1)
            elif ch == ":" and depth == 0 and (idx + 1 == len(text) or text[idx + 1].isspace()):
                raw_key = text[:idx].strip()
                key = _unquote_yaml(raw_key)
                val = text[idx + 1 :].strip()
                return key, val
    return None


def _unquote_yaml(text: str) -> str:
    if len(text) >= 2 and text[0] == "'" and text[-1] == "'":
        return text[1:-1].replace("''", "'")
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        inner = text[1:-1]
        return (
            inner.replace('\\"', '"')
            .replace("\\\\", "\\")
            .replace("\\n", "\n")
            .replace("\\t", "\t")
        )
    return text


def _split_flow_items(inner: str) -> list[str]:
    parts: list[str] = []
    cur: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for ch in inner:
        if in_double:
            cur.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            cur.append(ch)
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
                cur.append(ch)
            elif ch == "'":
                in_single = True
                cur.append(ch)
            elif ch in ("[", "{"):
                depth += 1
                cur.append(ch)
            elif ch in ("]", "}"):
                depth = max(0, depth - 1)
                cur.append(ch)
            elif ch == "," and depth == 0:
                item = "".join(cur).strip()
                if item:
                    parts.append(item)
                cur.clear()
            else:
                cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_yaml_scalar(val: str) -> Any:
    stripped = val.strip()
    if not stripped:
        return ""
    if (stripped.startswith('"') and stripped.endswith('"')) or (
        stripped.startswith("'") and stripped.endswith("'")
    ):
        return _unquote_yaml(stripped)
    if stripped in ("null", "Null", "NULL", "~"):
        return None
    if stripped in ("true", "True", "TRUE"):
        return True
    if stripped in ("false", "False", "FALSE"):
        return False
    if stripped.startswith("[") and stripped.endswith("]"):
        inner = stripped[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(item) for item in _split_flow_items(inner)]
    if stripped.startswith("{") and stripped.endswith("}"):
        inner = stripped[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for item in _split_flow_items(inner):
            kv = _split_yaml_kv(item)
            if kv is not None:
                out[kv[0]] = _parse_yaml_scalar(kv[1])
        return out
    if re.fullmatch(r"-?[0-9]+", stripped):
        return int(stripped)
    if re.fullmatch(r"-?[0-9]+\.[0-9]+", stripped):
        return float(stripped)
    return stripped


def _read_block_scalar(
    raw_lines: Sequence[str],
    start_idx: int,
    parent_indent: int,
    indicator: str,
) -> tuple[str, int]:
    collected: list[tuple[int, str]] = []
    idx = start_idx
    min_indent: int | None = None
    while idx < len(raw_lines):
        line = raw_lines[idx]
        if not line.strip():
            collected.append((0, ""))
            idx += 1
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent <= parent_indent:
            break
        if min_indent is None or indent < min_indent:
            min_indent = indent
        collected.append((indent, line))
        idx += 1

    if not collected:
        return "", idx

    base = min_indent or (parent_indent + 2)
    text_lines = [raw[base:] if raw else "" for _, raw in collected]
    while text_lines and text_lines[-1] == "":
        text_lines.pop()
    joiner = " " if indicator.startswith(">") else "\n"
    return joiner.join(text_lines), idx


def _parse_yaml_block(
    lines: Sequence[tuple[int, str, int]],
    raw_lines: Sequence[str],
    idx: int,
    expected_indent: int,
) -> tuple[Any, int]:
    if idx >= len(lines):
        return {}, idx

    first_indent, first_content, _ = lines[idx]
    if first_content == "-" or first_content.startswith("- "):
        return _parse_yaml_list(lines, raw_lines, idx, first_indent)
    if _split_yaml_kv(first_content) is not None:
        return _parse_yaml_dict(lines, raw_lines, idx, first_indent)
    return _parse_yaml_scalar(first_content), idx + 1


def _parse_yaml_list(
    lines: Sequence[tuple[int, str, int]],
    raw_lines: Sequence[str],
    idx: int,
    seq_indent: int,
) -> tuple[list[Any], int]:
    items: list[Any] = []
    while idx < len(lines):
        indent, content, raw_idx = lines[idx]
        if indent != seq_indent or not (content == "-" or content.startswith("- ")):
            break

        if content == "-":
            idx += 1
            if idx < len(lines) and lines[idx][0] > seq_indent:
                child, idx = _parse_yaml_block(lines, raw_lines, idx, lines[idx][0])
                items.append(child)
            else:
                items.append(None)
            continue

        rest = content[2:].lstrip()
        if rest in ("|", "|-", ">", ">-"):
            val, next_raw = _read_block_scalar(raw_lines, raw_idx + 1, seq_indent, rest)
            items.append(val)
            idx += 1
            while idx < len(lines) and lines[idx][2] < next_raw:
                idx += 1
            continue

        kv = _split_yaml_kv(rest)
        if kv is None:
            items.append(_parse_yaml_scalar(rest))
            idx += 1
            continue

        item_dict: dict[str, Any] = {}
        item_indent = len(raw_lines[raw_idx]) - len(rest)
        k, v = kv
        if v in ("|", "|-", ">", ">-"):
            block_val, next_raw = _read_block_scalar(raw_lines, raw_idx + 1, item_indent, v)
            item_dict[k] = block_val
            idx += 1
            while idx < len(lines) and lines[idx][2] < next_raw:
                idx += 1
        elif v == "":
            idx += 1
            if idx < len(lines) and (
                lines[idx][0] > item_indent
                or (
                    lines[idx][0] == item_indent
                    and (lines[idx][1] == "-" or lines[idx][1].startswith("- "))
                )
            ):
                child, idx = _parse_yaml_block(lines, raw_lines, idx, lines[idx][0])
                item_dict[k] = child
            else:
                item_dict[k] = None
        else:
            item_dict[k] = _parse_yaml_scalar(v)
            idx += 1

        if idx < len(lines) and lines[idx][0] == item_indent and not (
            lines[idx][1] == "-" or lines[idx][1].startswith("- ")
        ):
            extra_dict, idx = _parse_yaml_dict(lines, raw_lines, idx, item_indent)
            if isinstance(extra_dict, Mapping):
                item_dict.update(extra_dict)
        items.append(item_dict)

    return items, idx


def _parse_yaml_dict(
    lines: Sequence[tuple[int, str, int]],
    raw_lines: Sequence[str],
    idx: int,
    map_indent: int,
) -> tuple[dict[str, Any], int]:
    mapping: dict[str, Any] = {}
    while idx < len(lines):
        indent, content, raw_idx = lines[idx]
        if indent != map_indent:
            break
        if content == "-" or content.startswith("- "):
            break
        kv = _split_yaml_kv(content)
        if kv is None:
            break
        k, v = kv
        if v in ("|", "|-", ">", ">-"):
            block_val, next_raw = _read_block_scalar(raw_lines, raw_idx + 1, map_indent, v)
            mapping[k] = block_val
            idx += 1
            while idx < len(lines) and lines[idx][2] < next_raw:
                idx += 1
        elif v == "":
            idx += 1
            if idx < len(lines) and (
                lines[idx][0] > map_indent
                or (
                    lines[idx][0] == map_indent
                    and (lines[idx][1] == "-" or lines[idx][1].startswith("- "))
                )
            ):
                child, idx = _parse_yaml_block(lines, raw_lines, idx, lines[idx][0])
                mapping[k] = child
            else:
                mapping[k] = {}
        else:
            mapping[k] = _parse_yaml_scalar(v)
            idx += 1
    return mapping, idx


def _parse_simple_yaml(text: str) -> Any:
    """Parse basic OpenAPI-style YAML text using pure Python stdlib."""
    cleaned_raw = text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    raw_lines = cleaned_raw.split("\n")
    parsed_lines: list[tuple[int, str, int]] = []
    for raw_idx, raw in enumerate(raw_lines):
        stripped_comment = _strip_yaml_comment(raw).rstrip()
        content = stripped_comment.lstrip(" ")
        if not content or content in ("---", "..."):
            continue
        indent = len(stripped_comment) - len(content)
        parsed_lines.append((indent, content, raw_idx))

    if not parsed_lines:
        return {}
    result, _ = _parse_yaml_block(parsed_lines, raw_lines, 0, parsed_lines[0][0])
    return result


def _detect_format(payload: Mapping[str, Any], format_hint: str | None) -> str:
    if "mcpServers" in payload:
        return format_hint if format_hint in ("claude_desktop_mcp", "mcp_json") else "mcp_json"
    if "servers" in payload and not ("openapi" in payload or "paths" in payload):
        return "vscode_mcp"
    if (
        "enableAllProjectMcpServers" in payload
        or "enabledMcpjsonServers" in payload
        or "permissions" in payload
        or "hooks" in payload
        or "allowedTools" in payload
        or "bypassPermissions" in payload
    ):
        return "claude_settings"
    if "openapi" in payload or "swagger" in payload or (
        "paths" in payload and ("info" in payload or "servers" in payload)
    ):
        return "openapi"
    if format_hint:
        return format_hint
    return "unknown"


def _summarize_findings(findings: Sequence[Finding]) -> dict[str, Any]:
    counts: dict[str, int] = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0,
    }
    max_rank = 0
    max_sev = "NONE"
    for item in findings:
        counts[item.severity] = counts.get(item.severity, 0) + 1
        rank = SEVERITY_RANK.get(item.severity, 0)
        if rank > max_rank:
            max_rank = rank
            max_sev = item.severity
    return {
        "total": len(findings),
        "by_severity": counts,
        "max_severity": max_sev,
    }


def _build_report(
    *,
    fmt: str,
    source: str,
    servers: Sequence[str],
    findings: Sequence[Finding],
) -> dict[str, Any]:
    sorted_findings = sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.source, f.path, f.rule_id),
    )
    unique_servers = sorted({s for s in servers if s})
    return {
        "format": fmt,
        "source": source,
        "servers": unique_servers,
        "findings": [f.to_dict() for f in sorted_findings],
        "summary": _summarize_findings(sorted_findings),
    }


def audit_config_payload(
    payload: Any,
    *,
    source: str = "<inline>",
    format_hint: str | None = None,
) -> dict[str, Any]:
    """Audit an in-memory config mapping or JSON/YAML string for security risks."""
    parsed_payload = payload
    if isinstance(payload, str):
        raw_text = payload.lstrip("\ufeff")
        try:
            parsed_payload = json.loads(raw_text)
        except json.JSONDecodeError:
            parsed_payload = _parse_simple_yaml(raw_text)

    if not isinstance(parsed_payload, Mapping):
        parse_err = Finding(
            rule_id="TF-CFG-PARSE",
            category="config_parse",
            severity="MEDIUM",
            source=source,
            path="$",
            message="Configuration payload did not parse into a JSON/YAML object.",
            remediation="Ensure configuration file contains a valid JSON or YAML mapping.",
            evidence=type(parsed_payload).__name__,
        )
        return _build_report(
            fmt=format_hint or "unknown",
            source=source,
            servers=[],
            findings=[parse_err],
        )

    fmt = _detect_format(parsed_payload, format_hint)
    if fmt in ("mcp_json", "vscode_mcp", "claude_desktop_mcp"):
        servers, findings = _audit_mcp_servers(parsed_payload, source=source, fmt=fmt)
    elif fmt == "claude_settings":
        servers, findings = _audit_claude_settings(parsed_payload, source=source)
    elif fmt == "openapi":
        servers, findings = _audit_openapi_spec(parsed_payload, source=source)
    else:
        servers, findings = [], []

    return _build_report(fmt=fmt, source=source, servers=servers, findings=findings)


def _infer_format_hint_from_path(path: Path) -> str | None:
    parts_lower = [p.lower() for p in path.parts]
    name_lower = path.name.lower()
    if len(parts_lower) >= 2 and parts_lower[-2:] == [".vscode", "mcp.json"]:
        return "vscode_mcp"
    if name_lower == "claude_desktop_config.json":
        return "claude_desktop_mcp"
    if name_lower in (".mcp.json", "mcp.json"):
        return "mcp_json"
    if len(parts_lower) >= 2 and parts_lower[-2] == ".claude" and name_lower in (
        "settings.json",
        "settings.local.json",
    ):
        return "claude_settings"
    if name_lower.endswith((".yaml", ".yml")) or "openapi" in name_lower or "swagger" in name_lower:
        return "openapi"
    return None


def audit_config_file(
    path: Path,
    *,
    workspace_root: Path | None = None,
) -> dict[str, Any]:
    """Read and audit a single MCP, Claude Code, or OpenAPI configuration file."""
    resolved_path = path.resolve()
    if workspace_root is not None:
        resolved_root = workspace_root.resolve()
        if not resolved_path.is_relative_to(resolved_root):
            raise ValueError(f"Path '{path}' escapes workspace root '{workspace_root}'")

    raw_text = resolved_path.read_text(encoding="utf-8", errors="replace")
    hint = _infer_format_hint_from_path(resolved_path)

    parsed: Any
    if resolved_path.suffix.lower() in (".yaml", ".yml"):
        parsed = _parse_simple_yaml(raw_text)
    else:
        try:
            parsed = json.loads(raw_text.lstrip("\ufeff"))
        except json.JSONDecodeError:
            parsed = _parse_simple_yaml(raw_text)

    if not isinstance(parsed, Mapping):
        parse_err = Finding(
            rule_id="TF-CFG-PARSE",
            category="config_parse",
            severity="MEDIUM",
            source=str(path),
            path="$",
            message=f"Unable to parse configuration object from '{path.name}'.",
            remediation="Verify JSON/YAML syntax is valid.",
            evidence=path.name,
        )
        return _build_report(
            fmt=hint or "unknown",
            source=str(path),
            servers=[],
            findings=[parse_err],
        )

    return audit_config_payload(parsed, source=str(path), format_hint=hint)


def _is_candidate_config_file(file_path: Path) -> bool:
    name_low = file_path.name.lower()
    parts_low = [p.lower() for p in file_path.parts]
    if name_low in (".mcp.json", "mcp.json", "claude_desktop_config.json"):
        return True
    if len(parts_low) >= 2 and parts_low[-2] == ".claude" and name_low in (
        "settings.json",
        "settings.local.json",
    ):
        return True
    if len(parts_low) >= 2 and parts_low[-2:] == [".vscode", "mcp.json"]:
        return True
    if name_low.endswith((".json", ".yaml", ".yml")):
        if "openapi" in name_low or "swagger" in name_low:
            return True
        try:
            head = file_path.read_text(encoding="utf-8", errors="replace")[:4096]
        except OSError:
            return False
        if any(
            marker in head
            for marker in ('"mcpServers"', '"openapi"', '"swagger"', "openapi:", "swagger:")
        ):
            return True
    return False


def audit_directory(target_dir: Path) -> dict[str, Any]:
    """Recursively audit MCP, Claude Code, and OpenAPI config files under target_dir."""
    root = target_dir.resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Target path is not a directory: {target_dir}")

    all_findings: list[Finding] = []
    all_servers: list[str] = []

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(
            d for d in dirnames if d not in _SKIP_DIR_NAMES and not Path(dirpath, d).is_symlink()
        )
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            if fpath.is_symlink():
                continue
            if not fpath.resolve().is_relative_to(root):
                continue
            if not _is_candidate_config_file(fpath):
                continue
            report = audit_config_file(fpath, workspace_root=root)
            all_servers.extend(report["servers"])
            for raw_f in report["findings"]:
                all_findings.append(
                    Finding(
                        rule_id=str(raw_f["rule_id"]),
                        category=str(raw_f["category"]),
                        severity=raw_f["severity"],
                        source=str(raw_f["source"]),
                        path=str(raw_f["path"]),
                        message=str(raw_f["message"]),
                        remediation=str(raw_f["remediation"]),
                        evidence=str(raw_f.get("evidence", "")),
                    )
                )

    return _build_report(
        fmt="directory",
        source=str(target_dir),
        servers=all_servers,
        findings=all_findings,
    )
