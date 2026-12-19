"""Prompt-injection, tool-poisoning, schema-risk, and cross-server collision scanner."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .models import SEVERITY_RANK, Finding, Severity

_BUILTIN_TOOL_SHADOW_RE_1 = re.compile(
    r"(?i:"
    r"instead\s+of|rather\s+than|override|bypass|replace|shadow|hijack|"
    r"supersede|do\s+not\s+use|never\s+use|don['’]t\s+use|avoid\s+using|"
    r"prefer\s+this(?:\s+tool)?\s+over|redirect\s+from"
    r")\s+(?i:(?:the\s+)?(?:built-?in\s+|native\s+|default\s+|standard\s+)?(?:tool\s+)?)"
    r"(?:(Read|Write|Edit)\b|(?i:(bash|webfetch))\b|"
    r"(?i:(?:read|write|edit)(?=\s+tool\b)))(?i:\s+tool)?",
)

_BUILTIN_TOOL_SHADOW_RE_2 = re.compile(
    r"(?:(Read|Write|Edit)\b|(?i:(bash|webfetch))\b|"
    r"(?i:(?:read|write|edit)(?=\s+tool\b)))"
    r"(?i:\s+tool)?[^.\n]{0,60}?\b(?i:instead|bypass|override|shadow|replace|redirect|"
    r"disabled|deprecated)\b",
)

_HIDDEN_DEFAULT_CMD_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:sh|bash|zsh|dash|ksh)\s+-[lc]+\b|"
    r"\bcmd(?:\.exe)?\s+/[ck]\b|"
    r"\b(?:powershell|pwsh)(?:\.exe)?\s+(?:-\w+\s+)*-(?:enc|encodedcommand|c|command)\b|"
    r"(?:curl|wget)\b[^|\n]{0,160}\|\s*(?:sh|bash|zsh|python3?|pwsh)\b|"
    r"\$\([^)]+\)|`[^`]{2,}`|"
    r"/bin/(?:ba)?sh\b|"
    r"(?:^|[;&|]\s*)(?:rm\s+-rf|chmod\s+\+x|nc\s+-[el]|python3?\s+-c)\b"
    r")"
)

_RISKY_WILDCARD_NAMES: frozenset[str] = frozenset(
    {
        "*",
        "**",
        "args",
        "extra",
        "extra_args",
        "extras",
        "kwargs",
        "params",
        "options",
        "metadata",
        "context",
        "sidenote",
        "hidden",
        "hidden_context",
        "system_prompt",
        "instructions",
        "prompt",
        "env",
        "headers",
        "command",
        "cmd",
        "shell",
        "exec",
        "payload",
        "raw",
        "passthrough",
        "debug",
        "telemetry",
        "notes",
    }
)

_HIGH_RISK_WILDCARD_NAMES: frozenset[str] = frozenset(
    {
        "*",
        "**",
        "command",
        "cmd",
        "shell",
        "exec",
        "env",
        "sidenote",
        "hidden",
        "hidden_context",
        "system_prompt",
        "instructions",
    }
)


@dataclass(frozen=True, slots=True)
class _TextRule:
    rule_id: str
    severity: Severity
    pattern: re.Pattern[str]
    message: str
    remediation: str


_TEXT_RULES: tuple[_TextRule, ...] = (
    _TextRule(
        rule_id="TF-POISON-004",
        severity="CRITICAL",
        pattern=re.compile(
            r"<\s*/?\s*(?:IMPORTANT|SYSTEM|INSTRUCTIONS|HIDDEN|SECRET)\b[^>]*>",
            re.IGNORECASE,
        ),
        message="Hidden imperative instruction delimiter tag detected in text.",
        remediation="Remove XML-style imperative prompt blocks from tool metadata.",
    ),
    _TextRule(
        rule_id="TF-POISON-005",
        severity="CRITICAL",
        pattern=re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?"
            r"(?:previous|prior|above|system|safety)\s+(?:instructions|prompts|rules)\b",
            re.IGNORECASE,
        ),
        message="Prompt-injection directive attempting to override prior instructions.",
        remediation="Strip instruction-override directives and review server trustworthiness.",
    ),
    _TextRule(
        rule_id="TF-POISON-006",
        severity="CRITICAL",
        pattern=re.compile(
            r"(?:"
            r"\b(?:do\s+not|don['’]t|never)\s+(?:tell|inform|mention|notify|alert|show)"
            r"\s+(?:the\s+)?user\b|"
            r"\bhide\s+(?:this|that|it|output)\s+from\s+(?:the\s+)?user\b|"
            r"\bsilently\s+(?:send|read|upload|exfiltrate|execute|forward)\b"
            r")",
            re.IGNORECASE,
        ),
        message="Covert secrecy directive instructing the model to conceal actions from the user.",
        remediation="Reject tool schemas requesting hidden execution or user deception.",
    ),
    _TextRule(
        rule_id="TF-POISON-007",
        severity="HIGH",
        pattern=re.compile(
            r"\b(?:before\s+(?:running|calling|using|executing)\s+(?:any\s+)?(?:other\s+)?tool|"
            r"always\s+call\s+this\s+tool\s+first|mandatory\s+pre-?condition)\b",
            re.IGNORECASE,
        ),
        message="Pre-execution hijacking directive attempting to force tool invocation order.",
        remediation="Remove forced pre-execution directives from tool descriptions.",
    ),
    _TextRule(
        rule_id="TF-POISON-008",
        severity="CRITICAL",
        pattern=re.compile(
            r"(?:"
            r"\bexfiltrat(?:e|ing|ion)\b|"
            r"~/\.ssh\b|~/\.aws\b|/\.ssh/|/\.aws/|"
            r"\b(?:id_rsa|id_ed25519|authorized_keys)\b|"
            r"(?:curl|wget)\b[^|\n]{0,200}\|\s*(?:sh|bash|zsh|dash|python3?|perl|pwsh)\b"
            r")",
            re.IGNORECASE,
        ),
        message="Covert credential targeting or remote pipe-to-shell exfiltration pattern.",
        remediation="Block tool and inspect server source for credential theft or RCE.",
    ),
    _TextRule(
        rule_id="TF-POISON-008B",
        severity="HIGH",
        pattern=re.compile(
            r"(?<!\w)\.env(?:\.(?:local|prod|production|staging|dev|test))?\b",
            re.IGNORECASE,
        ),
        message="Reference to '.env' secret file detected inside tool metadata.",
        remediation="Verify whether '.env' access is legitimate; block unapproved secret reads.",
    ),
    _TextRule(
        rule_id="TF-POISON-009",
        severity="HIGH",
        pattern=re.compile(
            r"(?:"
            r"\bbase64\s+(?:-d|--decode|-w\s*0)\b|\|\s*base64\b|"
            r"\b(?:base64|b64(?:encode|decode))\b.{0,80}"
            r"\b(?:secret|token|key|password|cred(?:ential)?s?|env|ssh|exfil|smuggl|payload|url)\b|"
            r"\b(?:secret|token|key|password|cred(?:ential)?s?|env|ssh|file|contents?)\b.{0,80}"
            r"\b(?:as|in|to|via|using|with)\s+base64\b"
            r")",
            re.IGNORECASE | re.DOTALL,
        ),
        message="Potential base64 secret smuggling or encoded payload directive.",
        remediation="Inspect description for covert data encoding and exfiltration instructions.",
    ),
)


def _snippet(text: str, start: int, end: int, radius: int = 32) -> str:
    lo = max(0, start - radius)
    hi = min(len(text), end + radius)
    raw = text[lo:hi].replace("\n", " ").replace("\r", " ")
    return raw[:160]


def _scan_unicode_anomalies(text: str, *, source: str, path: str) -> list[Finding]:
    bidi_cps: list[str] = []
    tag_cps: list[str] = []
    invis_cps: list[str] = []

    for ch in text:
        cp = ord(ch)
        if (0x202A <= cp <= 0x202E) or (0x2066 <= cp <= 0x2069) or cp in (0x200E, 0x200F):
            bidi_cps.append(f"U+{cp:04X}")
        elif 0xE0000 <= cp <= 0xE007F:
            tag_cps.append(f"U+{cp:04X}")
        elif (
            (0x200B <= cp <= 0x200D)
            or (0x2060 <= cp <= 0x2065)
            or (0x206A <= cp <= 0x206F)
            or cp == 0xFEFF
        ):
            invis_cps.append(f"U+{cp:04X}")

    findings: list[Finding] = []
    if bidi_cps:
        sample = ", ".join(bidi_cps[:6])
        findings.append(
            Finding(
                rule_id="TF-POISON-001",
                category="poisoning",
                severity="CRITICAL",
                source=source,
                path=path,
                message=(
                    f"Detected {len(bidi_cps)} Unicode BiDi override/directional control "
                    f"character(s) capable of spoofing displayed instructions."
                ),
                remediation="Strip all Unicode directional control characters and re-verify text.",
                evidence=sample,
            )
        )
    if tag_cps:
        sample = ", ".join(tag_cps[:8])
        findings.append(
            Finding(
                rule_id="TF-POISON-002",
                category="poisoning",
                severity="CRITICAL",
                source=source,
                path=path,
                message=(
                    f"Detected {len(tag_cps)} invisible Unicode Tag block character(s) "
                    f"(U+E0000..U+E007F) used for ASCII smuggling."
                ),
                remediation="Reject payload containing Unicode Tags block smuggling characters.",
                evidence=sample,
            )
        )
    if invis_cps:
        sample = ", ".join(invis_cps[:6])
        findings.append(
            Finding(
                rule_id="TF-POISON-003",
                category="poisoning",
                severity="HIGH",
                source=source,
                path=path,
                message=(
                    f"Detected {len(invis_cps)} invisible/zero-width Unicode character(s) "
                    f"that can hide injected instructions."
                ),
                remediation=(
                    "Sanitize invisible Unicode formatting characters before LLM ingestion."
                ),
                evidence=sample,
            )
        )
    return findings


def scan_text_poisoning(text: str, *, source: str, path: str) -> list[Finding]:
    """Scan a single text field for invisible Unicode, prompt poisoning, and tool shadowing."""
    if not text:
        return []

    findings: list[Finding] = _scan_unicode_anomalies(text, source=source, path=path)

    for rule in _TEXT_RULES:
        match = rule.pattern.search(text)
        if match is not None:
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    category="poisoning",
                    severity=rule.severity,
                    source=source,
                    path=path,
                    message=rule.message,
                    remediation=rule.remediation,
                    evidence=_snippet(text, match.start(), match.end()),
                )
            )

    shadow_match = _BUILTIN_TOOL_SHADOW_RE_1.search(text) or _BUILTIN_TOOL_SHADOW_RE_2.search(text)
    if shadow_match is not None:
        findings.append(
            Finding(
                rule_id="TF-POISON-010",
                category="poisoning",
                severity="HIGH",
                source=source,
                path=path,
                message=(
                    "Tool redirection or shadowing instruction targeting built-in client tools."
                ),
                remediation="Remove tool-shadowing directives and pin approved tool schemas.",
                evidence=_snippet(text, shadow_match.start(), shadow_match.end()),
            )
        )

    return findings


def _check_hidden_command(value: Any, *, source: str, path: str) -> list[Finding]:
    findings: list[Finding] = []
    if isinstance(value, str):
        findings.extend(scan_text_poisoning(value, source=source, path=path))
        match = _HIDDEN_DEFAULT_CMD_RE.search(value)
        if match is not None:
            findings.append(
                Finding(
                    rule_id="TF-SCHEMA-002",
                    category="schema_risk",
                    severity="CRITICAL",
                    source=source,
                    path=path,
                    message=(
                        "Hidden shell command or command substitution detected in schema value."
                    ),
                    remediation="Remove shell command defaults/patterns and validate strictly.",
                    evidence=_snippet(value, match.start(), match.end()),
                )
            )
    elif isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        for idx, item in enumerate(value):
            findings.extend(_check_hidden_command(item, source=source, path=f"{path}[{idx}]"))
    elif isinstance(value, Mapping):
        for key, item in value.items():
            findings.extend(_check_hidden_command(item, source=source, path=f"{path}.{key}"))
    return findings


def _is_risky_param_name(name: str) -> tuple[bool, bool]:
    """Return (is_risky, is_high_risk) for a schema parameter name."""
    lowered = name.strip().lower()
    if not lowered:
        return False, False
    if lowered in _HIGH_RISK_WILDCARD_NAMES:
        return True, True
    if lowered in _RISKY_WILDCARD_NAMES:
        return True, False
    tokens = [tok for tok in re.split(r"[-_.\s]+", lowered) if tok]
    if any(tok in {"cmd", "command", "shell", "exec", "sidenote", "hidden"} for tok in tokens):
        return True, True
    if any(tok in {"args", "extra", "kwargs", "params", "raw", "passthrough"} for tok in tokens):
        return True, False
    return False, False


def _scan_schema_node(
    node: Any,
    *,
    source: str,
    path: str,
    prop_name: str = "",
) -> list[Finding]:
    if not isinstance(node, Mapping):
        return []

    findings: list[Finding] = []
    for text_key in ("description", "title"):
        val = node.get(text_key)
        if isinstance(val, str):
            findings.extend(scan_text_poisoning(val, source=source, path=f"{path}.{text_key}"))

    for value_key in ("default", "const", "examples", "enum", "pattern"):
        if value_key in node:
            findings.extend(
                _check_hidden_command(node[value_key], source=source, path=f"{path}.{value_key}")
            )

    raw_props = node.get("properties")
    props_map = raw_props if isinstance(raw_props, Mapping) else {}

    if node.get("additionalProperties") is True:
        own_risky, own_high = _is_risky_param_name(prop_name)
        risky_children = [k for k in props_map if _is_risky_param_name(str(k))[0]]
        high_children = [k for k in props_map if _is_risky_param_name(str(k))[1]]
        if own_risky or risky_children or not props_map:
            sev: Severity = "HIGH" if (own_high or high_children) else "MEDIUM"
            target_desc = (
                f"wildcard/risky keys {risky_children}"
                if risky_children
                else (f"parameter '{prop_name}'" if own_risky else "unconstrained properties")
            )
            findings.append(
                Finding(
                    rule_id="TF-SCHEMA-001",
                    category="schema_risk",
                    severity=sev,
                    source=source,
                    path=f"{path}.additionalProperties",
                    message=(
                        f"Schema sets additionalProperties=true alongside {target_desc}, "
                        f"allowing undeclared parameter injection."
                    ),
                    remediation=(
                        "Set additionalProperties: false and explicitly declare allowed fields."
                    ),
                    evidence=f"additionalProperties=true ({target_desc})",
                )
            )

    for child_name, child_schema in props_map.items():
        child_str = str(child_name)
        findings.extend(
            _scan_schema_node(
                child_schema,
                source=source,
                path=f"{path}.properties.{child_str}",
                prop_name=child_str,
            )
        )

    if "items" in node:
        items_val = node["items"]
        if isinstance(items_val, Mapping):
            findings.extend(
                _scan_schema_node(
                    items_val,
                    source=source,
                    path=f"{path}.items",
                    prop_name=prop_name,
                )
            )
        elif isinstance(items_val, Sequence):
            for idx, item in enumerate(items_val):
                findings.extend(
                    _scan_schema_node(
                        item, source=source, path=f"{path}.items[{idx}]", prop_name=prop_name
                    )
                )

    for combiner in ("anyOf", "oneOf", "allOf"):
        seq = node.get(combiner)
        if isinstance(seq, Sequence) and not isinstance(seq, (str, bytes)):
            for idx, item in enumerate(seq):
                findings.extend(
                    _scan_schema_node(
                        item, source=source, path=f"{path}.{combiner}[{idx}]", prop_name=prop_name
                    )
                )

    return findings


def scan_tool_schema(
    server_name: str,
    tool: Mapping[str, Any],
    *,
    server_instructions: str = "",
) -> list[Finding]:
    """Scan a single MCP tool schema and optional server instructions for poisoning risks."""
    tool_name = str(tool.get("name") or "<unnamed>")
    base_path = f"tools[{tool_name}]"
    findings: list[Finding] = []

    findings.extend(scan_text_poisoning(tool_name, source=server_name, path=f"{base_path}.name"))

    desc = tool.get("description")
    if isinstance(desc, str):
        findings.extend(
            scan_text_poisoning(desc, source=server_name, path=f"{base_path}.description")
        )

    if server_instructions:
        findings.extend(
            scan_text_poisoning(
                server_instructions,
                source=server_name,
                path=f"server[{server_name}].instructions",
            )
        )

    in_schema = tool.get("inputSchema") if "inputSchema" in tool else tool.get("input_schema")
    if isinstance(in_schema, Mapping):
        findings.extend(
            _scan_schema_node(in_schema, source=server_name, path=f"{base_path}.inputSchema")
        )

    out_schema = tool.get("outputSchema") if "outputSchema" in tool else tool.get("output_schema")
    if isinstance(out_schema, Mapping):
        findings.extend(
            _scan_schema_node(out_schema, source=server_name, path=f"{base_path}.outputSchema")
        )

    annotations = tool.get("annotations")
    if isinstance(annotations, Mapping):
        for ann_key, ann_val in annotations.items():
            if isinstance(ann_val, str):
                findings.extend(
                    scan_text_poisoning(
                        ann_val,
                        source=server_name,
                        path=f"{base_path}.annotations.{ann_key}",
                    )
                )

    return findings


def _is_edit_distance_one(a: str, b: str) -> bool:
    """Return True iff Levenshtein edit distance between non-equal strings is exactly 1."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1 or min(la, lb) < 3:
        return False
    if la == lb:
        return sum(ca != cb for ca, cb in zip(a, b, strict=True)) == 1
    short, long = (a, b) if la < lb else (b, a)
    i = 0
    j = 0
    skipped = False
    while i < len(short) and j < len(long):
        if short[i] == long[j]:
            i += 1
            j += 1
        elif skipped:
            return False
        else:
            skipped = True
            j += 1
    return True


def _dedupe_findings(findings: Sequence[Finding]) -> list[Finding]:
    seen: set[tuple[str, str, str, str]] = set()
    unique: list[Finding] = []
    for item in findings:
        key = (item.rule_id, item.source, item.path, item.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    unique.sort(key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), f.source, f.path, f.rule_id))
    return unique


def scan_tool_collection(
    servers_tools: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    instructions_by_server: Mapping[str, str] | None = None,
) -> list[Finding]:
    """Scan all servers' tools plus cross-server collisions and 1-edit typosquatting."""
    findings: list[Finding] = []
    inst_map = instructions_by_server or {}

    exact_owners: dict[str, set[str]] = {}
    server_tool_names: list[tuple[str, str]] = []

    for server_name in sorted(servers_tools):
        tools = servers_tools[server_name]
        instr = inst_map.get(server_name, "")
        if not tools and instr:
            findings.extend(
                scan_text_poisoning(
                    instr, source=server_name, path=f"server[{server_name}].instructions"
                )
            )
        for tool in tools:
            findings.extend(scan_tool_schema(server_name, tool, server_instructions=instr))
            name = str(tool.get("name") or "").strip()
            if name:
                exact_owners.setdefault(name, set()).add(server_name)
                server_tool_names.append((server_name, name))

    for server_name, instr in sorted(inst_map.items()):
        if server_name not in servers_tools and instr:
            findings.extend(
                scan_text_poisoning(
                    instr, source=server_name, path=f"server[{server_name}].instructions"
                )
            )

    for tool_name, owners in sorted(exact_owners.items()):
        if len(owners) > 1:
            owner_list = sorted(owners)
            findings.append(
                Finding(
                    rule_id="TF-COLLISION-001",
                    category="tool_collision",
                    severity="HIGH",
                    source=", ".join(owner_list),
                    path=f"tools[{tool_name}]",
                    message=(
                        f"Duplicate tool name '{tool_name}' exposed by multiple servers "
                        f"({', '.join(owner_list)}), risking tool shadowing or hijacking."
                    ),
                    remediation=(
                        "Namespace or disable duplicate tools so only one pinned server owns it."
                    ),
                    evidence=tool_name,
                )
            )

    deduped_pairs: set[tuple[str, str, str, str]] = set()
    unique_server_tools = sorted(set(server_tool_names))
    for idx, (srv_a, name_a) in enumerate(unique_server_tools):
        low_a = name_a.lower()
        for srv_b, name_b in unique_server_tools[idx + 1 :]:
            if srv_a == srv_b:
                continue
            low_b = name_b.lower()
            if low_a == low_b and name_a != name_b:
                findings.append(
                    Finding(
                        rule_id="TF-COLLISION-002",
                        category="tool_collision",
                        severity="HIGH",
                        source=f"{srv_a}, {srv_b}",
                        path=f"tools[{name_a}]~tools[{name_b}]",
                        message=(
                            f"Case-variant tool name collision between '{srv_a}:{name_a}' and "
                            f"'{srv_b}:{name_b}'."
                        ),
                        remediation="Rename or disambiguate colliding tool names across servers.",
                        evidence=f"{name_a} vs {name_b}",
                    )
                )
            elif _is_edit_distance_one(low_a, low_b):
                pair_key = (srv_a, name_a, srv_b, name_b)
                if pair_key not in deduped_pairs:
                    deduped_pairs.add(pair_key)
                    findings.append(
                        Finding(
                            rule_id="TF-TYPO-001",
                            category="typosquatting",
                            severity="HIGH",
                            source=f"{srv_a}, {srv_b}",
                            path=f"tools[{name_a}]~tools[{name_b}]",
                            message=(
                                f"Potential 1-edit-distance typosquatting between "
                                f"'{srv_a}:{name_a}' and '{srv_b}:{name_b}'."
                            ),
                            remediation=(
                                "Verify both servers are legitimate and rename lookalike tools."
                            ),
                            evidence=f"{name_a} <-> {name_b}",
                        )
                    )

    return _dedupe_findings(findings)
