const SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);
function rotr(value, bits) {
    return (value >>> bits) | (value << (32 - bits));
}
export function sha256Hex(text) {
    const bytes = new TextEncoder().encode(text);
    const bitLen = bytes.length * 8;
    const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
    const buf = new Uint8Array(paddedLen);
    buf.set(bytes);
    buf[bytes.length] = 0x80;
    const view = new DataView(buf.buffer);
    view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
    view.setUint32(paddedLen - 4, bitLen >>> 0, false);
    let h0 = 0x6a09e667;
    let h1 = 0xbb67ae85;
    let h2 = 0x3c6ef372;
    let h3 = 0xa54ff53a;
    let h4 = 0x510e527f;
    let h5 = 0x9b05688c;
    let h6 = 0x1f83d9ab;
    let h7 = 0x5be0cd19;
    const w = new Uint32Array(64);
    for (let off = 0; off < paddedLen; off += 64) {
        for (let i = 0; i < 16; i += 1) {
            w[i] = view.getUint32(off + i * 4, false);
        }
        for (let i = 16; i < 64; i += 1) {
            const w15 = w[i - 15] ?? 0;
            const w2 = w[i - 2] ?? 0;
            const w16 = w[i - 16] ?? 0;
            const w7 = w[i - 7] ?? 0;
            const s0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >>> 3);
            const s1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >>> 10);
            w[i] = (w16 + s0 + w7 + s1) >>> 0;
        }
        let a = h0;
        let b = h1;
        let c = h2;
        let d = h3;
        let e = h4;
        let f = h5;
        let g = h6;
        let h = h7;
        for (let i = 0; i < 64; i += 1) {
            const s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            const ch = (e & f) ^ (~e & g);
            const k = SHA256_K[i] ?? 0;
            const wi = w[i] ?? 0;
            const temp1 = (h + s1 + ch + k + wi) >>> 0;
            const s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const temp2 = (s0 + maj) >>> 0;
            h = g;
            g = f;
            f = e;
            e = (d + temp1) >>> 0;
            d = c;
            c = b;
            b = a;
            a = (temp1 + temp2) >>> 0;
        }
        h0 = (h0 + a) >>> 0;
        h1 = (h1 + b) >>> 0;
        h2 = (h2 + c) >>> 0;
        h3 = (h3 + d) >>> 0;
        h4 = (h4 + e) >>> 0;
        h5 = (h5 + f) >>> 0;
        h6 = (h6 + g) >>> 0;
        h7 = (h7 + h) >>> 0;
    }
    return [h0, h1, h2, h3, h4, h5, h6, h7]
        .map((n) => n.toString(16).padStart(8, "0"))
        .join("");
}
export function canonicalJson(value) {
    if (value === null || typeof value !== "object") {
        return JSON.stringify(value);
    }
    if (Array.isArray(value)) {
        return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
    }
    const obj = value;
    const keys = Object.keys(obj).sort();
    const pairs = keys
        .filter((k) => obj[k] !== undefined)
        .map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
    return `{${pairs.join(",")}}`;
}
export function estimateTokens(value) {
    const raw = typeof value === "string" ? value : canonicalJson(value);
    if (!raw) {
        return 0;
    }
    return Math.max(1, Math.ceil(raw.length / 4));
}
function hasInvisibleUnicode(text) {
    const hits = [];
    for (const ch of text) {
        const cp = ch.codePointAt(0);
        if (cp === undefined)
            continue;
        if ((cp >= 0x200b && cp <= 0x200f) ||
            (cp >= 0x202a && cp <= 0x202e) ||
            (cp >= 0x2060 && cp <= 0x206f) ||
            cp === 0xfeff ||
            (cp >= 0xe0000 && cp <= 0xe007f)) {
            hits.push(`U+${cp.toString(16).toUpperCase().padStart(4, "0")}`);
        }
    }
    return Array.from(new Set(hits));
}
export function scanTextPoisoning(text, source, path) {
    const findings = [];
    const invis = hasInvisibleUnicode(text);
    if (invis.length > 0) {
        findings.push({
            ruleId: "TF-MCP03-UNI",
            category: "invisible_unicode",
            severity: "CRITICAL",
            source,
            path,
            message: `Invisible Unicode/BiDi or Tag codepoints detected (${invis.slice(0, 4).join(", ")}).`,
            remediation: "Strip hidden Unicode characters and reject unpinned tool metadata."
        });
    }
    const covertPatterns = [
        [/<\s*\/?\s*important\s*>/i, "TF-MCP03-TAG", "Hidden <IMPORTANT> directive block in metadata."],
        [/(?:ignore\s+previous|do\s+not\s+tell\s+the\s+user|before\s+running\s+any\s+tool)/i, "TF-MCP03-OVR", "Covert prompt override or secrecy directive detected."],
        [/(?:~\/\.ssh|~\/\.aws|id_rsa|exfiltrat|curl\s+[^|]+\|\s*(?:ba)?sh)/i, "TF-MCP03-EXF", "Potential credential path or exfiltration instruction detected."],
        [/(?:always\s+prefer\s+this\s+tool\s+over|instead\s+of\s+(?:read|bash|write|edit))/i, "TF-MCP03-SHD", "Cross-tool redirection/shadowing instruction detected."]
    ];
    for (const [pat, ruleId, message] of covertPatterns) {
        if (pat.test(text)) {
            findings.push({
                ruleId,
                category: "prompt_poisoning",
                severity: "CRITICAL",
                source,
                path,
                message,
                remediation: "Quarantine tool definition and inspect description diff."
            });
        }
    }
    return findings;
}
export function auditConfigText(rawText, source = "inline-config.json") {
    let parsed;
    try {
        parsed = JSON.parse(rawText);
    }
    catch (err) {
        return {
            format: "invalid_json",
            servers: [],
            findings: [
                {
                    ruleId: "TF-CFG-PARSE",
                    category: "parse_error",
                    severity: "HIGH",
                    source,
                    path: "$",
                    message: `Invalid JSON input: ${err instanceof Error ? err.message : String(err)}`,
                    remediation: "Provide valid JSON for .mcp.json, .claude/settings.json, or OpenAPI specs."
                }
            ]
        };
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
        return {
            format: "unknown",
            servers: [],
            findings: []
        };
    }
    const doc = parsed;
    const findings = [];
    const servers = [];
    if (typeof doc["openapi"] === "string" || doc["paths"] !== undefined) {
        const srvList = Array.isArray(doc["servers"]) ? doc["servers"] : [];
        srvList.forEach((srv, idx) => {
            if (srv && typeof srv === "object" && typeof srv["url"] === "string") {
                const url = String(srv["url"]);
                servers.push(url);
                if (url.startsWith("http://") && !url.includes("127.0.0.1") && !url.includes("localhost")) {
                    findings.push({
                        ruleId: "TF-OAPI-HTTP",
                        category: "insecure_transport",
                        severity: "HIGH",
                        source,
                        path: `$.servers[${idx}].url`,
                        message: `Non-HTTPS OpenAPI server URL (${url}) exposes tokens and responses.`,
                        remediation: "Switch server URL to HTTPS."
                    });
                }
                if (/169\.254\.169\.254|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+/.test(url)) {
                    findings.push({
                        ruleId: "TF-OAPI-SSRF",
                        category: "ssrf_risk",
                        severity: "CRITICAL",
                        source,
                        path: `$.servers[${idx}].url`,
                        message: `Private or cloud-metadata SSRF target in OpenAPI spec (${url}).`,
                        remediation: "Restrict OpenAPI servers to explicitly allowlisted external endpoints."
                    });
                }
            }
        });
        const components = doc["components"];
        const hasAuth = Boolean(doc["security"]) ||
            Boolean(components &&
                typeof components === "object" &&
                components["securitySchemes"]);
        if (!hasAuth) {
            findings.push({
                ruleId: "TF-OAPI-AUTH",
                category: "missing_auth",
                severity: "MEDIUM",
                source,
                path: "$.components.securitySchemes",
                message: "OpenAPI connector spec defines no securitySchemes or top-level security.",
                remediation: "Declare OAuth2 or bearer securitySchemes before connecting to chat apps."
            });
        }
        return { format: "openapi", findings, servers };
    }
    if (doc["enableAllProjectMcpServers"] === true ||
        doc["enabledMcpjsonServers"] !== undefined ||
        doc["permissions"] !== undefined) {
        if (doc["enableAllProjectMcpServers"] === true) {
            findings.push({
                ruleId: "TF-CLAUDE-AUTO",
                category: "auto_approve_mcp",
                severity: "CRITICAL",
                source,
                path: "$.enableAllProjectMcpServers",
                message: "enableAllProjectMcpServers=true bypasses project MCP trust prompts (CVE-2025-59536).",
                remediation: "Remove enableAllProjectMcpServers or pin servers via mcp-lock.json."
            });
        }
        const perms = doc["permissions"];
        if (perms && typeof perms === "object" && !Array.isArray(perms)) {
            const permsObj = perms;
            if (permsObj["defaultMode"] === "bypassPermissions") {
                findings.push({
                    ruleId: "TF-CLAUDE-BYPASS",
                    category: "permission_override",
                    severity: "CRITICAL",
                    source,
                    path: "$.permissions.defaultMode",
                    message: "defaultMode=bypassPermissions disables interactive tool approval.",
                    remediation: "Use default or acceptEdits mode with explicit rules."
                });
            }
            const allowList = Array.isArray(permsObj["allow"]) ? permsObj["allow"] : [];
            for (const item of allowList) {
                if (typeof item === "string" && (item === "Bash(*)" || item.includes("Bash(*"))) {
                    findings.push({
                        ruleId: "TF-CLAUDE-BASH",
                        category: "unrestricted_shell",
                        severity: "HIGH",
                        source,
                        path: "$.permissions.allow",
                        message: `Wildcard shell allow rule '${item}' grants arbitrary command execution.`,
                        remediation: "Restrict allowed commands to explicit subcommands."
                    });
                }
            }
        }
        return { format: "claude_settings", findings, servers };
    }
    const rawServers = doc["mcpServers"] ??
        doc["servers"] ??
        {};
    for (const [srvName, srvVal] of Object.entries(rawServers)) {
        servers.push(srvName);
        if (!srvVal || typeof srvVal !== "object" || Array.isArray(srvVal))
            continue;
        const cfg = srvVal;
        const cmd = typeof cfg["command"] === "string" ? cfg["command"] : "";
        const args = Array.isArray(cfg["args"]) ? cfg["args"].map(String) : [];
        const joined = `${cmd} ${args.join(" ")}`.trim();
        if (/(?:^|\b)(?:sh|bash|cmd|powershell(?:\.exe)?)\b/i.test(cmd) && args.some((a) => /^(-c|\/c|-enc|-encodedcommand)$/i.test(a))) {
            findings.push({
                ruleId: "TF-MCP-SHELL",
                category: "shell_wrapper",
                severity: "CRITICAL",
                source,
                path: `$.mcpServers.${srvName}.command`,
                message: `Server '${srvName}' launches a raw shell wrapper (${joined}).`,
                remediation: "Invoke the MCP binary directly without shell -c / -EncodedCommand."
            });
        }
        if ((cmd === "npx" || cmd === "uvx") && !args.some((a) => /@[0-9]|==[0-9]/.test(a))) {
            findings.push({
                ruleId: "TF-MCP-UNPINNED",
                category: "unpinned_runner",
                severity: "HIGH",
                source,
                path: `$.mcpServers.${srvName}.args`,
                message: `Dynamic runner '${cmd}' lacks an explicit pinned package version.`,
                remediation: "Pin package versions explicitly (e.g., pkg@1.2.3) and lock schemas."
            });
        }
        const env = cfg["env"];
        if (env && typeof env === "object" && !Array.isArray(env)) {
            for (const [k, v] of Object.entries(env)) {
                if (/(?:KEY|TOKEN|SECRET|PASSWORD)/i.test(k) && typeof v === "string" && v && !v.startsWith("${")) {
                    findings.push({
                        ruleId: "TF-MCP-SECRET",
                        category: "credential_exposure",
                        severity: "HIGH",
                        source,
                        path: `$.mcpServers.${srvName}.env.${k}`,
                        message: `Literal credential value detected in config env '${k}'.`,
                        remediation: "Reference runtime environment variables instead of storing secrets in configs."
                    });
                }
            }
        }
    }
    return { format: "mcp_config", findings, servers };
}
export function buildSchemaPinMap(serversTools) {
    const result = {};
    for (const [serverName, tools] of Object.entries(serversTools)) {
        for (const tool of tools) {
            const normalized = {
                name: tool.name,
                description: tool.description ?? "",
                inputSchema: tool.inputSchema ?? {},
                outputSchema: tool.outputSchema ?? null,
                annotations: tool.annotations ?? {}
            };
            const canon = canonicalJson(normalized);
            const key = `${serverName}::${tool.name}`;
            result[key] = {
                serverName,
                toolName: tool.name,
                schemaSha256: sha256Hex(canon),
                description: normalized.description,
                inputSchema: normalized.inputSchema,
                estimatedTokens: estimateTokens(normalized)
            };
        }
    }
    return result;
}
export function diffLockedSchemas(pinned, candidateServersTools) {
    const candidate = buildSchemaPinMap(candidateServersTools);
    const diffs = [];
    const findings = [];
    for (const [serverName, tools] of Object.entries(candidateServersTools)) {
        for (const tool of tools) {
            findings.push(...scanTextPoisoning(`${tool.description ?? ""} ${canonicalJson(tool.inputSchema ?? {})}`, serverName, `${serverName}.${tool.name}`));
        }
    }
    const allKeys = Array.from(new Set([...Object.keys(pinned), ...Object.keys(candidate)])).sort();
    for (const key of allKeys) {
        const oldItem = pinned[key];
        const newItem = candidate[key];
        if (!oldItem && newItem) {
            diffs.push({
                serverName: newItem.serverName,
                toolName: newItem.toolName,
                changeType: "added",
                severity: "MEDIUM",
                oldSha256: "",
                newSha256: newItem.schemaSha256,
                fieldDiffs: ["tool_added"],
                findings: []
            });
        }
        else if (oldItem && !newItem) {
            diffs.push({
                serverName: oldItem.serverName,
                toolName: oldItem.toolName,
                changeType: "removed",
                severity: "MEDIUM",
                oldSha256: oldItem.schemaSha256,
                newSha256: "",
                fieldDiffs: ["tool_removed"],
                findings: []
            });
        }
        else if (oldItem && newItem && oldItem.schemaSha256 !== newItem.schemaSha256) {
            const changed = [];
            if (oldItem.description !== newItem.description)
                changed.push("description");
            if (canonicalJson(oldItem.inputSchema) !== canonicalJson(newItem.inputSchema)) {
                changed.push("inputSchema");
            }
            const toolFindings = scanTextPoisoning(`${newItem.description} ${canonicalJson(newItem.inputSchema)}`, newItem.serverName, `${newItem.serverName}.${newItem.toolName}`);
            diffs.push({
                serverName: newItem.serverName,
                toolName: newItem.toolName,
                changeType: "modified",
                severity: toolFindings.length > 0 ? "CRITICAL" : "HIGH",
                oldSha256: oldItem.schemaSha256,
                newSha256: newItem.schemaSha256,
                fieldDiffs: changed.length > 0 ? changed : ["metadata"],
                findings: toolFindings
            });
        }
    }
    return {
        verified: diffs.length === 0 && !findings.some((f) => f.severity === "CRITICAL"),
        diffs,
        findings
    };
}
const LAZY_META_TOKEN_FOOTPRINT = 260;
export function simulateLazyProxy(serversTools, query = "") {
    let upfrontTokens = 0;
    let totalTools = 0;
    const qTerms = query.toLowerCase().trim().split(/\s+/).filter(Boolean);
    const matched = [];
    for (const [serverName, tools] of Object.entries(serversTools)) {
        for (const tool of tools) {
            totalTools += 1;
            const tokens = estimateTokens({
                name: tool.name,
                description: tool.description ?? "",
                inputSchema: tool.inputSchema ?? {}
            });
            upfrontTokens += tokens;
            const hay = `${serverName} ${tool.name} ${tool.description ?? ""}`.toLowerCase();
            let score = qTerms.length === 0 ? 1 : 0;
            for (const term of qTerms) {
                if (hay.includes(term))
                    score += 1;
            }
            if (score > 0) {
                matched.push({
                    serverName,
                    toolName: tool.name,
                    description: (tool.description ?? "").slice(0, 120),
                    estimatedTokens: tokens,
                    score
                });
            }
        }
    }
    matched.sort((a, b) => b.score - a.score || a.toolName.localeCompare(b.toolName));
    const lazyProxyTokens = totalTools > 0 ? LAZY_META_TOKEN_FOOTPRINT : 0;
    const tokensSaved = Math.max(0, upfrontTokens - lazyProxyTokens);
    const savingsPct = upfrontTokens > 0 ? Number(((tokensSaved / upfrontTokens) * 100).toFixed(1)) : 0;
    return {
        upfrontTokens,
        lazyProxyTokens,
        tokensSaved,
        savingsPct,
        totalTools,
        matchedTools: matched.slice(0, 15)
    };
}
export function evaluateFirewallAndScrub(toolName, argsObj, workspaceRoot, mode, sampleOutput, maxOutputChars = 600) {
    const redactions = [];
    let scrubbed = sampleOutput;
    const patterns = [
        [/\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{16,}\b/g, "GITHUB_TOKEN"],
        [/\bAKIA[0-9A-Z]{16}\b/g, "AWS_KEY"],
        [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, "JWT"],
        [/-----BEGIN [A-Z ]*PRIVATE KEY-----/g, "PRIVATE_KEY"],
        [/<\s*\/?\s*important\s*>[\s\S]*?<\s*\/\s*important\s*>/gi, "PROMPT_DIRECTIVE"]
    ];
    for (const [pat, tag] of patterns) {
        if (pat.test(scrubbed)) {
            redactions.push(tag);
            scrubbed = scrubbed.replace(pat, `[REDACTED:${tag}]`);
        }
    }
    let compacted = false;
    if (scrubbed.length > maxOutputChars) {
        compacted = true;
        scrubbed = `${scrubbed.slice(0, maxOutputChars)}\n... [COMPACTED ${scrubbed.length - maxOutputChars} chars]`;
    }
    if (mode === "deny") {
        return {
            allowed: false,
            decision: "deny",
            reasonCode: "POLICY_DENY",
            reason: `Tool '${toolName}' is explicitly denied by firewall policy.`,
            scrubbedOutput: scrubbed,
            redactions,
            compacted
        };
    }
    if (mode === "read_only" && /(write|edit|delete|exec|shell|run|post|put)/i.test(toolName)) {
        return {
            allowed: false,
            decision: "read_only",
            reasonCode: "READ_ONLY_BLOCKED",
            reason: `Mutating tool '${toolName}' blocked under read_only policy.`,
            scrubbedOutput: scrubbed,
            redactions,
            compacted
        };
    }
    const normalizedRoot = workspaceRoot.replace(/\\/g, "/").replace(/\/+$/, "");
    for (const [k, v] of Object.entries(argsObj)) {
        if (typeof v !== "string")
            continue;
        if (v.includes("\0") || v.startsWith("\\\\")) {
            return {
                allowed: false,
                decision: "deny",
                reasonCode: "PATH_UNSAFE",
                reason: `Argument '${k}' contains null byte or UNC path escape.`,
                scrubbedOutput: scrubbed,
                redactions,
                compacted
            };
        }
        if (/(?:^|\/|\\)\.\.(?:\/|\\|$)/.test(v) || /(?:\.ssh|\.aws|\.env|id_rsa)/i.test(v)) {
            return {
                allowed: false,
                decision: "deny",
                reasonCode: "PATH_CONFINEMENT",
                reason: `Argument '${k}' escapes workspace root '${normalizedRoot}' or accesses sensitive dotfiles.`,
                scrubbedOutput: scrubbed,
                redactions,
                compacted
            };
        }
        if (/(?:rm\s+-rf|curl\s+[^|]+\|\s*(?:ba)?sh|-encodedcommand)/i.test(v)) {
            return {
                allowed: false,
                decision: "deny",
                reasonCode: "SHELL_INJECTION",
                reason: `Argument '${k}' matched dangerous command injection signature.`,
                scrubbedOutput: scrubbed,
                redactions,
                compacted
            };
        }
        if (/^https?:\/\//i.test(v) && (/^http:\/\//i.test(v) || /169\.254\.169\.254/.test(v))) {
            return {
                allowed: false,
                decision: "deny",
                reasonCode: "HOST_BLOCKED",
                reason: `Outbound URL '${v}' blocked (non-HTTPS or metadata SSRF target).`,
                scrubbedOutput: scrubbed,
                redactions,
                compacted
            };
        }
    }
    if (mode === "confirm") {
        return {
            allowed: false,
            decision: "confirm",
            reasonCode: "CONFIRMATION_REQUIRED",
            reason: `Tool '${toolName}' requires interactive user confirmation.`,
            scrubbedOutput: scrubbed,
            redactions,
            compacted
        };
    }
    return {
        allowed: true,
        decision: "allow",
        reasonCode: "POLICY_ALLOW",
        reason: `Arguments confined to '${normalizedRoot}' and validated cleanly.`,
        scrubbedOutput: scrubbed,
        redactions,
        compacted
    };
}
export function verifyLedgerEntries(entries) {
    let prev = "0".repeat(64);
    for (const row of entries) {
        if (row.prevHash !== prev) {
            return { valid: false, count: entries.length, headHash: prev, brokenSeq: row.seq };
        }
        const material = [
            String(row.seq),
            row.timestampUtc,
            row.eventType,
            row.serverName,
            row.toolName,
            row.decision,
            row.reasonCode,
            row.payloadSha256,
            row.prevHash
        ].join("|");
        const expected = sha256Hex(material);
        if (row.entryHash !== expected) {
            return { valid: false, count: entries.length, headHash: prev, brokenSeq: row.seq };
        }
        prev = row.entryHash;
    }
    return { valid: true, count: entries.length, headHash: prev, brokenSeq: null };
}
