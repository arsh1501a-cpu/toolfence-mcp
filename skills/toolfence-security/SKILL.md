---
name: toolfence-security
description: Use when auditing MCP configurations, OpenAPI tool specs, pinning mcp-lock.json schemas against rug pulls, detecting OWASP MCP03 tool poisoning, or running ToolFence's lazy progressive-disclosure MCP proxy.
---

# ToolFence MCP Security & Lazy Proxy Workflow

Follow these steps whenever integrating or verifying MCP servers or chat connectors:

1. **Pre-Flight Config Quarantine:** Run `toolfence audit --dir . --fail-on high` (or MCP tool `audit_mcp_config`) before connecting untrusted `.mcp.json`, `.claude/settings.json`, `claude_desktop_config.json`, `.vscode/mcp.json`, or ChatGPT/Gemini/Grok OpenAPI specs.
2. **Schema Pinning & Poisoning Scan:** Create `mcp-lock.json` with `toolfence pin --config .mcp.json --lock mcp-lock.json` and review any invisible Unicode/BiDi tags, covert directives, or cross-server shadowing (`inspect_tool_poisoning`).
3. **Rug-Pull Verification:** Before running tools after updates, run `toolfence verify --config .mcp.json --lock mcp-lock.json` (`verify_mcp_lock`). Never blindly overwrite `mcp-lock.json` when descriptions or parameter defaults drift silently.
4. **Progressive-Disclosure Lazy Proxy:** Replace multi-server preloads with `toolfence serve-proxy --config .mcp.json --lock mcp-lock.json --policy toolfence.policy.json` so only 3 meta-tools (`search_tools`, `describe_tool`, `invoke_tool`) load upfront, preserving context tokens while enforcing path confinement, host allowlists, and output secret scrubbing.
5. **Tamper-Evident Audit Ledger:** Verify logs with `toolfence ledger-verify` or export compliance artifacts with `toolfence export --sarif`.
