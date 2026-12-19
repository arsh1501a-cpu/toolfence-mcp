---
description: Audit project .mcp.json, .claude/settings.json, Claude Desktop, and OpenAPI specs for security risks.
---

Run `toolfence audit --dir . --json` (or invoke the `audit_mcp_config` MCP tool) on `$ARGUMENTS` or the current workspace. Summarize findings by severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`) and propose concrete remediations without enabling unsafe auto-approve flags.
