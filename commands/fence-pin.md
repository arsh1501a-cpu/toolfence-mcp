---
description: Pin upstream MCP tool schemas into mcp-lock.json and check for OWASP MCP03 poisoning.
---

Run `toolfence pin --config .mcp.json --lock mcp-lock.json --json` (or `inspect_tool_poisoning` on candidate tool snapshots) for `$ARGUMENTS` and verify zero `CRITICAL` poisoning findings before approving any new `mcp-lock.json` snapshot.
