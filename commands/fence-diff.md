---
description: Diff live or candidate MCP schemas against mcp-lock.json to detect silent rug-pull mutations.
---

Run `toolfence diff --config .mcp.json --lock mcp-lock.json --json` (or `verify_mcp_lock`) and inspect any `added`, `removed`, `modified`, or `instructions_changed` drift before running `toolfence approve`.
