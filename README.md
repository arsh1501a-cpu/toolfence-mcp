# ToolFence MCP — Schema-Pinning Firewall, Rug-Pull Guard & Lazy Tool Proxy

Offline, CPU-only security workbench and progressive-disclosure MCP stdio proxy for AI coding CLIs (**Claude Code**, **Codex**, **Gemini CLI**, **VS Code / Cursor**) and AI chat connectors (**Claude Desktop**, **ChatGPT Actions**, **Gemini**, **Grok**).

ToolFence MCP stops **OWASP MCP03 tool poisoning**, **silent post-approval schema rug pulls**, and **30,000–60,000+ token context exhaustion** by combining pre-flight config auditing, cryptographic `mcp-lock.json` schema pinning, a 3-tool lazy MCP meta-proxy, a workspace-confined argument firewall, and a tamper-evident SQLite WAL audit ledger.

## Quickstart

Install locally from source with zero third-party Python runtime dependencies (Python 3.11+ standard library only):

```bash
git clone https://github.com/arsh1501a-cpu/toolfence-mcp.git
cd toolfence-mcp
python -m pip install -e . --no-deps
```

Run a pre-flight security audit on MCP configs, Claude settings, or OpenAPI connector specs:

```bash
toolfence audit --dir . --fail-on high --json
toolfence export . --format sarif --out toolfence.sarif
```

Pin upstream MCP tool schemas into `mcp-lock.json`, detect rug-pull drift, and serve the 3-tool lazy meta-proxy:

```bash
toolfence pin --config .mcp.json --lock mcp-lock.json
toolfence verify --config .mcp.json --lock mcp-lock.json
toolfence serve-proxy --config .mcp.json --lock mcp-lock.json --policy toolfence.policy.json
```

Launch the local loopback Workbench UI (`127.0.0.1` ephemeral port) or verify the SQLite WAL hash-chained audit ledger:

```bash
toolfence ui --host 127.0.0.1 --port 0
toolfence ledger-verify --ledger .toolfence/audit.db
```

## Compatibility & Features

| Surface | Compatibility & Capabilities |
|---|---|
| **Claude Code Plugin** | Ships `.claude-plugin/plugin.json`, `.mcp.json` (`toolfence mcp-serve` stdio server), bounded `PreToolUse` / `PostToolUse` hooks (`hooks/hooks.json`), `/fence-audit`, `/fence-pin`, `/fence-diff`, `/fence-status` commands, and [skills/toolfence-security/SKILL.md](skills/toolfence-security/SKILL.md). |
| **MCP Config & IDE Audit** | Scans `.mcp.json`, `claude_desktop_config.json`, `.vscode/mcp.json`, and `.claude/settings.json` for shell wrappers (`bash -c`, `powershell -enc`), unpinned `npx`/`uvx` runners, hardcoded credentials, and CVE-class auto-approve/permission-bypass flags (`enableAllProjectMcpServers`, `bypassPermissions`, `Bash(*)`). |
| **Chat Connector Specs** | Audits ChatGPT, Gemini, and Grok OpenAPI JSON/YAML tool specs for plain `http://` endpoints, cloud metadata/RFC1918 SSRF targets, missing `securitySchemes`, and poisoned operation descriptions. |
| **OWASP MCP03 & Rug-Pull Guard** | Computes canonical SHA-256 digests (`mcp-lock.json`), flags invisible Unicode/BiDi/`U+E0000..U+E007F` tag characters, covert `<IMPORTANT>`/exfiltration directives, cross-server tool shadowing, and 1-edit-distance typosquatting, plus field-level schema diffing. |
| **Progressive-Disclosure Lazy Proxy** | Collapses multi-server tool catalogs behind strictly 3 meta-tools (`search_tools`, `describe_tool`, `invoke_tool`), cutting upfront schema context overhead by 85–95% while quarantining unpinned or drifted tools. |
| **Argument Firewall & Scrubber** | Enforces `allow` / `deny` / `read_only` / `confirm` rules, canonical `Path.resolve()` workspace confinement, shell-injection regex guards, outbound HTTPS/host allowlists, response secret/PII redaction, and oversized payload compaction. |
| **Tamper-Evident Audit Ledger** | Appends every pin verification, rug-pull alert, firewall decision, and scrubber event to a SHA-256 hash-chained SQLite WAL database (`verify_chain()`), exportable as JSON, SARIF 2.1.0, and Markdown. |
| **Offline Studio UI** | Responsive TypeScript/HTML 5-tab Workbench (`toolfence ui` or standalone static [index.html](toolfence/web_ui/index.html)) for interactive config auditing, rug-pull diff review, token-savings simulation, firewall testing, and ledger verification. |

## Architecture

- [`toolfence/poisoning.py`](toolfence/poisoning.py) — Invisible Unicode, BiDi/Tag codepoint, covert directive, tool shadowing, and typosquatting detector.
- [`toolfence/config_auditor.py`](toolfence/config_auditor.py) — Static pre-flight scanner for MCP configs, IDE settings, and JSON/YAML OpenAPI connector specs.
- [`toolfence/lockfile.py`](toolfence/lockfile.py) — Canonical SHA-256 `mcp-lock.json` schema pinning, field-level rug-pull diffing, and upfront vs. lazy token metrics.
- [`toolfence/policy_firewall.py`](toolfence/policy_firewall.py) — Workspace path confinement, argument regex guards, SSRF/host allowlists, response secret scrubber, and output compactor.
- [`toolfence/proxy_server.py`](toolfence/proxy_server.py) & [`toolfence/jsonrpc.py`](toolfence/jsonrpc.py) — Bounded UTF-8 JSON-RPC 2.0 stdio transport and 3-tool progressive-disclosure lazy proxy.
- [`toolfence/ledger.py`](toolfence/ledger.py) — Hash-chained SQLite WAL audit ledger and JSON / SARIF 2.1.0 / Markdown exporters.
- [`toolfence/mcp_facade.py`](toolfence/mcp_facade.py) & [`toolfence/hook_guard.py`](toolfence/hook_guard.py) — Built-in 5-tool MCP server (`mcp-serve`) and bounded Claude Code `PreToolUse` / `PostToolUse` hook evaluator.
- [`toolfence/ui_server.py`](toolfence/ui_server.py) & [`src_ts/`](src_ts/app.ts) — Loopback-only (`127.0.0.1`) studio server and strict TypeScript frontend.

## FAQ

### How does ToolFence MCP stop MCP tool poisoning and silent rug pulls?
ToolFence hashes normalized tool names, descriptions, `inputSchema`, `outputSchema`, annotations, and server instructions into `mcp-lock.json` before execution. Every proxy startup and verification check recomputes those canonical SHA-256 digests and scans metadata for invisible Unicode/BiDi tags, `<IMPORTANT>` blocks, credential path references, and cross-server shadowing, quarantining drifted tools until explicitly reviewed and approved.

### How much context overhead does the lazy meta-proxy save?
Instead of preloading dozens or hundreds of upstream tool schemas into every prompt, `toolfence serve-proxy` exposes only three compact meta-tools (`search_tools`, `describe_tool`, and `invoke_tool`), typically reducing initial tool-definition context tokens by 85–95% across multi-server setups.

### Does ToolFence require external APIs, GPUs, or Docker?
No. All config auditing, schema diffing, proxy multiplexing, policy checks, SQLite WAL hash chaining, and UI rendering run offline on CPU using Python 3.11's standard library within a 384 MB RAM budget.

### How do I load ToolFence inside Claude Code?
Test or use the bundled plugin directly via `--plugin-dir /path/to/toolfence-mcp` (validated with `claude plugin validate`). It automatically registers the `toolfence` stdio MCP server, bounded `PreToolUse`/`PostToolUse` hooks, slash commands, and `SKILL.md`.

### Additional Resources
- Machine-readable summary index: [llms.txt](llms.txt)
- Agent workflow guide: [SKILL.md](skills/toolfence-security/SKILL.md)

## Limitations & No-Warranty Disclaimer

`toolfence-mcp` is a static and policy-based security utility and **can make mistakes**: heuristic poisoning rules, regex redaction patterns, and declarative firewall policies deterministically inspect metadata, arguments, and responses, but cannot mathematically prove runtime safety of arbitrary closed-source upstream binaries or prevent novel side-channel behavior outside configured checks. Always sandbox untrusted MCP servers, inspect `mcp-lock.json` diffs manually before running `toolfence approve`, and back up important data before relying on outputs in production.

THIS SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. See [LICENSE](LICENSE) for full MIT terms.
