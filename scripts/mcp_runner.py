"""Cross-platform launcher for the ToolFence MCP stdio facade inside plugin roots."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from toolfence.mcp_facade import serve_mcp_stdio  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(serve_mcp_stdio(ROOT))
