"""Package entrypoint for `python -m toolfence`."""

from __future__ import annotations

from toolfence.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
