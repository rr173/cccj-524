#!/usr/bin/env python3
"""Run the embedded h2 shared-upstream report gateway from a source checkout."""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
PYDEPS = ROOT / ".pydeps"

for path in (str(SRC), str(PYDEPS)):
    if Path(path).is_dir() and path not in sys.path:
        sys.path.insert(0, path)

from h2.gateway import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
