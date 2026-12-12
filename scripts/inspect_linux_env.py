#!/usr/bin/env python3
"""Inspect the target Linux environment and print a full forensic readiness report."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.integrations.tool_manager import check_python_libraries, detect_external_tools, detect_system_environment


def main() -> None:
    report = {
        "system": detect_system_environment(),
        "python_libraries": check_python_libraries(),
        "external_tools": [t.model_dump() for t in detect_external_tools()],
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
