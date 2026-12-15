#!/usr/bin/env python3
"""Detect-only environment health command for MetaShell."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Sequence

try:
    from scripts.install import (
        BIN_DIR,
        ROOT,
        SETTINGS_PATH,
        VENV_DIR,
        detect_platform,
        detect_tools,
        print_tool_report,
        read_env_value,
    )
except ModuleNotFoundError:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from scripts.install import (  # type: ignore[no-redef]
        BIN_DIR,
        ROOT,
        SETTINGS_PATH,
        VENV_DIR,
        detect_platform,
        detect_tools,
        print_tool_report,
        read_env_value,
    )


def _print(message: str = "") -> None:
    print(message, flush=True)


def main(argv: Sequence[str] | None = None) -> int:
    _ = argv
    _print("MetaShell doctor")
    _print(f"Project: {ROOT}")
    _print(f"Python: {sys.version.split()[0]} ({sys.executable})")
    _print(f".venv: {'present' if VENV_DIR.exists() else 'missing'} ({VENV_DIR})")

    info = detect_platform()
    _print(f"Platform: {info.detail}")
    _print(f"Package manager: {info.package_manager or 'manual'}")

    env_path = ROOT / ".env"
    env_local_path = ROOT / ".env.local"
    msf_pass = os.environ.get("MSF_PASS", "") or read_env_value((env_path, env_local_path), "MSF_PASS")
    _print(f".env: {'present' if env_path.exists() else 'missing'} ({env_path})")
    _print(f"MSF_PASS: {'configured' if msf_pass else 'missing'}")
    _print(f"Settings: {'present' if SETTINGS_PATH.exists() else 'missing'} ({SETTINGS_PATH})")
    _print(f"Launcher dir: {'on PATH' if str(BIN_DIR) in os.environ.get('PATH', '').split(os.pathsep) else 'not on PATH'} ({BIN_DIR})")
    _print()

    statuses = detect_tools()
    print_tool_report(statuses)
    missing_required = [status.spec.name for status in statuses if status.spec.required and not status.present]
    if missing_required:
        _print()
        _print("Missing required tools: " + ", ".join(missing_required))
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
