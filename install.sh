#!/bin/sh
set -eu

ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

if command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN=python3
elif command -v python >/dev/null 2>&1; then
  PYTHON_BIN=python
else
  echo "MetaShell installer needs Python 3.9+ on PATH." >&2
  exit 1
fi

exec "$PYTHON_BIN" "$ROOT_DIR/scripts/install.py" "$@"
