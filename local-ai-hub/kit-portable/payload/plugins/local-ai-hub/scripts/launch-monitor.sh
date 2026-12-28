#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PYTHON_EXE="{{PYTHON_EXE}}"
if [[ ! -x "${PYTHON_EXE}" ]]; then
  PYTHON_EXE="$(command -v python3 || command -v python)"
fi
URL="http://127.0.0.1:18765"
if command -v xdg-open >/dev/null 2>&1; then
  xdg-open "${URL}" >/dev/null 2>&1 || true
elif command -v open >/dev/null 2>&1; then
  open "${URL}" >/dev/null 2>&1 || true
fi
exec "${PYTHON_EXE}" -B "${SCRIPT_DIR}/local_hub_monitor.py" --host 127.0.0.1 --port 18765
